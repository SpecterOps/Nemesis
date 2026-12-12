"""`nemesis login` / `logout`: a browser sign-in (authorization code with PKCE) giving access and refresh tokens."""

import base64
import hashlib
import json
import stat
import threading
from datetime import UTC, datetime, timedelta
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from click.testing import CliRunner
from nemesis_cli import login as login_module
from nemesis_cli.login import LoginError, StoredCredential, credentials_path, login, logout, renew, token_for
from nemesis_cli.main import cli

HOST = "nemesis.example:7443"


@pytest.fixture(autouse=True)
def config_home(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.delenv("NEMESIS_API_TOKEN", raising=False)


class FakeNemesis:
    """web-api's /auth/cli routes: checks the PKCE verifier and rotates refresh tokens like the real one."""

    def __init__(self, username="alice", access_seconds=3600):
        self.username, self.access_seconds = username, access_seconds
        self.challenges: dict[str, tuple[str, str | None]] = {}  # code -> (challenge, redirect_uri)
        self.refresh_tokens: dict[str, str] = {}  # refresh token -> login id
        self.revoked: list[str] = []
        self.access_tokens: dict[str, str] = {}  # access token -> login id
        self.calls: list[tuple[str, str, str | None, dict | None]] = []
        self.n = 0

    def issue_code(self, challenge, redirect_uri):
        self.n += 1
        code = f"code-{self.n}"
        self.challenges[code] = (challenge, redirect_uri)
        return code

    def _tokens(self, login_id):
        self.n += 1
        refresh = f"nmr_{self.n}"
        self.refresh_tokens[refresh] = login_id
        self.access_tokens[f"nmc_{self.n}"] = login_id
        return httpx.Response(
            200,
            json={
                "access_token": f"nmc_{self.n}",
                "token_type": "Bearer",
                "expires_in": self.access_seconds,
                "refresh_token": refresh,
                "refresh_expires_at": (datetime.now(UTC) + timedelta(days=30)).isoformat(),
                "login_id": login_id,
                "username": self.username,
            },
        )

    def __call__(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else None
        self.calls.append((request.method, request.url.path, request.headers.get("Authorization"), body))
        if (request.method, request.url.path) == ("POST", "/api/auth/cli/token"):
            if body["grant_type"] == "authorization_code":
                expected = self.challenges.pop(body["code"], None)
                verifier = body["code_verifier"]
                digest = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
                if expected is None or expected != (digest, body["redirect_uri"]):
                    return httpx.Response(400, json={"detail": "invalid_grant"})
                self.n += 1
                return self._tokens(f"login-{self.n}")
            login_id = self.refresh_tokens.pop(body["refresh_token"], None)
            if login_id is None or login_id in self.revoked:
                return httpx.Response(400, json={"detail": "invalid_grant"})
            return self._tokens(login_id)
        if (request.method, request.url.path) == ("GET", "/api/healthz"):
            return httpx.Response(200, json={"status": "healthy"})
        if (request.method, request.url.path) == ("GET", "/api/auth/me"):
            login_id = self.access_tokens.get((request.headers.get("Authorization") or "").removeprefix("Bearer "))
            if login_id is None or login_id in self.revoked:
                return httpx.Response(401, json={"detail": "Not signed in"})
            return httpx.Response(200, json={"username": self.username})
        if request.method == "DELETE" and request.url.path.startswith("/api/auth/cli/logins/"):
            self.revoked.append(request.url.path.rsplit("/", 1)[1])
            return httpx.Response(204)
        return httpx.Response(404)


def client_for(server):
    return httpx.Client(transport=httpx.MockTransport(server))


def pasting(server, said):
    """ask(): the user opens the address shown and pastes the code the page gives."""

    def ask(_prompt):
        query = parse_qs(urlsplit(said[-1].split()[-1]).query)
        assert "redirect_uri" not in query
        return server.issue_code(query["code_challenge"][0], None)

    return ask


def test_a_pasted_code_signs_in_and_the_tokens_are_kept_for_the_host_alone():
    server, said = FakeNemesis(), []
    entry = login(client_for(server), HOST, use_browser=False, say=said.append, ask=pasting(server, said))
    assert entry["username"] == "alice" and entry["access_token"].startswith("nmc_")
    url = urlsplit(said[0].split()[-1])
    assert url.netloc == HOST and url.path == "/cli-login"
    query = parse_qs(url.query)
    assert query["code_challenge_method"] == ["S256"] and query["name"][0].startswith("nemesis CLI on ")
    kept = json.loads(credentials_path().read_text())
    assert set(kept) == {HOST} and kept[HOST]["refresh_token"].startswith("nmr_")
    assert stat.S_IMODE(credentials_path().stat().st_mode) == 0o600
    assert stat.S_IMODE(credentials_path().parent.stat().st_mode) == 0o700


def test_the_browser_brings_the_code_back_to_the_loopback_listener():
    server = FakeNemesis()

    def browser(url):
        # What the /cli-login page does once the user allows: navigate to the redirect URI with the code
        query = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
        assert query["redirect_uri"].startswith("http://127.0.0.1:")
        code = server.issue_code(query["code_challenge"], query["redirect_uri"])
        threading.Thread(
            target=lambda: httpx.get(query["redirect_uri"], params={"code": code, "state": query["state"]})
        ).start()
        return True

    with patch.object(login_module.webbrowser, "open", browser):
        entry = login(client_for(server), HOST, use_browser=True, say=lambda _: None)
    assert entry["username"] == "alice"


def test_the_listener_ignores_another_sign_ins_state_and_reports_a_cancel():
    def browser(url):
        query = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}

        def visit():
            wrong = httpx.get(query["redirect_uri"], params={"code": "stolen", "state": "other"})
            assert wrong.status_code == 400
            httpx.get(query["redirect_uri"], params={"error": "access_denied", "state": query["state"]})

        threading.Thread(target=visit).start()
        return True

    with patch.object(login_module.webbrowser, "open", browser), pytest.raises(LoginError, match="cancelled"):
        login(client_for(FakeNemesis()), HOST, use_browser=True, say=lambda _: None)
    assert not credentials_path().exists()


def test_a_refused_code_keeps_nothing():
    server, said = FakeNemesis(), []
    with pytest.raises(LoginError, match="nemesis login"):
        login(client_for(server), HOST, use_browser=False, say=said.append, ask=lambda _: "made-up")
    assert not credentials_path().exists()


def nothing_asked(_):
    raise AssertionError("the sign-in started although Nemesis can't be reached")


def test_an_untrusted_certificate_stops_the_sign_in_before_the_browser_opens():
    def self_signed(request):
        raise httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] self-signed certificate", request=request)

    with (
        patch.object(login_module.webbrowser, "open", nothing_asked),
        pytest.raises(LoginError, match=r"certificate verification failed.*--ca-file"),
    ):
        login(client_for(self_signed), HOST, use_browser=True, say=nothing_asked)


def test_a_server_that_is_down_stops_the_sign_in_before_a_code_is_asked_for():
    def unreachable(request):
        raise httpx.ConnectError("refused", request=request)

    with pytest.raises(LoginError, match="Could not connect"):
        login(client_for(unreachable), HOST, use_browser=False, say=nothing_asked, ask=nothing_asked)

    def no_api(request):
        return httpx.Response(502, text="Bad Gateway")

    with pytest.raises(LoginError, match=r"isn't ready.*HTTP 502: Bad Gateway"):
        login(client_for(no_api), HOST, use_browser=False, say=nothing_asked, ask=nothing_asked)
    assert not credentials_path().exists()


def test_signing_in_again_ends_the_sign_in_it_replaces():
    server, said = FakeNemesis(), []
    first = login(client_for(server), HOST, use_browser=False, say=said.append, ask=pasting(server, said))
    login(client_for(server), HOST, use_browser=False, say=said.append, ask=pasting(server, said))
    assert server.revoked == [first["login_id"]]


def signed_in(server, **kwargs):
    said = []
    return login(client_for(server), HOST, use_browser=False, say=said.append, ask=pasting(server, said), **kwargs)


def test_the_kept_access_token_is_used_until_it_is_about_to_run_out_then_renewed(monkeypatch):
    server = FakeNemesis(access_seconds=60)  # within RENEW_BEFORE: renewed at first use
    first = signed_in(server)
    real_client = httpx.Client
    monkeypatch.setattr(login_module.httpx, "Client", lambda **kw: real_client(transport=httpx.MockTransport(server)))
    credential = token_for(HOST, None)
    assert isinstance(credential, StoredCredential)
    renewed = credential()
    assert renewed != first["access_token"]
    assert json.loads(credentials_path().read_text())[HOST]["access_token"] == renewed  # other processes see it
    server.access_seconds = 3600
    long_lived = credential()  # renewed once more (the 60 s one was still too short), then kept
    assert credential() == long_lived


def test_a_given_token_wins_and_without_a_sign_in_the_error_says_what_to_do():
    assert token_for(HOST, "nem_flag") == "nem_flag"
    with pytest.raises(LoginError, match="nemesis login -h other:7443"):
        token_for("other:7443", None)


def test_a_renewal_another_process_did_is_used_rather_than_refreshing_again(monkeypatch):
    server = FakeNemesis(access_seconds=60)
    signed_in(server)
    real_client = httpx.Client
    monkeypatch.setattr(login_module.httpx, "Client", lambda **kw: real_client(transport=httpx.MockTransport(server)))
    server.access_seconds = 3600
    by_other = renew(HOST)  # another process renewed
    calls = len(server.calls)
    assert renew(HOST) == by_other and len(server.calls) == calls  # a refresh token works once: not spent again


def test_a_refused_refresh_says_to_sign_in_again(monkeypatch):
    server = FakeNemesis(access_seconds=60)
    entry = signed_in(server)
    server.revoked.append(entry["login_id"])  # signed out under Settings
    real_client = httpx.Client
    monkeypatch.setattr(login_module.httpx, "Client", lambda **kw: real_client(transport=httpx.MockTransport(server)))
    with pytest.raises(LoginError, match="nemesis login"):
        token_for(HOST, None)()


def test_logout_ends_the_sign_in_with_its_own_token_and_forgets_it():
    server = FakeNemesis()
    entry = signed_in(server)
    assert logout(client_for(server), HOST) == "alice"
    assert server.calls[-1][:3] == (
        "DELETE",
        f"/api/auth/cli/logins/{entry['login_id']}",
        f"Bearer {entry['access_token']}",
    )
    assert HOST not in json.loads(credentials_path().read_text())
    assert logout(client_for(server), HOST) is None


def test_logout_of_a_sign_in_that_already_ended_just_forgets_it():
    server = FakeNemesis(access_seconds=60)
    entry = signed_in(server)
    server.revoked.append(entry["login_id"])
    assert logout(client_for(server), HOST) == "alice"
    assert HOST not in json.loads(credentials_path().read_text())


def test_logout_keeps_the_sign_in_when_nemesis_cannot_be_reached():
    server = FakeNemesis()
    signed_in(server)

    def unreachable(request):
        raise httpx.ConnectError("refused", request=request)

    with pytest.raises(LoginError):
        logout(client_for(unreachable), HOST)
    assert HOST in json.loads(credentials_path().read_text())


def test_submit_uses_the_kept_sign_in_for_its_host(tmp_path):
    server = FakeNemesis()
    signed_in(server)
    with patch("nemesis_cli.main.submit_main") as submit_main:
        result = CliRunner().invoke(cli, ["submit", str(tmp_path), "-h", f"https://{HOST}/", "--project", "p"])
    assert result.exit_code == 0, result.output
    credential = submit_main.call_args.args[5]
    assert isinstance(credential, StoredCredential) and credential.host == HOST


def test_the_login_command_pastes_without_a_display(monkeypatch):
    server = FakeNemesis()
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.setattr(login_module.sys, "platform", "linux")
    real_client = httpx.Client
    monkeypatch.setattr(
        "nemesis_cli.main.httpx.Client", lambda **kw: real_client(transport=httpx.MockTransport(server))
    )
    shown = []

    def prompt(text, **kwargs):
        query = parse_qs(urlsplit(shown[-1].split()[-1]).query)
        return server.issue_code(query["code_challenge"][0], None)

    with (
        patch("nemesis_cli.main.click.echo", side_effect=lambda m="", **k: shown.append(str(m))),
        patch("nemesis_cli.main.click.prompt", side_effect=prompt),
    ):
        result = CliRunner().invoke(cli, ["login", "-h", HOST])
    assert result.exit_code == 0, result.output
    assert shown[-1] == f"Signed in to {HOST} as alice. Tokens saved to {credentials_path()}"


def login_command(monkeypatch, server, *args):
    """`nemesis login -h HOST --no-browser ARGS` against SERVER: what it showed, and how many codes it asked for."""
    real_client = httpx.Client
    monkeypatch.setattr(
        "nemesis_cli.main.httpx.Client", lambda **kw: real_client(transport=httpx.MockTransport(server))
    )
    shown, asked = [], []

    def prompt(text, **kwargs):
        asked.append(text)
        query = parse_qs(urlsplit(shown[-1].split()[-1]).query)
        return server.issue_code(query["code_challenge"][0], None)

    with (
        patch("nemesis_cli.main.click.echo", side_effect=lambda m="", **k: shown.append(str(m))),
        patch("nemesis_cli.main.click.prompt", side_effect=prompt),
    ):
        result = CliRunner().invoke(cli, ["login", "-h", HOST, "--no-browser", *args])
    assert result.exit_code == 0, result.output
    return shown, len(asked)


def test_login_keeps_a_sign_in_that_still_works(monkeypatch):
    server = FakeNemesis()
    kept = signed_in(server)
    shown, asked = login_command(monkeypatch, server)
    assert asked == 0 and shown[-1].startswith(f"Already signed in to {HOST} as alice; tokens are in ")
    assert json.loads(credentials_path().read_text())[HOST]["refresh_token"] == kept["refresh_token"]
    assert ("GET", "/api/auth/me", f"Bearer {kept['access_token']}", None) in server.calls


def test_login_renews_a_kept_access_token_that_ran_out_and_keeps_the_sign_in(monkeypatch):
    server = FakeNemesis(access_seconds=60)  # within RENEW_BEFORE: renewed before it is tried
    kept = signed_in(server)
    shown, asked = login_command(monkeypatch, server)
    assert asked == 0 and shown[-1].startswith("Already signed in")
    entry = json.loads(credentials_path().read_text())[HOST]
    assert entry["login_id"] == kept["login_id"] and entry["access_token"] != kept["access_token"]


def test_login_signs_in_again_when_the_kept_sign_in_was_ended_or_with_force(monkeypatch):
    server = FakeNemesis()
    kept = signed_in(server)
    server.revoked.append(kept["login_id"])  # revoked under Settings > API tokens
    shown, asked = login_command(monkeypatch, server)
    assert asked == 1 and shown[-1].startswith(f"Signed in to {HOST} as alice.")
    replaced = json.loads(credentials_path().read_text())[HOST]
    assert replaced["login_id"] != kept["login_id"]

    shown, asked = login_command(monkeypatch, server, "--force")
    assert asked == 1 and shown[-1].startswith(f"Signed in to {HOST} as alice.")
    assert server.revoked[-1] == replaced["login_id"]  # the sign-in --force replaced is ended


def submit_at_terminal(monkeypatch, server, answer, *args):
    """`nemesis submit` at a terminal against SERVER, answering ANSWER to the sign-in offer (pasting the code)."""
    real_client = httpx.Client
    monkeypatch.setattr(
        "nemesis_cli.main.httpx.Client", lambda **kw: real_client(transport=httpx.MockTransport(server))
    )
    monkeypatch.setattr("nemesis_cli.main.interactive", lambda: True)
    monkeypatch.setattr("nemesis_cli.main.browser_available", lambda: False)
    shown, offered = [], []

    def prompt(text, **kwargs):
        query = parse_qs(urlsplit(shown[-1].split()[-1]).query)
        return server.issue_code(query["code_challenge"][0], None)

    def confirm(text, **kwargs):
        offered.append(text)
        return answer

    with (
        patch("nemesis_cli.main.submit_main") as submit_main,
        patch("nemesis_cli.main.click.echo", side_effect=lambda m="", **k: shown.append(str(m))),
        patch("nemesis_cli.main.click.prompt", side_effect=prompt),
        patch("nemesis_cli.main.click.confirm", side_effect=confirm),
    ):
        result = CliRunner().invoke(cli, ["submit", "/etc/hostname", "-h", HOST, "--project", "p", *args])
    return result, offered, submit_main


def test_submit_at_a_terminal_offers_to_sign_in_and_uses_the_new_sign_in(monkeypatch):
    server = FakeNemesis()
    result, offered, submit_main = submit_at_terminal(monkeypatch, server, True)
    assert result.exit_code == 0, result.output
    assert offered == [f"Not signed in to {HOST}. Sign in now?"]
    assert isinstance(submit_main.call_args.args[5], StoredCredential)
    assert HOST in json.loads(credentials_path().read_text())


def test_submit_offers_to_sign_in_again_when_nemesis_ended_the_kept_sign_in(monkeypatch):
    server = FakeNemesis()
    kept = signed_in(server)
    server.revoked.append(kept["login_id"])
    result, offered, _ = submit_at_terminal(monkeypatch, server, True)
    assert result.exit_code == 0, result.output
    assert len(offered) == 1
    assert json.loads(credentials_path().read_text())[HOST]["login_id"] != kept["login_id"]


def test_declining_the_sign_in_stops_submit_with_what_to_do(monkeypatch):
    result, offered, submit_main = submit_at_terminal(monkeypatch, FakeNemesis(), False)
    assert result.exit_code == 1 and len(offered) == 1 and not submit_main.called
    assert f"run `nemesis login -h {HOST}`" in result.output


def test_no_sign_in_offer_with_a_working_sign_in_or_a_given_token(monkeypatch):
    server = FakeNemesis()
    signed_in(server)
    result, offered, _ = submit_at_terminal(monkeypatch, server, True)
    assert result.exit_code == 0, result.output
    assert offered == []

    credentials_path().unlink()
    result, offered, submit_main = submit_at_terminal(monkeypatch, server, True, "--token", "nem_given")
    assert result.exit_code == 0 and offered == [] and submit_main.call_args.args[5] == "nem_given"


def test_without_a_terminal_submit_says_to_sign_in_rather_than_asking(tmp_path):
    with patch("nemesis_cli.main.submit_main") as submit_main:
        result = CliRunner().invoke(cli, ["submit", str(tmp_path), "-h", HOST, "--project", "p"])
    assert result.exit_code == 1 and not submit_main.called
    assert f"Not signed in to {HOST}: run `nemesis login -h {HOST}`" in result.output
