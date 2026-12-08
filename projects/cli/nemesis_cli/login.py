"""`nemesis login` and `nemesis logout`: sign the CLI in through the browser, as OAuth's authorization code flow with
PKCE for native apps (RFC 8252); web-api's side is web_api/auth/cli.py.

The browser opens Nemesis's /cli-login page, where the user signs in (password or single sign-on) and allows the
CLI. The one-time code comes back to a listener on 127.0.0.1, or, without a browser on this machine (over SSH), the
page shows it to paste here. The CLI exchanges it for an access token (an hour) and a refresh token, kept per Nemesis
host in the credentials file, readable by the user alone. submit and monitor use them when no --token is given,
renewing the access token as it runs out: a refresh token works once, so renewals are serialized across processes
with a lock on the file.
"""

import base64
import contextlib
import fcntl
import hashlib
import html
import json
import os
import secrets
import socket
import sys
import threading
import webbrowser
from collections.abc import Callable, Generator
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, cast
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
from nemesis_cli.http_errors import connection_error_message, describe_status
from nemesis_cli.xdg import config_home

TIMEOUT = httpx.Timeout(30.0)
LOGIN_WAIT = 300.0  # seconds the browser has to come back
RENEW_BEFORE = timedelta(minutes=2)  # renew an access token this long before it runs out
TOKEN_HELP = "or create an API token under Settings > API tokens and pass it with --token or NEMESIS_API_TOKEN"


class LoginError(Exception):
    """Signing in, renewing or signing out failed; the message says why and what to do."""


# --- the credentials file ------------------------------------------------------------------------------------


def credentials_path() -> Path:
    return config_home() / "nemesis" / "credentials.json"


def _read() -> dict[str, dict]:
    try:
        data = json.loads(credentials_path().read_text())
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:
        raise LoginError(f"Can't read {credentials_path()}: {e}") from e
    return data if isinstance(data, dict) else {}


def _write(data: dict[str, dict]) -> None:
    """Replace the credentials file, readable and writable by the user alone (also while it is being written)."""
    path = credentials_path()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=2)
    os.replace(temporary, path)


@contextlib.contextmanager
def _locked() -> Generator[None]:
    """Hold the credentials lock: one process at a time renews, signs in or out (a refresh token works once)."""
    lock = credentials_path().with_name("credentials.lock")
    lock.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _expired(iso: str, margin: timedelta = timedelta(0)) -> bool:
    return datetime.fromisoformat(iso) - margin <= datetime.now(UTC)


def stored_login(host: str) -> dict | None:
    """The sign-in kept for HOST, while its refresh token works."""
    entry = _read().get(host)
    if not entry or _expired(entry.get("refresh_expires_at", "1970-01-01T00:00:00+00:00")):
        return None
    return entry


# --- talking to Nemesis --------------------------------------------------------------------------------------


def _request(client: httpx.Client, method: str, host: str, path: str, token: str | None = None, **kwargs):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    try:
        return client.request(method, f"https://{host}{path}", headers=headers, timeout=TIMEOUT, **kwargs)
    except httpx.TimeoutException as e:
        raise LoginError(f"Timed out waiting for {host}") from e
    except httpx.ConnectError as e:
        raise LoginError(connection_error_message(host, e)) from e
    except httpx.HTTPError as e:
        raise LoginError(f"Error talking to {host}: {type(e).__name__}: {e}") from e


def check_server(client: httpx.Client, host: str) -> None:
    """Make sure Nemesis answers at HOST (web-api's public liveness route), so that an untrusted certificate, a wrong
    host or a server that is down shows before the browser opens rather than after the user signed in there."""
    response = _request(client, "GET", host, "/api/healthz")
    if response.status_code != 200:
        raise LoginError(f"Nemesis at {host} isn't ready: it answered {describe_status(response)}")


def _entry(body: dict[str, Any]) -> dict[str, str]:
    """What is kept of a token response."""
    access_expires = datetime.now(UTC) + timedelta(seconds=int(body["expires_in"]))
    return {
        "username": body["username"],
        "login_id": str(body["login_id"]),
        "access_token": body["access_token"],
        "access_expires_at": access_expires.isoformat(),
        "refresh_token": body["refresh_token"],
        "refresh_expires_at": body["refresh_expires_at"],
    }


def _token_request(client: httpx.Client, host: str, body: dict[str, Any]) -> dict[str, str]:
    response = _request(client, "POST", host, "/api/auth/cli/token", json=body)
    if response.status_code == 400:
        raise LoginError(f"Nemesis refused the sign-in (expired, used or revoked): run `nemesis login -h {host}`")
    if response.status_code != 200:
        raise LoginError(f"Nemesis answered {describe_status(response)} to the sign-in")
    return _entry(response.json())


# --- signing in ----------------------------------------------------------------------------------------------


def pkce_pair() -> tuple[str, str]:
    """A PKCE verifier and its S256 challenge (RFC 7636)."""
    verifier = secrets.token_urlsafe(64)  # 86 characters of [A-Za-z0-9_-]
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def client_name() -> str:
    return f"nemesis CLI on {socket.gethostname() or 'unknown host'}"


def login_url(host: str, challenge: str, redirect_uri: str | None, state: str) -> str:
    params = {"code_challenge": challenge, "code_challenge_method": "S256", "state": state, "name": client_name()}
    if redirect_uri:
        params["redirect_uri"] = redirect_uri
    return f"https://{host}/cli-login?{urlencode(params)}"


# No favicon: the listener stops right after this page, and the browser would ask it for one
_PAGE = """<!doctype html><meta charset="utf-8"><link rel="icon" href="data:,"><title>Nemesis CLI</title>
<body style="font-family:sans-serif;max-width:32rem;margin:4rem auto"><h1>{title}</h1><p>{text}</p></body>"""


class _Callback(HTTPServer):
    """Answers the browser's one visit to http://127.0.0.1:PORT/callback with the outcome."""

    def __init__(self, state: str):
        self.expected_state = state
        self.outcome: dict[str, str] | None = None
        self.arrived = threading.Event()
        super().__init__(("127.0.0.1", 0), _CallbackHandler)

    @property
    def redirect_uri(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}/callback"


class _CallbackHandler(BaseHTTPRequestHandler):
    @property
    def callback(self) -> _Callback:
        """The server that took this request: always the _Callback that made this handler."""
        return cast("_Callback", self.server)

    def do_GET(self) -> None:  # noqa: N802  # http.server's name
        parts = urlsplit(self.path)
        if parts.path != "/callback":
            self.send_error(404)
            return
        query = {key: values[0] for key, values in parse_qs(parts.query).items()}
        # The state ties the answer to this login: another page can't hand the CLI a code of its choosing
        if not secrets.compare_digest(query.get("state", ""), self.callback.expected_state):
            self.send_error(400, "Not this sign-in")
            return
        if "code" in query:
            title, text = "Signed in", "The Nemesis CLI is signed in. You can close this tab."
        else:
            title, text = "Not signed in", "The sign-in was cancelled. You can close this tab."
        body = _PAGE.format(title=html.escape(title), text=html.escape(text)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self.callback.outcome = query
        self.callback.arrived.set()

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002  # http.server's signature
        pass  # nothing on the terminal for the browser's visit


def browser_available() -> bool:
    """Whether a browser can open here: not over SSH without a display (the code is pasted then)."""
    if sys.platform == "darwin" or os.name == "nt":
        return True
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def _code_from_browser(host: str, challenge: str, say: Callable[[str], None]) -> tuple[str, str]:
    state = secrets.token_urlsafe(16)
    server = _Callback(state)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = login_url(host, challenge, server.redirect_uri, state)
        say(f"Opening the browser to sign in. If it doesn't open, visit:\n\n  {url}\n")
        webbrowser.open(url)
        if not server.arrived.wait(LOGIN_WAIT):
            raise LoginError("The browser didn't come back within 5 minutes: run nemesis login again")
    finally:
        server.shutdown()
        server.server_close()
    outcome = server.outcome or {}
    if "code" not in outcome:
        raise LoginError("The sign-in was cancelled in the browser")
    return outcome["code"], server.redirect_uri


def _code_pasted(host: str, challenge: str, say: Callable[[str], None], ask: Callable[[str], str]) -> str:
    url = login_url(host, challenge, None, secrets.token_urlsafe(16))
    say(f"Open this address in a browser, sign in and allow the CLI:\n\n  {url}\n")
    code = ask("Paste the code shown there").strip()
    if not code:
        raise LoginError("No code given")
    return code


def current_login(client: httpx.Client, host: str) -> dict[str, str] | None:
    """The sign-in kept for HOST when it still works: its refresh token hasn't run out, its access token (renewed if
    it is about to run out) is accepted by Nemesis. None when there is none, or Nemesis ended it (revoked, or the
    password changed): signing in again replaces it. LoginError when Nemesis can't be asked."""
    if stored_login(host) is None:
        return None
    check_server(client, host)
    try:
        entry = renew(host, client=client)
    except LoginError:
        return None  # a refresh Nemesis refused: the sign-in ended
    response = _request(client, "GET", host, "/api/auth/me", entry["access_token"])
    if response.status_code == 401:
        return None
    if response.status_code != 200:
        raise LoginError(f"Checking the kept sign-in failed: Nemesis answered {describe_status(response)}")
    return entry


def login(
    client: httpx.Client,
    host: str,
    *,
    use_browser: bool,
    say: Callable[[str], None] = print,
    ask: Callable[[str], str] = input,
) -> dict[str, str]:
    """Sign in through the browser and keep the tokens for HOST. Replaces (and revokes) a sign-in kept before."""
    check_server(client, host)
    verifier, challenge = pkce_pair()
    if use_browser:
        code, redirect_uri = _code_from_browser(host, challenge, say)
    else:
        code, redirect_uri = _code_pasted(host, challenge, say, ask), None
    entry = _token_request(
        client,
        host,
        {"grant_type": "authorization_code", "code": code, "code_verifier": verifier, "redirect_uri": redirect_uri},
    )
    with _locked():
        data = _read()
        previous = data.get(host)
        data[host] = entry
        _write(data)
    if previous and previous.get("login_id") and previous["username"] == entry["username"]:
        # The sign-in this replaces: nobody needs it any more (404 if it ended already)
        with contextlib.suppress(LoginError):
            _request(client, "DELETE", host, f"/api/auth/cli/logins/{previous['login_id']}", entry["access_token"])
    return entry


# --- using the sign-in ---------------------------------------------------------------------------------------


class StoredCredential:
    """The access token of the sign-in kept for a host, renewed when it is about to run out. Called for each request
    (submit's bearer_headers), from any number of threads and processes."""

    def __init__(self, host: str, verify: Any = True):
        self.host, self.verify = host, verify
        self._lock = threading.Lock()
        entry = stored_login(host)
        if entry is None:
            raise LoginError(f"Not signed in to {host}: run `nemesis login -h {host}`, {TOKEN_HELP}")
        self._entry: dict = entry

    def __call__(self) -> str:
        with self._lock:
            if _expired(self._entry["access_expires_at"], RENEW_BEFORE):
                self._entry = renew(self.host, self.verify)
            return self._entry["access_token"]


def renew(host: str, verify: Any = True, client: httpx.Client | None = None) -> dict[str, str]:
    """A fresh access token for the sign-in kept for HOST (another process may have renewed it already). The
    entry as it is while its access token has time left."""
    with _locked():
        entry = _read().get(host)
        if entry is None:
            raise LoginError(f"Signed out of {host}: run `nemesis login -h {host}`")
        if not _expired(entry["access_expires_at"], RENEW_BEFORE):
            return entry
        body = {"grant_type": "refresh_token", "refresh_token": entry["refresh_token"]}
        if client is not None:
            renewed = _token_request(client, host, body)
        else:
            with httpx.Client(verify=verify) as own:
                renewed = _token_request(own, host, body)
        data = _read()
        data[host] = renewed
        _write(data)
        return renewed


def token_for(host: str, token: str | None, verify: Any = True) -> str | StoredCredential:
    """TOKEN when given, else the sign-in kept for HOST; LoginError when there is neither."""
    return token if token else StoredCredential(host, verify)


# --- signing out ---------------------------------------------------------------------------------------------


class _AlreadyEnded(Exception):
    pass


def _renew_with(client: httpx.Client, host: str) -> str:
    """For logout: an access token to sign out with. A refresh Nemesis refuses means the sign-in ended already."""
    with _locked():
        entry = _read()[host]
        response = _request(
            client,
            "POST",
            host,
            "/api/auth/cli/token",
            json={"grant_type": "refresh_token", "refresh_token": entry["refresh_token"]},
        )
        if response.status_code == 400:
            raise _AlreadyEnded
        if response.status_code != 200:
            raise LoginError(f"Signing out failed: Nemesis answered {describe_status(response)}")
        renewed = _entry(response.json())
        data = _read()
        data[host] = renewed
        _write(data)
        return renewed["access_token"]


def logout(client: httpx.Client, host: str) -> str | None:
    """End the sign-in kept for HOST at Nemesis and forget it; the username it was for, or None without one. When
    Nemesis can't be reached, LoginError, and the sign-in is kept so that logout can be run again."""
    with _locked():
        entry = _read().get(host)
    if entry is None:
        return None
    try:
        access = entry["access_token"]
        if _expired(entry["access_expires_at"], RENEW_BEFORE):
            access = _renew_with(client, host)
        response = _request(client, "DELETE", host, f"/api/auth/cli/logins/{entry['login_id']}", access)
        # 401: the sign-in ended already (revoked, or its user's password changed); 404: revoked already
        if response.status_code not in (204, 401, 404):
            raise LoginError(f"Signing out failed: Nemesis answered {describe_status(response)}")
    except _AlreadyEnded:
        pass
    with _locked():
        data = _read()
        data.pop(host, None)
        _write(data)
    return entry["username"]
