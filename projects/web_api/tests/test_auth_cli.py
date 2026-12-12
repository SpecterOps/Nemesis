"""web_api.auth.cli and its routes: command-line sign-ins (authorization code with PKCE, rotating refresh tokens)."""

import base64
import hashlib
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import UUID

import pytest
from auth_helpers import make_principal, signed_in_as
from common.auth.permissions import Permission
from common.auth.tokens import TokenKind, new_token, token_hash
from fake_db import FakePool
from fastapi import HTTPException
from web_api.auth import cli, routes

LOGIN = UUID("00000000-0000-0000-0000-0000000000c1")
USER = UUID("00000000-0000-0000-0000-0000000000aa")
VERIFIER = "v" * 43
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).rstrip(b"=").decode()
REDIRECT = "http://127.0.0.1:43210/callback"


def conn_for(results):
    pool = FakePool(results)
    with pool.connection() as conn:
        return conn, pool


def sql_of(pool):
    return [" ".join(sql.split()) for sql, _ in pool.executed]


@pytest.mark.parametrize(
    ("uri", "ok"),
    [
        (REDIRECT, True),
        ("http://localhost:8080/callback", True),
        ("http://[::1]:8080/callback", True),
        ("https://127.0.0.1:8080/callback", False),  # the CLI listens on plain http
        ("http://127.0.0.1/callback", False),  # no port
        ("http://127.0.0.1:8080/other", False),
        ("http://127.0.0.1:8080/callback?x=1", False),
        ("http://evil.example:8080/callback", False),
        ("http://127.0.0.1.evil.example:8080/callback", False),
        ("http://user@127.0.0.1:8080/callback", False),
        ("http://127.0.0.1:99999/callback", False),
        ("javascript:alert(1)", False),
    ],
)
def test_only_a_loopback_address_can_receive_a_code(uri, ok):
    assert cli.loopback_redirect(uri) is ok


def test_authorize_stores_the_challenge_and_returns_a_one_time_code():
    conn, pool = conn_for([[], [("hash",)]])
    code = cli.authorize(conn, make_principal(), CHALLENGE, REDIRECT, "nemesis CLI on box")
    insert = pool.executed[1][1]
    assert insert[0] == token_hash(code) and insert[1:5] == (USER, CHALLENGE, REDIRECT, "nemesis CLI on box")
    # Codes that ran out are kept a while, so that their challenge isn't allowed again
    assert pool.executed[0][1][0] < datetime.now(UTC) - cli.CHALLENGE_MEMORY + timedelta(minutes=1)


def test_a_challenge_is_allowed_once():
    conn, pool = conn_for([[], []])  # the insert conflicts with the challenge's earlier code: no row
    with pytest.raises(HTTPException) as e:
        cli.authorize(conn, make_principal(), CHALLENGE, REDIRECT, "nemesis CLI on box")
    assert e.value.status_code == 409 and "nemesis login again" in e.value.detail
    assert "ON CONFLICT (code_challenge) DO NOTHING" in sql_of(pool)[1]


def test_challenge_allowed_looks_for_an_earlier_code():
    conn, pool = conn_for([[(1,)]])
    assert cli.challenge_allowed(conn, CHALLENGE) is True and pool.executed[0][1] == (CHALLENGE,)
    conn, _ = conn_for([[]])
    assert cli.challenge_allowed(conn, CHALLENGE) is False
    with pytest.raises(HTTPException):
        cli.challenge_allowed(conn_for([])[0], "short")


@pytest.mark.parametrize(
    ("challenge", "redirect"), [("short", REDIRECT), ("=" * 43, REDIRECT), (CHALLENGE, "https://evil.example/cb")]
)
def test_authorize_refuses_a_bad_challenge_or_redirect(challenge, redirect):
    conn, pool = conn_for([])
    with pytest.raises(HTTPException) as e:
        cli.authorize(conn, make_principal(), challenge, redirect, "x")
    assert e.value.status_code == 422 and pool.executed == []


def code_row(redirect=REDIRECT):
    return (USER, CHALLENGE, redirect, "nemesis CLI on box")


def test_exchange_code_starts_a_sign_in():
    conn, pool = conn_for([[code_row()], [("alice",)], [(LOGIN,)], [], []])
    tokens = cli.exchange_code(conn, "the-code", VERIFIER, REDIRECT)
    assert tokens.access_token.startswith("nmc_") and tokens.refresh_token.startswith("nmr_")
    assert tokens.login_id == LOGIN and tokens.username == "alice" and tokens.expires_in == 3600
    statements = sql_of(pool)
    # Used up whatever the outcome; the row stays, so that its challenge isn't allowed again
    assert statements[0].startswith(
        "UPDATE auth.cli_codes SET used_at = now() WHERE code_sha256 = %s AND used_at IS NULL"
    )
    assert pool.executed[2][1][2] == token_hash(tokens.refresh_token)
    assert pool.executed[4][1][:2] == (token_hash(tokens.access_token), LOGIN)


@pytest.mark.parametrize(
    ("rows", "verifier", "redirect"),
    [
        ([[]], VERIFIER, REDIRECT),  # unknown, used or expired code
        ([[code_row()]], "w" * 43, REDIRECT),  # not the challenge's verifier
        ([[code_row()]], "short", REDIRECT),
        ([[code_row()]], VERIFIER, "http://127.0.0.1:1/callback"),  # not where the code was sent
        ([[code_row(redirect=None)]], VERIFIER, REDIRECT),
        ([[code_row()], []], VERIFIER, REDIRECT),  # the user was disabled meanwhile
    ],
)
def test_exchange_code_refuses(rows, verifier, redirect):
    conn, _ = conn_for(rows)
    with pytest.raises(cli.CliGrantError):
        cli.exchange_code(conn, "the-code", verifier, redirect)


def test_a_pasted_code_has_no_redirect():
    conn, _ = conn_for([[code_row(redirect=None)], [("alice",)], [(LOGIN,)], [], []])
    assert cli.exchange_code(conn, "the-code", VERIFIER, None).login_id == LOGIN


def test_refresh_rotates_the_refresh_token_and_keeps_the_old_one_to_spot_reuse():
    old = new_token(TokenKind.CLI_REFRESH)
    conn, pool = conn_for([[(LOGIN, "alice")], [], [], []])
    tokens = cli.refresh(conn, old)
    assert tokens.refresh_token != old and tokens.access_token.startswith("nmc_")
    assert pool.executed[0][1] == (token_hash(old),)
    assert "previous_refresh_sha256 = refresh_sha256" in sql_of(pool)[1]
    assert pool.executed[1][1][0] == token_hash(tokens.refresh_token)


def test_a_refresh_token_used_again_revokes_its_sign_in():
    old = new_token(TokenKind.CLI_REFRESH)
    conn, pool = conn_for([[], [(LOGIN,)]])
    with pytest.raises(cli.CliGrantError):
        cli.refresh(conn, old)
    assert "SET revoked_at = now() WHERE previous_refresh_sha256 = %s" in sql_of(pool)[1]


@pytest.mark.parametrize("token", ["nmc_access", "nem_api", "garbage"])
def test_refresh_takes_only_refresh_tokens(token):
    conn, pool = conn_for([])
    with pytest.raises(cli.CliGrantError):
        cli.refresh(conn, token)
    assert pool.executed == []


def test_revoke_login_ends_its_access_tokens_too():
    conn, pool = conn_for([[(1,)], []])
    cli.revoke_login(conn, USER, LOGIN)
    assert pool.executed[0][1] == (LOGIN, USER)
    assert "DELETE FROM auth.cli_access_tokens WHERE login_id = %s" in sql_of(pool)[1]
    conn, _ = conn_for([[]])
    with pytest.raises(HTTPException) as e:
        cli.revoke_login(conn, USER, LOGIN)
    assert e.value.status_code == 404


# --- the routes ----------------------------------------------------------------------------------------------


@pytest.fixture
def svc(monkeypatch):
    fake = MagicMock()
    fake.CliGrantError = cli.CliGrantError
    monkeypatch.setattr(routes, "cli", fake)
    monkeypatch.setattr(routes, "get_db_pool", MagicMock())
    return fake


AUTHORIZE = {"code_challenge": CHALLENGE, "redirect_uri": REDIRECT, "name": "nemesis CLI on box"}


def test_authorize_needs_a_signed_in_user_who_may_make_tokens(test_client, svc):
    svc.authorize.return_value = "the-code"
    with signed_in_as(make_principal(Permission.TOKENS_MANAGE)):
        response = test_client.post("/auth/cli/authorize", json=AUTHORIZE)
    assert response.status_code == 200 and response.json() == {"code": "the-code"}
    with signed_in_as(make_principal(Permission.FILES_LIST)):
        assert test_client.post("/auth/cli/authorize", json=AUTHORIZE).status_code == 403
    for credential in (TokenKind.API, TokenKind.CLI):
        # A token must not mint itself successors
        with signed_in_as(make_principal(Permission.TOKENS_MANAGE, credential=credential)):
            assert test_client.post("/auth/cli/authorize", json=AUTHORIZE).status_code == 403
    assert svc.authorize.call_count == 1
    with signed_in_as(make_principal(Permission.TOKENS_MANAGE)):
        bad = {**AUTHORIZE, "code_challenge_method": "plain"}
        assert test_client.post("/auth/cli/authorize", json=bad).status_code == 422


def test_the_page_asks_whether_its_challenge_was_allowed_already(test_client, svc):
    svc.challenge_allowed.return_value = True
    with signed_in_as(make_principal(Permission.TOKENS_MANAGE)):
        response = test_client.get("/auth/cli/authorize", params={"code_challenge": CHALLENGE})
    assert response.status_code == 200 and response.json() == {"allowed": True}
    svc.challenge_allowed.assert_called_once_with(svc.challenge_allowed.call_args.args[0], CHALLENGE)
    with signed_in_as(make_principal(Permission.FILES_LIST)):
        assert test_client.get("/auth/cli/authorize", params={"code_challenge": CHALLENGE}).status_code == 403


def token_set():
    return cli.TokenSet("nmc_a", "nmr_r", 3600, datetime(2030, 1, 1, tzinfo=UTC), LOGIN, "alice")


def test_token_endpoint_exchanges_a_code_without_a_bearer(test_client, svc):
    svc.exchange_code.return_value = token_set()
    with signed_in_as(None):
        response = test_client.post(
            "/auth/cli/token",
            json={"grant_type": "authorization_code", "code": "c", "code_verifier": VERIFIER, "redirect_uri": REDIRECT},
        )
    assert response.status_code == 200
    body = response.json()
    assert body["access_token"] == "nmc_a" and body["refresh_token"] == "nmr_r" and body["token_type"] == "Bearer"
    assert body["login_id"] == str(LOGIN) and body["username"] == "alice" and body["expires_in"] == 3600
    assert svc.exchange_code.call_args.args[1:] == ("c", VERIFIER, REDIRECT)


def test_token_endpoint_refreshes(test_client, svc):
    svc.refresh.return_value = token_set()
    with signed_in_as(None):
        response = test_client.post("/auth/cli/token", json={"grant_type": "refresh_token", "refresh_token": "nmr_x"})
    assert response.status_code == 200 and svc.refresh.call_args.args[1] == "nmr_x"


@pytest.mark.parametrize(
    "body",
    [
        {"grant_type": "authorization_code", "code": "c"},  # no verifier
        {"grant_type": "refresh_token"},
        {"grant_type": "refresh_token", "refresh_token": "nmr_bad"},
    ],
)
def test_token_endpoint_refuses_with_invalid_grant(test_client, svc, body):
    svc.refresh.side_effect = cli.CliGrantError
    with signed_in_as(None):
        response = test_client.post("/auth/cli/token", json=body)
    assert response.status_code == 400 and response.json()["detail"].startswith("invalid_grant")


def test_token_endpoint_rejects_other_grants(test_client, svc):
    with signed_in_as(None):
        assert test_client.post("/auth/cli/token", json={"grant_type": "password"}).status_code == 422


def test_listing_and_revoking_sign_ins_are_the_callers_own(test_client, svc):
    caller = make_principal(Permission.TOKENS_MANAGE, credential=TokenKind.CLI)
    svc.list_logins.return_value = []
    with signed_in_as(caller):
        assert test_client.get("/auth/cli/logins").json() == []
        assert test_client.delete(f"/auth/cli/logins/{LOGIN}").status_code == 204  # `nemesis logout`
    assert svc.list_logins.call_args.args[1] == caller.user_id
    assert svc.revoke_login.call_args.args[1:] == (caller.user_id, LOGIN)


def test_a_refusal_still_commits_what_it_did(test_client, svc):
    """A used-up code and a reused refresh token's revocation must not roll back with the 400."""
    svc.refresh.side_effect = cli.CliGrantError
    connection = routes.get_db_pool.return_value.connection.return_value
    with signed_in_as(None):
        response = test_client.post("/auth/cli/token", json={"grant_type": "refresh_token", "refresh_token": "nmr_old"})
    assert response.status_code == 400
    assert connection.__exit__.call_args.args == (None, None, None)  # left without an exception: committed
