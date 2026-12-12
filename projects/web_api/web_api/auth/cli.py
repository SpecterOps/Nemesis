"""Command-line sign-ins (`nemesis login`): OAuth's authorization code flow with PKCE, as RFC 8252 describes for
native apps.

1. The CLI opens /cli-login in the browser with a PKCE challenge, and a loopback redirect URI it listens on (or none:
   the web interface then shows the code to paste into the terminal).
2. The signed-in user allows it there: authorize() gives a one-time code, valid for minutes. A challenge is allowed
   once: reloading the page, or opening its address again, can't make a second code for it.
3. The CLI exchanges the code with the challenge's verifier: exchange_code() starts a sign-in and hands out an access
   token (an hour) and a refresh token.
4. refresh() swaps the refresh token for a new pair. A refresh token works once: one used again was copied, so the
   sign-in is revoked, and neither copy works any more.

The tokens act as the user, with their current roles and all of their projects, like an API token without a project
limit. A sign-in ends when revoked (Settings > API tokens, or `nemesis logout`), when its refresh token goes unused
for REFRESH_TTL, when the user's password is changed or reset, or when the account is disabled.
"""

import base64
import hashlib
import re
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

from common.auth.principal import Principal
from common.auth.tokens import TokenKind, new_token, token_hash, token_kind
from common.logger import get_logger
from fastapi import HTTPException

logger = get_logger(__name__)

CODE_TTL = timedelta(minutes=5)
# How long a challenge is remembered after its code ran out, so that it isn't allowed again: the CLI that holds its
# verifier gave up long before
CHALLENGE_MEMORY = timedelta(days=30)
ACCESS_TTL = timedelta(hours=1)
REFRESH_TTL = timedelta(days=30)

# RFC 7636: BASE64URL(SHA256(verifier)) without padding is 43 characters; a verifier is 43 to 128 of these
_CHALLENGE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_VERIFIER = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")


class CliGrantError(Exception):
    """The token request is refused (OAuth's invalid_grant): a code or refresh token that is unknown, used, expired
    or doesn't match. One answer for all, so the reason isn't told to whoever is guessing."""


@dataclass(frozen=True)
class TokenSet:
    access_token: str
    refresh_token: str
    expires_in: int
    refresh_expires_at: datetime
    login_id: UUID
    username: str


def loopback_redirect(uri: str) -> bool:
    """Whether URI is where a CLI on the user's own machine listens: http on the loopback interface, any port (RFC
    8252 section 7.3). Nothing else may receive a code: no other site can make the browser hand one over."""
    try:
        parts = urlsplit(uri)
        port = parts.port
    except ValueError:
        return False
    return (
        parts.scheme == "http"
        and parts.hostname in ("127.0.0.1", "localhost", "::1")
        and port is not None
        and parts.path == "/callback"
        and not parts.query
        and not parts.fragment
        and not parts.username
        and not parts.password
    )


ALREADY_ALLOWED = "This sign-in was already allowed or has run out. Run nemesis login again for a new one."


def _check_challenge(challenge: str) -> None:
    if not _CHALLENGE.match(challenge):
        raise HTTPException(status_code=422, detail="code_challenge must be a base64url SHA-256 digest (S256)")


def challenge_allowed(conn: Any, challenge: str) -> bool:
    """Whether CHALLENGE was allowed already (its code given out, whether used or not): the page then says so instead
    of offering to allow it again."""
    _check_challenge(challenge)
    with conn.cursor() as cur:
        cur.execute("SELECT 1 FROM auth.cli_codes WHERE code_challenge = %s", (challenge,))
        return cur.fetchone() is not None


def authorize(conn: Any, principal: Principal, challenge: str, redirect_uri: str | None, name: str) -> str:
    """A one-time code with which the CLI that holds CHALLENGE's verifier signs in as PRINCIPAL's user. 409 when the
    challenge was allowed already."""
    _check_challenge(challenge)
    if redirect_uri is not None and not loopback_redirect(redirect_uri):
        raise HTTPException(status_code=422, detail="redirect_uri must be http://127.0.0.1:PORT/callback")
    code = secrets.token_urlsafe(32)
    with conn.cursor() as cur:
        cur.execute("DELETE FROM auth.cli_codes WHERE expires_at < %s", (datetime.now(UTC) - CHALLENGE_MEMORY,))
        cur.execute(
            "INSERT INTO auth.cli_codes (code_sha256, user_id, code_challenge, redirect_uri, name, expires_at) "
            "VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT (code_challenge) DO NOTHING RETURNING code_sha256",
            (token_hash(code), principal.user_id, challenge, redirect_uri, name, datetime.now(UTC) + CODE_TTL),
        )
        if cur.fetchone() is None:
            raise HTTPException(status_code=409, detail=ALREADY_ALLOWED)
    return code


def _s256(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def _new_access(cur: Any, login_id: UUID) -> str:
    access = new_token(TokenKind.CLI)
    cur.execute("DELETE FROM auth.cli_access_tokens WHERE expires_at < now()")
    cur.execute(
        "INSERT INTO auth.cli_access_tokens (token_sha256, login_id, expires_at) VALUES (%s, %s, %s)",
        (token_hash(access), login_id, datetime.now(UTC) + ACCESS_TTL),
    )
    return access


def exchange_code(conn: Any, code: str, verifier: str, redirect_uri: str | None) -> TokenSet:
    """Start a sign-in from an authorization code (used up whatever the outcome; its row stays, so that its challenge
    isn't allowed again)."""
    with conn.cursor() as cur:
        cur.execute(
            "UPDATE auth.cli_codes SET used_at = now() "
            "WHERE code_sha256 = %s AND used_at IS NULL AND expires_at > now() "
            "RETURNING user_id, code_challenge, redirect_uri, name",
            (token_hash(code),),
        )
        row = cur.fetchone()
        if row is None:
            raise CliGrantError
        user_id, challenge, expected_redirect, name = row
        if (
            not _VERIFIER.match(verifier)
            or not secrets.compare_digest(_s256(verifier), challenge)
            or redirect_uri != expected_redirect
        ):
            raise CliGrantError
        cur.execute("SELECT username FROM auth.users WHERE id = %s AND NOT disabled", (user_id,))
        user = cur.fetchone()
        if user is None:
            raise CliGrantError
        refresh_token, refresh_expires = new_token(TokenKind.CLI_REFRESH), datetime.now(UTC) + REFRESH_TTL
        cur.execute(
            "INSERT INTO auth.cli_logins (user_id, name, refresh_sha256, expires_at) VALUES (%s, %s, %s, %s) "
            "RETURNING id",
            (user_id, name, token_hash(refresh_token), refresh_expires),
        )
        login_id = cur.fetchone()[0]
        access = _new_access(cur, login_id)
    return TokenSet(access, refresh_token, int(ACCESS_TTL.total_seconds()), refresh_expires, login_id, user[0])


def refresh(conn: Any, refresh_token: str) -> TokenSet:
    """A new access token and refresh token for the sign-in REFRESH_TOKEN belongs to."""
    if token_kind(refresh_token) is not TokenKind.CLI_REFRESH:
        raise CliGrantError
    hashed = token_hash(refresh_token)
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT l.id, u.username FROM auth.cli_logins l JOIN auth.users u ON u.id = l.user_id
            WHERE l.refresh_sha256 = %s AND l.revoked_at IS NULL AND l.expires_at > now() AND NOT u.disabled
            FOR UPDATE OF l
            """,
            (hashed,),
        )
        row = cur.fetchone()
        if row is None:
            # A refresh token that was already swapped: whoever holds the current one may have stolen it, or this
            # one was. Revoke the sign-in, so that neither keeps working.
            cur.execute(
                "UPDATE auth.cli_logins SET revoked_at = now() "
                "WHERE previous_refresh_sha256 = %s AND revoked_at IS NULL RETURNING id",
                (hashed,),
            )
            reused = cur.fetchone()
            if reused is not None:
                logger.warning(
                    "A command-line sign-in's refresh token was used twice: sign-in revoked", login=reused[0]
                )
            raise CliGrantError
        login_id, username = row
        new_refresh, refresh_expires = new_token(TokenKind.CLI_REFRESH), datetime.now(UTC) + REFRESH_TTL
        cur.execute(
            "UPDATE auth.cli_logins SET previous_refresh_sha256 = refresh_sha256, refresh_sha256 = %s, "
            "refreshed_at = now(), expires_at = %s WHERE id = %s",
            (token_hash(new_refresh), refresh_expires, login_id),
        )
        access = _new_access(cur, login_id)
    return TokenSet(access, new_refresh, int(ACCESS_TTL.total_seconds()), refresh_expires, login_id, username)


_LOGIN_SELECT = """
    SELECT id, name, created_at, refreshed_at, last_used_at, expires_at FROM auth.cli_logins
    WHERE user_id = %s AND revoked_at IS NULL AND expires_at > now()
"""


def list_logins(conn: Any, user_id: UUID) -> list[dict[str, Any]]:
    """The user's command-line sign-ins that still work, newest first."""
    with conn.cursor() as cur:
        cur.execute(_LOGIN_SELECT + " ORDER BY created_at DESC", (user_id,))
        keys = ("id", "name", "created_at", "refreshed_at", "last_used_at", "expires_at")
        return [dict(zip(keys, row, strict=True)) for row in cur.fetchall()]


def revoke_login(conn: Any, user_id: UUID, login_id: UUID) -> None:
    """End one of the user's sign-ins: its refresh token and access tokens stop working at once."""
    with conn.cursor() as cur:
        cur.execute(
            "UPDATE auth.cli_logins SET revoked_at = now() WHERE id = %s AND user_id = %s AND revoked_at IS NULL",
            (login_id, user_id),
        )
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Sign-in not found")
        cur.execute("DELETE FROM auth.cli_access_tokens WHERE login_id = %s", (login_id,))


def revoke_all(cur: Any, user_id: UUID) -> None:
    """End all of the user's sign-ins (a changed or reset password, a disabled account)."""
    cur.execute("UPDATE auth.cli_logins SET revoked_at = now() WHERE user_id = %s AND revoked_at IS NULL", (user_id,))
