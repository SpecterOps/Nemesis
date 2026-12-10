"""Single sign-on: the steps between "Sign in with ..." and a session.

    start()     the browser is sent to the identity provider; what the callback will need is stored under a state
    complete()  the provider sent the browser back with a code: redeem it, check the ID token, find or create the
                user, and hand the page a one-time code
    redeem()    the page exchanges that code for a session token

A user is tied to the identity provider by its issuer and subject, never by a name or an email address: those can
be changed at the provider, and matching on them would let a provider account take over a local one of the same
name. The first sign-in creates the user (unless OIDC_AUTO_PROVISION is off).

Each sign-in also brings the user's membership of the groups that follow the provider's groups (auth.groups
oidc_group) in line with the groups the token lists.
"""

import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from common.auth.oidc import OidcError, OidcProvider, new_pkce
from common.auth.tokens import token_hash
from common.logger import get_logger
from psycopg.errors import UniqueViolation
from web_api.auth import groups as auth_groups
from web_api.auth import service
from web_api.db import Connect

logger = get_logger(__name__)

LOGIN_TTL = timedelta(minutes=10)  # to sign in at the provider and come back
CODE_TTL = timedelta(seconds=60)  # for the page to exchange its one-time code
CALLBACK_PATH = "api/auth/oidc/callback"
USERNAME_INDEX = "idx_auth_users_username"  # the unique index on a user's name (infra/postgres/01-schema.sql)


class SsoDenied(Exception):
    """The sign-in was not accepted. `reason` is a short code for the sign-in page; the message is for the log."""

    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True)
class SsoConfig:
    scopes: str
    groups_claim: str
    group_roles: dict[str, str]
    required_group: str
    auto_provision: bool
    redirect_uri: str


def redirect_uri(nemesis_url: str) -> str:
    """Where the provider sends the browser back (register it with the provider exactly as it is)."""
    return f"{nemesis_url.rstrip('/')}/{CALLBACK_PATH}"


# --- start ---------------------------------------------------------------------------------------------------


def start(connect: Connect, provider: OidcProvider, config: SsoConfig) -> tuple[str, str]:
    """Begin a sign-in. Returns the URL to send the browser to and the state to remember in its cookie."""
    state, nonce, pkce = secrets.token_urlsafe(32), secrets.token_urlsafe(32), new_pkce()
    # First, without a database connection: it can mean reading the provider's metadata
    url = provider.authorization_url(config.redirect_uri, state, nonce, pkce.challenge, config.scopes)
    with connect() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM auth.oidc_logins WHERE expires_at < now()")
        cur.execute(
            "INSERT INTO auth.oidc_logins (state_sha256, code_verifier, nonce, expires_at) VALUES (%s, %s, %s, %s)",
            (token_hash(state), pkce.verifier, nonce, datetime.now(UTC) + LOGIN_TTL),
        )
    return url, state


def take_login(conn: Any, state: str) -> tuple[str, str] | None:
    """The PKCE verifier and nonce stored for STATE, which is spent by asking: a state works once."""
    with conn.cursor() as cur:
        cur.execute(
            "DELETE FROM auth.oidc_logins WHERE state_sha256 = %s RETURNING code_verifier, nonce, expires_at > now()",
            (token_hash(state),),
        )
        row = cur.fetchone()
    if row is None or not row[2]:
        return None
    return row[0], row[1]


# --- the user behind an ID token -----------------------------------------------------------------------------


def groups_of(claims: dict[str, Any], claim: str) -> list[str]:
    """The groups a token's CLAIM lists (none when the token doesn't carry it)."""
    value = claims.get(claim)
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [g for g in value if isinstance(g, str)]
    return []


def _text(claims: dict[str, Any], name: str, limit: int) -> str:
    value = claims.get(name)
    return value.strip()[:limit] if isinstance(value, str) else ""


def mapped_role_name(group_roles: dict[str, str], groups: list[str]) -> str | None:
    """The name of the role GROUPS give a user under OIDC_GROUP_ROLE_MAP: the first entry of the map that matches
    (None: no match, no role). Sign-in and the provider's access tokens apply the same rule."""
    for group, role in group_roles.items():
        if group in groups:
            return role
    return None


def _mapped_role(cur: Any, config: SsoConfig, groups: list[str]) -> UUID | None:
    """The role the user's groups give them: the first entry of the map that matches."""
    role = mapped_role_name(config.group_roles, groups)
    if role is None:
        return None
    cur.execute("SELECT id FROM auth.roles WHERE name = %s AND kind = 'system'", (role,))
    row = cur.fetchone()
    if row is None:
        # A typo in the map must not sign people in with less (or no) access without anyone noticing
        raise SsoDenied("config", f"OIDC_GROUP_ROLE_MAP names a system role that doesn't exist: {role!r}")
    return row[0]


def _create_user(cur: Any, issuer: str, subject: str, claims: dict[str, Any], role_id: UUID | None) -> UUID:
    wanted = _text(claims, "preferred_username", 200) or _text(claims, "email", 200) or f"sso-{subject[:32]}"
    # A name that is taken belongs to someone else (a local account, another provider's user): this user gets
    # their own account under a name that says so, and nothing of the other's
    for username in (wanted, f"{wanted} ({subject[:8]})", f"{wanted} ({secrets.token_hex(4)})"):
        try:
            with cur.connection.transaction():
                cur.execute(
                    """
                    INSERT INTO auth.users (username, display_name, email, oidc_issuer, oidc_subject, role_id)
                    VALUES (%s, %s, %s, %s, %s, %s) RETURNING id
                    """,
                    (
                        username,
                        _text(claims, "name", 255) or wanted,
                        _text(claims, "email", 320) or None,
                        issuer,
                        subject,
                        role_id,
                    ),
                )
                return cur.fetchone()[0]
        except UniqueViolation as e:
            if e.diag.constraint_name != USERNAME_INDEX:
                # Two first sign-ins of the same person at once: the other one created them
                cur.execute("SELECT id FROM auth.users WHERE oidc_issuer = %s AND oidc_subject = %s", (issuer, subject))
                return cur.fetchone()[0]
    raise SsoDenied("failed", f"No free username for subject {subject!r}")


def resolve_user(conn: Any, issuer: str, claims: dict[str, Any], config: SsoConfig) -> UUID:
    """The user an accepted ID token stands for, created on their first sign-in and updated from the token."""
    subject = claims["sub"]
    groups = groups_of(claims, config.groups_claim)
    if config.required_group and config.required_group not in groups:
        raise SsoDenied("not_allowed", f"Subject {subject!r} is not in the required group")
    with conn.cursor() as cur:
        role_id = _mapped_role(cur, config, groups)
        cur.execute(
            "SELECT id, disabled FROM auth.users WHERE oidc_issuer = %s AND oidc_subject = %s FOR UPDATE",
            (issuer, subject),
        )
        row = cur.fetchone()
        if row is None:
            if not config.auto_provision:
                raise SsoDenied("not_allowed", f"Subject {subject!r} has no account and none are created")
            user_id = _create_user(cur, issuer, subject, claims, role_id)
            auth_groups.sync_oidc_groups(cur, user_id, groups)
            logger.info("Created a user at their first single sign-on", user_id=str(user_id))
            return user_id
        user_id, disabled = row
        if disabled:
            raise SsoDenied("not_allowed", f"User {user_id} is disabled")
        if config.group_roles:
            # The provider decides the role: applied at every sign-in, including "none of the mapped groups"
            cur.execute(
                "UPDATE auth.users SET role_id = %s WHERE id = %s AND role_id IS DISTINCT FROM %s",
                (role_id, user_id, role_id),
            )
        auth_groups.sync_oidc_groups(cur, user_id, groups)
        return user_id


# --- complete and redeem -------------------------------------------------------------------------------------


def complete(connect: Connect, provider: OidcProvider, config: SsoConfig, *, state: str, code: str) -> str:
    """Finish a sign-in the provider sent back. Returns the one-time code for the sign-in page.

    Three steps, and no database connection is held while the provider is asked: the state is spent (in a
    transaction of its own, so it stays spent whatever happens next), the code is redeemed and the ID token checked,
    then the user is found or created."""
    with connect() as conn:
        login = take_login(conn, state)
    if login is None:
        raise SsoDenied("expired", "Unknown, used or expired state")
    verifier, nonce = login
    try:
        id_token = provider.exchange_code(code, config.redirect_uri, verifier)
        claims = provider.verify_id_token(id_token, nonce)
    except OidcError as e:
        raise SsoDenied("failed", str(e)) from e
    one_time = secrets.token_urlsafe(32)
    with connect() as conn:
        user_id = resolve_user(conn, provider.issuer, claims, config)
        with conn.cursor() as cur:
            cur.execute("DELETE FROM auth.sso_codes WHERE expires_at < now()")
            cur.execute(
                "INSERT INTO auth.sso_codes (code_sha256, user_id, expires_at) VALUES (%s, %s, %s)",
                (token_hash(one_time), user_id, datetime.now(UTC) + CODE_TTL),
            )
    return one_time


def redeem(conn: Any, code: str, ttl_hours: int) -> tuple[str, datetime] | None:
    """A session for the one-time code of a completed sign-in; None when the code is unknown, used or too old."""
    with conn.cursor() as cur:
        cur.execute(
            """
            DELETE FROM auth.sso_codes c USING auth.users u
            WHERE c.code_sha256 = %s AND u.id = c.user_id
            RETURNING c.user_id, c.expires_at > now() AND NOT u.disabled
            """,
            (token_hash(code),),
        )
        row = cur.fetchone()
    if row is None or not row[1]:
        return None
    return service.create_session(conn, row[0], ttl_hours)
