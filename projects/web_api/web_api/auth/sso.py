"""Single sign-on: the steps between "Sign in with ..." and a session.

    start()     the browser is sent to the identity provider; what the callback will need is stored under a state
    complete()  the provider sent the browser back with a code: redeem it, check the ID token, find or create the
                user, and hand the page a one-time code
    redeem()    the page exchanges that code for a session token

A user is tied to the identity provider by its issuer and subject, never by a name or an email address: those can
be changed at the provider, and matching on them would let a provider account take over a local one of the same
name. The first sign-in creates the user (unless OIDC_AUTO_PROVISION is off).

The one exception is an account an administrator made for that purpose (auth.users.sso_pending: it has no password
and no identity yet). A first sign-in whose token carries that account's email address, marked verified by the
provider, takes it, once: from then on it is tied by issuer and subject like any other. No other account is ever
matched by address, so one that someone can already sign in to can't be taken this way.

Each sign-in also brings the user's membership of the groups that follow the provider's groups (auth.groups
oidc_group) in line with the groups the token lists.
"""

import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from common.auth.oidc import OidcError, OidcProvider, new_pkce
from common.auth.permissions import Permission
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
    # The system role of a user created at their first sign-in, while no group map decides it ("": none)
    default_role: str = ""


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


# The only system permissions a role given to whoever signs in first may hold: an Operator's, and creating projects.
# An allowlist, so that a permission added later is refused until someone decides otherwise. Anything more (seeing
# every project, as Pm, Manager and Support do; managing accounts, roles, groups or global access, the operations
# tools, resetting the data, deployment-wide settings) is given to people by name, or through OIDC_GROUP_ROLE_MAP to a
# provider group.
BY_DEFAULT = (
    Permission.TOKENS_MANAGE.value,
    Permission.CONNECTORS_MANAGE.value,
    Permission.PROJECTS_CREATE.value,
)


def _default_role(cur: Any, config: SsoConfig) -> UUID | None:
    """The role of a user created at their first sign-in where no group map decides it: OIDC_DEFAULT_ROLE."""
    if config.group_roles or not config.default_role:
        return None
    cur.execute(
        """
        SELECT r.id, EXISTS (SELECT 1 FROM auth.role_permissions p
                             WHERE p.role_id = r.id AND p.permission <> ALL(%s))
        FROM auth.roles r WHERE r.name = %s AND r.kind = 'system'
        """,
        (list(BY_DEFAULT), config.default_role),
    )
    row = cur.fetchone()
    if row is None:
        raise SsoDenied("config", f"OIDC_DEFAULT_ROLE names a system role that doesn't exist: {config.default_role!r}")
    if row[1]:
        # Everyone the provider signs in would hold it: more than an Operator's and creating projects is given to people
        raise SsoDenied(
            "config",
            f"OIDC_DEFAULT_ROLE names a role with more than {', '.join(BY_DEFAULT)}: {config.default_role!r}",
        )
    return row[0]


def config_problems(conn: Any, config: SsoConfig) -> list[str]:
    """What in OIDC_GROUP_ROLE_MAP and OIDC_DEFAULT_ROLE would refuse sign-ins, read against the roles in the
    database, for the log at startup (a sign-in that meets one is refused with the reason "config")."""
    problems = []
    with conn.cursor() as cur:
        for role in dict.fromkeys(config.group_roles.values()):
            cur.execute("SELECT array_agg(kind) FROM auth.roles WHERE name = %s", (role,))
            row = cur.fetchone()
            kinds = (row[0] if row else None) or []
            if "system" not in kinds:
                kind = "a project role (given by grants in Nemesis)" if kinds else "not a role"
                problems.append(f"OIDC_GROUP_ROLE_MAP names {role!r}, which is {kind}: it must name system roles")
        try:
            _default_role(cur, config)
        except SsoDenied as e:
            problems.append(str(e))
    return problems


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


# The longest address an account waiting for a single sign-on has (an address is at most 254 characters)
PENDING_EMAIL_LENGTH = 254


def _take_pending(cur: Any, issuer: str, subject: str, claims: dict[str, Any]) -> UUID | None:
    """The account waiting for this person's first sign-in, now tied to SUBJECT; None when there is none.

    Only on an address the provider vouches for (`email_verified` true, the boolean): an address the person typed in
    themselves would let them take an account made for someone else."""
    if claims.get("email_verified") is not True or not isinstance(claims.get("email"), str):
        return None
    # The whole address as the provider gave it, in plain ASCII: a cut-off one, or one with a letter that folds onto
    # an ASCII letter, is another address
    email = claims["email"].strip()
    if not email or len(email) > PENDING_EMAIL_LENGTH or not email.isascii():
        return None
    # At most one row (idx_auth_users_sso_pending_email); locked, so two sign-ins can't both take it
    cur.execute(
        "SELECT id, disabled FROM auth.users "
        "WHERE sso_pending AND sso_pending_issuer = %s AND lower(btrim(email)) = lower(%s) FOR UPDATE",
        (issuer, email),
    )
    row = cur.fetchone()
    if row is None:
        return None
    user_id, disabled = row
    if disabled:
        # An administrator closed it: not a reason to make this person another account
        raise SsoDenied("not_allowed", f"The account {user_id} waiting for subject {subject!r} is disabled")
    try:
        with cur.connection.transaction():
            cur.execute(
                "UPDATE auth.users SET oidc_issuer = %s, oidc_subject = %s, sso_pending = FALSE, "
                "sso_pending_issuer = NULL WHERE id = %s AND sso_pending RETURNING id",
                (issuer, subject, user_id),
            )
            taken = cur.fetchone()
    except UniqueViolation:
        # This person got an account of their own meanwhile (another sign-in of theirs): the caller finds it
        return None
    if taken is None:
        return None
    logger.info("Tied a waiting account to its first single sign-on", user_id=str(user_id))
    return user_id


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
            user_id = _take_pending(cur, issuer, subject, claims)
            if user_id is not None:
                row = (user_id, False)
        if row is None:
            if not config.auto_provision:
                raise SsoDenied("not_allowed", f"Subject {subject!r} has no account and none are created")
            user_id = _create_user(cur, issuer, subject, claims, role_id or _default_role(cur, config))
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
