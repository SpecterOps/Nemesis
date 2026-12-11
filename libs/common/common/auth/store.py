"""Database lookups for authentication (tables in the `auth` schema, see infra/postgres/01-schema.sql).

Plain functions over a psycopg connection, so every service resolves a token the same way.
"""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from common.auth.principal import ExternalIdentity, Principal
from common.auth.tokens import TokenKind, new_token, token_hash, token_kind
from common.logger import get_logger

logger = get_logger(__name__)

# The user behind a token, with the (system) permissions of their role, and whether they must choose a new password
# first. A disabled user resolves to nothing.
_PRINCIPAL_COLUMNS = """
    u.id, u.username, u.kind, r.name,
    COALESCE(ARRAY(SELECT rp.permission FROM auth.role_permissions rp WHERE rp.role_id = u.role_id), '{}'),
    u.password_must_change
"""

_SESSION_SQL = f"""
    SELECT {_PRINCIPAL_COLUMNS}, NULL::uuid[], s.token_sha256, s.expires_at
    FROM auth.sessions s
    JOIN auth.users u ON u.id = s.user_id
    LEFT JOIN auth.roles r ON r.id = u.role_id
    WHERE s.token_sha256 = %s AND s.expires_at > now() AND NOT u.disabled
"""  # noqa: S608  # constant column list

_API_TOKEN_SQL = f"""
    SELECT {_PRINCIPAL_COLUMNS}, t.project_ids, t.id::text, t.expires_at
    FROM auth.api_tokens t
    JOIN auth.users u ON u.id = t.user_id
    LEFT JOIN auth.roles r ON r.id = u.role_id
    WHERE t.token_sha256 = %s AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > now())
      AND NOT u.disabled
"""  # noqa: S608  # constant column list

# At most one write a minute per token, so reading with a token stays cheap
_API_TOKEN_USED_SQL = """
    UPDATE auth.api_tokens SET last_used_at = now()
    WHERE token_sha256 = %s AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')
"""

_DELEGATED_SQL = f"""
    SELECT {_PRINCIPAL_COLUMNS}, d.project_ids, d.token_sha256, d.expires_at
    FROM auth.delegated_tokens d
    JOIN auth.users u ON u.id = d.user_id
    LEFT JOIN auth.roles r ON r.id = u.role_id
    WHERE d.token_sha256 = %s AND d.audience = %s AND d.expires_at > now() AND NOT u.disabled
"""  # noqa: S608  # constant column list

# Valid while its sign-in is: revoking the sign-in (or its user's removal) ends its access tokens at once
_CLI_SQL = f"""
    SELECT {_PRINCIPAL_COLUMNS}, NULL::uuid[], l.id::text, a.expires_at
    FROM auth.cli_access_tokens a
    JOIN auth.cli_logins l ON l.id = a.login_id
    JOIN auth.users u ON u.id = l.user_id
    LEFT JOIN auth.roles r ON r.id = u.role_id
    WHERE a.token_sha256 = %s AND a.expires_at > now() AND l.revoked_at IS NULL AND NOT u.disabled
"""  # noqa: S608  # constant column list

_CLI_USED_SQL = """
    UPDATE auth.cli_logins SET last_used_at = now()
    WHERE id = %s AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')
"""

_LOOKUPS = {TokenKind.SESSION: _SESSION_SQL, TokenKind.API: _API_TOKEN_SQL, TokenKind.CLI: _CLI_SQL}

# Long enough to make the one call it was minted for
DELEGATED_TOKEN_TTL = timedelta(minutes=2)


def resolve_token(conn: Any, token: str, audience: str | None = None) -> Principal | None:
    """The principal a bearer token stands for, or None (unknown, expired, revoked, or its user is disabled).

    AUDIENCE names the service asking. A delegated token is accepted only by the service it was minted for; a
    service that gives no audience accepts none.
    """
    kind = token_kind(token)
    if kind is None:
        return None
    hashed = token_hash(token)
    if kind is TokenKind.DELEGATED:
        if not audience:
            return None
        sql, params = _DELEGATED_SQL, (hashed, audience)
    elif kind in _LOOKUPS:
        sql, params = _LOOKUPS[kind], (hashed,)
    else:
        return None
    with conn.cursor() as cur:
        cur.execute(sql, params)
        row = cur.fetchone()
        if row is None:
            return None
        if kind is TokenKind.API:
            cur.execute(_API_TOKEN_USED_SQL, (hashed,))
        elif kind is TokenKind.CLI:
            cur.execute(_CLI_USED_SQL, (row[7],))
    user_id, username, user_kind, role, permissions, must_change, project_ids, credential_id, expires_at = row
    return Principal(
        user_id=user_id,
        username=username,
        kind=user_kind,
        role=role,
        permissions=frozenset(permissions),
        credential=kind,
        credential_id=credential_id,
        token_project_ids=tuple(project_ids) if project_ids is not None else None,
        expires_at=expires_at,
        password_must_change=must_change,
    )


# The project and tool permissions a user's grants give now, per project (auth.project_access applies every rule:
# grants in force, the project's phase, the tools switched on), within a credential's project limit
_PROJECT_PERMISSIONS_SQL = """
    SELECT project_id, array_agg(permission ORDER BY permission)
    FROM auth.project_access
    WHERE user_id = %(user)s AND (%(limit)s::uuid[] IS NULL OR project_id = ANY(%(limit)s::uuid[]))
    GROUP BY project_id
"""


def load_project_permissions(conn: Any, principal: Principal) -> Principal:
    """PRINCIPAL with `project_permissions` read from the database, within its token's project limit."""
    limit = list(principal.token_project_ids) if principal.token_project_ids is not None else None
    with conn.cursor() as cur:
        cur.execute(_PROJECT_PERMISSIONS_SQL, {"user": principal.user_id, "limit": limit})
        rows = cur.fetchall()
    return replace(principal, project_permissions={project_id: frozenset(held) for project_id, held in rows})


def mint_delegated_token(conn: Any, principal: Principal, audience: str, ttl: timedelta = DELEGATED_TOKEN_TTL) -> str:
    """A short-lived token with which the service AUDIENCE acts as PRINCIPAL's user: the user's permissions and
    projects as they are when it is used, within the project limit of the request: the credential's limit, narrowed
    to the active project when the request names one."""
    token = new_token(TokenKind.DELEGATED)
    limit = principal.project_limit
    project_ids = list(limit) if limit is not None else None
    with conn.cursor() as cur:
        cur.execute("DELETE FROM auth.delegated_tokens WHERE expires_at < now()")
        cur.execute(
            "INSERT INTO auth.delegated_tokens (token_sha256, user_id, audience, project_ids, expires_at) "
            "VALUES (%s, %s, %s, %s, %s)",
            (token_hash(token), principal.user_id, audience, project_ids, datetime.now(UTC) + ttl),
        )
    return token


_USER_SQL = f"""
    SELECT {_PRINCIPAL_COLUMNS}
    FROM auth.users u
    LEFT JOIN auth.roles r ON r.id = u.role_id
    WHERE u.id = %s AND NOT u.disabled
"""  # noqa: S608  # constant column list


def resolve_user(
    conn: Any,
    user_id: Any,
    *,
    credential: TokenKind,
    credential_id: str,
    token_project_ids: tuple[UUID, ...] | None = None,
) -> Principal | None:
    """The principal USER_ID acts as now, for work done later on their behalf without a token in hand (an MCP action
    an operator approved): their system role, and the permissions their grants give in each project at this moment,
    within TOKEN_PROJECT_IDS (the project limit of the credential the user presented when they asked). None when the
    user is disabled or gone: the same rule a token lookup applies."""
    with conn.cursor() as cur:
        cur.execute(_USER_SQL, (user_id,))
        row = cur.fetchone()
    if row is None:
        return None
    found_id, username, user_kind, role, permissions, must_change = row
    principal = Principal(
        user_id=found_id,
        username=username,
        kind=user_kind,
        role=role,
        permissions=frozenset(permissions),
        password_must_change=must_change,
        credential=credential,
        credential_id=credential_id,
        token_project_ids=tuple(token_project_ids) if token_project_ids is not None else None,
    )
    return load_project_permissions(conn, principal)


_IDENTITY_SQL = f"""
    SELECT {_PRINCIPAL_COLUMNS}
    FROM auth.users u
    LEFT JOIN auth.roles r ON r.id = u.role_id
    WHERE u.oidc_issuer = %s AND u.oidc_subject = %s AND NOT u.disabled
"""  # noqa: S608  # constant column list


# The role the provider's groups give, written as a sign-in writes it (only when it changes, so nothing is written
# on most calls): the user's role is the same wherever it is read, including by tokens minted to act for them
_IDENTITY_ROLE_SQL = """
    UPDATE auth.users SET role_id = %(role)s
    WHERE oidc_issuer = %(issuer)s AND oidc_subject = %(subject)s AND NOT disabled
      AND role_id IS DISTINCT FROM %(role)s
"""


def resolve_identity(conn: Any, identity: ExternalIdentity) -> Principal | None:
    """The principal for a token the identity provider issued: the Nemesis user linked to that identity (by having
    signed in through the provider), or None. The projects are the user's own, read now. The role is too, unless the
    provider decides roles: then the role the token's groups give is applied first, as at sign-in."""
    with conn.cursor() as cur:
        if identity.role_from_provider:
            role_id = None
            if identity.role is not None:
                cur.execute("SELECT id FROM auth.roles WHERE name = %s AND kind = 'system'", (identity.role,))
                row = cur.fetchone()
                if row is None:
                    # As at sign-in: a typo in the map must not let anyone in with less (or no) access unnoticed
                    logger.error("OIDC_GROUP_ROLE_MAP names a role that doesn't exist", role=identity.role)
                    return None
                role_id = row[0]
            cur.execute(_IDENTITY_ROLE_SQL, {"role": role_id, "issuer": identity.issuer, "subject": identity.subject})
        cur.execute(_IDENTITY_SQL, (identity.issuer, identity.subject))
        row = cur.fetchone()
    if row is None:
        return None
    user_id, username, user_kind, role, permissions, must_change = row
    return Principal(
        user_id=user_id,
        username=username,
        kind=user_kind,
        role=role,
        permissions=frozenset(permissions),
        password_must_change=must_change,
        credential=TokenKind.EXTERNAL,
        credential_id=identity.token_sha256,
        expires_at=identity.expires_at,
    )
