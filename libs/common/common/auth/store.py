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

# The user behind a token, with the system roles they hold now and the permissions those give (their system-role
# grants in force and their groups', auth.user_permissions), and whether they must choose a new password first. A
# disabled user resolves to nothing.
_PRINCIPAL_COLUMNS = """
    u.id, u.username, u.kind,
    ARRAY(SELECT DISTINCT r.name FROM auth.effective_system_grants e JOIN auth.roles r ON r.id = e.role_id
          WHERE e.user_id = u.id),
    ARRAY(SELECT up.permission FROM auth.user_permissions up WHERE up.user_id = u.id),
    u.password_must_change
"""

_SESSION_SQL = f"""
    SELECT {_PRINCIPAL_COLUMNS}, NULL::uuid[], s.token_sha256, s.expires_at
    FROM auth.sessions s
    JOIN auth.users u ON u.id = s.user_id
    WHERE s.token_sha256 = %s AND s.expires_at > now() AND NOT u.disabled
"""  # noqa: S608  # constant column list

_API_TOKEN_SQL = f"""
    SELECT {_PRINCIPAL_COLUMNS}, t.project_ids, t.id::text, t.expires_at
    FROM auth.api_tokens t
    JOIN auth.users u ON u.id = t.user_id
    WHERE t.token_sha256 = %s AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > now())
      AND NOT u.disabled
"""  # noqa: S608  # constant column list

# At most one write a minute per token, so reading with a token stays cheap
_API_TOKEN_USED_SQL = """
    UPDATE auth.api_tokens SET last_used_at = now()
    WHERE token_sha256 = %s AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')
"""

# One column more than the other lookups: the agent run the token was minted for (NULL: none)
_DELEGATED_SQL = f"""
    SELECT {_PRINCIPAL_COLUMNS}, d.project_ids, d.token_sha256, d.expires_at, d.agent_run_id
    FROM auth.delegated_tokens d
    JOIN auth.users u ON u.id = d.user_id
    WHERE d.token_sha256 = %s AND d.audience = %s AND d.expires_at > now() AND NOT u.disabled
"""  # noqa: S608  # constant column list

# Valid while its sign-in is: revoking the sign-in (or its user's removal) ends its access tokens at once
_CLI_SQL = f"""
    SELECT {_PRINCIPAL_COLUMNS}, NULL::uuid[], l.id::text, a.expires_at
    FROM auth.cli_access_tokens a
    JOIN auth.cli_logins l ON l.id = a.login_id
    JOIN auth.users u ON u.id = l.user_id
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
    service that gives no audience accepts none. A delegated token minted for an agent run carries the run's id in
    `Principal.agent_run_id`: the service that accepts it decides what that run may still do (web-api's MCP route).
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
    agent_run_id = row[9] if kind is TokenKind.DELEGATED else None
    user_id, username, user_kind, roles, permissions, must_change, project_ids, credential_id, expires_at = row[:9]
    return Principal(
        user_id=user_id,
        username=username,
        kind=user_kind,
        roles=tuple(sorted(roles)),
        permissions=frozenset(permissions),
        credential=kind,
        credential_id=credential_id,
        token_project_ids=tuple(project_ids) if project_ids is not None else None,
        expires_at=expires_at,
        password_must_change=must_change,
        agent_run_id=agent_run_id,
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


_DELEGATED_CLEANUP_SQL = "DELETE FROM auth.delegated_tokens WHERE expires_at < now()"
_DELEGATED_INSERT_SQL = (
    "INSERT INTO auth.delegated_tokens (token_sha256, user_id, audience, project_ids, expires_at, agent_run_id) "
    "VALUES (%s, %s, %s, %s, %s, %s)"
)


def _delegated_row(
    principal: Principal, audience: str, ttl: timedelta, agent_run_id: UUID | None
) -> tuple[str, tuple[Any, ...]]:
    """A new delegated token, and the row that stores it (by its hash)."""
    token = new_token(TokenKind.DELEGATED)
    limit = principal.project_limit
    project_ids = list(limit) if limit is not None else None
    expires_at = datetime.now(UTC) + ttl
    return token, (token_hash(token), principal.user_id, audience, project_ids, expires_at, agent_run_id)


def mint_delegated_token(
    conn: Any,
    principal: Principal,
    audience: str,
    ttl: timedelta = DELEGATED_TOKEN_TTL,
    *,
    agent_run_id: UUID | None = None,
) -> str:
    """A short-lived token with which the service AUDIENCE acts as PRINCIPAL's user: the user's permissions and
    projects as they are when it is used, within the project limit of the request: the credential's limit, narrowed
    to the active project when the request names one.

    AGENT_RUN_ID ties the token to an agent run (the agents service's tokens for web-api's MCP server): the service
    that accepts it reads it back as Principal.agent_run_id, and deleting the run deletes the token."""
    token, row = _delegated_row(principal, audience, ttl, agent_run_id)
    with conn.cursor() as cur:
        cur.execute(_DELEGATED_CLEANUP_SQL)
        cur.execute(_DELEGATED_INSERT_SQL, row)
    return token


async def mint_delegated_token_async(
    conn: Any,
    principal: Principal,
    audience: str,
    ttl: timedelta = DELEGATED_TOKEN_TTL,
    *,
    agent_run_id: UUID | None = None,
) -> str:
    """mint_delegated_token on an async psycopg connection (the agents runtime's): the same row, the same rules."""
    token, row = _delegated_row(principal, audience, ttl, agent_run_id)
    async with conn.cursor() as cur:
        await cur.execute(_DELEGATED_CLEANUP_SQL)
        await cur.execute(_DELEGATED_INSERT_SQL, row)
    return token


_USER_SQL = f"""
    SELECT {_PRINCIPAL_COLUMNS}
    FROM auth.users u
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
    an operator approved): their system roles, and the permissions their grants give in each project at this moment,
    within TOKEN_PROJECT_IDS (the project limit of the credential the user presented when they asked). None when the
    user is disabled or gone: the same rule a token lookup applies."""
    with conn.cursor() as cur:
        cur.execute(_USER_SQL, (user_id,))
        row = cur.fetchone()
    if row is None:
        return None
    found_id, username, user_kind, roles, permissions, must_change = row
    principal = Principal(
        user_id=found_id,
        username=username,
        kind=user_kind,
        roles=tuple(sorted(roles)),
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
    WHERE u.oidc_issuer = %s AND u.oidc_subject = %s AND NOT u.disabled
"""  # noqa: S608  # constant column list

# Leaves the groups that follow a provider group the token doesn't list (returning their names), and joins those
# that follow one it does. Neither writes a row while the memberships are already in line, so most calls change
# nothing.
_LEAVE_OIDC_GROUPS_SQL = """
    DELETE FROM auth.group_members m USING auth.groups g
    WHERE m.group_id = g.id AND m.user_id = %(user)s AND g.oidc_group IS NOT NULL
      AND NOT (g.oidc_group = ANY(%(groups)s::text[]))
    RETURNING g.name
"""
_JOIN_OIDC_GROUPS_SQL = """
    INSERT INTO auth.group_members (group_id, user_id)
    SELECT id, %(user)s FROM auth.groups WHERE oidc_group = ANY(%(groups)s::text[])
    ON CONFLICT DO NOTHING
"""


def sync_oidc_groups(cur: Any, user_id: UUID, groups: list[str]) -> list[str]:
    """Make USER_ID a member of exactly the groups that follow one of the identity provider's GROUPS (groups that
    follow none are left alone), and return the names of the groups they were taken out of, sorted. Run at each
    single sign-on and for each provider access token: a group's grants, system roles included, follow the
    provider's groups so. A token without the groups claim lists no groups: providers leave the claim out for a
    user in none, so a user removed from their last group must leave the groups that follow them too."""
    params = {"user": user_id, "groups": groups}
    cur.execute(_LEAVE_OIDC_GROUPS_SQL, params)
    left = sorted(row[0] for row in cur.fetchall())
    cur.execute(_JOIN_OIDC_GROUPS_SQL, params)
    return left


def resolve_identity(conn: Any, identity: ExternalIdentity) -> Principal | None:
    """The principal for a token the identity provider issued: the Nemesis user linked to that identity (by having
    signed in through the provider), or None. Their roles and projects are read now. Their membership of the groups
    that follow the provider's is brought in line with the token's groups first, as at sign-in, so the provider
    decides on every request: a token without the groups claim lists none (sync_oidc_groups)."""
    with conn.cursor() as cur:
        cur.execute(
            "SELECT id FROM auth.users WHERE oidc_issuer = %s AND oidc_subject = %s AND NOT disabled",
            (identity.issuer, identity.subject),
        )
        found = cur.fetchone()
        if found is None:
            return None
        left = sync_oidc_groups(cur, found[0], list(identity.groups))
        if left:
            logger.info(
                "An identity provider access token took the user out of groups that follow the provider",
                user_id=str(found[0]),
                groups=left,
            )
        cur.execute(_IDENTITY_SQL, (identity.issuer, identity.subject))
        row = cur.fetchone()
    if row is None:
        return None
    user_id, username, user_kind, roles, permissions, must_change = row
    return Principal(
        user_id=user_id,
        username=username,
        kind=user_kind,
        roles=tuple(sorted(roles)),
        permissions=frozenset(permissions),
        password_must_change=must_change,
        credential=TokenKind.EXTERNAL,
        credential_id=identity.token_sha256,
        expires_at=identity.expires_at,
    )
