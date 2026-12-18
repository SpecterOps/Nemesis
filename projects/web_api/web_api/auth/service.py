"""Logins, sessions, and the management of users, roles and API tokens.

Functions take a psycopg connection (one transaction per call: the pool commits when the `with` block ends and rolls
back on an exception) and raise HTTPException for what the caller did wrong.

Two rules keep a holder of users:Manage or roles:Manage from raising their own access:
- a caller can only hand out system permissions they hold themselves (giving a system role, creating or editing one);
- a caller can only change an account whose system roles (every system-role grant not revoked or ended, its own and
  its groups', scheduled ones too) are within their own permissions.
System roles are held through grants (web_api.auth.grants), like project roles; project roles give no system
permission: what they give is decided per project.
"""

import re
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any, LiteralString
from uuid import UUID

from common.auth.agent_accounts import AGENT_ACCOUNT_NAMES, AGENT_ACCOUNTS_LOCK, BUILTIN_AGENT_ACCOUNT, token_refusal
from common.auth.permissions import validate_permissions
from common.auth.principal import Principal
from common.auth.roles import ADMIN, AGENT, LEAD, PROJECT, SEEDED_ROLES, SYSTEM
from common.auth.tokens import TokenKind, new_token, token_hash
from common.logger import get_logger
from common.workspaces import ASSISTANT_READS, SWITCHES
from fastapi import HTTPException
from psycopg.errors import ForeignKeyViolation, RestrictViolation, UniqueViolation
from web_api.auth import cli
from web_api.auth.grants import SYSTEM_PERMISSIONS_HELD, SYSTEM_PERMISSIONS_REACHED, SYSTEM_ROLES_HELD
from web_api.auth.passwords import generate_password, hash_password, needs_rehash, verify_password

logger = get_logger(__name__)

# After this many wrong passwords in a row the account is locked, for 30 seconds doubling up to 15 minutes
LOCKOUT_THRESHOLD = 5  # wrong passwords from one address before that address is locked out of the account
ACCOUNT_LOCKOUT_THRESHOLD = 50  # from all addresses together, before the account is locked for everyone
ACCOUNT_LOCKOUT = "15 minutes"

SEED_LOCK = "SELECT pg_advisory_xact_lock(hashtext('nemesis_auth_seed'))"

# The service account the built-in agents' triggered runs act as (seeded by infra/postgres/01-schema.sql)
AGENT_SERVICE_ACCOUNT = BUILTIN_AGENT_ACCOUNT


# --- startup -------------------------------------------------------------------------------------------------


def visible_projects(conn: Any, principal: Principal) -> list[UUID]:
    """The projects PRINCIPAL's request may see: those where the user holds any permission now, within the request's
    project limit. (Which rows of each they see is decided per table and permission.)"""
    limit = principal.project_limit
    with conn.cursor() as cur:
        cur.execute(
            "SELECT DISTINCT project_id FROM auth.project_access WHERE user_id = %(user)s "
            "AND (%(limit)s::uuid[] IS NULL OR project_id = ANY(%(limit)s::uuid[])) ORDER BY project_id",
            {"user": principal.user_id, "limit": list(limit) if limit is not None else None},
        )
        return [row[0] for row in cur.fetchall()]


def pg_array(values: Iterable[UUID]) -> str:
    """VALUES (project ids) as a Postgres array literal, the form Hasura reads an array session variable in."""
    return "{" + ",".join(str(UUID(str(v))) for v in values) + "}"


def sync_builtin_roles(conn: Any) -> None:
    """Write the seeded roles (common.auth.roles) as the code defines them, at every start: they can't be changed
    otherwise. And write the tool switches that are missing: every tool on for the deployment, and in each project
    at its default. Several workers may start at once: serialized.

    The start that creates the project role Agent also gives it to the agents' service account (triage-agent) in every
    project: a global access grant. Only that start: afterwards the account's grants are an administrator's to change,
    and revoking or replacing that one sticks across restarts. The grant reaches a project only while the AI
    assistants are switched on there (auth.project_access)."""
    with conn.cursor() as cur:
        cur.execute(SEED_LOCK)
        for role in SEEDED_ROLES:
            # xmax is 0 only on a row this statement inserted (one it updated carries this transaction's id), so
            # `created` tells a new role from an existing one in the same statement, under the seed lock
            cur.execute(
                """
                INSERT INTO auth.roles (name, kind, description, builtin) VALUES (%s, %s, %s, TRUE)
                ON CONFLICT (name, kind) DO UPDATE SET description = EXCLUDED.description, builtin = TRUE
                RETURNING id, (xmax = 0) AS created
                """,
                (role.name, role.kind, role.description),
            )
            role_id, created = cur.fetchone()
            _replace_permissions(cur, role_id, [p.value for p in role.permissions])
            if created and role.name == AGENT and role.kind == PROJECT:
                cur.execute(
                    """
                    INSERT INTO auth.grants (project_id, user_id, role_id, role_kind)
                    SELECT NULL, u.id, %(role)s, 'project' FROM auth.users u
                    WHERE lower(u.username) = lower(%(user)s) AND u.kind = 'service'
                      AND NOT EXISTS (SELECT 1 FROM auth.grants g
                                      WHERE g.user_id = u.id AND g.project_id IS NULL AND g.role_kind = 'project')
                    """,
                    {"role": role_id, "user": AGENT_SERVICE_ACCOUNT},
                )
                if cur.rowcount:
                    logger.info("Gave the agents' service account (triage-agent) the Agent role in every project")
        # Tools and external integrations start on for the deployment; in projects, what sends data out starts off (but the alerts)
        for tool, spec in SWITCHES.items():
            cur.execute(
                "INSERT INTO auth.tool_settings (tool, enabled) VALUES (%s, TRUE) ON CONFLICT DO NOTHING", (tool,)
            )
            cur.execute(
                "INSERT INTO auth.project_tools (project_id, tool, enabled) SELECT id, %s, %s FROM projects "
                "ON CONFLICT DO NOTHING",
                (tool, spec.default_in_project),
            )


def ensure_bootstrap_admin(conn: Any, username: str, password: str) -> None:
    """Make the account named by NEMESIS_USER an enabled Admin with NEMESIS_PASSWORD (a grant of the system role Admin in
    force), with a global access grant of Lead (with retention access) the first time.

    Run at every start, so the environment always gives a way back in (a forgotten password, a locked account).

    An account of that name that signs in through the identity provider, or a service account, is left alone (and
    the start goes on): it belongs to someone else, who would otherwise get a password and the Admin role.
    """
    with conn.cursor() as cur:
        cur.execute(SEED_LOCK)
        if not ensure_local_account(cur, username, password, ADMIN, global_role=LEAD):
            logger.error(
                "NEMESIS_USER names an account that signs in through the identity provider or is a service account: "
                "it was not made the administrator. Choose another NEMESIS_USER for the local administrator."
            )


def ensure_local_account(cur: Any, username: str, password: str, role: str, *, global_role: str | None) -> bool:
    """Make USERNAME an enabled local account with PASSWORD and a grant of the system role ROLE in force (a new one,
    from now on, when it has none of its own: one revoked, ended or scheduled doesn't count), and the first time, a
    global access grant of the project role GLOBAL_ROLE (with retention access). False, changing nothing, when the
    name belongs to an account that signs in through the identity provider or a service account."""
    cur.execute(
        "SELECT password_hash, kind, oidc_issuer IS NOT NULL OR sso_pending FROM auth.users "
        "WHERE lower(username) = lower(%s) FOR UPDATE",
        (username,),
    )
    row = cur.fetchone()
    if row is not None and (row[1] != "user" or row[2]):
        return False
    current = row[0] if row else None
    # Keep the stored hash while it still matches: a new hash on every start would be a needless write
    password_hash = current if current and verify_password(current, password) else hash_password(password)
    # The WHERE keeps the rule if such an account appeared since it was looked up
    cur.execute(
        """
        INSERT INTO auth.users (username, display_name, password_hash)
        VALUES (%s, %s, %s)
        ON CONFLICT (lower(username)) DO UPDATE
        SET password_hash = EXCLUDED.password_hash, password_must_change = FALSE,
            disabled = FALSE, failed_logins = 0, locked_until = NULL
        WHERE auth.users.kind = 'user' AND auth.users.oidc_issuer IS NULL AND NOT auth.users.sso_pending
        """,
        (username, username, password_hash),
    )
    # The way back in: the role holds now, whatever was done to the account's grants since the last start
    cur.execute(
        """
        INSERT INTO auth.grants (user_id, role_id, role_kind, changed_by)
        SELECT u.id, r.id, 'system', u.id
        FROM auth.users u, auth.roles r
        WHERE lower(u.username) = lower(%(user)s) AND u.kind = 'user' AND u.oidc_issuer IS NULL AND NOT u.sso_pending
          AND r.name = %(role)s AND r.kind = 'system'
          AND NOT EXISTS (SELECT 1 FROM auth.grants g
                          WHERE g.user_id = u.id AND g.role_id = r.id AND g.revoked_at IS NULL
                            AND g.starts_at <= now() AND (g.ends_at IS NULL OR now() < g.ends_at))
        """,
        {"user": username, "role": role},
    )
    if global_role is not None:
        # Data access is a grant like anyone's. Given once; revoked, it stays revoked.
        cur.execute(
            """
            INSERT INTO auth.grants (project_id, user_id, role_id, retention_access, changed_by)
            SELECT NULL, u.id, r.id, TRUE, u.id
            FROM auth.users u, auth.roles r
            WHERE lower(u.username) = lower(%(user)s) AND u.kind = 'user' AND u.oidc_issuer IS NULL
              AND r.name = %(role)s AND r.kind = %(kind)s
              AND NOT EXISTS (SELECT 1 FROM auth.grants g
                              WHERE g.user_id = u.id AND g.project_id IS NULL AND g.role_kind = 'project')
            """,
            {"user": username, "role": global_role, "kind": PROJECT},
        )
    return True


# --- sessions ------------------------------------------------------------------------------------------------


def create_session(conn: Any, user_id: UUID, ttl_hours: int) -> tuple[str, datetime]:
    """A new session for the user: the token (returned once, stored hashed) and when it expires."""
    token = new_token(TokenKind.SESSION)
    expires_at = datetime.now(UTC) + timedelta(hours=ttl_hours)
    with conn.cursor() as cur:
        cur.execute("DELETE FROM auth.sessions WHERE expires_at < now()")
        cur.execute(
            "INSERT INTO auth.sessions (token_sha256, user_id, expires_at) VALUES (%s, %s, %s)",
            (token_hash(token), user_id, expires_at),
        )
        cur.execute("UPDATE auth.users SET last_login_at = now() WHERE id = %s", (user_id,))
    return token, expires_at


def login(conn: Any, username: str, password: str, ttl_hours: int, source: str) -> tuple[str, datetime] | None:
    """A session for a correct username and password from client address SOURCE, or None.

    None covers every refusal (unknown user, wrong password, locked, disabled, no password set) and each costs one
    password hash, so the answer and its timing don't say which it was.

    Wrong passwords lock out the address they came from, for that account only, for longer each time: someone who
    knows a user's name can't keep them from signing in. Many more from all addresses together lock the account
    for everyone for a while, and the count starts again after that.
    """
    source = source[:64]
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT u.id, u.password_hash,
                   u.disabled OR COALESCE(u.locked_until > now(), FALSE) OR COALESCE(f.locked_until > now(), FALSE)
            FROM auth.users u LEFT JOIN auth.login_failures f ON f.user_id = u.id AND f.source = %s
            WHERE lower(u.username) = lower(%s) AND u.kind = 'user'
            FOR UPDATE OF u
            """,
            (source, username),
        )
        row = cur.fetchone()
        if row is None:
            verify_password(None, password)
            return None
        user_id, password_hash, blocked = row
        if blocked or password_hash is None:
            verify_password(None, password)
            return None
        if not verify_password(password_hash, password):
            cur.execute("DELETE FROM auth.login_failures WHERE last_failure_at < now() - interval '1 day'")
            cur.execute(
                """
                INSERT INTO auth.login_failures AS f (user_id, source, failures) VALUES (%(id)s, %(source)s, 1)
                ON CONFLICT (user_id, source) DO UPDATE
                SET failures = f.failures + 1,
                    last_failure_at = now(),
                    locked_until = CASE WHEN f.failures + 1 >= %(threshold)s THEN
                        now() + LEAST(interval '15 minutes',
                                      interval '30 seconds' * power(2, LEAST(f.failures + 1 - %(threshold)s, 10)))
                    END
                """,
                {"id": user_id, "source": source, "threshold": LOCKOUT_THRESHOLD},
            )
            cur.execute(
                """
                UPDATE auth.users
                SET failed_logins = CASE WHEN locked_until <= now() THEN 1 ELSE failed_logins + 1 END,
                    locked_until = CASE
                        WHEN locked_until > now() THEN locked_until
                        WHEN (CASE WHEN locked_until <= now() THEN 1 ELSE failed_logins + 1 END) >= %(threshold)s
                            THEN now() + %(lockout)s::interval
                    END
                WHERE id = %(id)s
                """,
                {"threshold": ACCOUNT_LOCKOUT_THRESHOLD, "lockout": ACCOUNT_LOCKOUT, "id": user_id},
            )
            return None
        if needs_rehash(password_hash):
            cur.execute("UPDATE auth.users SET password_hash = %s WHERE id = %s", (hash_password(password), user_id))
        cur.execute("UPDATE auth.users SET failed_logins = 0, locked_until = NULL WHERE id = %s", (user_id,))
        cur.execute("DELETE FROM auth.login_failures WHERE user_id = %s AND source = %s", (user_id, source))
    return create_session(conn, user_id, ttl_hours)


def logout(conn: Any, principal: Principal) -> None:
    if principal.credential is TokenKind.SESSION:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM auth.sessions WHERE token_sha256 = %s", (principal.credential_id,))


def change_own_password(conn: Any, principal: Principal, current: str, new: str) -> None:
    """Set a new password after checking the current one; signs out the user's other sessions. This is how a user
    replaces a password an administrator generated for them, which opens the rest of Nemesis to them."""
    if new == current:
        raise HTTPException(status_code=422, detail="Choose a password other than the current one")
    with conn.cursor() as cur:
        cur.execute("SELECT password_hash FROM auth.users WHERE id = %s FOR UPDATE", (principal.user_id,))
        row = cur.fetchone()
        if row is None or not verify_password(row[0], current):
            raise HTTPException(status_code=403, detail="Current password is incorrect")
        cur.execute(
            "UPDATE auth.users SET password_hash = %s, password_must_change = FALSE WHERE id = %s",
            (hash_password(new), principal.user_id),
        )
        cur.execute(
            "DELETE FROM auth.sessions WHERE user_id = %s AND token_sha256 <> %s",
            (principal.user_id, principal.credential_id),
        )
        cli.revoke_all(cur, principal.user_id)  # and the command-line sign-ins


# --- roles ---------------------------------------------------------------------------------------------------


def _replace_permissions(cur: Any, role_id: UUID, permissions: list[str]) -> None:
    cur.execute("DELETE FROM auth.role_permissions WHERE role_id = %s", (role_id,))
    for permission in sorted(permissions):
        cur.execute("INSERT INTO auth.role_permissions (role_id, permission) VALUES (%s, %s)", (role_id, permission))


def _validated(permissions: list[str], kind: str) -> list[str]:
    """PERMISSIONS, validated for a role of KIND; 422 when they are not valid."""
    try:
        return sorted(p.value for p in validate_permissions(permissions, kind))
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e


def _grantable(principal: Principal, permissions: list[str], kind: str) -> list[str]:
    """PERMISSIONS, validated for a role of KIND; 403 when it is a system role with permissions the caller doesn't
    hold (project roles give no system permission: roles:Manage is enough to define them)."""
    validated = _validated(permissions, kind)
    if kind == SYSTEM:
        beyond = sorted(p for p in validated if p not in principal.permissions)
        if beyond:
            raise HTTPException(
                status_code=403, detail=f"You can't grant permissions you don't hold: {', '.join(beyond)}"
            )
    return validated


# Seeded project roles whose grants keep access during the project's retention unless the granter says otherwise
_RETAINED_BY_DEFAULT = {(role.name, role.kind) for role in SEEDED_ROLES if role.retention_access}


def _role_row(row: tuple) -> dict[str, Any]:
    role_id, name, kind, description, builtin, permissions, grants = row
    return {
        "id": role_id,
        "name": name,
        "kind": kind,
        "description": description,
        "builtin": builtin,
        "editable": not builtin,
        "permissions": sorted(permissions),
        "grants": grants,
        "retention_access_default": builtin and (name, kind) in _RETAINED_BY_DEFAULT,
    }


_ROLE_SELECT = """
    SELECT r.id, r.name, r.kind, r.description, r.builtin,
           COALESCE(ARRAY(SELECT permission FROM auth.role_permissions WHERE role_id = r.id), '{}'),
           (SELECT count(*) FROM auth.grants WHERE role_id = r.id AND revoked_at IS NULL)
    FROM auth.roles r
"""


def list_roles(conn: Any) -> list[dict[str, Any]]:
    with conn.cursor() as cur:
        cur.execute(_ROLE_SELECT + " ORDER BY r.kind DESC, r.builtin DESC, lower(r.name)")
        return [_role_row(row) for row in cur.fetchall()]


def _get_role(cur: Any, role_id: UUID) -> dict[str, Any]:
    cur.execute(_ROLE_SELECT + " WHERE r.id = %s FOR UPDATE OF r", (role_id,))
    row = cur.fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Role not found")
    return _role_row(row)


def create_role(
    conn: Any, principal: Principal, name: str, kind: str, description: str, permissions: list[str]
) -> dict[str, Any]:
    granted = _grantable(principal, permissions, kind)
    with conn.cursor() as cur:
        try:
            cur.execute(
                "INSERT INTO auth.roles (name, kind, description) VALUES (%s, %s, %s) RETURNING id",
                (name.strip(), kind, description),
            )
        except UniqueViolation as e:
            raise HTTPException(status_code=409, detail="A role of that kind with that name already exists") from e
        (role_id,) = cur.fetchone()
        _replace_permissions(cur, role_id, granted)
        return _get_role(cur, role_id)


def update_role(
    conn: Any, principal: Principal, role_id: UUID, description: str | None, permissions: list[str] | None
) -> dict[str, Any]:
    """Change a role's description or permissions; not a seeded one's (they are rewritten at every start). A project
    role's new permissions apply at once in every grant of it."""
    with conn.cursor() as cur:
        role = _get_role(cur, role_id)
        if not role["editable"]:
            raise HTTPException(
                status_code=409,
                detail="The roles Nemesis comes with can't be changed: create a role with the permissions you need",
            )
        # Editing a role that holds more than the caller would let them strip or reshape access above their own
        _grantable(principal, role["permissions"], role["kind"])
        if description is not None:
            cur.execute("UPDATE auth.roles SET description = %s WHERE id = %s", (description, role_id))
        if permissions is not None:
            _replace_permissions(cur, role_id, _grantable(principal, permissions, role["kind"]))
        return _get_role(cur, role_id)


def delete_role(conn: Any, principal: Principal, role_id: UUID) -> None:
    """Delete a role nobody holds. Its revoked grants go with it (their history stays)."""
    with conn.cursor() as cur:
        role = _get_role(cur, role_id)
        if role["builtin"]:
            raise HTTPException(status_code=409, detail="The roles every deployment starts with can't be deleted")
        _grantable(principal, role["permissions"], role["kind"])
        if role["grants"]:
            raise HTTPException(status_code=409, detail="The role is held through grants: revoke them first")
        try:
            cur.execute("DELETE FROM auth.grants WHERE role_id = %s AND revoked_at IS NOT NULL", (role_id,))
            cur.execute("DELETE FROM auth.roles WHERE id = %s", (role_id,))
        except (ForeignKeyViolation, RestrictViolation) as e:
            # PostgreSQL 18 reports ON DELETE RESTRICT as its own error; earlier versions as a foreign key violation
            raise HTTPException(status_code=409, detail="The role is held through grants: revoke them first") from e


# --- users ---------------------------------------------------------------------------------------------------

_USER_SELECT = f"""
    SELECT u.id, u.username, u.kind, u.display_name, u.email, {SYSTEM_ROLES_HELD}, u.disabled,
           u.password_hash IS NOT NULL, u.oidc_subject IS NOT NULL,
           COALESCE(u.locked_until > now(), FALSE), u.last_login_at, u.created_at,
           {SYSTEM_PERMISSIONS_HELD},
           u.sso_pending, u.password_must_change, {SYSTEM_PERMISSIONS_REACHED}
    FROM auth.users u
"""  # noqa: S608  # constant SQL


def _user_row(row: tuple) -> dict[str, Any]:
    return {
        "id": row[0],
        "username": row[1],
        "kind": row[2],
        "display_name": row[3],
        "email": row[4],
        "roles": list(row[5]),
        "disabled": row[6],
        "has_password": row[7],
        "sso": row[8],
        "locked": row[9],
        "last_login_at": row[10],
        "created_at": row[11],
        "permissions": sorted(row[12]),
        "sso_pending": row[13],
        "password_must_change": row[14],
        # Not shown (the response models leave it out): what _manageable compares with the caller's permissions
        "permissions_reached": frozenset(row[15]),
    }


def list_users(conn: Any) -> list[dict[str, Any]]:
    with conn.cursor() as cur:
        cur.execute(_USER_SELECT + " ORDER BY lower(u.username)")
        return [_user_row(row) for row in cur.fetchall()]


def get_user(conn: Any, user_id: UUID) -> dict[str, Any]:
    with conn.cursor() as cur:
        return _get_user(cur, user_id)


def _get_user(cur: Any, user_id: UUID, *, lock: bool = False) -> dict[str, Any]:
    cur.execute(_USER_SELECT + " WHERE u.id = %s" + (" FOR UPDATE OF u" if lock else ""), (user_id,))
    row = cur.fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="User not found")
    return _user_row(row)


# The caller's projects now: phase and dates, when their access ends, and their permissions there
_MY_PROJECTS = """
    SELECT p.id, p.name, p.phase, p.ends_at, p.raw_expunge_at,
           (SELECT max(eg.access_ends_at) FROM auth.effective_grants eg
            WHERE eg.user_id = %(user)s AND eg.project_id = p.id),
           ARRAY(SELECT pa.permission FROM auth.project_access pa
                 WHERE pa.user_id = %(user)s AND pa.project_id = p.id ORDER BY pa.permission)
    FROM project_lifecycle p
    WHERE p.id IN (SELECT project_id FROM auth.project_access WHERE user_id = %(user)s)
      AND (%(limit)s::uuid[] IS NULL OR p.id = ANY(%(limit)s::uuid[]))
    ORDER BY p.phase <> 'active', lower(p.name)
"""


def my_projects(cur: Any, user_id: UUID, limit: tuple[UUID, ...] | None) -> list[dict[str, Any]]:
    """Every project the user has access to now (within LIMIT), with what they may do there."""
    cur.execute(_MY_PROJECTS, {"user": user_id, "limit": list(limit) if limit is not None else None})
    projects = []
    for project_id, name, phase, ends_at, raw_expunge_at, access_ends_at, permissions in cur.fetchall():
        projects.append(
            {
                "id": project_id,
                "name": name,
                "phase": phase,
                "ends_at": ends_at,
                "raw_expunge_at": raw_expunge_at,
                "access_ends_at": access_ends_at,
                "permissions": list(permissions),
                "assistants_missing": [p.value for p in ASSISTANT_READS if p.value not in permissions],
            }
        )
    return projects


def get_me(conn: Any, principal: Principal) -> dict[str, Any]:
    """The user, with their projects and the project the web interface last worked in: None once they can no longer
    reach it (a grant ended or was revoked, the project ended), so the web interface asks them to choose again."""
    with conn.cursor() as cur:
        user = _get_user(cur, principal.user_id)
        projects = my_projects(cur, principal.user_id, principal.token_project_ids)
        cur.execute("SELECT active_project_id FROM auth.users WHERE id = %s", (principal.user_id,))
        row = cur.fetchone()
    active = row[0] if row else None
    return {
        **user,
        "active_project_id": active if any(p["id"] == active for p in projects) else None,
        "projects": projects,
    }


def set_active_project(conn: Any, principal: Principal, project_id: UUID | None) -> None:
    """Remember PROJECT_ID as the one the web interface works in for the user (None: forget it). Checked against all of
    the user's projects: the request still names the project being left in its header."""
    with conn.cursor() as cur:
        if project_id is not None:
            cur.execute(
                "SELECT 1 FROM auth.project_access WHERE user_id = %s AND project_id = %s LIMIT 1",
                (principal.user_id, project_id),
            )
            if cur.fetchone() is None:
                raise HTTPException(status_code=404, detail="Project not found")
        cur.execute("UPDATE auth.users SET active_project_id = %s WHERE id = %s", (project_id, principal.user_id))


def _assignable_role(cur: Any, principal: Principal, role_name: str) -> UUID:
    """The id of a system role the caller may give (all of its permissions are ones the caller holds)."""
    cur.execute(
        """
        SELECT r.id, COALESCE(ARRAY(SELECT permission FROM auth.role_permissions WHERE role_id = r.id), '{}')
        FROM auth.roles r WHERE r.name = %s AND r.kind = 'system'
        """,
        (role_name,),
    )
    row = cur.fetchone()
    if row is None:
        raise HTTPException(
            status_code=422,
            detail=f"Unknown system role: {role_name}. Project roles are given through grants in projects.",
        )
    role_id, permissions = row
    beyond = sorted(set(permissions) - principal.permissions)
    if beyond:
        raise HTTPException(
            status_code=403, detail=f"You can't give or change a role with permissions you don't hold: {role_name}"
        )
    return role_id


def _beyond(held: Iterable[tuple[UUID, str]], principal: Principal) -> bool:
    """Whether HELD (project, permission) pairs include one PRINCIPAL doesn't hold there now."""
    return any(permission not in principal.project_permissions.get(project_id, ()) for project_id, permission in held)


def has_access_beyond(conn: Any, user_id: UUID, principal: Principal) -> bool:
    """Whether USER_ID holds a project or tool permission in some project that PRINCIPAL doesn't hold there now."""
    with conn.cursor() as cur:
        cur.execute("SELECT project_id, permission FROM auth.project_access WHERE user_id = %s", (user_id,))
        held = cur.fetchall()
    return _beyond(held, principal)


def accounts_for(conn: Any, principal: Principal, users: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """USERS (rows of _get_user) with what PRINCIPAL may do with each, so that the web interface offers only that:
    - `manageable`: change, reset, disable or delete it (_manageable);
    - `agent_account`: an agent's service account, which takes no API token (refuse_agent_account);
    - `token_creatable`: create an API token for it (routes.create_service_token: a service account no agent acts as,
      whose system permissions now and project access are within the caller's)."""
    service_ids = [user["id"] for user in users if user["kind"] == "service"]
    held: dict[UUID, list[tuple[UUID, str]]] = {user_id: [] for user_id in service_ids}
    with conn.cursor() as cur:
        cur.execute(AGENT_ACCOUNT_NAMES, {"agent_account": BUILTIN_AGENT_ACCOUNT})
        agents = {row[0] for row in cur.fetchall()}
        if service_ids:
            cur.execute(
                "SELECT user_id, project_id, permission FROM auth.project_access WHERE user_id = ANY(%s)",
                (service_ids,),
            )
            for user_id, project_id, permission in cur.fetchall():
                held[user_id].append((project_id, permission))
    result = []
    for user in users:
        agent = user["username"].lower() in agents
        result.append(
            {
                **user,
                "manageable": not user["permissions_reached"] - principal.permissions,
                "agent_account": agent,
                "token_creatable": user["kind"] == "service"
                and not agent
                and set(user["permissions"]) <= principal.permissions
                and not _beyond(held.get(user["id"], ()), principal),
            }
        )
    return result


def account_projects(conn: Any, user_id: UUID, principal: Principal) -> list[dict[str, Any]]:
    """The projects USER_ID reaches now, with the project and tool permissions held there: those PRINCIPAL reaches
    too. For the choice of a token's projects: a token for an account can't reach more than its creator does
    anyway."""
    with conn.cursor() as cur:
        cur.execute(
            "SELECT pa.project_id, p.name, array_agg(pa.permission ORDER BY pa.permission) "
            "FROM auth.project_access pa JOIN projects p ON p.id = pa.project_id "
            "WHERE pa.user_id = %s GROUP BY pa.project_id, p.name ORDER BY lower(p.name)",
            (user_id,),
        )
        rows = cur.fetchall()
    return [
        {"id": project_id, "name": name, "permissions": list(held)}
        for project_id, name, held in rows
        if project_id in principal.project_permissions
    ]


def _manageable(principal: Principal, user: dict[str, Any]) -> None:
    """403 unless the caller holds every permission the account's system-role grants give or will give, its own and
    its groups', disabled or not (grants.SYSTEM_PERMISSIONS_REACHED)."""
    if user["permissions_reached"] - principal.permissions:
        raise HTTPException(status_code=403, detail="You can't change an account with more access than your own")


# Shape only (one @, no spaces, a dot in the domain): the identity provider is what vouches for the address
_EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")


def _pending_email(email: str | None) -> bool:
    """Whether EMAIL can be the address an account waits for a single sign-on with: plain ASCII, so that no other
    address folds onto it, and no longer than an address can be."""
    return email is not None and email.isascii() and len(email) <= 254 and _EMAIL.fullmatch(email) is not None


PENDING_EMAIL_INDEX = "idx_auth_users_sso_pending_email"


def _duplicate(error: UniqueViolation) -> str:
    if error.diag.constraint_name == PENDING_EMAIL_INDEX:
        return "An account is already waiting for a single sign-on with that email address"
    return "A user with that name already exists"


def create_user(
    conn: Any,
    principal: Principal,
    *,
    username: str,
    kind: str,
    display_name: str,
    email: str | None,
    role: str | None,
    sso_issuer: str | None = None,
) -> dict[str, Any]:
    """A new account. A person's local account gets a generated password, returned once as `password` for the
    administrator to hand over; its user replaces it at their first sign-in. SSO_ISSUER: the account instead waits
    for the person's first single sign-on through that provider with EMAIL (web_api.auth.sso). A service account has
    neither: it uses API tokens. ROLE: a system role to give it at once, by a grant from now on, under the rule of
    any system-role grant (the caller holds all of its permissions)."""
    sso = sso_issuer is not None
    email = (email or "").strip() or None
    if kind == "service" and email is not None:
        raise HTTPException(status_code=422, detail="A service account has no email address")
    if sso:
        if kind != "user":
            raise HTTPException(status_code=422, detail="A single sign-on account is a person's")
        if not _pending_email(email):
            raise HTTPException(status_code=422, detail="A single sign-on account needs the person's email address")
    password = generate_password() if kind == "user" and not sso else None
    with conn.cursor() as cur:
        role_id = _assignable_role(cur, principal, role) if role else None
        try:
            cur.execute(
                """
                INSERT INTO auth.users
                    (username, kind, display_name, email, password_hash, password_must_change, sso_pending,
                     sso_pending_issuer)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING id
                """,
                (
                    username.strip(),
                    kind,
                    display_name or username.strip(),
                    email,
                    hash_password(password) if password else None,
                    password is not None,
                    sso,
                    sso_issuer,
                ),
            )
        except UniqueViolation as e:
            raise HTTPException(status_code=409, detail=_duplicate(e)) from e
        (user_id,) = cur.fetchone()
        if role_id is not None:
            cur.execute(
                "INSERT INTO auth.grants (user_id, role_id, role_kind, changed_by) VALUES (%s, %s, 'system', %s)",
                (user_id, role_id, principal.user_id),
            )
        return {**_get_user(cur, user_id), "password": password}


def reset_password(conn: Any, principal: Principal, user_id: UUID) -> str:
    """Give another person's account a new generated password, returned once for the administrator to hand over; its
    user replaces it at their next sign-in. Taking an account back: every way in it had goes (sessions, CLI sign-ins,
    API tokens), since whoever knew the old password may hold them, and the locks are cleared. An account waiting
    for its first single sign-on becomes a local one."""
    with conn.cursor() as cur:
        user = _get_user(cur, user_id, lock=True)
        _manageable(principal, user)
        if user_id == principal.user_id:
            raise HTTPException(status_code=409, detail="Change your own password under Settings > Profile")
        if user["kind"] == "service":
            raise HTTPException(status_code=422, detail="A service account has no password: it uses API tokens")
        password = generate_password()
        cur.execute(
            # With a password it is a local account: it no longer waits for a single sign-on to take it
            "UPDATE auth.users SET password_hash = %s, password_must_change = TRUE, sso_pending = FALSE, "
            "sso_pending_issuer = NULL, failed_logins = 0, locked_until = NULL WHERE id = %s",
            (hash_password(password), user_id),
        )
        # Guesses at the old password don't count against the new one
        cur.execute("DELETE FROM auth.login_failures WHERE user_id = %s", (user_id,))
        cur.execute("DELETE FROM auth.sessions WHERE user_id = %s", (user_id,))
        cli.revoke_all(cur, user_id)
        cur.execute(
            "UPDATE auth.api_tokens SET revoked_at = now() WHERE user_id = %s AND revoked_at IS NULL", (user_id,)
        )
    return password


def update_user(conn: Any, principal: Principal, user_id: UUID, changes: dict[str, Any]) -> dict[str, Any]:
    """Apply CHANGES (display_name, email, disabled, sso_issuer; only the keys present). A password is set with
    reset_password, system roles with system-role grants (web_api.auth.grants).

    sso_issuer: the local account becomes one that waits for the person's first single sign-on through that provider
    (web_api.auth.sso). Every way in that it had goes: its password, sessions, CLI sign-ins, API tokens and its
    connections to other systems, so that whoever held them holds nothing of the account its person takes."""
    with conn.cursor() as cur:
        user = _get_user(cur, user_id, lock=True)
        _manageable(principal, user)
        own = user_id == principal.user_id
        if own and changes.get("disabled"):
            raise HTTPException(status_code=409, detail="You can't disable your own account")
        to_sso = changes.get("sso_issuer") is not None
        if to_sso:
            if own:
                raise HTTPException(status_code=409, detail="You can't change how your own account signs in")
            if user["kind"] != "user" or user["sso"] or user["sso_pending"]:
                raise HTTPException(
                    status_code=409, detail="Only a person's local account can be moved to single sign-on"
                )
            email = (changes["email"] if "email" in changes else user["email"]) or ""
            if not _pending_email(email.strip()):
                raise HTTPException(status_code=422, detail="A single sign-on account needs the person's email address")
        if "display_name" in changes:
            cur.execute("UPDATE auth.users SET display_name = %s WHERE id = %s", (changes["display_name"], user_id))
        if "email" in changes:
            email = (changes["email"] or "").strip() or None
            if user["kind"] == "service" and email is not None:
                raise HTTPException(status_code=422, detail="A service account has no email address")
            if user["sso_pending"] and not _pending_email(email):
                raise HTTPException(
                    status_code=422, detail="An account waiting for single sign-on needs the person's email address"
                )
            try:
                with conn.transaction():
                    cur.execute("UPDATE auth.users SET email = %s WHERE id = %s", (email, user_id))
            except UniqueViolation as e:
                raise HTTPException(status_code=409, detail=_duplicate(e)) from e
        if "disabled" in changes:
            cur.execute(
                "UPDATE auth.users SET disabled = %s, failed_logins = 0, locked_until = NULL WHERE id = %s",
                (changes["disabled"], user_id),
            )
        if to_sso:
            try:
                with conn.transaction():
                    cur.execute(
                        "UPDATE auth.users SET password_hash = NULL, password_must_change = FALSE, sso_pending = TRUE, "
                        "sso_pending_issuer = %s, "
                        "failed_logins = 0, locked_until = NULL WHERE id = %s",
                        (changes["sso_issuer"], user_id),
                    )
            except UniqueViolation as e:
                raise HTTPException(status_code=409, detail=_duplicate(e)) from e
            cur.execute("DELETE FROM auth.login_failures WHERE user_id = %s", (user_id,))
            cur.execute("DELETE FROM auth.sessions WHERE user_id = %s", (user_id,))
            cli.revoke_all(cur, user_id)
            cur.execute(
                "UPDATE auth.api_tokens SET revoked_at = now() WHERE user_id = %s AND revoked_at IS NULL", (user_id,)
            )
            cur.execute("DELETE FROM auth.user_connections WHERE user_id = %s", (user_id,))
        if changes.get("disabled"):
            # A disabled account is refused anyway
            cur.execute("DELETE FROM auth.sessions WHERE user_id = %s", (user_id,))
            cli.revoke_all(cur, user_id)
        if changes.get("disabled"):
            # Their credentials for other systems go too: enabling the account again does not bring them back
            cur.execute("DELETE FROM auth.user_connections WHERE user_id = %s", (user_id,))
        return _get_user(cur, user_id)


def delete_user(conn: Any, principal: Principal, user_id: UUID) -> None:
    if user_id == principal.user_id:
        raise HTTPException(status_code=409, detail="You can't delete your own account")
    with conn.cursor() as cur:
        _manageable(principal, _get_user(cur, user_id, lock=True))
        cur.execute("DELETE FROM auth.users WHERE id = %s", (user_id,))


# --- API tokens ----------------------------------------------------------------------------------------------

# A token's project names in the order of its ids (a project removed since: its id)
_TOKEN_SELECT = """
    SELECT t.id, t.name, t.project_ids,
           CASE WHEN t.project_ids IS NOT NULL THEN
               ARRAY(SELECT COALESCE(p.name, l.id::text)
                     FROM unnest(t.project_ids) WITH ORDINALITY AS l(id, n)
                     LEFT JOIN projects p ON p.id = l.id ORDER BY l.n)
           END,
           t.created_at, t.expires_at, t.revoked_at, t.last_used_at
    FROM auth.api_tokens t
"""


# The user's username when they are an agent's service account (no row otherwise)
_AGENT_ACCOUNT: LiteralString = (
    "SELECT username FROM auth.users WHERE id = %(id)s AND lower(username) IN ("  # noqa: S608  (literal parts)
    + AGENT_ACCOUNT_NAMES
    + ")"
)


def _token_row(row: tuple) -> dict[str, Any]:
    return {
        "id": row[0],
        "name": row[1],
        "project_ids": row[2],
        "project_names": row[3],
        "created_at": row[4],
        "expires_at": row[5],
        "revoked_at": row[6],
        "last_used_at": row[7],
    }


def list_tokens(conn: Any, user_id: UUID) -> list[dict[str, Any]]:
    with conn.cursor() as cur:
        cur.execute(_TOKEN_SELECT + " WHERE t.user_id = %s ORDER BY t.created_at DESC", (user_id,))
        return [_token_row(row) for row in cur.fetchall()]


def refuse_agent_account(conn: Any, user_id: UUID) -> None:
    """409 when USER_ID is an agent's service account (common.auth.agent_accounts), which takes no API token. Holds
    the agent accounts' lock until the transaction ends."""
    with conn.cursor() as cur:
        cur.execute(AGENT_ACCOUNTS_LOCK)
        cur.execute(_AGENT_ACCOUNT, {"id": user_id, "agent_account": BUILTIN_AGENT_ACCOUNT})
        agent_account = cur.fetchone()
    if agent_account is not None:
        raise HTTPException(status_code=409, detail=token_refusal(agent_account[0]))


def create_token(
    conn: Any, user_id: UUID, name: str, project_ids: list[UUID] | None, expires_at: datetime | None
) -> dict[str, Any]:
    """A new API token for the user. The result's `token` is the only time the token itself is available.

    409 for an agent's service account (common.auth.agent_accounts): the lock keeps a definition that names the account
    from being saved until this transaction ends, and the agents service refuses that save while the token is active."""
    token = new_token(TokenKind.API)
    refuse_agent_account(conn, user_id)
    with conn.cursor() as cur:
        if project_ids is not None:
            # A check for mistakes: what the token reaches is decided when it is used, from its owner's projects then
            cur.execute(
                "SELECT DISTINCT project_id FROM auth.project_access WHERE user_id = %s AND project_id = ANY(%s)",
                (user_id, project_ids),
            )
            unknown = sorted(str(p) for p in set(project_ids) - {row[0] for row in cur.fetchall()})
            if unknown:
                raise HTTPException(
                    status_code=422,
                    detail=f"Not a project the token's owner has access to: {', '.join(unknown)}",
                )
        cur.execute(
            """
            INSERT INTO auth.api_tokens (token_sha256, user_id, name, project_ids, expires_at)
            VALUES (%s, %s, %s, %s, %s) RETURNING id
            """,
            (token_hash(token), user_id, name.strip(), project_ids, expires_at),
        )
        (token_id,) = cur.fetchone()
        cur.execute(_TOKEN_SELECT + " WHERE t.id = %s", (token_id,))
        return {**_token_row(cur.fetchone()), "token": token}


def revoke_token(conn: Any, user_id: UUID, token_id: UUID) -> None:
    with conn.cursor() as cur:
        cur.execute(
            "UPDATE auth.api_tokens SET revoked_at = now() WHERE id = %s AND user_id = %s AND revoked_at IS NULL",
            (token_id, user_id),
        )
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Token not found")
