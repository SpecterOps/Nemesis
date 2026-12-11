"""Logins, sessions, and the management of users, roles and API tokens.

Functions take a psycopg connection (one transaction per call: the pool commits when the `with` block ends and rolls
back on an exception) and raise HTTPException for what the caller did wrong.

Two rules keep a holder of users:Manage or roles:Manage from raising their own access:
- a caller can only hand out permissions they hold themselves (assigning a role, creating or editing one);
- a caller can only change an account whose role is within their own permissions.
"""

from datetime import UTC, datetime, timedelta
from typing import Any, LiteralString
from uuid import UUID

from common.auth.agent_accounts import AGENT_ACCOUNT_NAMES, AGENT_ACCOUNTS_LOCK, BUILTIN_AGENT_ACCOUNT, token_refusal
from common.auth.permissions import ADMIN, AGENT, BUILTIN_ROLES, validate_permissions
from common.auth.principal import Principal
from common.auth.tokens import TokenKind, new_token, token_hash
from common.logger import get_logger
from fastapi import HTTPException
from psycopg.errors import ForeignKeyViolation, RestrictViolation, UniqueViolation
from web_api.auth import cli
from web_api.auth.passwords import hash_password, needs_rehash, verify_password

logger = get_logger(__name__)

# After this many wrong passwords in a row the account is locked, for 30 seconds doubling up to 15 minutes
LOCKOUT_THRESHOLD = 5  # wrong passwords from one address before that address is locked out of the account
ACCOUNT_LOCKOUT_THRESHOLD = 50  # from all addresses together, before the account is locked for everyone
ACCOUNT_LOCKOUT = "15 minutes"

_SEED_LOCK = "SELECT pg_advisory_xact_lock(hashtext('nemesis_auth_seed'))"

# The service account the built-in agents' triggered runs act as (seeded by infra/postgres/01-schema.sql)
AGENT_SERVICE_ACCOUNT = BUILTIN_AGENT_ACCOUNT


# --- startup -------------------------------------------------------------------------------------------------


def visible_projects(conn: Any, principal: Principal) -> list[str]:
    """The projects PRINCIPAL's request may see: the user's projects, within the request's project limit."""
    limit = principal.project_limit
    with conn.cursor() as cur:
        cur.execute(
            "SELECT project FROM auth.project_access WHERE user_id = %(user)s "
            "AND (%(limit)s::text[] IS NULL OR project = ANY(%(limit)s::text[])) ORDER BY project",
            {"user": principal.user_id, "limit": list(limit) if limit is not None else None},
        )
        return [row[0] for row in cur.fetchall()]


def pg_array(values: list[str]) -> str:
    """VALUES as a Postgres array literal, the form Hasura reads an array session variable in: every element
    quoted, so commas, braces, quotes and spaces in a project name stay part of it."""
    quoted = ('"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"' for v in values)
    return "{" + ",".join(quoted) + "}"


def sync_builtin_roles(conn: Any) -> None:
    """Write the built-in roles as the code defines them (several workers may start at once: serialized).

    The start that creates the Agent role also gives it to the agents' service account (triage-agent), if that account
    has no role. Only that start: afterwards the account's role is an administrator's to change, and removing,
    narrowing or replacing it sticks across restarts.
    """
    with conn.cursor() as cur:
        cur.execute(_SEED_LOCK)
        for role in BUILTIN_ROLES:
            # xmax is 0 only on a row this statement inserted (one it updated carries this transaction's id), so
            # `created` tells a new role from an existing one in the same statement, under the seed lock
            cur.execute(
                """
                INSERT INTO auth.roles (name, description, builtin) VALUES (%s, %s, TRUE)
                ON CONFLICT (name) DO UPDATE SET description = EXCLUDED.description, builtin = TRUE
                RETURNING id, (xmax = 0) AS created
                """,
                (role.name, role.description),
            )
            role_id, created = cur.fetchone()
            _replace_permissions(cur, role_id, [p.value for p in role.permissions])
            if created and role.name == AGENT:
                cur.execute(
                    "UPDATE auth.users SET role_id = %s "
                    "WHERE lower(username) = lower(%s) AND kind = 'service' AND role_id IS NULL",
                    (role_id, AGENT_SERVICE_ACCOUNT),
                )
                logger.info("Gave the agents' service account the Agent role", username=AGENT_SERVICE_ACCOUNT)


def ensure_bootstrap_admin(conn: Any, username: str, password: str) -> None:
    """Make the account named by NEMESIS_USER an enabled Admin with NEMESIS_PASSWORD.

    Run at every start, so the environment always gives a way back in (a forgotten password, a locked account).

    An account of that name that signs in through the identity provider, or a service account, is left alone (and
    the start goes on): it belongs to someone else, who would otherwise get a password and the Admin role.
    """
    with conn.cursor() as cur:
        cur.execute(_SEED_LOCK)
        cur.execute(
            "SELECT password_hash, kind, oidc_issuer IS NOT NULL FROM auth.users WHERE lower(username) = lower(%s) "
            "FOR UPDATE",
            (username,),
        )
        row = cur.fetchone()
        if row is not None and (row[1] != "user" or row[2]):
            logger.error(
                "NEMESIS_USER names an account that signs in through the identity provider or is a service account: "
                "it was not made the administrator. Choose another NEMESIS_USER for the local administrator.",
                username=username,
            )
            return
        current = row[0] if row else None
        # Keep the stored hash while it still matches: a new hash on every start would be a needless write
        password_hash = current if current and verify_password(current, password) else hash_password(password)
        # The WHERE keeps the rule if such an account appeared since it was looked up
        cur.execute(
            """
            INSERT INTO auth.users (username, display_name, password_hash, role_id)
            VALUES (%s, %s, %s, (SELECT id FROM auth.roles WHERE name = %s))
            ON CONFLICT (lower(username)) DO UPDATE
            SET password_hash = EXCLUDED.password_hash, role_id = EXCLUDED.role_id,
                disabled = FALSE, failed_logins = 0, locked_until = NULL
            WHERE auth.users.kind = 'user' AND auth.users.oidc_issuer IS NULL
            """,
            (username, username, password_hash, ADMIN),
        )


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
    """Set a new password after checking the current one; signs out the user's other sessions."""
    with conn.cursor() as cur:
        cur.execute("SELECT password_hash FROM auth.users WHERE id = %s FOR UPDATE", (principal.user_id,))
        row = cur.fetchone()
        if row is None or not verify_password(row[0], current):
            raise HTTPException(status_code=403, detail="Current password is incorrect")
        cur.execute("UPDATE auth.users SET password_hash = %s WHERE id = %s", (hash_password(new), principal.user_id))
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


def _grantable(principal: Principal, permissions: list[str]) -> list[str]:
    """PERMISSIONS, validated; 403 when the caller doesn't hold all of them, 422 when they are not valid."""
    try:
        validated = validate_permissions(permissions)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e
    beyond = sorted(p.value for p in validated if p.value not in principal.permissions)
    if beyond:
        raise HTTPException(status_code=403, detail=f"You can't grant permissions you don't hold: {', '.join(beyond)}")
    return sorted(p.value for p in validated)


def _role_row(row: tuple) -> dict[str, Any]:
    role_id, name, description, builtin, permissions, users = row
    return {
        "id": role_id,
        "name": name,
        "description": description,
        "builtin": builtin,
        "permissions": sorted(permissions),
        "users": users,
    }


_ROLE_SELECT = """
    SELECT r.id, r.name, r.description, r.builtin,
           COALESCE(ARRAY(SELECT permission FROM auth.role_permissions WHERE role_id = r.id), '{}'),
           (SELECT count(*) FROM auth.users WHERE role_id = r.id)
    FROM auth.roles r
"""


def list_roles(conn: Any) -> list[dict[str, Any]]:
    with conn.cursor() as cur:
        cur.execute(_ROLE_SELECT + " ORDER BY r.builtin DESC, lower(r.name)")
        return [_role_row(row) for row in cur.fetchall()]


def _get_role(cur: Any, role_id: UUID) -> dict[str, Any]:
    cur.execute(_ROLE_SELECT + " WHERE r.id = %s FOR UPDATE OF r", (role_id,))
    row = cur.fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Role not found")
    return _role_row(row)


def create_role(conn: Any, principal: Principal, name: str, description: str, permissions: list[str]) -> dict:
    granted = _grantable(principal, permissions)
    with conn.cursor() as cur:
        try:
            cur.execute(
                "INSERT INTO auth.roles (name, description) VALUES (%s, %s) RETURNING id", (name.strip(), description)
            )
        except UniqueViolation as e:
            raise HTTPException(status_code=409, detail="A role with that name already exists") from e
        (role_id,) = cur.fetchone()
        _replace_permissions(cur, role_id, granted)
        return _get_role(cur, role_id)


def update_role(
    conn: Any, principal: Principal, role_id: UUID, description: str | None, permissions: list[str] | None
) -> dict:
    with conn.cursor() as cur:
        role = _get_role(cur, role_id)
        if role["builtin"]:
            raise HTTPException(status_code=409, detail="Built-in roles can't be changed")
        # Editing a role that holds more than the caller would let them strip or reshape access above their own
        _grantable(principal, role["permissions"])
        if description is not None:
            cur.execute("UPDATE auth.roles SET description = %s WHERE id = %s", (description, role_id))
        if permissions is not None:
            _replace_permissions(cur, role_id, _grantable(principal, permissions))
        return _get_role(cur, role_id)


def delete_role(conn: Any, principal: Principal, role_id: UUID) -> None:
    with conn.cursor() as cur:
        role = _get_role(cur, role_id)
        if role["builtin"]:
            raise HTTPException(status_code=409, detail="Built-in roles can't be deleted")
        _grantable(principal, role["permissions"])
        try:
            cur.execute("DELETE FROM auth.roles WHERE id = %s", (role_id,))
        except (ForeignKeyViolation, RestrictViolation) as e:
            # PostgreSQL 18 reports ON DELETE RESTRICT as its own error; earlier versions as a foreign key violation
            raise HTTPException(status_code=409, detail="The role is assigned to users") from e


# --- users ---------------------------------------------------------------------------------------------------

_USER_SELECT = """
    SELECT u.id, u.username, u.kind, u.display_name, u.email, r.name, u.disabled,
           u.password_hash IS NOT NULL, u.oidc_issuer IS NOT NULL,
           COALESCE(u.locked_until > now(), FALSE), u.last_login_at, u.created_at,
           COALESCE(ARRAY(SELECT permission FROM auth.role_permissions WHERE role_id = u.role_id), '{}')
    FROM auth.users u LEFT JOIN auth.roles r ON r.id = u.role_id
"""


def _user_row(row: tuple) -> dict[str, Any]:
    return {
        "id": row[0],
        "username": row[1],
        "kind": row[2],
        "display_name": row[3],
        "email": row[4],
        "role": row[5],
        "disabled": row[6],
        "has_password": row[7],
        "sso": row[8],
        "locked": row[9],
        "last_login_at": row[10],
        "created_at": row[11],
        "permissions": sorted(row[12]),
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


def get_me(conn: Any, user_id: UUID) -> dict[str, Any]:
    """The user, with the project the web interface last worked in: None once they can no longer reach it (removed
    from it, or a role without projects:AccessAll), so the web interface asks them to choose again."""
    with conn.cursor() as cur:
        user = _get_user(cur, user_id)
        cur.execute(
            "SELECT u.active_project FROM auth.users u JOIN auth.project_access pa "
            "ON pa.user_id = u.id AND pa.project = u.active_project WHERE u.id = %s",
            (user_id,),
        )
        row = cur.fetchone()
    return {**user, "active_project": row[0] if row else None}


def set_active_project(conn: Any, principal: Principal, project: str | None) -> None:
    """Remember PROJECT as the one the web interface works in for the user (None: forget it). Checked against all of
    the user's projects: the request still names the project being left in its header."""
    with conn.cursor() as cur:
        if project is not None:
            cur.execute(
                "SELECT 1 FROM auth.project_access WHERE user_id = %s AND project = %s", (principal.user_id, project)
            )
            if cur.fetchone() is None:
                raise HTTPException(status_code=404, detail="Project not found")
        cur.execute("UPDATE auth.users SET active_project = %s WHERE id = %s", (project, principal.user_id))


def _assignable_role(cur: Any, principal: Principal, role_name: str) -> UUID:
    """The id of a role the caller may hand out (all of its permissions are ones the caller holds)."""
    cur.execute(
        """
        SELECT r.id, COALESCE(ARRAY(SELECT permission FROM auth.role_permissions WHERE role_id = r.id), '{}')
        FROM auth.roles r WHERE r.name = %s
        """,
        (role_name,),
    )
    row = cur.fetchone()
    if row is None:
        raise HTTPException(status_code=422, detail=f"Unknown role: {role_name}")
    role_id, permissions = row
    beyond = sorted(set(permissions) - principal.permissions)
    if beyond:
        raise HTTPException(
            status_code=403, detail=f"You can't assign a role with permissions you don't hold: {role_name}"
        )
    return role_id


def _manageable(principal: Principal, user: dict[str, Any]) -> None:
    """403 unless the caller holds every permission the account has."""
    if set(user["permissions"]) - principal.permissions:
        raise HTTPException(status_code=403, detail="You can't change an account with more access than your own")


def create_user(
    conn: Any,
    principal: Principal,
    *,
    username: str,
    kind: str,
    display_name: str,
    email: str | None,
    role: str | None,
    password: str | None,
) -> dict[str, Any]:
    if kind == "service" and password is not None:
        raise HTTPException(status_code=422, detail="A service account has no password: it uses API tokens")
    with conn.cursor() as cur:
        role_id = _assignable_role(cur, principal, role) if role else None
        try:
            cur.execute(
                """
                INSERT INTO auth.users (username, kind, display_name, email, password_hash, role_id)
                VALUES (%s, %s, %s, %s, %s, %s) RETURNING id
                """,
                (
                    username.strip(),
                    kind,
                    display_name or username.strip(),
                    email,
                    hash_password(password) if password else None,
                    role_id,
                ),
            )
        except UniqueViolation as e:
            raise HTTPException(status_code=409, detail="A user with that name already exists") from e
        (user_id,) = cur.fetchone()
        return _get_user(cur, user_id)


def update_user(conn: Any, principal: Principal, user_id: UUID, changes: dict[str, Any]) -> dict[str, Any]:
    """Apply CHANGES (display_name, email, role, disabled, password; only the keys present)."""
    with conn.cursor() as cur:
        user = _get_user(cur, user_id, lock=True)
        _manageable(principal, user)
        own = user_id == principal.user_id
        if own and (changes.get("disabled") or "role" in changes):
            raise HTTPException(status_code=409, detail="You can't disable your own account or change your own role")
        if "password" in changes and user["kind"] == "service":
            raise HTTPException(status_code=422, detail="A service account has no password: it uses API tokens")
        if "display_name" in changes:
            cur.execute("UPDATE auth.users SET display_name = %s WHERE id = %s", (changes["display_name"], user_id))
        if "email" in changes:
            cur.execute("UPDATE auth.users SET email = %s WHERE id = %s", (changes["email"], user_id))
        if "role" in changes:
            role_id = _assignable_role(cur, principal, changes["role"]) if changes["role"] else None
            cur.execute("UPDATE auth.users SET role_id = %s WHERE id = %s", (role_id, user_id))
        if "disabled" in changes:
            cur.execute(
                "UPDATE auth.users SET disabled = %s, failed_logins = 0, locked_until = NULL WHERE id = %s",
                (changes["disabled"], user_id),
            )
        if "password" in changes:
            cur.execute(
                "UPDATE auth.users SET password_hash = %s, failed_logins = 0, locked_until = NULL WHERE id = %s",
                (hash_password(changes["password"]), user_id),
            )
            # Guesses at the old password don't count against the new one
            cur.execute("DELETE FROM auth.login_failures WHERE user_id = %s", (user_id,))
        if changes.get("disabled") or "password" in changes:
            # A disabled account is refused anyway; a reset password signs out whoever knew the old one
            cur.execute(
                "DELETE FROM auth.sessions WHERE user_id = %s AND token_sha256 <> %s",
                (user_id, principal.credential_id if own else ""),
            )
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

_TOKEN_SELECT = """
    SELECT id, name, projects, created_at, expires_at, revoked_at, last_used_at
    FROM auth.api_tokens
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
        "projects": row[2],
        "created_at": row[3],
        "expires_at": row[4],
        "revoked_at": row[5],
        "last_used_at": row[6],
    }


def list_tokens(conn: Any, user_id: UUID) -> list[dict[str, Any]]:
    with conn.cursor() as cur:
        cur.execute(_TOKEN_SELECT + " WHERE user_id = %s ORDER BY created_at DESC", (user_id,))
        return [_token_row(row) for row in cur.fetchall()]


def create_token(
    conn: Any, user_id: UUID, name: str, projects: list[str] | None, expires_at: datetime | None
) -> dict[str, Any]:
    """A new API token for the user. The result's `token` is the only time the token itself is available.

    409 for an agent's service account (common.auth.agent_accounts): the lock keeps a definition that names the account
    from being saved until this transaction ends, and the agents service refuses that save while the token is active."""
    token = new_token(TokenKind.API)
    with conn.cursor() as cur:
        cur.execute(AGENT_ACCOUNTS_LOCK)
        cur.execute(_AGENT_ACCOUNT, {"id": user_id, "agent_account": BUILTIN_AGENT_ACCOUNT})
        agent_account = cur.fetchone()
        if agent_account is not None:
            raise HTTPException(status_code=409, detail=token_refusal(agent_account[0]))
        if projects is not None:
            # A check for typos: what the token reaches is decided when it is used, from its owner's projects then
            cur.execute(
                "SELECT project FROM auth.project_access WHERE user_id = %s AND project = ANY(%s)", (user_id, projects)
            )
            unknown = sorted(set(projects) - {row[0] for row in cur.fetchall()})
            if unknown:
                raise HTTPException(
                    status_code=422,
                    detail=f"Not a project the token's owner is assigned to: {', '.join(unknown)}",
                )
        cur.execute(
            """
            INSERT INTO auth.api_tokens (token_sha256, user_id, name, projects, expires_at)
            VALUES (%s, %s, %s, %s, %s)
            RETURNING id, name, projects, created_at, expires_at, revoked_at, last_used_at
            """,
            (token_hash(token), user_id, name.strip(), projects, expires_at),
        )
        return {**_token_row(cur.fetchone()), "token": token}


def revoke_token(conn: Any, user_id: UUID, token_id: UUID) -> None:
    with conn.cursor() as cur:
        cur.execute(
            "UPDATE auth.api_tokens SET revoked_at = now() WHERE id = %s AND user_id = %s AND revoked_at IS NULL",
            (token_id, user_id),
        )
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Token not found")
