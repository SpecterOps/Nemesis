"""Grants: who holds which role, where and when.

A grant gives an account or a group one role, of one of two kinds:
- a project role in one project, or in every project (a global access grant, project_id None), from starts_at until
  ends_at (None: until the project ends), during the project's retention too with retention_access;
- a system role (kind SYSTEM, project_id None), Nemesis-wide, from starts_at until ends_at (None: no end).
A person's grants add up, their own and their groups'. Grants are revoked, never deleted; the trigger on auth.grants
writes every change to auth.grant_events.

Who may change what:
- a project's grants: project:ManageMembers in that project. Any project role can be given, including ones the
  caller doesn't hold (a Pm or a Manager gives access to data without having it);
- a caller's own grants (or a group's they belong to) only when they already hold a tool permission in the project:
  a Lead can, a Pm or a Manager can't give themselves access to data;
- global access grants: projects:ManageGlobalAccess;
- system-role grants: users:Manage (the routes check it), and only for roles all of whose permissions the caller
  holds: to give one, and to change or revoke one (its current role and the new one), so that nobody gives, strips or
  reshapes access above their own. Never one given directly to the caller's own account; one to a group they belong
  to is allowed, since they hold its permissions anyway.

Functions take a psycopg connection of web-api's own pool (get_db_pool; one transaction per call).
"""

from dataclasses import replace
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from common.auth.permissions import TOOL_PERMISSIONS, Permission
from common.auth.principal import Principal
from common.auth.roles import PROJECT, SYSTEM
from fastapi import HTTPException

# A grant can only be given or changed while the project still holds its data
_OPEN_PHASES = ("active", "retention")

_GRANT_SELECT = """
    SELECT g.id, g.project_id, p.name, g.user_id, u.username, u.display_name, g.group_id, gr.name, g.role_id, r.name,
           g.starts_at, g.ends_at, g.retention_access, g.created_at, g.changed_at, cb.username, g.revoked_at,
           g.role_kind
    FROM auth.grants g
    LEFT JOIN auth.users u ON u.id = g.user_id
    LEFT JOIN auth.groups gr ON gr.id = g.group_id
    JOIN auth.roles r ON r.id = g.role_id
    LEFT JOIN auth.users cb ON cb.id = g.changed_by
    LEFT JOIN projects p ON p.id = g.project_id
"""


# System-role grants that hold now, by their own dates, for the account `u` of the enclosing query: its own and its
# groups'. Whether the account is disabled is left out: lists show that apart.
_SYSTEM_GRANTS_NOW = """
    SELECT g.role_id FROM auth.grants g
    WHERE g.role_kind = 'system' AND g.revoked_at IS NULL AND g.starts_at <= now()
      AND (g.ends_at IS NULL OR now() < g.ends_at)
      AND (g.user_id = u.id OR g.group_id IN (SELECT m.group_id FROM auth.group_members m WHERE m.user_id = u.id))
"""

# Columns over the account `u`: the names of the system roles it holds now, and the permissions they give
SYSTEM_ROLES_HELD = f"""
    ARRAY(SELECT r.name FROM auth.roles r WHERE r.id IN ({_SYSTEM_GRANTS_NOW}) ORDER BY r.name)
"""  # noqa: S608  # constant SQL
SYSTEM_PERMISSIONS_HELD = f"""
    ARRAY(SELECT DISTINCT rp.permission FROM auth.role_permissions rp WHERE rp.role_id IN ({_SYSTEM_GRANTS_NOW}))
"""  # noqa: S608  # constant SQL

# A column over the account `u`: every permission its system-role grants give, or will give, unless revoked or
# ended: scheduled ones and whether it is disabled included. Who may take over or change the account is judged by
# this, not by what holds at this moment: someone who can't hold Admin must not reset the password of an account
# that becomes Admin tomorrow, or is Admin and disabled for now.
SYSTEM_PERMISSIONS_REACHED = """
    ARRAY(SELECT DISTINCT rp.permission FROM auth.role_permissions rp WHERE rp.role_id IN (
        SELECT g.role_id FROM auth.grants g
        WHERE g.role_kind = 'system' AND g.revoked_at IS NULL AND (g.ends_at IS NULL OR now() < g.ends_at)
          AND (g.user_id = u.id
               OR g.group_id IN (SELECT m.group_id FROM auth.group_members m WHERE m.user_id = u.id))))
"""


def _status(starts_at: datetime, ends_at: datetime | None, revoked_at: datetime | None) -> str:
    now = datetime.now(UTC)
    if revoked_at is not None:
        return "revoked"
    if starts_at > now:
        return "scheduled"
    if ends_at is not None and ends_at <= now:
        return "ended"
    return "current"


def _grant_row(row: tuple) -> dict[str, Any]:
    (
        grant_id,
        project_id,
        project_name,
        user_id,
        username,
        display_name,
        group_id,
        group_name,
        role_id,
        role_name,
        starts_at,
        ends_at,
        retention_access,
        created_at,
        changed_at,
        changed_by,
        revoked_at,
        kind,
    ) = row
    if user_id is not None:
        subject = {"kind": "user", "id": user_id, "name": username, "display_name": display_name or username}
    else:
        subject = {"kind": "group", "id": group_id, "name": group_name, "display_name": group_name}
    return {
        "id": grant_id,
        "kind": kind,
        "project_id": project_id,
        "project_name": project_name,
        "is_global": project_id is None and kind == PROJECT,
        "subject": subject,
        "role": {"id": role_id, "name": role_name},
        "starts_at": starts_at,
        "ends_at": ends_at,
        "retention_access": retention_access,
        "status": _status(starts_at, ends_at, revoked_at),
        "created_at": created_at,
        "changed_at": changed_at,
        "changed_by": changed_by,
        "revoked_at": revoked_at,
    }


def list_grants(conn: Any, project_id: UUID, include_revoked: bool = False) -> list[dict[str, Any]]:
    """The project's own grants, then the global access grants, which reach every project."""
    with conn.cursor() as cur:
        cur.execute(
            _GRANT_SELECT  # noqa: S608  # constant SQL, values bound
            + """
            WHERE (g.project_id = %(project)s OR (g.project_id IS NULL AND g.role_kind = 'project'))
              AND (%(revoked)s OR g.revoked_at IS NULL)
            ORDER BY g.project_id IS NULL, lower(COALESCE(u.username, gr.name)), g.starts_at
            """,
            {"project": project_id, "revoked": include_revoked},
        )
        return [_grant_row(row) for row in cur.fetchall()]


def list_unscoped_grants(conn: Any, kind: str, include_revoked: bool = False) -> list[dict[str, Any]]:
    """The grants held in no one project: the global access grants (KIND PROJECT) or the system-role grants (KIND
    SYSTEM)."""
    with conn.cursor() as cur:
        cur.execute(
            _GRANT_SELECT
            + " WHERE g.project_id IS NULL AND g.role_kind = %(kind)s AND (%(revoked)s OR g.revoked_at IS NULL)"
            + " ORDER BY lower(COALESCE(u.username, gr.name)), g.starts_at",
            {"kind": kind, "revoked": include_revoked},
        )
        return [_grant_row(row) for row in cur.fetchall()]


def list_role_grants(conn: Any, principal: Principal, role_id: UUID) -> list[dict[str, Any]]:
    """The grants that give role ROLE_ID now (revoked ones left out), where the caller may see them. A project role's:
    in the projects whose grants they may list (project:View there, or every project with projects:ViewAll), and the
    global access grants, which those lists show too (or with projects:ManageGlobalAccess); global access grants
    first, then by project and holder. A system role's: to those who manage accounts (users:Manage), by holder. 404
    for an unknown role."""
    # Wherever the caller holds the permission, not only in the project the request names as active
    principal = replace(principal, active_project_id=None)
    every_project = principal.has(Permission.PROJECTS_VIEW_ALL)
    viewed = list(principal.projects_with(Permission.PROJECT_VIEW))
    sees_global = every_project or bool(viewed) or principal.has(Permission.PROJECTS_MANAGE_GLOBAL_ACCESS)
    with conn.cursor() as cur:
        cur.execute("SELECT kind FROM auth.roles WHERE id = %s", (role_id,))
        row = cur.fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Role not found")
        if row[0] == SYSTEM:
            if not principal.has(Permission.USERS_MANAGE):
                return []
            cur.execute(
                _GRANT_SELECT  # noqa: S608  # constant SQL, values bound
                + """
                WHERE g.role_id = %(role)s AND g.role_kind = 'system' AND g.revoked_at IS NULL
                ORDER BY lower(COALESCE(u.username, gr.name)), g.starts_at
                """,
                {"role": role_id},
            )
            return [_grant_row(row) for row in cur.fetchall()]
        cur.execute(
            _GRANT_SELECT  # noqa: S608  # constant SQL, values bound
            + """
            WHERE g.role_id = %(role)s AND g.revoked_at IS NULL
              AND (CASE WHEN g.project_id IS NULL THEN %(global)s ELSE %(every)s OR g.project_id = ANY(%(viewed)s) END)
            ORDER BY g.project_id IS NOT NULL, lower(p.name), lower(COALESCE(u.username, gr.name)), g.starts_at
            """,
            {"role": role_id, "global": sees_global, "every": every_project, "viewed": viewed},
        )
        return [_grant_row(row) for row in cur.fetchall()]


def _get_grant(cur: Any, grant_id: UUID, project_id: UUID | None, kind: str) -> dict[str, Any]:
    """The grant (locked), when it is of KIND and belongs to PROJECT_ID (None: a global access grant, or a
    system-role grant); 404 otherwise."""
    cur.execute("SELECT 1 FROM auth.grants WHERE id = %s FOR UPDATE", (grant_id,))
    cur.execute(
        _GRANT_SELECT + " WHERE g.id = %s AND g.project_id IS NOT DISTINCT FROM %s AND g.role_kind = %s",
        (grant_id, project_id, kind),
    )
    row = cur.fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Grant not found")
    return _grant_row(row)


def _role_of_kind(cur: Any, role_id: UUID, kind: str) -> tuple[str, frozenset[str]]:
    """The name and permissions of role ROLE_ID; 422 unless it is a role of KIND."""
    cur.execute(
        "SELECT r.name, COALESCE(ARRAY(SELECT permission FROM auth.role_permissions WHERE role_id = r.id), '{}') "
        "FROM auth.roles r WHERE r.id = %s AND r.kind = %s",
        (role_id, kind),
    )
    row = cur.fetchone()
    if row is None:
        raise HTTPException(
            status_code=422,
            detail="Unknown project role: system roles are given under system access"
            if kind == PROJECT
            else "Unknown system role: project roles are given in projects or as global access",
        )
    return row[0], frozenset(row[1])


def _within_callers(principal: Principal, name: str, permissions: frozenset[str]) -> None:
    """403 unless the caller holds every permission of system role NAME: nobody gives, strips or reshapes access above
    their own."""
    if permissions - principal.permissions:
        raise HTTPException(
            status_code=403, detail=f"You can't give or change a role with permissions you don't hold: {name}"
        )


def _not_own_system_grant(principal: Principal, user_id: UUID | None) -> None:
    """409 for a system-role grant given directly to the caller's own account: their own access is changed by someone
    else (or, when the grant is to a group, they hold its permissions anyway)."""
    if user_id is not None and user_id == principal.user_id:
        raise HTTPException(status_code=409, detail="You can't change your own system roles: ask another administrator")


def _check_open(cur: Any, project_id: UUID) -> tuple[datetime, datetime]:
    """409 unless the project still holds its data; its end and the end of its retention otherwise."""
    cur.execute("SELECT phase, ends_at, raw_expunge_at FROM project_lifecycle WHERE id = %s", (project_id,))
    row = cur.fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Project not found")
    if row[0] not in _OPEN_PHASES:
        raise HTTPException(status_code=409, detail="The project's data is being deleted or is gone: no more grants")
    return row[1], row[2]


def _within_project(
    project_dates: tuple[datetime, datetime], starts_at: datetime, ends_at: datetime | None, retention_access: bool
) -> datetime | None:
    """ENDS_AT, no later than the grant can last: the project's end, or with RETENTION_ACCESS the end of its retention
    (the access a grant gives stops there anyway, so a later date would only show one it never reaches). 422 for a
    grant that would start after that."""
    project_ends, retention_ends = project_dates
    limit = retention_ends if retention_access else project_ends
    if starts_at >= limit:
        raise HTTPException(
            status_code=422,
            detail="A grant with retention access must start before the project's retention ends"
            if retention_access
            else "A grant must start before the project ends",
        )
    return None if ends_at is None else min(ends_at, limit)


def _is_caller(cur: Any, principal: Principal, user_id: UUID | None, group_id: UUID | None) -> bool:
    """Whether the grant's subject is the caller: their account, or a group they belong to."""
    if user_id is not None:
        return user_id == principal.user_id
    cur.execute("SELECT 1 FROM auth.group_members WHERE group_id = %s AND user_id = %s", (group_id, principal.user_id))
    return cur.fetchone() is not None


def check_self(
    cur: Any,
    principal: Principal,
    project_id: UUID,
    user_id: UUID | None,
    group_id: UUID | None,
    held: frozenset[str] | None = None,
) -> None:
    """403 when the grant is the caller's own and they hold no tool permission in the project: managing a project's
    people (or creating a project and naming its first Lead) must not be a way to give oneself its data. HELD: the
    caller's permissions in the project, when read after the request started (a project created by it)."""
    if not _is_caller(cur, principal, user_id, group_id):
        return
    if held is None:
        held = principal.project_permissions.get(project_id, frozenset())
    if not any(p.value in held for p in TOOL_PERMISSIONS):
        raise HTTPException(
            status_code=403,
            detail="You can't change your own access to a project whose data you have no access to: ask another "
            "member who manages it",
        )


def _check_dates(starts_at: datetime, ends_at: datetime | None) -> None:
    if ends_at is not None and ends_at <= starts_at:
        raise HTTPException(status_code=422, detail="A grant must end after it starts")


def create_grant(
    conn: Any,
    principal: Principal,
    project_id: UUID | None,
    *,
    user_id: UUID | None,
    group_id: UUID | None,
    role_id: UUID,
    starts_at: datetime | None,
    ends_at: datetime | None,
    retention_access: bool,
    kind: str = PROJECT,
) -> dict[str, Any]:
    """A new grant in PROJECT_ID (None: a global access grant), or with KIND SYSTEM a system-role grant (PROJECT_ID
    None, no retention access)."""
    if (user_id is None) == (group_id is None):
        raise HTTPException(status_code=422, detail="Give the grant to an account (user_id) or a group (group_id)")
    system = kind == SYSTEM
    if system and retention_access:
        raise HTTPException(status_code=422, detail="A system role is held in no project: it has no retention access")
    starts = starts_at or datetime.now(UTC)
    _check_dates(starts, ends_at)
    with conn.cursor() as cur:
        if project_id is not None:
            ends_at = _within_project(_check_open(cur, project_id), starts, ends_at, retention_access)
        name, permissions = _role_of_kind(cur, role_id, kind)
        if system:
            _not_own_system_grant(principal, user_id)
            _within_callers(principal, name, permissions)
        if user_id is not None:
            cur.execute("SELECT 1 FROM auth.users WHERE id = %s", (user_id,))
        else:
            cur.execute("SELECT 1 FROM auth.groups WHERE id = %s", (group_id,))
        if cur.fetchone() is None:
            raise HTTPException(status_code=422, detail="Unknown account" if user_id is not None else "Unknown group")
        if project_id is not None:
            check_self(cur, principal, project_id, user_id, group_id)
        cur.execute(
            """
            INSERT INTO auth.grants (project_id, user_id, group_id, role_id, role_kind, starts_at, ends_at,
                                     retention_access, changed_by)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id
            """,
            (project_id, user_id, group_id, role_id, kind, starts, ends_at, retention_access, principal.user_id),
        )
        (grant_id,) = cur.fetchone()
        return _get_grant(cur, grant_id, project_id, kind)


def update_grant(
    conn: Any,
    principal: Principal,
    project_id: UUID | None,
    grant_id: UUID,
    changes: dict[str, Any],
    kind: str = PROJECT,
) -> dict[str, Any]:
    """Change a grant's role, dates or retention access (only the keys in CHANGES; ends_at None: until the project
    ends, or for a system role no end). A revoked grant doesn't change: give a new one."""
    system = kind == SYSTEM
    if system and changes.get("retention_access"):
        raise HTTPException(status_code=422, detail="A system role is held in no project: it has no retention access")
    with conn.cursor() as cur:
        grant = _get_grant(cur, grant_id, project_id, kind)
        if grant["revoked_at"] is not None:
            raise HTTPException(status_code=409, detail="The grant is revoked: give a new one")
        if system:
            _system_grant_within_caller(cur, principal, grant)
        project_dates = None
        if project_id is not None:
            project_dates = _check_open(cur, project_id)
            subject = grant["subject"]
            check_self(
                cur,
                principal,
                project_id,
                subject["id"] if subject["kind"] == "user" else None,
                subject["id"] if subject["kind"] == "group" else None,
            )
        if changes.get("role_id") is not None:
            name, permissions = _role_of_kind(cur, changes["role_id"], kind)
            if system:
                _within_callers(principal, name, permissions)
        starts = changes.get("starts_at") or grant["starts_at"]
        ends = changes["ends_at"] if "ends_at" in changes else grant["ends_at"]
        _check_dates(starts, ends)
        if project_dates is not None and changes.keys() & {"starts_at", "ends_at", "retention_access"}:
            # Only when its dates or retention access change: changing the role of a grant that the project's
            # dates have since overtaken leaves its dates alone
            retention = changes.get("retention_access")
            ends = _within_project(
                project_dates, starts, ends, grant["retention_access"] if retention is None else retention
            )
        cur.execute(
            """
            UPDATE auth.grants
            SET role_id = COALESCE(%(role)s, role_id), starts_at = %(starts)s, ends_at = %(ends)s,
                retention_access = COALESCE(%(retention)s, retention_access),
                changed_by = %(by)s, changed_at = now()
            WHERE id = %(id)s
            """,
            {
                "role": changes.get("role_id"),
                "starts": starts,
                "ends": ends,
                "retention": changes.get("retention_access"),
                "by": principal.user_id,
                "id": grant_id,
            },
        )
        return _get_grant(cur, grant_id, project_id, kind)


def _system_grant_within_caller(cur: Any, principal: Principal, grant: dict[str, Any]) -> None:
    """For changing or revoking system-role grant GRANT: 409 when it is the caller's own account's, 403 unless the
    caller holds every permission of its role."""
    subject = grant["subject"]
    _not_own_system_grant(principal, subject["id"] if subject["kind"] == "user" else None)
    name, permissions = _role_of_kind(cur, grant["role"]["id"], SYSTEM)
    _within_callers(principal, name, permissions)


def revoke_grant(conn: Any, principal: Principal, project_id: UUID | None, grant_id: UUID, kind: str = PROJECT) -> None:
    """End a grant now, for good. Takes effect on the holder's next request, open subscriptions included."""
    with conn.cursor() as cur:
        grant = _get_grant(cur, grant_id, project_id, kind)
        if grant["revoked_at"] is not None:
            raise HTTPException(status_code=409, detail="The grant is already revoked")
        if kind == SYSTEM:
            _system_grant_within_caller(cur, principal, grant)
        cur.execute(
            "UPDATE auth.grants SET revoked_at = now(), changed_by = %s, changed_at = now() WHERE id = %s",
            (principal.user_id, grant_id),
        )


def history(
    conn: Any, project_id: UUID | None, limit: int, before: int | None = None, kind: str = PROJECT
) -> list[dict[str, Any]]:
    """The project's grant history (None: the global access grants', or with KIND SYSTEM the system-role grants'),
    newest first; BEFORE pages back by event id."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, grant_id, role_kind, project_id, project_name, event, at, actor_name, subject_kind, subject_id,
                   subject_name, role_id, role_name, starts_at, ends_at, retention_access
            FROM auth.grant_events
            WHERE project_id IS NOT DISTINCT FROM %(project)s AND role_kind = %(kind)s
              AND (%(before)s::bigint IS NULL OR id < %(before)s)
            ORDER BY id DESC LIMIT %(limit)s
            """,
            {"project": project_id, "kind": kind, "before": before, "limit": limit},
        )
        columns = (
            "id",
            "grant_id",
            "kind",
            "project_id",
            "project_name",
            "event",
            "at",
            "actor",
            "subject_kind",
            "subject_id",
            "subject_name",
            "role_id",
            "role_name",
            "starts_at",
            "ends_at",
            "retention_access",
        )
        return [dict(zip(columns, row, strict=True)) for row in cur.fetchall()]
