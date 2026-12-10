"""Grants: who holds which project role, where and when.

A grant gives an account or a group one project role in one project, or in every project (a global access grant, project
None), from starts_at until ends_at (None: until the project ends), during the project's
retention too with retention_access. A person's grants add up. Grants are revoked, never deleted; the trigger on
auth.grants writes every change to auth.grant_events.

Who may change what:
- a project's grants: project:ManageMembers in that project. Any project role can be given, including ones the
  caller doesn't hold (a Project Manager gives access to data without having it);
- a caller's own grants (or a group's they belong to) only when they already hold a tool permission in the project:
  a Lead can, a Project Manager can't give themselves access to data;
- global access grants: projects:ManageGlobalAccess.

Functions take a psycopg connection of the database owner (one transaction per call).
"""

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from common.auth.permissions import TOOL_PERMISSIONS
from common.auth.principal import Principal
from fastapi import HTTPException

# A grant can only be given or changed while the project still holds its data
_OPEN_PHASES = ("active", "retention")

_GRANT_SELECT = """
    SELECT g.id, g.project, g.user_id, u.username, u.display_name, g.group_id, gr.name, g.role_id, r.name,
           g.starts_at, g.ends_at, g.retention_access, g.created_at, g.changed_at, cb.username, g.revoked_at
    FROM auth.grants g
    LEFT JOIN auth.users u ON u.id = g.user_id
    LEFT JOIN auth.groups gr ON gr.id = g.group_id
    JOIN auth.roles r ON r.id = g.role_id
    LEFT JOIN auth.users cb ON cb.id = g.changed_by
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
        project,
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
    ) = row
    if user_id is not None:
        subject = {"kind": "user", "id": user_id, "name": username, "display_name": display_name or username}
    else:
        subject = {"kind": "group", "id": group_id, "name": group_name, "display_name": group_name}
    return {
        "id": grant_id,
        "project": project,
        "is_global": project is None,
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


def list_grants(conn: Any, project: str, include_revoked: bool = False) -> list[dict[str, Any]]:
    """The project's own grants, then the global access grants, which reach every project."""
    with conn.cursor() as cur:
        cur.execute(
            _GRANT_SELECT  # noqa: S608  # constant SQL, values bound
            + """
            WHERE (g.project = %(project)s OR g.project IS NULL)
              AND (%(revoked)s OR g.revoked_at IS NULL)
            ORDER BY g.project IS NULL, lower(COALESCE(u.username, gr.name)), g.starts_at
            """,
            {"project": project, "revoked": include_revoked},
        )
        return [_grant_row(row) for row in cur.fetchall()]


def list_global_grants(conn: Any, include_revoked: bool = False) -> list[dict[str, Any]]:
    with conn.cursor() as cur:
        cur.execute(
            _GRANT_SELECT
            + " WHERE g.project IS NULL AND (%(revoked)s OR g.revoked_at IS NULL)"
            + " ORDER BY lower(COALESCE(u.username, gr.name)), g.starts_at",
            {"revoked": include_revoked},
        )
        return [_grant_row(row) for row in cur.fetchall()]


def _get_grant(cur: Any, grant_id: UUID, project: str | None) -> dict[str, Any]:
    """The grant (locked), when it belongs to PROJECT (None: a global access grant); 404 otherwise."""
    cur.execute("SELECT 1 FROM auth.grants WHERE id = %s FOR UPDATE", (grant_id,))
    cur.execute(_GRANT_SELECT + " WHERE g.id = %s AND g.project IS NOT DISTINCT FROM %s", (grant_id, project))
    row = cur.fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Grant not found")
    return _grant_row(row)


def _project_role(cur: Any, role_id: UUID) -> None:
    cur.execute("SELECT 1 FROM auth.roles WHERE id = %s AND kind = 'project'", (role_id,))
    if cur.fetchone() is None:
        raise HTTPException(status_code=422, detail="Unknown project role")


def _check_open(cur: Any, project: str) -> None:
    cur.execute("SELECT phase FROM project_lifecycle WHERE name = %s", (project,))
    row = cur.fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Project not found")
    if row[0] not in _OPEN_PHASES:
        raise HTTPException(status_code=409, detail="The project's data is being deleted or is gone: no more grants")


def _is_caller(cur: Any, principal: Principal, user_id: UUID | None, group_id: UUID | None) -> bool:
    """Whether the grant's subject is the caller: their account, or a group they belong to."""
    if user_id is not None:
        return user_id == principal.user_id
    cur.execute("SELECT 1 FROM auth.group_members WHERE group_id = %s AND user_id = %s", (group_id, principal.user_id))
    return cur.fetchone() is not None


def check_self(
    cur: Any,
    principal: Principal,
    project: str,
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
        held = principal.project_permissions.get(project, frozenset())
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
    project: str | None,
    *,
    user_id: UUID | None,
    group_id: UUID | None,
    role_id: UUID,
    starts_at: datetime | None,
    ends_at: datetime | None,
    retention_access: bool,
) -> dict[str, Any]:
    """A new grant in PROJECT (None: a global access grant)."""
    if (user_id is None) == (group_id is None):
        raise HTTPException(status_code=422, detail="Give the grant to an account (user_id) or a group (group_id)")
    starts = starts_at or datetime.now(UTC)
    _check_dates(starts, ends_at)
    with conn.cursor() as cur:
        if project is not None:
            _check_open(cur, project)
        _project_role(cur, role_id)
        if user_id is not None:
            cur.execute("SELECT 1 FROM auth.users WHERE id = %s", (user_id,))
        else:
            cur.execute("SELECT 1 FROM auth.groups WHERE id = %s", (group_id,))
        if cur.fetchone() is None:
            raise HTTPException(status_code=422, detail="Unknown account" if user_id is not None else "Unknown group")
        if project is not None:
            check_self(cur, principal, project, user_id, group_id)
        cur.execute(
            """
            INSERT INTO auth.grants (project, user_id, group_id, role_id, starts_at, ends_at, retention_access,
                                     changed_by)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING id
            """,
            (project, user_id, group_id, role_id, starts, ends_at, retention_access, principal.user_id),
        )
        (grant_id,) = cur.fetchone()
        return _get_grant(cur, grant_id, project)


def update_grant(
    conn: Any, principal: Principal, project: str | None, grant_id: UUID, changes: dict[str, Any]
) -> dict[str, Any]:
    """Change a grant's role, dates or retention access (only the keys in CHANGES; ends_at None: until the project
    ends). A revoked grant doesn't change: give a new one."""
    with conn.cursor() as cur:
        grant = _get_grant(cur, grant_id, project)
        if grant["revoked_at"] is not None:
            raise HTTPException(status_code=409, detail="The grant is revoked: give a new one")
        if project is not None:
            _check_open(cur, project)
            subject = grant["subject"]
            check_self(
                cur,
                principal,
                project,
                subject["id"] if subject["kind"] == "user" else None,
                subject["id"] if subject["kind"] == "group" else None,
            )
        if changes.get("role_id") is not None:
            _project_role(cur, changes["role_id"])
        starts = changes.get("starts_at") or grant["starts_at"]
        ends = changes["ends_at"] if "ends_at" in changes else grant["ends_at"]
        _check_dates(starts, ends)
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
        return _get_grant(cur, grant_id, project)


def revoke_grant(conn: Any, principal: Principal, project: str | None, grant_id: UUID) -> None:
    """End a grant now, for good. Takes effect on the holder's next request, open subscriptions included."""
    with conn.cursor() as cur:
        grant = _get_grant(cur, grant_id, project)
        if grant["revoked_at"] is not None:
            raise HTTPException(status_code=409, detail="The grant is already revoked")
        cur.execute(
            "UPDATE auth.grants SET revoked_at = now(), changed_by = %s, changed_at = now() WHERE id = %s",
            (principal.user_id, grant_id),
        )


def history(conn: Any, project: str | None, limit: int, before: int | None = None) -> list[dict[str, Any]]:
    """The project's grant history (None: the global access grants'), newest first; BEFORE pages back by event id."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, grant_id, project, event, at, actor_name, subject_kind, subject_id, subject_name, role_id,
                   role_name, starts_at, ends_at, retention_access
            FROM auth.grant_events
            WHERE project IS NOT DISTINCT FROM %(project)s AND (%(before)s::bigint IS NULL OR id < %(before)s)
            ORDER BY id DESC LIMIT %(limit)s
            """,
            {"project": project, "before": before, "limit": limit},
        )
        columns = (
            "id",
            "grant_id",
            "project",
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
