"""Projects and the people assigned to them.

Functions take a psycopg connection of the database owner (one transaction per call) and the caller. Which projects
the caller can reach is asked of the database (auth.current_projects(), the rule every data query is filtered by), so
it is the same answer here: a caller manages only the projects they can see, and a project that exists but isn't
theirs is "not found".
"""

from dataclasses import replace
from typing import Any
from uuid import UUID

from common.auth.permissions import Permission
from common.auth.principal import Principal
from common.auth.scoped import set_caller
from fastapi import HTTPException
from psycopg.errors import ForeignKeyViolation, RestrictViolation, UniqueViolation

_PROJECT_SELECT = """
    SELECT p.name, p.description, p.archived, p.created_at,
           (SELECT count(*) FROM auth.project_members m WHERE m.project = p.name),
           p.alert_apprise_url IS NOT NULL
    FROM projects p
    WHERE p.name = ANY (auth.current_projects())
"""


def _project_row(row: tuple) -> dict[str, Any]:
    return {
        "name": row[0],
        "description": row[1],
        "archived": row[2],
        "created_at": row[3],
        "members": row[4],
        "alert_destination_configured": row[5],
    }


def _set_management_scope(conn: Any, principal: Principal) -> None:
    # The project picker and administration span the caller's projects. The token's own limit still applies.
    set_caller(conn, replace(principal, active_project=None))


def list_projects(conn: Any, principal: Principal) -> list[dict[str, Any]]:
    """The projects the caller can reach, active ones first."""
    _set_management_scope(conn, principal)
    with conn.cursor() as cur:
        cur.execute(_PROJECT_SELECT + " ORDER BY p.archived, lower(p.name)")
        return [_project_row(row) for row in cur.fetchall()]


def _get_project(cur: Any, name: str) -> dict[str, Any]:
    cur.execute(_PROJECT_SELECT + " AND p.name = %s FOR UPDATE OF p", (name,))
    row = cur.fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Project not found")
    return _project_row(row)


def create_project(
    conn: Any, principal: Principal, name: str, description: str, *, alert_apprise_url: str | None = None
) -> dict[str, Any]:
    if principal.token_projects is not None:
        # The new project isn't in the token's list, so the token couldn't use or manage what it made
        raise HTTPException(status_code=403, detail="An API token limited to some projects can't create projects")
    if not principal.has(Permission.PROJECTS_ACCESS_ALL):
        # Names are unique across all projects: "already exists" would tell a caller who sees only some of them the
        # names of the others. (Roles can't hold projects:Manage without projects:AccessAll; this keeps it so here.)
        raise HTTPException(status_code=403, detail="Creating projects needs projects:AccessAll")
    _set_management_scope(conn, principal)
    with conn.cursor() as cur:
        try:
            cur.execute(
                "INSERT INTO projects (name, description, alert_apprise_url) VALUES (%s, %s, %s)",
                (name, description, alert_apprise_url),
            )
        except UniqueViolation as e:
            raise HTTPException(status_code=409, detail="A project with that name already exists") from e
        return _get_project(cur, name)


def update_project(
    conn: Any,
    principal: Principal,
    name: str,
    description: str | None,
    archived: bool | None,
    *,
    alert_apprise_url: str | None = None,
    update_alert_destination: bool = False,
) -> dict[str, Any]:
    _set_management_scope(conn, principal)
    with conn.cursor() as cur:
        _get_project(cur, name)
        cur.execute(
            "UPDATE projects SET description = COALESCE(%s, description), archived = COALESCE(%s, archived), "
            "alert_apprise_url = CASE WHEN %s THEN %s ELSE alert_apprise_url END, "
            "updated_at = now() WHERE name = %s",
            (description, archived, update_alert_destination, alert_apprise_url, name),
        )
        return _get_project(cur, name)


def delete_project(conn: Any, principal: Principal, name: str) -> None:
    """Remove a project that never received data. One that did is archived instead: its data stays readable."""
    _set_management_scope(conn, principal)
    with conn.cursor() as cur:
        _get_project(cur, name)
        try:
            cur.execute("DELETE FROM projects WHERE name = %s", (name,))
        except (ForeignKeyViolation, RestrictViolation) as e:
            raise HTTPException(
                status_code=409, detail="The project holds data and can't be deleted: archive it instead"
            ) from e


# --- members -------------------------------------------------------------------------------------------------

_PERSON_SELECT = """
    SELECT u.id, u.username, u.display_name, u.kind, r.name, u.disabled,
           EXISTS (SELECT 1 FROM auth.role_permissions rp
                   WHERE rp.role_id = u.role_id AND rp.permission = 'projects:AccessAll')
"""


def _person_row(row: tuple) -> dict[str, Any]:
    return {
        "id": row[0],
        "username": row[1],
        "display_name": row[2],
        "kind": row[3],
        "role": row[4],
        "disabled": row[5],
        "all_projects": row[6],
    }


def list_people(conn: Any) -> list[dict[str, Any]]:
    """Everyone a project can be assigned to: who they are and their role, nothing about their credentials."""
    with conn.cursor() as cur:
        cur.execute(
            _PERSON_SELECT + " FROM auth.users u LEFT JOIN auth.roles r ON r.id = u.role_id ORDER BY lower(u.username)"
        )
        return [_person_row(row) for row in cur.fetchall()]


def list_members(conn: Any, principal: Principal, name: str) -> list[dict[str, Any]]:
    """The people assigned to the project. (Holders of projects:AccessAll reach it without being listed here.)"""
    _set_management_scope(conn, principal)
    with conn.cursor() as cur:
        _get_project(cur, name)
        cur.execute(
            _PERSON_SELECT + ", m.added_at FROM auth.project_members m JOIN auth.users u ON u.id = m.user_id "
            "LEFT JOIN auth.roles r ON r.id = u.role_id WHERE m.project = %s ORDER BY lower(u.username)",
            (name,),
        )
        return [{**_person_row(row), "added_at": row[7]} for row in cur.fetchall()]


def add_member(conn: Any, principal: Principal, name: str, user_id: UUID) -> None:
    _set_management_scope(conn, principal)
    with conn.cursor() as cur:
        _get_project(cur, name)
        try:
            cur.execute(
                "INSERT INTO auth.project_members (project, user_id) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                (name, user_id),
            )
        except ForeignKeyViolation as e:
            raise HTTPException(status_code=404, detail="User not found") from e


def remove_member(conn: Any, principal: Principal, name: str, user_id: UUID) -> None:
    _set_management_scope(conn, principal)
    with conn.cursor() as cur:
        _get_project(cur, name)
        cur.execute("DELETE FROM auth.project_members WHERE project = %s AND user_id = %s", (name, user_id))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="The user is not assigned to the project")
