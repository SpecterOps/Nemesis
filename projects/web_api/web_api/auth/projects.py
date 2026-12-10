"""Projects: creating them, their dates and retention, and their tool switches.

Functions take a psycopg connection of the database owner (one transaction per call) and the caller. Who may do
what is decided by the caller's permissions in the project (Principal.project_permissions, read from
auth.project_access, the rule every data query is filtered by): a project the caller has no access to is "not
found", whether or not it exists.
"""

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from common.auth.permissions import Permission
from common.auth.principal import Principal
from common.auth.roles import LEAD, PROJECT
from common.project_expunge import FAILING_AFTER_ATTEMPTS, OVERDUE_AFTER
from common.workspaces import OUTBOUND, SWITCHES, WORKSPACES
from fastapi import HTTPException
from psycopg.errors import UniqueViolation
from web_api.auth.grants import check_self

# Days after its end that a project's retained data (anonymized, metadata only) is kept: the same for every project,
# set when it is created and never changed (the schema refuses)
RETAINED_RETENTION_DAYS = 365

_PROJECT_COLUMNS = (
    "name",
    "id",
    "description",
    "starts_at",
    "ends_at",
    "raw_retention_days",
    "retained_retention_days",
    "raw_expunge_at",
    "retained_expunge_at",
    "phase",
    "created_at",
)

_PROJECT_SELECT = f"""
    SELECT {", ".join("p." + column for column in _PROJECT_COLUMNS)},
           (SELECT count(*) FROM auth.grants g WHERE g.project = p.name AND g.revoked_at IS NULL),
           ARRAY(SELECT pa.permission FROM auth.project_access pa
                 WHERE pa.user_id = %(user)s AND pa.project = p.name ORDER BY pa.permission),
           (SELECT max(eg.access_ends_at) FROM auth.effective_grants eg
            WHERE eg.user_id = %(user)s AND eg.project = p.name)
    FROM project_lifecycle p
"""  # noqa: S608  # constant column names

# Phases in which the project's data still exists, so its end date and retention can still be changed
_DATES_OPEN = ("active", "retention")


def _project_row(row: tuple) -> dict[str, Any]:
    n = len(_PROJECT_COLUMNS)
    return {
        **dict(zip(_PROJECT_COLUMNS, row, strict=False)),
        "members": row[n],
        "permissions": list(row[n + 1]),
        "access_ends_at": row[n + 2],
    }


def _token_limit(principal: Principal) -> list[str] | None:
    return list(principal.token_projects) if principal.token_projects is not None else None


def list_projects(conn: Any, principal: Principal) -> list[dict[str, Any]]:
    """The projects the caller has access to now (within their token's limit), the ones still being worked on
    first. Each says what the caller may do in it."""
    with conn.cursor() as cur:
        cur.execute(
            _PROJECT_SELECT  # noqa: S608  # constant SQL, values bound
            + """
            WHERE p.name IN (SELECT project FROM auth.project_access WHERE user_id = %(user)s)
              AND (%(limit)s::text[] IS NULL OR p.name = ANY(%(limit)s::text[]))
            ORDER BY p.phase <> 'active', lower(p.name)
            """,
            {"user": principal.user_id, "limit": _token_limit(principal)},
        )
        return [_project_row(row) for row in cur.fetchall()]


def get_project(cur: Any, principal: Principal, name: str, *, lock: bool = False) -> dict[str, Any]:
    """The project, if the caller has access to it, else 404. With LOCK, its row is locked until the transaction ends:
    housekeeping claims a project for expunging through the same row, so a change here and a claim there can't both go
    through."""
    if not principal.reaches(name):
        raise HTTPException(status_code=404, detail="Project not found")
    if lock:
        cur.execute("SELECT 1 FROM projects WHERE name = %s FOR UPDATE", (name,))
    cur.execute(_PROJECT_SELECT + " WHERE p.name = %(name)s", {"user": principal.user_id, "name": name})
    row = cur.fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Project not found")
    return _project_row(row)


# The tools by workspace, then the external integrations (switches without permissions), as they are listed
_SWITCH_GROUPS = (*WORKSPACES, OUTBOUND)


def _tool_switches(requested: dict[str, bool] | None) -> dict[str, bool]:
    """Every switch (tools and external integrations) for a new project: what was asked, the default otherwise. 422 for
    unknown names."""
    requested = requested or {}
    unknown = sorted(set(requested) - set(SWITCHES))
    if unknown:
        raise HTTPException(status_code=422, detail=f"Unknown tool(s): {', '.join(unknown)}")
    return {name: requested.get(name, tool.default_in_project) for name, tool in SWITCHES.items()}


def create_project(
    conn: Any,
    principal: Principal,
    name: str,
    description: str,
    ends_at: datetime,
    raw_retention_days: int,
    lead: UUID | None = None,
    tools: dict[str, bool] | None = None,
    starts_at: datetime | None = None,
) -> dict[str, Any]:
    """A new project, with its tool switches and (LEAD) a first Lead. STARTS_AT (None: now) is a date on record. The creator gets no access by creating it:
    access is by grant (a global access grant reaches it at once)."""
    if principal.token_projects is not None:
        # The new project isn't in the token's list, so the token couldn't use or manage what it made
        raise HTTPException(status_code=403, detail="An API token limited to some projects can't create projects")
    if ends_at <= datetime.now(UTC):
        raise HTTPException(status_code=422, detail="The project's end date must be in the future")
    if starts_at is not None and ends_at <= starts_at:
        raise HTTPException(status_code=422, detail="The project's end date must be after its start date")
    _check_retention(raw_retention_days)
    switches = _tool_switches(tools)
    with conn.cursor() as cur:
        try:
            cur.execute(
                "INSERT INTO projects (name, description, starts_at, ends_at, raw_retention_days, "
                "retained_retention_days) VALUES (%s, %s, COALESCE(%s, now()), %s, %s, %s)",
                (name, description, starts_at, ends_at, raw_retention_days, RETAINED_RETENTION_DAYS),
            )
        except UniqueViolation as e:
            raise HTTPException(status_code=409, detail="A project with that name already exists") from e
        for tool, enabled in switches.items():
            cur.execute(
                "INSERT INTO auth.project_tools (project, tool, enabled, updated_by) VALUES (%s, %s, %s, %s)",
                (name, tool, enabled, principal.user_id),
            )
        if lead is not None:
            # Naming oneself the Lead is a self-grant: allowed only to a creator whom global access grants already give
            # the new project's data (read now, in this transaction). Refused, nothing is created.
            if lead == principal.user_id:
                cur.execute(
                    "SELECT permission FROM auth.project_access WHERE user_id = %s AND project = %s",
                    (principal.user_id, name),
                )
                check_self(cur, principal, name, lead, None, frozenset(row[0] for row in cur.fetchall()))
            cur.execute(
                """
                INSERT INTO auth.grants (project, user_id, role_id, changed_by)
                SELECT %(project)s, u.id, r.id, %(by)s FROM auth.users u, auth.roles r
                WHERE u.id = %(user)s AND r.name = %(role)s AND r.kind = %(kind)s
                RETURNING id
                """,
                {"project": name, "user": lead, "role": LEAD, "kind": PROJECT, "by": principal.user_id},
            )
            if cur.fetchone() is None:
                raise HTTPException(status_code=422, detail=f"Unknown account for lead, or no project role {LEAD}")
        cur.execute(_PROJECT_SELECT + " WHERE p.name = %(name)s", {"user": principal.user_id, "name": name})
        return _project_row(cur.fetchone())


def _check_retention(raw_retention_days: int) -> None:
    if raw_retention_days > RETAINED_RETENTION_DAYS:
        raise HTTPException(
            status_code=422,
            detail=f"A project's data can't be kept for more than {RETAINED_RETENTION_DAYS} days after its end",
        )


def update_project(
    conn: Any,
    principal: Principal,
    name: str,
    description: str | None,
    ends_at: datetime | None,
    raw_retention_days: int | None,
    confirm_name: str | None,
) -> dict[str, Any]:
    """Describe a project, move its end date and retention (project:ManageLifecycle). Everything the project holds
    follows its dates, so dates that are already past delete its data at the next cleanup: that takes the project's
    name as confirmation. Once the data is being deleted the dates no longer change. Grants without an end date of
    their own follow the new end at once."""
    with conn.cursor() as cur:
        project = get_project(cur, principal, name, lock=True)
        if not principal.has_in(name, Permission.PROJECT_MANAGE_LIFECYCLE):
            raise HTTPException(status_code=403, detail=f"Missing permission: {Permission.PROJECT_MANAGE_LIFECYCLE}")
        if ends_at is not None or raw_retention_days is not None:
            if project["phase"] not in _DATES_OPEN:
                raise HTTPException(
                    status_code=409,
                    detail="The project's data is being deleted or is already gone: its dates can no longer change",
                )
            new_ends_at = ends_at or project["ends_at"]
            new_raw = project["raw_retention_days"] if raw_retention_days is None else raw_retention_days
            _check_retention(new_raw)
            if new_ends_at <= project["starts_at"]:
                raise HTTPException(status_code=422, detail="The project's end date must be after its start date")
            if new_ends_at + timedelta(days=new_raw) <= datetime.now(UTC) and confirm_name != name:
                raise HTTPException(
                    status_code=422,
                    detail="These dates are already past, so the project's data would be deleted now. Send the "
                    "project's name as confirm_name to go ahead.",
                )
        cur.execute(
            "UPDATE projects SET description = COALESCE(%s, description), ends_at = COALESCE(%s, ends_at), "
            "raw_retention_days = COALESCE(%s, raw_retention_days), updated_at = now() WHERE name = %s",
            (description, ends_at, raw_retention_days, name),
        )
        return get_project(cur, principal, name)


def expunge_project(conn: Any, principal: Principal, name: str, confirm_name: str) -> dict[str, Any]:
    """Hand the project to housekeeping for deletion of its data now, whatever its dates say. Not reversible."""
    with conn.cursor() as cur:
        project = get_project(cur, principal, name, lock=True)
        if confirm_name != name:
            raise HTTPException(status_code=422, detail="confirm_name must be the project's name")
        if project["phase"] not in _DATES_OPEN:
            raise HTTPException(status_code=409, detail="The project's data is already being deleted or is gone")
        cur.execute("UPDATE projects SET state = 'expunging_raw', updated_at = now() WHERE name = %s", (name,))
        return get_project(cur, principal, name)


# --- tools ---------------------------------------------------------------------------------------------------


def list_project_tools(conn: Any, name: str) -> list[dict[str, Any]]:
    """Each tool and external integration with its switch in the project and for the deployment (usable only when both
    are on)."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT t.tool, COALESCE(pt.enabled, FALSE), COALESCE(ts.enabled, FALSE)
            FROM unnest(%(tools)s::text[]) AS t(tool)
            LEFT JOIN auth.project_tools pt ON pt.project = %(project)s AND pt.tool = t.tool
            LEFT JOIN auth.tool_settings ts ON ts.tool = t.tool
            """,
            {"tools": list(SWITCHES), "project": name},
        )
        switches = {tool: (enabled, globally) for tool, enabled, globally in cur.fetchall()}
    return [
        {
            "name": tool.name,
            "title": tool.title,
            "workspace": workspace.name,
            "enabled": switches[tool.name][0],
            "enabled_globally": switches[tool.name][1],
            "sends_data_out": tool.sends_data_out,
        }
        for workspace in _SWITCH_GROUPS
        for tool in workspace.tools
    ]


def set_project_tool(conn: Any, principal: Principal, name: str, tool: str, enabled: bool) -> list[dict[str, Any]]:
    """Switch TOOL on or off in the project. Off, its data is hidden from everyone in the project at once (it is
    kept, and processing goes on); on again, it is back. An external integration off stops that project's data from being
    sent out by it."""
    if tool not in SWITCHES:
        raise HTTPException(status_code=404, detail="Tool not found")
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO auth.project_tools (project, tool, enabled, updated_by) VALUES (%s, %s, %s, %s)
            ON CONFLICT (project, tool) DO UPDATE
            SET enabled = EXCLUDED.enabled, updated_by = EXCLUDED.updated_by, updated_at = now()
            """,
            (name, tool, enabled, principal.user_id),
        )
    return list_project_tools(conn, name)


def list_tools(conn: Any) -> list[dict[str, Any]]:
    """The workspaces and their tools, then the external integrations, each with its deployment-wide switch."""
    with conn.cursor() as cur:
        cur.execute("SELECT tool, enabled FROM auth.tool_settings")
        enabled = dict(cur.fetchall())
    return [
        {
            "name": workspace.name,
            "title": workspace.title,
            "tools": [
                {
                    "name": tool.name,
                    "title": tool.title,
                    "description": tool.description,
                    "workspace": workspace.name,
                    "sends_data_out": tool.sends_data_out,
                    "default_in_project": tool.default_in_project,
                    "enabled": enabled.get(tool.name, False),
                    "permissions": [p.value for p in tool.actions],
                    "read_permissions": sorted(p.value for p in tool.read_actions),
                }
                for tool in workspace.tools
            ],
        }
        for workspace in _SWITCH_GROUPS
    ]


def set_tool(conn: Any, principal: Principal, tool: str, enabled: bool) -> list[dict[str, Any]]:
    """Switch TOOL on or off for the whole deployment: off, its data is hidden from every user of every project (an
    external integration off sends nothing out for any project)."""
    if tool not in SWITCHES:
        raise HTTPException(status_code=404, detail="Tool not found")
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO auth.tool_settings (tool, enabled, updated_by) VALUES (%s, %s, %s)
            ON CONFLICT (tool) DO UPDATE
            SET enabled = EXCLUDED.enabled, updated_by = EXCLUDED.updated_by, updated_at = now()
            """,
            (tool, enabled, principal.user_id),
        )
    return list_tools(conn)


# --- people --------------------------------------------------------------------------------------------------


def list_people(conn: Any) -> list[dict[str, Any]]:
    """Everyone a grant can be given to: who they are and their system role, nothing about their credentials."""
    with conn.cursor() as cur:
        cur.execute(
            "SELECT u.id, u.username, u.display_name, u.kind, r.name, u.disabled "
            "FROM auth.users u LEFT JOIN auth.roles r ON r.id = u.role_id ORDER BY lower(u.username)"
        )
        return [
            {
                "id": row[0],
                "username": row[1],
                "display_name": row[2],
                "kind": row[3],
                "role": row[4],
                "disabled": row[5],
            }
            for row in cur.fetchall()
        ]


# --- expunges that need attention ----------------------------------------------------------------------------

# The stage of each project whose data is still due to go: raw data until it is gone, then retained data. A stage
# is a problem once its run has failed FAILING_AFTER_ATTEMPTS times, or once it is OVERDUE_AFTER past its date
# without being verified (housekeeping not running counts too: there is no run at all).
_EXPUNGE_PROBLEMS = """
    SELECT p.name, p.id, s.stage, s.due_at, COALESCE(r.attempts, 0), r.last_error_class
    FROM project_lifecycle p
    CROSS JOIN LATERAL (VALUES
        ('raw', p.raw_expunge_at, p.state IN ('active', 'expunging_raw')),
        ('retained', p.retained_expunge_at, p.state IN ('raw_expunged', 'expunging_retained'))
    ) AS s(stage, due_at, pending)
    LEFT JOIN project_expunge_runs r ON r.project = p.name AND r.stage = s.stage
    WHERE s.pending AND r.verified_at IS NULL
      AND (COALESCE(r.attempts, 0) >= %(attempts)s OR s.due_at < now() - %(overdue)s)
    ORDER BY s.due_at, p.name
"""


def expunge_problems(conn: Any) -> list[dict[str, Any]]:
    """Projects whose data is overdue for deletion, or whose deletion keeps failing: what is late, since when, how
    many runs failed and the kind of the last failure (housekeeping keeps no message: it could carry data)."""
    now = datetime.now(UTC)
    with conn.cursor() as cur:
        cur.execute(_EXPUNGE_PROBLEMS, {"attempts": FAILING_AFTER_ATTEMPTS, "overdue": OVERDUE_AFTER})
        return [
            {
                "project": name,
                "project_id": project_id,
                "stage": stage,
                "due_at": due_at,
                "attempts": attempts,
                "last_error_class": last_error_class,
                "overdue": due_at < now - OVERDUE_AFTER,
                "failing": attempts >= FAILING_AFTER_ATTEMPTS,
            }
            for name, project_id, stage, due_at, attempts, last_error_class in cur.fetchall()
        ]
