"""Projects: creating them, their dates and retention, and their tool switches.

Functions take a psycopg connection of web-api's own pool (get_db_pool; one transaction per call) and the caller. Who may do
what is decided by the caller's permissions in the project (Principal.project_permissions, read from
auth.project_access, the rule every data query is filtered by): a project the caller has no access to is "not
found", whether or not it exists, except to holders of projects:ViewAll, who see every project's details read-only
(views_all).
"""

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from common.alert_filters import AlertFilters
from common.auth.permissions import Permission
from common.auth.principal import Principal
from common.auth.roles import LEAD, PROJECT
from common.project_expunge import FAILING_AFTER_ATTEMPTS, OVERDUE_AFTER
from common.workspaces import OUTBOUND, SWITCHES, WORKSPACES
from fastapi import HTTPException
from psycopg.errors import UniqueViolation
from web_api.auth.grants import SYSTEM_ROLES_HELD, check_self

# Days after its end that a project's retained data (anonymized, metadata only) is kept: the same for every project,
# set when it is created and never changed (the schema refuses)
RETAINED_RETENTION_DAYS = 365

_PROJECT_COLUMNS = (
    "id",
    "name",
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
           (SELECT count(*) FROM auth.grants g WHERE g.project_id = p.id AND g.revoked_at IS NULL),
           ARRAY(SELECT pa.permission FROM auth.project_access pa
                 WHERE pa.user_id = %(user)s AND pa.project_id = p.id ORDER BY pa.permission),
           (SELECT max(eg.access_ends_at) FROM auth.effective_grants eg
            WHERE eg.user_id = %(user)s AND eg.project_id = p.id),
           EXISTS (SELECT 1 FROM auth.project_alert_destinations d WHERE d.project_id = p.id)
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
        "alert_destination_configured": row[n + 3],
    }


def _token_limit(principal: Principal) -> list[UUID] | None:
    return list(principal.token_project_ids) if principal.token_project_ids is not None else None


def views_all(principal: Principal) -> bool:
    """Whether the caller sees every project's details (description, dates, phase, members, tools and access
    history) without access to it: projects:ViewAll, read-only and none of the project's data. Projects whose data is
    being deleted or is gone included, which nobody has access to any more: their record stays. A token limited to
    some projects can't use it (Principal.has)."""
    return principal.has(Permission.PROJECTS_VIEW_ALL)


def check_unreached(cur: Any, principal: Principal, project_id: UUID, *, write: bool) -> None:
    """For a caller with no access to project PROJECT_ID: let them look at it when they see every project (views_all);
    when they would change it, 403 (409 once its data is being deleted or is gone: nobody can). 404 otherwise, as for
    a project that doesn't exist."""
    if views_all(principal):
        cur.execute("SELECT phase FROM project_lifecycle WHERE id = %s", (project_id,))
        row = cur.fetchone()
        if row is not None:
            if write and row[0] not in _DATES_OPEN:
                raise HTTPException(
                    status_code=409, detail="The project's data is being deleted or is gone: it can no longer change"
                )
            if write:
                raise HTTPException(
                    status_code=403, detail="You see this project's details only: changing it needs access given in it"
                )
            return
    raise HTTPException(status_code=404, detail="Project not found")


def list_projects(
    conn: Any, principal: Principal, *, include_closed: bool = False, name: str | None = None
) -> list[dict[str, Any]]:
    """The projects the caller has access to now (within their token's limit), the ones still being worked on
    first; every project still holding its data for those who see them all (views_all). Each says what the caller
    may do in it (nothing, in a project they only see). INCLUDE_CLOSED: also, for those who see them all, the
    projects whose data is being deleted or is gone. NAME: only the project of that name (case-insensitive), to
    resolve a name someone typed to its id."""
    with conn.cursor() as cur:
        cur.execute(
            _PROJECT_SELECT  # noqa: S608  # constant SQL, values bound
            + """
            WHERE ((p.id IN (SELECT project_id FROM auth.project_access WHERE user_id = %(user)s)
                    AND (%(limit)s::uuid[] IS NULL OR p.id = ANY(%(limit)s::uuid[])))
                   OR (%(all)s AND (%(closed)s OR p.phase = ANY(%(open)s::text[]))))
              AND (%(name)s::text IS NULL OR lower(p.name) = lower(%(name)s::text))
            ORDER BY p.phase <> 'active', lower(p.name)
            """,
            {
                "name": name,
                "user": principal.user_id,
                "limit": _token_limit(principal),
                "all": views_all(principal),
                "closed": include_closed,
                "open": list(_DATES_OPEN),
            },
        )
        return [_project_row(row) for row in cur.fetchall()]


def get_project(
    cur: Any, principal: Principal, project_id: UUID, *, lock: bool = False, write: bool = False
) -> dict[str, Any]:
    """The project, if the caller has access to it (or may look at it: check_unreached; WRITE: they would change it),
    else 404. With LOCK, its row is locked until the transaction ends: housekeeping claims a project for expunging
    through the same row, so a change here and a claim there can't both go through."""
    if not principal.reaches(project_id):
        check_unreached(cur, principal, project_id, write=write)
    if lock:
        cur.execute("SELECT 1 FROM projects WHERE id = %s FOR UPDATE", (project_id,))
    cur.execute(_PROJECT_SELECT + " WHERE p.id = %(id)s", {"user": principal.user_id, "id": project_id})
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
    alert_apprise_url: str | None = None,
) -> dict[str, Any]:
    """A new project, with its tool switches, (LEAD) a first Lead and (ALERT_APPRISE_URL) where its finding alerts
    go. STARTS_AT (None: now) is a date on record. The creator gets no access by creating it:
    access is by grant (a global access grant reaches it at once)."""
    if principal.token_project_ids is not None:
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
                "retained_retention_days) VALUES (%s, %s, COALESCE(%s, now()), %s, %s, %s) RETURNING id",
                (name, description, starts_at, ends_at, raw_retention_days, RETAINED_RETENTION_DAYS),
            )
        except UniqueViolation as e:
            raise HTTPException(status_code=409, detail="A project with that name already exists") from e
        (project_id,) = cur.fetchone()
        for tool, enabled in switches.items():
            cur.execute(
                "INSERT INTO auth.project_tools (project_id, tool, enabled, updated_by) VALUES (%s, %s, %s, %s)",
                (project_id, tool, enabled, principal.user_id),
            )
        if alert_apprise_url is not None:
            cur.execute(
                "INSERT INTO auth.project_alert_destinations (project_id, apprise_url, updated_by) VALUES (%s, %s, %s)",
                (project_id, alert_apprise_url, principal.user_id),
            )
        if lead is not None:
            # Naming oneself the Lead is a self-grant: allowed only to a creator whom global access grants already give
            # the new project's data (read now, in this transaction). Refused, nothing is created.
            if lead == principal.user_id:
                cur.execute(
                    "SELECT permission FROM auth.project_access WHERE user_id = %s AND project_id = %s",
                    (principal.user_id, project_id),
                )
                check_self(cur, principal, project_id, lead, None, frozenset(row[0] for row in cur.fetchall()))
            cur.execute(
                """
                INSERT INTO auth.grants (project_id, user_id, role_id, changed_by)
                SELECT %(project)s, u.id, r.id, %(by)s FROM auth.users u, auth.roles r
                WHERE u.id = %(user)s AND r.name = %(role)s AND r.kind = %(kind)s
                RETURNING id
                """,
                {"project": project_id, "user": lead, "role": LEAD, "kind": PROJECT, "by": principal.user_id},
            )
            if cur.fetchone() is None:
                raise HTTPException(status_code=422, detail=f"Unknown account for lead, or no project role {LEAD}")
        cur.execute(_PROJECT_SELECT + " WHERE p.id = %(id)s", {"user": principal.user_id, "id": project_id})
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
    project_id: UUID,
    description: str | None,
    ends_at: datetime | None,
    raw_retention_days: int | None,
    confirm_name: str | None,
    starts_at: datetime | None = None,
    name: str | None = None,
) -> dict[str, Any]:
    """Rename or describe a project, move its start and end dates and its retention (project:ManageDates). Everything the
    project holds follows its end date, so dates that bring its data's deletion forward also need project:DeleteData,
    and dates that are already past delete its data at the next cleanup: that takes the project's name as
    confirmation. The start date is only on record (access follows grants), so moving it changes
    nothing else. Once the data is being deleted the dates no longer change. Grants without an end date of their own
    follow the new end at once."""
    with conn.cursor() as cur:
        project = get_project(cur, principal, project_id, lock=True, write=True)
        if not principal.has_in(project_id, Permission.PROJECT_MANAGE_DATES):
            raise HTTPException(status_code=403, detail=f"Missing permission: {Permission.PROJECT_MANAGE_DATES}")
        if starts_at is not None or ends_at is not None or raw_retention_days is not None:
            if project["phase"] not in _DATES_OPEN:
                raise HTTPException(
                    status_code=409,
                    detail="The project's data is being deleted or is already gone: its dates can no longer change",
                )
            new_starts_at = starts_at or project["starts_at"]
            new_ends_at = ends_at or project["ends_at"]
            new_raw = project["raw_retention_days"] if raw_retention_days is None else raw_retention_days
            _check_retention(new_raw)
            if new_ends_at <= new_starts_at:
                raise HTTPException(status_code=422, detail="The project's end date must be after its start date")
            # Only a new end or retention moves the data's deletion: a new start alone needs nothing more
            moves_deletion = ends_at is not None or raw_retention_days is not None
            deleted_at = new_ends_at + timedelta(days=new_raw)
            if (
                moves_deletion
                and deleted_at < project["ends_at"] + timedelta(days=project["raw_retention_days"])
                and not principal.has_in(project_id, Permission.PROJECT_DELETE_DATA)
            ):
                # Ending a project sooner, or keeping its data for less time, deletes it sooner: as destructive as
                # deleting it now, given time
                raise HTTPException(
                    status_code=403,
                    detail="These dates delete the project's data sooner, which needs project:DeleteData: keep the "
                    "data until the same day or later, or ask someone who may delete it",
                )
            if moves_deletion and deleted_at <= datetime.now(UTC) and confirm_name != project["name"]:
                raise HTTPException(
                    status_code=422,
                    detail="These dates are already past, so the project's data would be deleted now. Send the "
                    "project's name as confirm_name to go ahead.",
                )
        try:
            cur.execute(
                "UPDATE projects SET name = COALESCE(%s, name), description = COALESCE(%s, description), "
                "starts_at = COALESCE(%s, starts_at), ends_at = COALESCE(%s, ends_at), "
                "raw_retention_days = COALESCE(%s, raw_retention_days), updated_at = now() WHERE id = %s",
                (name, description, starts_at, ends_at, raw_retention_days, project_id),
            )
        except UniqueViolation as e:
            raise HTTPException(status_code=409, detail="A project with that name already exists") from e
        return get_project(cur, principal, project_id)


def expunge_project(conn: Any, principal: Principal, project_id: UUID, confirm_name: str) -> dict[str, Any]:
    """Hand the project to housekeeping for deletion of its data now, whatever its dates say. Not reversible."""
    with conn.cursor() as cur:
        project = get_project(cur, principal, project_id, lock=True, write=True)
        if confirm_name != project["name"]:
            raise HTTPException(status_code=422, detail="confirm_name must be the project's name")
        if project["phase"] not in _DATES_OPEN:
            raise HTTPException(status_code=409, detail="The project's data is already being deleted or is gone")
        cur.execute("UPDATE projects SET state = 'expunging_raw', updated_at = now() WHERE id = %s", (project_id,))
        return get_project(cur, principal, project_id)


# --- tools ---------------------------------------------------------------------------------------------------


def list_project_tools(conn: Any, project_id: UUID) -> list[dict[str, Any]]:
    """Each tool and external integration with its switch in the project and for the deployment (usable only when both
    are on)."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT t.tool, COALESCE(pt.enabled, FALSE), COALESCE(ts.enabled, FALSE)
            FROM unnest(%(tools)s::text[]) AS t(tool)
            LEFT JOIN auth.project_tools pt ON pt.project_id = %(project)s AND pt.tool = t.tool
            LEFT JOIN auth.tool_settings ts ON ts.tool = t.tool
            """,
            {"tools": list(SWITCHES), "project": project_id},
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


def set_project_tool(
    conn: Any, principal: Principal, project_id: UUID, tool: str, enabled: bool
) -> list[dict[str, Any]]:
    """Switch TOOL on or off in the project. Off, its data is hidden from everyone in the project at once (it is
    kept, and processing goes on); on again, it is back. An external integration off stops that project's data from being
    sent out by it."""
    if tool not in SWITCHES:
        raise HTTPException(status_code=404, detail="Tool not found")
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO auth.project_tools (project_id, tool, enabled, updated_by) VALUES (%s, %s, %s, %s)
            ON CONFLICT (project_id, tool) DO UPDATE
            SET enabled = EXCLUDED.enabled, updated_by = EXCLUDED.updated_by, updated_at = now()
            """,
            (project_id, tool, enabled, principal.user_id),
        )
    return list_project_tools(conn, project_id)


def set_alert_destination(conn: Any, principal: Principal, project_id: UUID, apprise_url: str | None) -> dict[str, Any]:
    """Send the project's finding alerts to APPRISE_URL instead of the deployment's destination; None: back to the
    deployment's. The URL is never read back (it holds the provider's credentials)."""
    with conn.cursor() as cur:
        project = get_project(cur, principal, project_id, lock=True, write=True)
        # Once the data is being deleted no alert goes out, and the destination is gone (auth.drop_alert_destination)
        if project["phase"] not in _DATES_OPEN:
            raise HTTPException(
                status_code=409, detail="The project's data is being deleted or is gone: it can no longer change"
            )
        if apprise_url is None:
            cur.execute("DELETE FROM auth.project_alert_destinations WHERE project_id = %s", (project_id,))
        else:
            cur.execute(
                """
                INSERT INTO auth.project_alert_destinations (project_id, apprise_url, updated_by) VALUES (%s, %s, %s)
                ON CONFLICT (project_id) DO UPDATE
                SET apprise_url = EXCLUDED.apprise_url, updated_by = EXCLUDED.updated_by, updated_at = now()
                """,
                (project_id, apprise_url, principal.user_id),
            )
        return get_project(cur, principal, project_id)


# auth.project_alert_settings' columns, in AlertFilters' order
_FILTER_COLUMNS = tuple(AlertFilters.model_fields)


def get_alert_filters(conn: Any, principal: Principal, project_id: UUID) -> AlertFilters:
    """Which of the project's findings are alerted on: the defaults until it saves its own."""
    with conn.cursor() as cur:
        get_project(cur, principal, project_id)
        cur.execute(
            f"SELECT {', '.join(_FILTER_COLUMNS)} FROM auth.project_alert_settings WHERE project_id = %s",  # noqa: S608
            (project_id,),
        )
        row = cur.fetchone()
    return AlertFilters() if row is None else AlertFilters(**dict(zip(_FILTER_COLUMNS, row, strict=True)))


def set_alert_filters(conn: Any, principal: Principal, project_id: UUID, filters: AlertFilters) -> AlertFilters:
    """Alert only on the project's findings FILTERS let through."""
    values = filters.model_dump()
    with conn.cursor() as cur:
        project = get_project(cur, principal, project_id, lock=True, write=True)
        if project["phase"] not in _DATES_OPEN:
            raise HTTPException(
                status_code=409, detail="The project's data is being deleted or is gone: it can no longer change"
            )
        columns = ", ".join(_FILTER_COLUMNS)
        cur.execute(
            f"""
            INSERT INTO auth.project_alert_settings (project_id, {columns}, updated_by)
            VALUES (%(project_id)s, {", ".join(f"%({c})s" for c in _FILTER_COLUMNS)}, %(user)s)
            ON CONFLICT (project_id) DO UPDATE
            SET {", ".join(f"{c} = EXCLUDED.{c}" for c in _FILTER_COLUMNS)},
                updated_by = EXCLUDED.updated_by, updated_at = now()
            """,  # noqa: S608
            {**values, "project_id": project_id, "user": principal.user_id},
        )
    return filters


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
    """Everyone a grant can be given to: who they are and their system roles, nothing about their credentials."""
    with conn.cursor() as cur:
        cur.execute(
            f"SELECT u.id, u.username, u.display_name, u.kind, {SYSTEM_ROLES_HELD}, u.disabled "  # noqa: S608  # constant SQL
            "FROM auth.users u ORDER BY lower(u.username)"
        )
        return [
            {
                "id": row[0],
                "username": row[1],
                "display_name": row[2],
                "kind": row[3],
                "roles": list(row[4]),
                "disabled": row[5],
            }
            for row in cur.fetchall()
        ]


# --- expunges that need attention ----------------------------------------------------------------------------

# The stage of each project whose data is still due to go: raw data until it is gone, then retained data. A stage
# is a problem once its run has failed FAILING_AFTER_ATTEMPTS times, or once it is OVERDUE_AFTER past its date
# without being verified (housekeeping not running counts too: there is no run at all).
_EXPUNGE_PROBLEMS = """
    SELECT p.id, p.name, s.stage, s.due_at, COALESCE(r.attempts, 0), r.last_error_class
    FROM project_lifecycle p
    CROSS JOIN LATERAL (VALUES
        ('raw', p.raw_expunge_at, p.state IN ('active', 'expunging_raw')),
        ('retained', p.retained_expunge_at, p.state IN ('raw_expunged', 'expunging_retained'))
    ) AS s(stage, due_at, pending)
    LEFT JOIN project_expunge_runs r ON r.project_id = p.id AND r.stage = s.stage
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
                "project_id": project_id,
                "project_name": name,
                "stage": stage,
                "due_at": due_at,
                "attempts": attempts,
                "last_error_class": last_error_class,
                "overdue": due_at < now - OVERDUE_AFTER,
                "failing": attempts >= FAILING_AFTER_ATTEMPTS,
            }
            for project_id, name, stage, due_at, attempts, last_error_class in cur.fetchall()
        ]
