"""Whether a caller may reach one object, for services that read with the database owner's role.

web-api reads through connections the database filters by itself (common.auth.scoped). A service that works with
the owner role, on a file a user named, asks here first. The answer comes from the same rule: the projects where
the caller holds the permission, as auth.current_projects(permission) gives them.
"""

from typing import Any
from uuid import UUID

from common.auth.permissions import Permission
from common.auth.principal import Principal
from common.auth.scoped import set_caller

_FILE_VISIBLE = """
    SELECT EXISTS (
        SELECT 1 FROM files_enriched
        WHERE object_id = %(id)s AND project = ANY (auth.current_projects(%(permission)s))
    )
"""


def file_visible(conn: Any, principal: Principal, object_id: UUID, permission: Permission) -> bool:
    """Whether OBJECT_ID is an enriched file in a project where PRINCIPAL holds PERMISSION (within the request's
    project limit). Uses (and starts) the connection's transaction: the caller is named for it only."""
    set_caller(conn, principal)
    with conn.cursor() as cur:
        cur.execute(_FILE_VISIBLE, {"id": object_id, "permission": permission.value})
        row = cur.fetchone()
    return bool(row and row[0])


# A tool is on in a project when it is on for the deployment and in the project; a missing row is off
_TOOL_OFF_IN = """
    SELECT p.name FROM unnest(%(projects)s::text[]) AS p(name)
    WHERE NOT (
        COALESCE((SELECT ts.enabled FROM auth.tool_settings ts WHERE ts.tool = %(tool)s), FALSE)
        AND COALESCE((SELECT pt.enabled FROM auth.project_tools pt WHERE pt.project = p.name AND pt.tool = %(tool)s),
                     FALSE)
    )
    ORDER BY p.name
"""


def tool_off_in(conn: Any, tool: str, projects: list[str]) -> list[str]:
    """The PROJECTS where TOOL is switched off (for the deployment, or in the project), for work that must not run
    there, such as sending a project's data to the LLM while the AI assistants are off. Reads the switches only: the
    caller decides which projects are concerned."""
    if not projects:
        return []
    with conn.cursor() as cur:
        cur.execute(_TOOL_OFF_IN, {"projects": list(projects), "tool": tool})
        return [row[0] for row in cur.fetchall()]


# The same switch rule, for one project, from services with an asyncpg pool (alerting, file-enrichment, agents)
_SWITCH_ON = """
    SELECT COALESCE((SELECT ts.enabled FROM auth.tool_settings ts WHERE ts.tool = $1), FALSE)
       AND COALESCE((SELECT pt.enabled FROM auth.project_tools pt WHERE pt.project = $2 AND pt.tool = $1), FALSE)
       AND COALESCE((SELECT p.state = 'active' FROM projects p WHERE p.name = $2), FALSE)
"""


async def switched_on(conn: Any, tool: str, project: str) -> bool:
    """Whether TOOL (a tool or an external integration, common.workspaces.SWITCHES) is on for the deployment and in
    PROJECT, and PROJECT still holds its data (state 'active'). For background work that sends a project's data
    outside Nemesis (alerts, secret validation, the LLM): it runs only when this says so. CONN: an asyncpg connection
    or pool."""
    return bool(await conn.fetchval(_SWITCH_ON, tool, project))
