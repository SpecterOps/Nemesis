"""The builder access check (plan §5, §6): before an input builder reads anything, the run's principal must be allowed
to do what the run does, in the run's project.

Builders read Postgres and storage with the runtime's own role, which row-level security does not filter (§15 Q10), so
this is the one place the run's access is enforced for them. It asks the database the way every other reader does:
`auth.current_projects(permission)` gives the projects where the principal holds a permission now (grants in force,
the project still holding its data, the permission's tool switched on for the deployment and in the project; none for
a disabled account), narrowed to the token's project limit and to the run's project, as
`common.auth.access.file_visible` does for a person's request.

A run is refused (RunRefused, which the runner ends as `internal` with no model call and no retry) when:
- the principal no longer exists, or is disabled;
- the AI assistants are switched off for the run's project (the run would send its data to the model), or the project
  no longer holds its data;
- the principal doesn't hold, in the run's project, the definition's `run_permission` or a permission its output
  handler's writes need (the run writes as the principal);
- the run's file or finding doesn't exist, is not in the run's project, or the principal may not open it there
  (files:View, findings:View).
The same rule for a person's run and a triggered one, which acts as the definition's service account.
"""

import json
from typing import TYPE_CHECKING, Any, LiteralString
from uuid import UUID

from agents import hooks
from agents.definitions import AgentDefinition
from agents.worker import ClaimedRun
from common.auth.access import switched_on_psycopg
from common.auth.permissions import Permission
from common.workspaces import ASSISTANTS
from psycopg import AsyncConnection
from psycopg.rows import dict_row

if TYPE_CHECKING:
    from collections.abc import Iterable


class RunRefused(Exception):
    """The run's principal may not do what the run does (the message says why, without naming other projects)."""


_NAME_CALLER: LiteralString = (
    "SELECT set_config('nemesis.user_id', %s, true), set_config('nemesis.token_projects', %s, true)"
)

_PRINCIPAL: LiteralString = "SELECT disabled FROM auth.users WHERE id = %s"

# The permissions among those asked for that the caller (as named above) holds in the run's project
_HELD: LiteralString = """
    SELECT wanted.permission FROM unnest(%(permissions)s::text[]) AS wanted(permission)
    WHERE %(project_id)s::uuid = ANY (auth.current_projects(wanted.permission))
"""

_FILE: LiteralString = "SELECT project_id FROM files_enriched WHERE object_id = %(id)s"

_FINDING: LiteralString = "SELECT object_id, project_id FROM findings WHERE finding_id = %(id)s"


def project_limit(token_project_ids: tuple[UUID, ...] | None, project_id: UUID) -> tuple[UUID, ...]:
    """The projects the run may reach at most: its own, when its token's limit (None: no limit) has it (as
    Principal.project_limit narrows to the active project)."""
    if token_project_ids is None:
        return (project_id,)
    return tuple(p for p in token_project_ids if p == project_id)


def required_permissions(defn: AgentDefinition, *, on_finding: bool = False, on_file: bool = False) -> list[Permission]:
    """What whoever a run of DEFN acts as must hold in the run's project: the definition's run_permission, what its
    output handler writes with, and the permission that opens what the run is about (a finding, a file)."""
    needed: list[Permission] = [Permission(defn.run_permission)]
    needed += sorted(hooks.handler_permissions(defn.output_handler))
    if on_finding:
        needed.append(Permission.FINDINGS_VIEW)
    if on_file:
        needed.append(Permission.FILES_VIEW)
    return list(dict.fromkeys(needed))


def needed_permissions(run: ClaimedRun) -> list[Permission]:
    """What RUN's principal must hold in the run's project."""
    return required_permissions(
        run.definition, on_finding=run.finding_id is not None, on_file=run.object_id is not None
    )


async def held_permissions(
    conn: AsyncConnection, user_id: UUID, limit: "Iterable[UUID] | None", project_id: UUID, wanted: list[Permission]
) -> set[str]:
    """The permissions among WANTED that USER_ID holds in PROJECT_ID now, within LIMIT. Names the caller for the
    current transaction."""
    await conn.execute(_NAME_CALLER, (str(user_id), json.dumps([str(p) for p in limit]) if limit is not None else ""))
    cur = await conn.execute(_HELD, {"permissions": [p.value for p in wanted], "project_id": project_id})
    return {row[0] for row in await cur.fetchall()}


async def check_run_access(conn: AsyncConnection, run: ClaimedRun) -> None:
    """Raise RunRefused unless RUN's principal may do what the run does in its project. Reads only; one transaction."""
    async with conn.transaction():
        cur = await conn.execute(_PRINCIPAL, (run.principal_user_id,))
        row = await cur.fetchone()
        if row is None:
            raise RunRefused("The run's principal no longer exists")
        if row[0]:
            raise RunRefused("The run's principal is disabled")

        if not await switched_on_psycopg(conn, ASSISTANTS.name, run.project_id):
            raise RunRefused("The AI assistants are switched off for the run's project, or the project is closed")

        needed = needed_permissions(run)
        limit = project_limit(run.token_project_ids, run.project_id)
        held = await held_permissions(conn, run.principal_user_id, limit, run.project_id, needed)
        missing = [p.value for p in needed if p.value not in held]
        if missing:
            raise RunRefused(f"The run's principal lacks {', '.join(missing)} in the run's project")

        await _check_objects(conn, run)


async def _check_objects(conn: AsyncConnection, run: ClaimedRun) -> None:
    if run.finding_id is not None:
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(_FINDING, {"id": run.finding_id})
            found: dict[str, Any] | None = await cur.fetchone()
        if found is None:
            raise RunRefused("The run's finding does not exist")
        if run.object_id is not None and run.object_id != found["object_id"]:
            raise RunRefused("The run's file is not the file of its finding")
        if found["project_id"] != run.project_id:
            raise RunRefused("The run's project is not the project of its finding")
    if run.object_id is not None:
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(_FILE, {"id": run.object_id})
            found = await cur.fetchone()
        if found is None:
            raise RunRefused("The run's file does not exist")
        if found["project_id"] != run.project_id:
            raise RunRefused("The run's project is not the project of its file")
