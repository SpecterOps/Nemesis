"""The builder access check (plan §5, §6): before an input builder reads anything, the run's principal must be able to
see what the run is about.

Builders read Postgres and storage with the runtime's own role, which row-level security does not filter (§15 Q10), so
this is the one place the run's access is enforced for them. It asks the database the way every other reader does:
the principal's projects as `auth.current_projects()` gives them (a member's projects, or every project with
projects:AccessAll, none for a disabled user), narrowed to the token's project limit and to the run's project, as
`common.auth.access.file_visible` does for a person's request.

A run is refused (RunRefused, which the runner ends as `internal` with no model call and no retry) when:
- the principal no longer exists, or is disabled;
- the run's file or finding doesn't exist, or its project is not one the principal can reach within the run's limits;
- the run's `project` is not the project of its file or finding;
- the run has a project (or needs one: a `source` input) the principal can't reach.
A run about no file, finding or project (`text` and `report_data` input) is refused only for the principal.
"""

import json
from typing import TYPE_CHECKING, Any, LiteralString

from agents.definitions import InputKind
from agents.worker import ClaimedRun
from psycopg import AsyncConnection
from psycopg.rows import dict_row

if TYPE_CHECKING:
    from uuid import UUID


class RunRefused(Exception):
    """The run's principal may not read what the run is about (the message says why, without naming other projects)."""


_NAME_CALLER: LiteralString = (
    "SELECT set_config('nemesis.user_id', %s, true), set_config('nemesis.token_projects', %s, true)"
)

_PRINCIPAL: LiteralString = "SELECT disabled FROM auth.users WHERE id = %s"

# A file's project, and whether the caller (as named above) can reach it
_FILE: LiteralString = """
    SELECT project, project = ANY (auth.current_projects()) AS visible
    FROM files_enriched WHERE object_id = %(id)s
"""

# A finding's file and that file's project
_FINDING: LiteralString = """
    SELECT f.object_id, e.project, e.project = ANY (auth.current_projects()) AS visible
    FROM findings f JOIN files_enriched e ON e.object_id = f.object_id
    WHERE f.finding_id = %(id)s
"""

_PROJECT_VISIBLE: LiteralString = "SELECT %(project)s = ANY (auth.current_projects())"


def project_limit(token_projects: tuple[str, ...] | None, project: str | None) -> tuple[str, ...] | None:
    """The projects the run may reach at most: its token's limit, narrowed to the run's project (as
    Principal.project_limit narrows to the active project). None: only the principal's own access limits it."""
    if project is None:
        return token_projects
    if token_projects is None:
        return (project,)
    return tuple(p for p in token_projects if p == project)


async def check_run_access(conn: AsyncConnection, run: ClaimedRun) -> None:
    """Raise RunRefused unless RUN's principal can see what the run is about. Reads only; one transaction."""
    async with conn.transaction():
        cur = await conn.execute(_PRINCIPAL, (run.principal_user_id,))
        row = await cur.fetchone()
        if row is None:
            raise RunRefused("The run's principal no longer exists")
        if row[0]:
            raise RunRefused("The run's principal is disabled")

        limit = project_limit(run.token_projects, run.project)
        await conn.execute(
            _NAME_CALLER, (str(run.principal_user_id), json.dumps(list(limit)) if limit is not None else "")
        )

        if run.object_id is not None or run.finding_id is not None:
            await _check_objects(conn, run)
        elif run.project is not None:
            cur = await conn.execute(_PROJECT_VISIBLE, {"project": run.project})
            row = await cur.fetchone()
            if not (row and row[0]):
                raise RunRefused("The run's principal cannot reach the run's project")
        elif run.definition.input_kind is InputKind.SOURCE:
            raise RunRefused("A run on a source needs a project")


async def _check_objects(conn: AsyncConnection, run: ClaimedRun) -> None:
    if run.project is None:
        raise RunRefused("A run about a file or finding needs a project")
    file_id: UUID | None = run.object_id
    if run.finding_id is not None:
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(_FINDING, {"id": run.finding_id})
            found: dict[str, Any] | None = await cur.fetchone()
        if found is None:
            raise RunRefused("The run's finding does not exist")
        if file_id is not None and file_id != found["object_id"]:
            raise RunRefused("The run's file is not the file of its finding")
        _require(found["project"], found["visible"], run, "finding")
        file_id = found["object_id"]
    if run.object_id is not None:
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(_FILE, {"id": run.object_id})
            found = await cur.fetchone()
        if found is None:
            raise RunRefused("The run's file does not exist")
        _require(found["project"], found["visible"], run, "file")


def _require(object_project: str, visible: bool, run: ClaimedRun, what: str) -> None:
    if object_project != run.project:
        raise RunRefused(f"The run's project is not the project of its {what}")
    if not visible:
        raise RunRefused(f"The run's principal cannot see its {what}")
