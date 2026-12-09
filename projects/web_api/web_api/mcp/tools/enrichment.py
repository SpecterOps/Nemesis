"""run_enrichment: start a run of one enrichment module on a file, as the caller (docs/mcp.md, "run_enrichment").

A write tool (actions.WriteTool): every call goes through the action flow. Outside clients wait for approval by
default (policy.EXTERNAL_DEFAULTS): a run starts work, replaces the module's earlier result for the file and can raise
new findings, which are alerted and, with the LLM services on, triaged by the LLM.

The effect is POST /enrichments/{enrichment_name}'s own code (web_api.main.start_enrichment), run as the caller who
asked (at approval: rebuilt as they are then): the file must be in one of their projects, then file-enrichment
schedules a single-module workflow and answers with its instance id. That id is the action's downstream_ref, and
get_action reports the workflow's state from the `workflows` table, read as the caller (workflow_state, registered in
status.DOWNSTREAM).

Like the route, a call never refuses a run because another one of the same module on the same file is queued or
running: each call starts a workflow of its own. So the tool is not idempotent.

The module name is checked when called against the modules the enrichment service runs (the list
get_reference(topic='enrichment_modules') gives), so an unknown one fails now; if the service is down the call fails
and nothing is recorded.
"""

import asyncio
from collections.abc import Mapping
from typing import Annotated, Any
from uuid import UUID

from fastapi import HTTPException
from pydantic import Field
from web_api.mcp import reference
from web_api.mcp.actions import Execution, Performed, Prepared, WriteTool
from web_api.mcp.db import read_connection
from web_api.mcp.formatting import cell
from web_api.mcp.server import NemesisMcp, write_annotations

from mcp.server.mcpserver.exceptions import ToolError

NAME = "run_enrichment"
MODULE_NAME_MAX_CHARS = 100


def _main() -> Any:
    from web_api import main  # noqa: PLC0415  (imported late: main imports this package)

    return main


def _file_project(object_id: UUID) -> str | None:
    """The project of the file OBJECT_ID, looked up as the caller (blocking): None when it doesn't exist or is in a
    project the caller can't see. file-enrichment runs modules on files it has enriched (files_enriched) only."""
    with read_connection() as conn:
        row = conn.execute("SELECT project FROM files_enriched WHERE object_id = %s", (object_id,)).fetchone()
    return row[0] if row is not None else None


async def prepare(
    object_id: Annotated[str, Field(description="The file to run it on.", max_length=64)],
    module_name: Annotated[
        str,
        Field(description="The module: one of get_reference(topic='enrichment_modules').", max_length=100),
    ],
) -> Prepared:
    try:
        oid = UUID(str(object_id))
    except ValueError:
        raise ToolError("object_id must be a file's object_id (a UUID).") from None
    main = _main()
    if not isinstance(module_name, str) or not main.ENRICHMENT_NAME_RE.fullmatch(module_name):
        raise ToolError(
            "module_name must be a module's name: lowercase letters, digits and underscores. "
            "get_reference(topic='enrichment_modules') lists them."
        )
    # The service's own list (raises ToolError when it can't be reached: nothing is recorded)
    if module_name not in await reference._fetch_enrichment_modules():  # noqa: SLF001  # the topic's own source
        raise ToolError(
            "Unknown module_name: the enrichment service does not run it. "
            "get_reference(topic='enrichment_modules') lists the modules it runs."
        )
    project = await asyncio.to_thread(_file_project, oid)
    if project is None:
        raise ToolError(f"Unknown object_id: {oid}")
    if not await main.storage.check_file_exists(oid):
        raise ToolError(f"The file {oid} is not in storage (it may have expired), so no module can run on it.")
    return Prepared(
        {"object_id": str(oid), "module_name": module_name},
        project,
        f"Run enrichment module {module_name} on file {oid}",
    )


def _failure(e: HTTPException) -> str:
    """Server-written words for the route's refusal E (its detail can carry an upstream service's text)."""
    detail = e.detail if isinstance(e.detail, str) else ""
    if e.status_code == 404 and detail.startswith("Enrichment module"):
        return "The enrichment service no longer runs this module. Nothing was started."
    if e.status_code == 404:
        return "The file is gone, or no longer in a project you can reach. Nothing was started."
    if e.status_code == 504:
        return (
            "The enrichment service did not answer in time: the run may or may not have started. Look at the file's "
            "enrichments before asking again."
        )
    if e.status_code == 503:
        return "The enrichment service is not available right now. Nothing was started; try again later."
    return f"The enrichment service could not start the run (HTTP {e.status_code}). Nothing was started."


async def perform(execution: Execution, arguments: dict[str, Any]) -> Performed:
    main = _main()
    from common.models2.enrichments import EnrichmentRequest  # noqa: PLC0415

    request = EnrichmentRequest(object_id=UUID(arguments["object_id"]))
    try:
        # As the caller bound for this action (execution.principal): the route's own check that the file is theirs
        answer = await main.start_enrichment(arguments["module_name"], request)
    except HTTPException as e:
        raise ToolError(_failure(e)) from None
    instance_id = answer.get("instance_id") if isinstance(answer, Mapping) else None
    if not isinstance(instance_id, str) or not instance_id:
        raise ToolError("The enrichment service did not say which workflow it started.")
    result = {"instance_id": instance_id, "object_id": arguments["object_id"], "module_name": arguments["module_name"]}
    return Performed(result, downstream_ref={"instance_id": instance_id})


TOOL = WriteTool(NAME, prepare, perform)


# --- get_action's downstream section ---------------------------------------------------------------------------------

# One workflow, read as the caller: row-level security shows a workflow when its file is in one of the caller's projects
_WORKFLOW = """
    SELECT status, start_time, runtime_seconds, enrichments_success, enrichments_failure
    FROM workflows WHERE wf_id = %s
"""
NOT_KNOWN = "No record of this workflow: it may have been cleared, or its file is no longer in a project you can reach."


def _read_workflow(instance_id: str) -> tuple[Any, ...] | None:
    with read_connection() as conn:
        row = conn.execute(_WORKFLOW, (instance_id,)).fetchone()
    return tuple(row) if row is not None else None


async def workflow_state(ref: Mapping[str, Any]) -> Mapping[str, Any]:
    """The state now of the workflow a run_enrichment action started (its downstream_ref): scheduled, running,
    completed, failed or timeout, with the modules that succeeded or failed in it; `not_known` for one there is no
    record of (never an error)."""
    instance_id = ref.get("instance_id") if isinstance(ref, Mapping) else None
    if not isinstance(instance_id, str) or not instance_id:
        return {"workflow": "not_known", "note": NOT_KNOWN}
    row = await asyncio.to_thread(_read_workflow, instance_id)
    if row is None:
        return {"instance_id": instance_id, "workflow": "not_known", "note": NOT_KNOWN}
    status, started, runtime, succeeded, failed = row
    return {
        "instance_id": instance_id,
        "workflow": str(status).lower(),
        "started_at": cell(started),
        "runtime_seconds": cell(runtime),
        "modules_succeeded": list(succeeded or []),
        "modules_failed": [cell(m) for m in failed or []],
    }


DESCRIPTION = (
    "Run one enrichment module on a file again. Asynchronous: the result gives a workflow instance_id, and "
    "get_action(action_id) reports the workflow's state. The run replaces the module's earlier result for the file "
    "and can raise new findings (alerted; triaged by the LLM when that is on). Each call starts another run."
)


def register(server: NemesisMcp) -> None:
    server.add_write_tool(
        TOOL, description=DESCRIPTION, annotations=write_annotations(destructive=True, idempotent=False)
    )
