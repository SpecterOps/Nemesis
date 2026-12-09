"""start_decompile: start decompiling a PE, ELF or Mach-O file, as POST /decompile does (docs/mcp.md, "start_decompile").

A write tool (actions.WriteTool): every call goes through the action flow. Outside clients wait for approval by default
(policy.EXTERNAL_DEFAULTS): it starts work on the decompiler service.

The route's own code does the work (web_api.main.check_decompilation and queue_decompilation, imported late: main
imports this package). `prepare` runs the route's checks as the caller now (the file, its format, the decompiler and
its options) and also refuses a file that has a run of this decompiler queued or running, so a call that can't start
a run fails at once rather than at approval. `perform` runs the checks again (the decompiler may have been removed, the
file deleted) and starts the run: the queued placeholder transform, whose upsert refuses a run started meanwhile, and
the request on the decompiler's queue.

Asynchronous: the run's outcome comes later, as the file's transform of module `decompiler:<name>`. The action's
downstream_ref names the file and the decompiler, and `downstream` (get_action's resolver, registered in status.py)
reports that transform's status as the caller sees it now: queued or running (the placeholder), then completed (the
zip of the decompiled project, read with read_file and `member`) or failed (the run's log).
"""

import asyncio
import re
from collections.abc import Mapping
from typing import Annotated, Any
from uuid import UUID

from common.logger import get_logger
from common.models import (
    DECOMPILATION_QUEUED_STALE_SECONDS,
    DECOMPILATION_RUNNING_STALE_SECONDS,
    DECOMPILER_NAME_PATTERN,
    DecompileRequest,
    decompilation_placeholder_id,
)
from fastapi import HTTPException
from pydantic import Field, ValidationError
from web_api.mcp.actions import Execution, Performed, Prepared, WriteTool
from web_api.mcp.db import read_connection
from web_api.mcp.server import NemesisMcp, write_annotations

from mcp.server.mcpserver.exceptions import ToolError

logger = get_logger(__name__)

NAME = "start_decompile"
_DECOMPILER_NAME = re.compile(DECOMPILER_NAME_PATTERN)
_REFERENCE = "get_reference(topic='decompilers') lists the decompilers, the formats they load and their options"


def _module(decompiler: str) -> str:
    """The module name a decompiler's transforms are stored under (placeholder and result alike)."""
    return f"decompiler:{decompiler}"


def _file_project(object_id: UUID) -> str | None:
    """The project of the file OBJECT_ID as the caller sees it (blocking); None when unknown or not visible."""
    with read_connection() as conn:
        row = conn.execute("SELECT project FROM files_enriched WHERE object_id = %s", (object_id,)).fetchone()
    return row[0] if row is not None else None


def _live_run(request: DecompileRequest) -> bool:
    """Whether a run of REQUEST's decompiler is queued or running for its file now (blocking, as the caller): its
    placeholder is live by the same test the route's placeholder upsert applies."""
    from web_api import main  # noqa: PLC0415  (imported late: main imports this package)

    sql = (
        "SELECT 1 FROM transforms WHERE object_id = %(object_id)s AND transform_object_id = %(placeholder)s "  # noqa: S608  # a constant condition; values are parameters
        f"AND {main.LIVE_DECOMPILATION}"
    )
    with read_connection() as conn:
        row = conn.execute(
            sql,
            {
                "object_id": request.object_id,
                "placeholder": decompilation_placeholder_id(request.object_id, request.decompiler),
                "queued_stale": DECOMPILATION_QUEUED_STALE_SECONDS,
                "running_stale": DECOMPILATION_RUNNING_STALE_SECONDS,
            },
        ).fetchone()
    return row is not None


def _refused(error: HTTPException) -> ToolError:
    """The route's refusal as this tool's error. The route's details are written by web-api (a decompiler's name is a
    slug it checked, its display name comes from the decompiler service), never taken from the file."""
    detail = str(error.detail)
    if error.status_code == 404 and detail.startswith("File "):
        return ToolError("Unknown object_id: no such file, or not one of yours (search_files lists them).")
    if error.status_code == 404:
        return ToolError(f"{detail}: {_REFERENCE}.")
    if error.status_code == 409:
        return ToolError(f"{detail} for this file: get_file(include=['transforms']) shows its progress.")
    if error.status_code == 400 and "options" in detail:
        return ToolError(f"{detail}. {_REFERENCE}.")
    return ToolError(detail)


async def _check(request: DecompileRequest) -> tuple[DecompileRequest, Any]:
    from web_api import main  # noqa: PLC0415  (imported late: main imports this package)

    try:
        return await main.check_decompilation(request)
    except HTTPException as e:
        raise _refused(e) from None


def _request(
    object_id: str, decompiler: str, resolve_symbols: bool, options: Mapping[str, Any] | None
) -> DecompileRequest:
    try:
        oid = UUID(str(object_id).strip())
    except ValueError:
        raise ToolError("object_id must be a file's object_id (a UUID).") from None
    if not isinstance(decompiler, str) or not _DECOMPILER_NAME.fullmatch(decompiler):
        raise ToolError(f"decompiler must be a decompiler's name: {_REFERENCE}.")
    try:
        return DecompileRequest(
            object_id=oid, decompiler=decompiler, resolve_symbols=resolve_symbols, options=dict(options or {})
        )
    except ValidationError:
        raise ToolError(
            f"options must map option names to values, both lowercase slugs (at most 16 options): {_REFERENCE}."
        ) from None


async def prepare(
    object_id: Annotated[str, Field(description="The PE, ELF or Mach-O file.", max_length=64)],
    decompiler: Annotated[str, Field(description="A decompiler's name.", max_length=32)],
    resolve_symbols: Annotated[
        bool, Field(description="Fetch a PE's PDB from the enabled symbol stores first.")
    ] = True,
    options: Annotated[
        dict[str, str] | None, Field(description="The decompiler's options; left out ones take their default.")
    ] = None,
) -> Prepared:
    request = _request(object_id, decompiler, resolve_symbols, options)
    project = await asyncio.to_thread(_file_project, request.object_id)
    if project is None:
        raise ToolError("Unknown object_id: no such file, or not one of yours (search_files lists them).")
    request, _info = await _check(request)
    if await asyncio.to_thread(_live_run, request):
        raise ToolError(
            f"A decompilation with {request.decompiler} is already queued or running for this file: "
            "get_file(include=['transforms']) shows its progress."
        )
    arguments = {
        "object_id": str(request.object_id),
        "decompiler": request.decompiler,
        "resolve_symbols": request.resolve_symbols,
        "options": dict(request.options),
    }
    symbols = ", with symbols from the symbol stores" if request.resolve_symbols else ""
    return Prepared(arguments, project, f"Decompile one file with {request.decompiler}{symbols}")


async def perform(execution: Execution, arguments: dict[str, Any]) -> Performed:
    """Start the run (auto now, or at approval) as the original caller: the route's checks again, then its placeholder
    and the request on the queue. A run of this decompiler started meanwhile is refused by the placeholder's upsert."""
    from web_api import main  # noqa: PLC0415  (imported late: main imports this package)

    request = _request(
        arguments["object_id"], arguments["decompiler"], bool(arguments["resolve_symbols"]), arguments.get("options")
    )
    request, info = await _check(request)
    try:
        started = await main.queue_decompilation(request, info)
    except HTTPException as e:
        raise _refused(e) from None
    logger.info(
        "MCP decompilation started", action_id=execution.action_id, object_id=request.object_id, decompiler=info.name
    )
    return Performed(
        {
            "status": "queued",
            "object_id": str(started.object_id),
            "decompiler": started.decompiler,
            "resolve_symbols": started.resolve_symbols,
            "options": started.options,
        },
        downstream_ref={"object_id": str(started.object_id), "decompiler": started.decompiler},
    )


# --- get_action's downstream section -------------------------------------------------------------------------------

READ_HINT = "read_file(object_id=<transform_object_id>) lists the zip's members; add member=<path> to read one."


def _run_rows(object_id: UUID, decompiler: str) -> list[tuple[Any, ...]]:
    """The file's transforms of this decompiler as the caller sees them (blocking): the run's placeholder first, then
    the newest result. Each row: transform_object_id, metadata, created_at, is the placeholder, is live."""
    from web_api import main  # noqa: PLC0415  (imported late: main imports this package)

    sql = (
        "SELECT transforms.transform_object_id, transforms.metadata, transforms.created_at, "  # noqa: S608  # a constant condition; values are parameters
        "transforms.transform_object_id = %(placeholder)s, "
        f"{main.LIVE_DECOMPILATION} "
        "FROM transforms JOIN files_enriched fe ON fe.object_id = transforms.object_id "
        "WHERE transforms.object_id = %(object_id)s AND transforms.module_name = %(module)s "
        "ORDER BY transforms.transform_object_id = %(placeholder)s DESC, transforms.transform_id DESC LIMIT 1"
    )
    with read_connection() as conn:
        return [
            tuple(row)
            for row in conn.execute(
                sql,
                {
                    "object_id": object_id,
                    "module": _module(decompiler),
                    "placeholder": decompilation_placeholder_id(object_id, decompiler),
                    "queued_stale": DECOMPILATION_QUEUED_STALE_SECONDS,
                    "running_stale": DECOMPILATION_RUNNING_STALE_SECONDS,
                },
            ).fetchall()
        ]


async def downstream(ref: Mapping[str, Any]) -> Mapping[str, Any]:
    """What became of the run a start_decompile action started: the status of the file's `decompiler:<name>`
    transform as the caller sees it now (read from the database, never guessed from the time). The placeholder while
    the run is queued or running; afterwards the run's result, completed (the zip, with the transform_object_id to
    read) or failed (its log). Never raises for a run that is gone: it says so."""
    try:
        object_id = UUID(str(ref.get("object_id")))
    except ValueError:
        return {"transform_status": "unknown", "note": "The action does not name a file."}
    decompiler = str(ref.get("decompiler") or "")
    if not _DECOMPILER_NAME.fullmatch(decompiler):
        return {"transform_status": "unknown", "note": "The action does not name a decompiler."}
    found: dict[str, Any] = {"object_id": str(object_id), "decompiler": decompiler}
    try:
        rows = await asyncio.to_thread(_run_rows, object_id, decompiler)
    except Exception as e:  # the status is extra: get_action still answers with the action itself
        logger.warning("Could not read a decompilation's status", object_id=object_id, error_type=type(e).__name__)
        return found | {"transform_status": "unavailable", "note": "The run's status could not be read just now."}
    if not rows:
        return found | {
            "transform_status": "gone",
            "note": "Neither the run nor a result of this decompiler is stored for the file now (deleted, or no "
            "longer visible to you).",
        }
    transform_object_id, metadata, created_at, is_placeholder, live = rows[0]
    metadata = metadata if isinstance(metadata, dict) else {}
    found["transform_status"] = metadata.get("status")
    if is_placeholder:
        for key in ("requested_at", "updated_at", "progress"):
            if metadata.get(key) is not None:
                found[key] = metadata[key]
        if not live:
            found["note"] = (
                "The decompiler service has not reported on this run for longer than its limit: the run was "
                "abandoned, and a new one may be started."
            )
        return found
    found["transform_object_id"] = str(transform_object_id)
    found["stored_at"] = created_at.isoformat() if hasattr(created_at, "isoformat") else created_at
    if metadata.get("status") == "completed":
        found["read_with"] = READ_HINT
    elif metadata.get("status") == "failed":
        found["error"] = metadata.get("error")
        found["read_with"] = "read_file(object_id=<transform_object_id>) reads the run's log."
    return found


def register(server: NemesisMcp) -> None:
    server.add_write_tool(
        WriteTool(name=NAME, prepare=prepare, perform=perform),
        description=(
            "Start decompiling a PE, ELF or Mach-O file; get_reference(topic='decompilers') lists the decompilers, "
            "the formats each loads and its options. Asynchronous: the decompiled project arrives later as a zip "
            "transform of the file. get_action(action_id) reports the run's status (queued, running, completed or "
            "failed) and, once completed, the transform_object_id: read_file on it lists the zip's members, and "
            "member=<path> reads one. Refused while a run of that decompiler is queued or running for the file."
        ),
        annotations=write_annotations(destructive=False, idempotent=False),
    )
