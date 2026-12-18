"""Archive imports, through Dapr service invocation: POST /imports (web-api's container uploads, the folder watcher's
claimed files), GET /imports/{id} (their outcome) and GET /imports/project-state/{id} (the folder watcher's
expunge). Only this service's own sidecar may call them (its app token, APP_API_TOKEN), and its Dapr configuration
admits web-api and folder-watcher for them.

Starting an import is safe to repeat with the same import ID: the row is created once and the workflow's instance ID
is derived from the import ID, so a caller that lost the answer (or restarted) asks again and gets the same import.

A refusal because the project is closed names the project's ID (project_id beside detail): the folder watcher, which
knows a project only by the name in a config, keeps the file in that project's failed folder, which the project's
expunge deletes. Only these two trusted callers can reach the route; web-api passes on only detail.
"""

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import asyncpg
import file_enrichment.global_vars as global_vars
from common.auth.deps import require_sidecar
from common.logger import get_logger
from common.project_gate import is_closed_project_error
from common.state_helpers import get_file_enriched_async
from common.worker_contracts.archive import (
    ArchiveLineage,
    ExtractionLimits,
    StoredObjectSource,
    archive_format_from_name,
)
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from ..archive_import import (
    ROW_DEADLINE_SLACK,
    ImportKind,
    ImportRequest,
    ImportStatus,
    ImportWorkflowInput,
    create_import,
    get_active_stored_import,
    get_import,
    import_workflow_id,
    project_state,
    resolve_project,
)
from ..extraction_report import ExtractionTally
from ..settings import get_settings

logger = get_logger(__name__)

router = APIRouter(prefix="/imports", tags=["imports"], dependencies=[Depends(require_sidecar)])

# Scheduling the workflow may wait for the sidecar; the row's deadline leaves room for a late start
SCHEDULE_SLACK = timedelta(minutes=5)
PROJECT_CLOSED = "The project takes no new data"
# The unique index that allows one running extraction per stored file
STORED_ACTIVE_INDEX = "idx_container_processing_stored_active"


class ImportUnavailable(Exception):
    """The import's workflow could not be scheduled now (the row stays 'submitted'; asking again retries)."""


class ProjectClosed(Exception):
    """The project takes no new data."""


class ImportConflict(Exception):
    """The import ID is already used by an import of another project."""


def _pool():
    if global_vars.asyncpg_pool is None:
        raise HTTPException(status_code=503, detail="file-enrichment is not initialized")
    return global_vars.asyncpg_pool


async def _schedule(workflow_id: str, workflow_input: ImportWorkflowInput) -> None:
    from ..import_workflow import archive_import_workflow

    client = global_vars.async_workflow_client
    assert client is not None
    try:
        # The first activity is the coordinator's own, so this does not wait for an archive worker to start
        await client.schedule_new_workflow(
            workflow=archive_import_workflow,
            instance_id=workflow_id,
            input=workflow_input.model_dump(mode="json"),
        )
    except Exception as e:
        try:
            exists = await client.get_workflow_state(workflow_id, fetch_payloads=False) is not None
        except Exception:
            exists = False
        if not exists:
            logger.warning("Could not schedule an import workflow", workflow_id=workflow_id, error=type(e).__name__)
            raise ImportUnavailable from e


async def start_import(
    workflow_input: ImportWorkflowInput, *, original_filename: str, original_size: int
) -> ImportStatus:
    """Create the import (once) and make sure its workflow is scheduled; returns its status. Raises ProjectClosed,
    ImportConflict, ImportUnavailable."""
    pool = _pool()
    project_id = workflow_input.lineage.project_id
    workflow_id = import_workflow_id(project_id, workflow_input.import_id)
    row_deadline = (
        datetime.now(UTC)
        + timedelta(seconds=get_settings().archive_import_max_seconds)
        + ROW_DEADLINE_SLACK
        + SCHEDULE_SLACK
    )
    try:
        await create_import(
            pool,
            workflow_input=workflow_input,
            original_filename=original_filename,
            original_size=original_size,
            workflow_id=workflow_id,
            row_deadline=row_deadline,
        )
    except Exception as e:
        if is_closed_project_error(e):
            raise ProjectClosed from e
        raise
    status = await get_import(pool, workflow_input.import_id)
    if status is None:
        raise ImportUnavailable  # deleted at once by an expunge
    if status.project_id != project_id or status.kind != workflow_input.kind:
        raise ImportConflict
    if status.status == "submitted":
        # Its workflow has not started (or not been scheduled yet): scheduling again is refused if it exists
        await _schedule(workflow_id, workflow_input)
    return status


def _project_closed(project_id: UUID) -> JSONResponse:
    return JSONResponse(status_code=409, content={"detail": PROJECT_CLOSED, "project_id": str(project_id)})


@router.post("", response_model=ImportStatus, responses={409: {"description": "Project closed, or import ID taken"}})
async def submit_import(request: ImportRequest) -> ImportStatus | JSONResponse:
    """Start (or find again) the import REQUEST describes."""
    pool = _pool()
    project = await resolve_project(pool, request.project_id, request.project)
    if project is None:
        raise HTTPException(status_code=404, detail="No such project")
    project_id, state = project
    if state != "active":
        return _project_closed(project_id)
    lineage = ArchiveLineage(
        import_id=request.import_id,
        project_id=project_id,
        agent_id=request.agent_id,
        source=request.source,
        timestamp=request.timestamp or datetime.now(UTC),
        container_path=request.path,
    )
    workflow_input = ImportWorkflowInput(
        import_id=request.import_id,
        kind=request.kind,
        lineage=lineage,
        source=request.archive_source(),
        archive_format=archive_format_from_name(request.original_filename),
        file_filters=request.file_filters,
        archive_sha256=request.archive_sha256,
    )
    try:
        status = await start_import(
            workflow_input, original_filename=request.original_filename, original_size=request.original_size
        )
    except ProjectClosed:
        return _project_closed(project_id)
    except ImportConflict:
        raise HTTPException(status_code=409, detail="This import ID belongs to another import") from None
    except ImportUnavailable:
        raise HTTPException(status_code=503, detail="The import could not be started now; try again") from None
    logger.info("Accepted an archive import", import_id=request.import_id, kind=request.kind.value)
    return status


@router.get("/{import_id}", response_model=ImportStatus)
async def import_status(import_id: UUID) -> ImportStatus:
    status = await get_import(_pool(), import_id)
    if status is None:
        raise HTTPException(status_code=404, detail="No such import")
    return status


class ProjectStateResponse(BaseModel):
    state: str | None


@router.get("/project-state/{project_id}", response_model=ProjectStateResponse)
async def import_project_state(project_id: UUID) -> ProjectStateResponse:
    """A project's state (None: no such project), for the folder watcher's expunge route, which acts only on a
    project that is no longer active."""
    return ProjectStateResponse(state=await project_state(_pool(), project_id))


async def start_stored_import(object_id: UUID) -> tuple[ImportStatus, bool]:
    """Extract a stored file (the File Viewer's "Extract / Process Container Contents"): an import of the stored
    object, its members children of the file. Returns (the import, whether this call started it): while an extraction
    of the file runs, asking again returns that one. Once it has ended, asking again extracts the file again (the
    File Viewer offers it only when the last one left no report). Raises LookupError for an unknown file, and
    start_import's errors."""
    pool = _pool()
    if not await pool.fetchval("SELECT 1 FROM files_enriched WHERE object_id = $1", object_id):
        raise LookupError("no such file")
    running = await get_active_stored_import(pool, object_id)
    if running is not None:
        return running, False
    file = await get_file_enriched_async(object_id, pool)
    import_id = uuid4()
    lineage = ArchiveLineage(
        import_id=import_id,
        project_id=file.project_id,
        agent_id=file.agent_id,
        source=file.source,
        timestamp=file.timestamp,
        # Its members' paths start with the file's (common.container_paths); a file with no path stands by its name
        container_path=file.path if file.path.strip("/") else file.file_name,
        originating_object_id=object_id,
        nesting_level=file.nesting_level or 0,
    )
    workflow_input = ImportWorkflowInput(
        import_id=import_id,
        kind=ImportKind.STORED_OBJECT,
        lineage=lineage,
        source=StoredObjectSource(object_id=object_id),
        archive_format=archive_format_from_name(file.file_name),
        limits=ExtractionLimits(max_total_bytes=get_settings().stored_archive_max_extracted_bytes),
        archive_sha256=file.hashes.sha256.lower() if file.hashes and file.hashes.sha256 else None,
        report=ExtractionTally(),
    )
    try:
        return await start_import(workflow_input, original_filename=file.file_name, original_size=file.size), True
    except asyncpg.UniqueViolationError as e:
        # Another request started one between the lookup above and this insert: that one is the extraction
        if getattr(e, "constraint_name", None) != STORED_ACTIVE_INDEX:
            raise
    running = await get_active_stored_import(pool, object_id)
    if running is None:
        raise ImportUnavailable  # it ended in between: asking again starts a new one
    return running, False
