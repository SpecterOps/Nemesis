"""Archive imports: the coordinator's record of each import and the pure pieces its workflow is built from.

An import extracts an archive (ZIP, 7z, tar) or a disk image on the archive worker, batch by batch, and submits each
extracted member as a new file. file-enrichment owns it: it accepts the import (routes/imports.py, or the File
Viewer's extraction through routes/enrichments.py), creates its container_processing row, runs its workflow
(import_workflow.py) and alone writes the row and publishes the children. The worker sees no database, no pub/sub and
no lineage (common.worker_contracts).

The row is the import's durable record for everyone else: web-api waits on it for POST /containers, the Containers
page reads it through Hasura, the folder watcher asks for it through GET /imports/{id}, and
public.archive_worker_demand() counts the imports the worker still has work for.

Bounds: the workflow sets its deadline from its own clock when it starts (ARCHIVE_IMPORT_MAX_SECONDS) and stops
waiting for the worker at the deadline plus DEADLINE_GRACE. The row's deadline is later still (ROW_DEADLINE_SLACK):
ImportDeadlineSweeper, run by the workflow timeout job, fails an import whose workflow never got that far (never
scheduled, stuck, or lost), so no import stays active, and keeps the worker up, forever.
"""

from datetime import datetime, timedelta
from enum import StrEnum
from typing import Annotated, Any, Self
from uuid import UUID

import asyncpg
from common.logger import get_logger
from common.models2.api import UNKNOWN_SOURCE, AgentId, FileFilters, SourceInput, UTCDatetime
from common.models2.base import NemesisModel
from common.projects import parse_project_id
from common.worker_contracts.archive import (
    ArchiveBatchInput,
    ArchiveFormat,
    ArchiveLineage,
    ArchiveSource,
    ExtractionLimits,
    MemberFailureReason,
    MountedClaimSource,
    StoredObjectSource,
)
from common.worker_contracts.identity import WorkerActivity
from common.worker_contracts.jobs import JobEnvelope
from common.worker_contracts.limits import MAX_CLAIM_PATH_CHARS
from dapr.ext.workflow.aio import DaprWorkflowClient
from pydantic import Field, model_validator

from .extraction_report import ExtractionTally

logger = get_logger(__name__)

# The prefix of every import workflow's instance ID: archive_import.<project id>.<import id hex>. The project's ID is
# in every key Dapr stores the workflow's state under, as for the enrichment workflows (tracking_service.py)
IMPORT_WORKFLOW_NAME = "archive_import"
# After the workflow's deadline: how long it still waits for the worker's answer to a batch already running (its last
# member's upload), then discards it
DEADLINE_GRACE = timedelta(seconds=120)
# The row's deadline is the workflow's plus this: the sweep only ends imports the workflow could not end itself
ROW_DEADLINE_SLACK = 2 * DEADLINE_GRACE + timedelta(seconds=60)

# Statuses during which the archive worker still has work for the import (archive_worker_demand(), web-api's object
# key route, idx_container_processing_worker_active)
WORKER_ACTIVE = ("submitted", "processing", "extracting")
MAX_ORIGINAL_FILENAME = 255  # container_processing.original_filename


class ImportKind(StrEnum):
    UPLOAD = "upload"  # POST /containers: the upload is staged as an object of the project, deleted when done
    MOUNTED = "mounted"  # a file of the mounted folder, claimed by the folder watcher
    STORED_OBJECT = "stored_object"  # a stored file, extracted from the File Viewer (kept)


class ImportOutcome(StrEnum):
    SUCCEEDED = "succeeded"  # every member extracted
    PARTIAL = "partial"  # some members failed, or an import limit stopped it
    EMPTY = "empty"  # nothing to extract
    UNREADABLE = "unreadable"  # the archive itself can't be read
    NOT_ARCHIVE = "not_archive"  # no archive or disk image format the worker reads (a stray file, by content)
    TIMED_OUT = "timed_out"
    FAILED = "failed"  # the worker or the coordinator failed, or the worker's output was refused
    REFUSED = "refused"  # not extracted at all (nested too deeply)


# Outcomes after which the row is 'extracted' (children are enriched); the others make it 'failed'
_EXTRACTED_OUTCOMES = {ImportOutcome.SUCCEEDED, ImportOutcome.PARTIAL, ImportOutcome.EMPTY}
# Outcomes a stored file's extraction reports on the file (extraction_report.py): every outcome that asking again
# would repeat. After a worker failure or a timeout nothing is written, so the File Viewer offers the extraction again
REPORTED_OUTCOMES = _EXTRACTED_OUTCOMES | {ImportOutcome.UNREADABLE, ImportOutcome.NOT_ARCHIVE, ImportOutcome.REFUSED}


TIMED_OUT_MESSAGE = "Extraction did not finish within the import's time limit"
NOT_ARCHIVE_MESSAGE = "The file is not an archive or disk image that can be extracted"


def import_workflow_id(project_id: UUID, import_id: UUID) -> str:
    return f"{IMPORT_WORKFLOW_NAME}.{project_id}.{import_id.hex}"


def container_type(archive_format: ArchiveFormat | None) -> str:
    """container_processing.container_type for an import of ARCHIVE_FORMAT (None: the worker decides by content)."""
    return (
        {
            ArchiveFormat.ZIP: "zip",
            ArchiveFormat.SEVEN_ZIP: "7z",
            ArchiveFormat.TAR: "tar",
            ArchiveFormat.DISK_IMAGE: "dd_image",
        }.get(archive_format, "unknown")
        if archive_format
        else "unknown"
    )


# --- requests ---


class ImportRequest(NemesisModel):
    """POST /imports: an upload staged by web-api, or a file the folder watcher claimed. IMPORT_ID is the caller's
    (stable: a repeated request with the same ID is the same import)."""

    import_id: UUID
    kind: ImportKind
    # One of the two: the project's ID, or (the folder watcher's configuration) its ID or name
    project_id: UUID | None = None
    project: Annotated[str, Field(min_length=1, max_length=255)] | None = None
    agent_id: AgentId
    source: SourceInput = UNKNOWN_SOURCE  # omitted or null: UNKNOWN_SOURCE
    timestamp: UTCDatetime | None = None
    # The archive's path on its original system: its members' paths are this, "!/", then their path inside it
    # (common.container_paths)
    path: Annotated[str, Field(min_length=1, max_length=4096)]
    original_filename: Annotated[str, Field(min_length=1, max_length=MAX_ORIGINAL_FILENAME)]
    original_size: Annotated[int, Field(ge=0)]
    object_id: UUID | None = None  # an upload's staged object
    claim_path: Annotated[str, Field(min_length=1, max_length=MAX_CLAIM_PATH_CHARS)] | None = None  # mounted
    file_filters: FileFilters | None = None
    archive_sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")] | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if (self.project_id is None) == (self.project is None):
            raise ValueError("give either project_id or project")
        if self.kind == ImportKind.UPLOAD and (self.object_id is None or self.claim_path is not None):
            raise ValueError("an upload names its staged object_id")
        if self.kind == ImportKind.MOUNTED and (self.claim_path is None or self.object_id is not None):
            raise ValueError("a mounted import names its claim_path")
        if self.kind == ImportKind.STORED_OBJECT:
            raise ValueError("stored files are extracted from the File Viewer (POST /enrichments/container_contents)")
        if "\x00" in self.path:
            raise ValueError("path must not contain NUL")
        return self

    def archive_source(self) -> ArchiveSource:
        if self.kind == ImportKind.MOUNTED:
            assert self.claim_path is not None
            return MountedClaimSource(claim_path=self.claim_path)
        assert self.object_id is not None
        return StoredObjectSource(object_id=self.object_id)


class ImportStatus(NemesisModel):
    """GET /imports/{id}: what the import's row says."""

    import_id: UUID
    project_id: UUID
    kind: ImportKind
    status: str
    outcome: ImportOutcome | None = None
    error_message: str | None = None
    total_files_extracted: int = 0
    total_bytes_extracted: int = 0
    members_failed: int = 0
    workflow_id: str | None = None

    @property
    def extraction_ended(self) -> bool:
        """The worker has nothing more to do for it (its outcome is final)."""
        return self.status not in WORKER_ACTIVE


# --- the workflow's input ---


class ImportWorkflowInput(NemesisModel):
    """The import workflow's input, and its state across continue_as_new: DEADLINE is set by the first run (from the
    workflow's clock), SEQUENCE and CURSOR say where the next batch starts."""

    import_id: UUID
    kind: ImportKind
    lineage: ArchiveLineage
    source: ArchiveSource
    archive_format: ArchiveFormat | None = None
    file_filters: FileFilters | None = None
    limits: ExtractionLimits = Field(default_factory=ExtractionLimits)
    archive_sha256: str | None = None
    deadline: UTCDatetime | None = None
    sequence: int = 0
    cursor: str | None = None
    # A stored file's extraction: the report so far (None for the other kinds, which write no report)
    report: ExtractionTally | None = None

    def batch_input(self, workflow_id: str) -> ArchiveBatchInput:
        """The next batch's activity input (pure: the same state gives the same job, and the same job ID)."""
        if self.deadline is None:
            raise ValueError("the import has not started")
        job = JobEnvelope.create(
            workflow_id=workflow_id,
            activity=WorkerActivity.EXTRACT_ARCHIVE_BATCH,
            project_id=self.lineage.project_id,
            object_id=self.source.object_id if isinstance(self.source, StoredObjectSource) else None,
            deadline=self.deadline,
            sequence=self.sequence,
        )
        return ArchiveBatchInput(
            job=job,
            import_id=self.import_id,
            source=self.source,
            cursor=self.cursor,
            file_filters=self.file_filters,
            archive_format=self.archive_format,
            limits=self.limits,
            archive_sha256=self.archive_sha256,
        )


def outcome_of(
    *, members: int, failed: int, limit_reached: str | None, archive_failure: str | None
) -> tuple[ImportOutcome, str | None]:
    """How a finished extraction ended, and the error message the row shows (fixed text and numbers only: nothing the
    worker wrote)."""
    if archive_failure == MemberFailureReason.NOT_AN_ARCHIVE:
        return ImportOutcome.NOT_ARCHIVE, NOT_ARCHIVE_MESSAGE
    if archive_failure is not None:
        return ImportOutcome.UNREADABLE, f"The container could not be read ({archive_failure})"
    problems = []
    if failed:
        problems.append(f"{failed} file(s) could not be extracted")
    if limit_reached is not None:
        problems.append(f"extraction stopped at the import's {limit_reached} limit")
    if problems:
        return ImportOutcome.PARTIAL, "; ".join(problems)
    if members == 0:
        return ImportOutcome.EMPTY, "No files were extracted from the container"
    return ImportOutcome.SUCCEEDED, None


# --- the row ---

_STATUS_COLUMNS = """
    container_id, project_id, import_kind, status, outcome, error_message, total_files_extracted,
    total_bytes_extracted, members_failed, workflow_id
"""


def _status(row: Any) -> ImportStatus:
    return ImportStatus(
        import_id=row["container_id"],
        project_id=row["project_id"],
        kind=ImportKind(row["import_kind"]),
        status=row["status"],
        outcome=ImportOutcome(row["outcome"]) if row["outcome"] else None,
        error_message=row["error_message"],
        total_files_extracted=row["total_files_extracted"],
        total_bytes_extracted=row["total_bytes_extracted"],
        members_failed=row["members_failed"],
        workflow_id=row["workflow_id"],
    )


async def get_import(pool: asyncpg.Pool, import_id: UUID) -> ImportStatus | None:
    row = await pool.fetchrow(
        f"SELECT {_STATUS_COLUMNS} FROM container_processing WHERE container_id = $1",  # noqa: S608  # constant
        import_id,
    )
    return _status(row) if row else None


async def get_active_stored_import(pool: asyncpg.Pool, object_id: UUID) -> ImportStatus | None:
    """The extraction of stored file OBJECT_ID still running, if any (idx_container_processing_stored_active allows
    one)."""
    row = await pool.fetchrow(
        f"""
        SELECT {_STATUS_COLUMNS} FROM container_processing
        WHERE source_object_id = $1 AND import_kind = 'stored_object'
          AND status IN ('submitted', 'processing', 'extracting')
        """,  # noqa: S608  # constant
        object_id,
    )
    return _status(row) if row else None


async def create_import(
    pool: asyncpg.Pool,
    *,
    workflow_input: ImportWorkflowInput,
    original_filename: str,
    original_size: int,
    workflow_id: str,
    row_deadline: datetime,
) -> bool:
    """Insert the import's row; False when it already exists (a repeated request). The closed-project fence refuses
    it for a closed project (NM001)."""
    lineage = workflow_input.lineage
    source = workflow_input.source
    result = await pool.execute(
        """
        INSERT INTO container_processing (
            container_id, container_type, import_kind, source_object_id, claim_path, original_filename,
            original_size, agent_id, source, project_id, status, workflow_id, deadline, processing_started_at,
            container_path
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'submitted', $11, $12, now(), $13)
        ON CONFLICT (container_id) DO NOTHING
        """,
        workflow_input.import_id,
        container_type(workflow_input.archive_format),
        workflow_input.kind.value,
        source.object_id if isinstance(source, StoredObjectSource) else None,
        source.claim_path if isinstance(source, MountedClaimSource) else None,
        original_filename[:MAX_ORIGINAL_FILENAME],
        original_size,
        lineage.agent_id,
        lineage.source,
        lineage.project_id,
        workflow_id,
        row_deadline,
        lineage.container_path,
    )
    return result == "INSERT 0 1"


async def mark_started(pool: asyncpg.Pool, import_id: UUID, row_deadline: datetime) -> bool:
    """The workflow started: 'processing', with the deadline its clock set. False when the row is gone or already
    past the start (a repeated activity)."""
    result = await pool.execute(
        """
        UPDATE container_processing SET status = 'processing', deadline = $2
        WHERE container_id = $1 AND status = 'submitted'
        """,
        import_id,
        row_deadline,
    )
    return result == "UPDATE 1"


async def record_batch(
    conn: asyncpg.Connection,
    import_id: UUID,
    sequence: int,
    *,
    members: int,
    member_bytes: int,
    failed: int,
    skipped: int,
) -> bool:
    """Count batch SEQUENCE in, once: True when this call counted it, False when it was counted before."""
    result = await conn.execute(
        """
        UPDATE container_processing
        SET batches_committed = $2 + 1,
            total_files_extracted = total_files_extracted + $3,
            workflows_total = workflows_total + $3,
            total_bytes_extracted = total_bytes_extracted + $4,
            members_failed = members_failed + $5,
            members_skipped = members_skipped + $6,
            status = CASE WHEN status IN ('submitted', 'processing') THEN 'extracting' ELSE status END
        WHERE container_id = $1 AND batches_committed = $2
        """,
        import_id,
        sequence,
        members,
        member_bytes,
        failed,
        skipped,
    )
    return result == "UPDATE 1"


async def batches_committed(pool: asyncpg.Pool, import_id: UUID) -> int | None:
    return await pool.fetchval("SELECT batches_committed FROM container_processing WHERE container_id = $1", import_id)


async def finish_import(pool: asyncpg.Pool, import_id: UUID, outcome: ImportOutcome, error_message: str | None) -> bool:
    """Record how the extraction ended, once (a repeated call or a late one leaves the first outcome). A successful
    extraction becomes 'extracted', or 'workflows_complete' when every child's enrichment has already ended."""
    if outcome in _EXTRACTED_OUTCOMES:
        sql = """
            UPDATE container_processing
            SET outcome = $2, error_message = $3,
                status = CASE WHEN workflows_completed + workflows_failed >= workflows_total
                              THEN 'workflows_complete' ELSE 'extracted' END,
                processing_completed_at = CASE WHEN workflows_completed + workflows_failed >= workflows_total
                                               THEN now() ELSE processing_completed_at END
            WHERE container_id = $1 AND status IN ('submitted', 'processing', 'extracting')
        """
    else:
        sql = """
            UPDATE container_processing
            SET outcome = $2, error_message = $3, status = 'failed', processing_completed_at = now()
            WHERE container_id = $1 AND status IN ('submitted', 'processing', 'extracting')
        """
    result = await pool.execute(sql, import_id, outcome.value, error_message)
    return result == "UPDATE 1"


async def record_child_completion(
    conn: asyncpg.Connection, import_id: UUID, *, completed: bool, file_size: int
) -> None:
    """A child's enrichment workflow ended: count it, and complete the import when it was the last one after the
    extraction ended. One statement, so it can't race finish_import."""
    await conn.execute(
        """
        UPDATE container_processing
        SET workflows_completed = workflows_completed + CASE WHEN $2 THEN 1 ELSE 0 END,
            workflows_failed = workflows_failed + CASE WHEN $2 THEN 0 ELSE 1 END,
            total_bytes_processed = total_bytes_processed + CASE WHEN $2 THEN $3 ELSE 0 END,
            status = CASE WHEN status = 'extracted' AND workflows_completed + workflows_failed + 1 >= workflows_total
                          THEN 'workflows_complete' ELSE status END,
            processing_completed_at = CASE
                WHEN status = 'extracted' AND workflows_completed + workflows_failed + 1 >= workflows_total
                THEN now() ELSE processing_completed_at END
        WHERE container_id = $1
        """,
        import_id,
        completed,
        file_size,
    )


async def project_state(pool: asyncpg.Pool, project_id: UUID) -> str | None:
    return await pool.fetchval("SELECT state FROM projects WHERE id = $1", project_id)


async def resolve_project(pool: asyncpg.Pool, project_id: UUID | None, project: str | None) -> tuple[UUID, str] | None:
    """(id, state) of the project named by its ID, or by PROJECT (an ID, or a name in any case); None when there is
    no such project."""
    wanted = project_id if project_id is not None else parse_project_id(project)
    if wanted is not None:
        row = await pool.fetchrow("SELECT id, state FROM projects WHERE id = $1", wanted)
    elif project is not None:
        row = await pool.fetchrow("SELECT id, state FROM projects WHERE lower(name) = lower($1)", project.strip())
    else:
        row = None
    return (row["id"], row["state"]) if row else None


# --- the bound ---

_OVERDUE_SQL = """
    SELECT container_id, project_id, import_kind, source_object_id, workflow_id
    FROM container_processing
    WHERE status IN ('submitted', 'processing', 'extracting') AND deadline < now()
    ORDER BY deadline
    LIMIT $1
"""


class ImportDeadlineSweeper:
    """Fails the imports still active past their row's deadline: terminates their workflow, deletes the staged upload
    and marks them timed out. Run by the workflow timeout job (common.workflows.timeouts, app.state.extra_timeout_sweepers).
    Doing it twice is harmless: terminating an ended workflow fails quietly and finish_import changes a row once."""

    def __init__(self, pool: asyncpg.Pool, workflow_client: DaprWorkflowClient, storage: Any, page_size: int = 50):
        self._pool = pool
        self._workflow_client = workflow_client
        self._storage = storage
        self._page_size = page_size

    async def sweep(self) -> int:
        rows = await self._pool.fetch(_OVERDUE_SQL, self._page_size)
        ended = 0
        for row in rows:
            if await self._end(row):
                ended += 1
        if ended:
            logger.warning("Ended archive imports past their deadline", count=ended)
        return ended

    async def _end(self, row: Any) -> bool:
        import_id, project_id, workflow_id = row["container_id"], row["project_id"], row["workflow_id"]
        if workflow_id:
            try:
                await self._workflow_client.terminate_workflow(workflow_id)
            except Exception as e:  # noqa: BLE001 - gone, finished or never scheduled: the row is ended all the same
                logger.info(
                    "Could not terminate an overdue import's workflow", import_id=import_id, error=type(e).__name__
                )
        # The staged members of a batch in flight are left alone: its commit may have published some of them
        if row["import_kind"] == ImportKind.UPLOAD and row["source_object_id"] is not None:
            try:
                await self._storage.delete_object(row["source_object_id"], project_id=project_id)
            except Exception as e:  # noqa: BLE001 - left to the project's retention
                logger.warning(
                    "Could not delete an overdue import's upload", import_id=import_id, error=type(e).__name__
                )
        try:
            return await finish_import(self._pool, import_id, ImportOutcome.TIMED_OUT, TIMED_OUT_MESSAGE)
        except Exception as e:  # noqa: BLE001 - a closed project's row can't change; its expunge deletes it
            logger.warning("Could not mark an overdue import", import_id=import_id, error=type(e).__name__)
            return False
