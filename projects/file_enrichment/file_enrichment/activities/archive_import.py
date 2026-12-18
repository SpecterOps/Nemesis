"""The coordinator's activities of an archive import (import_workflow.py): start it, commit each batch the archive
worker extracted, discard a batch whose output is not used, and finish it.

Committing is safe to repeat (Dapr runs activities at least once). The children are published first, each with its
stable submission ID, so a repeat publishes the same messages again and admission on new_file starts one workflow per
submission. The batch is then counted in the row, at most once (batches_committed is the batch's number only until it
is counted). A publish that fails fails the activity, for Dapr to retry it: no staged member is deleted then, because
an earlier publish of it may have been accepted. Only objects no member refers to, and the members of output that was
refused, are deleted: those were never published.

Finishing a stored file's extraction also writes its report on the file (extraction_report.py) when the recorded
outcome is one of REPORTED_OUTCOMES: the container_contents enrichment row and its extraction_summary transform,
through the same result writer as module results. Safe to repeat: the report's object ID is the import's, and the
row and transform are replaced.
"""

import asyncio
from typing import Any
from uuid import UUID

import asyncpg
import file_enrichment.global_vars as global_vars
from common.helpers import as_uuid
from common.logger import get_logger
from common.models2.api import ensure_utc_datetime
from common.project_gate import is_closed_project_error
from common.queues import FILES_NEW_FILE_TOPIC, FILES_PUBSUB
from common.worker_contracts.archive import (
    ArchiveBatchInput,
    ArchiveBatchOutput,
    ArchiveLineage,
    child_file,
    member_objects_of_discarded_batch,
    unreferenced_member_objects,
    validate_archive_batch,
)
from common.worker_contracts.base import ContractViolation, parse_output
from common.workflows.setup import workflow_activity
from dapr.ext.workflow.workflow_activity_context import WorkflowActivityContext

from ..archive_import import (
    REPORTED_OUTCOMES,
    ImportKind,
    ImportOutcome,
    batches_committed,
    finish_import,
    mark_started,
    outcome_of,
    project_state,
    record_batch,
)
from ..extraction_report import (
    REPORT_MODULE,
    ExtractionTally,
    batch_report,
    render_report,
    report_result,
    summary_object_id,
)
from ..transforms_store import store_result

logger = get_logger(__name__)

# Children published at once: each waits for the broker's confirmation
PUBLISH_CONCURRENCY = 32


def _pool():
    if global_vars.asyncpg_pool is None:
        raise RuntimeError("the database pool is not initialized")
    return global_vars.asyncpg_pool


async def _delete_staged(object_ids: list, project_id: Any, what: str) -> None:
    """Best effort: a staged object left behind is deleted with its project."""
    if not object_ids:
        return
    try:
        await global_vars.storage.delete_objects(object_ids, project_id=project_id)
    except Exception as e:
        logger.warning("Could not delete staged archive members", what=what, error=type(e).__name__)


@workflow_activity
async def start_archive_import(ctx: WorkflowActivityContext, activity_input: dict) -> dict:
    """The workflow started: the row becomes 'processing' with the deadline the workflow's clock set. Returns
    {"status": "ok" | "closed" | "gone"}: a closed project (or a row its expunge already deleted) is not extracted."""
    pool = _pool()
    import_id = as_uuid(activity_input["import_id"])
    state = await project_state(pool, as_uuid(activity_input["project_id"]))
    if state != "active":
        logger.info("Not starting an import of a closed project", import_id=import_id)
        return {"status": "closed"}
    try:
        started = await mark_started(pool, import_id, ensure_utc_datetime(activity_input["row_deadline"]))
    except Exception as e:
        if is_closed_project_error(e):
            return {"status": "closed"}
        raise
    if not started and await batches_committed(pool, import_id) is None:
        return {"status": "gone"}
    return {"status": "ok"}


async def _publish_children(lineage: ArchiveLineage, output: ArchiveBatchOutput) -> None:
    client = global_vars.get_dapr_client()
    limit = asyncio.Semaphore(PUBLISH_CONCURRENCY)

    async def publish(member) -> None:
        message = child_file(lineage, member).model_dump_json(exclude_none=True)
        async with limit:
            # The files component has publisher confirms: this returns once the broker has the message
            await client.publish_event(
                pubsub_name=FILES_PUBSUB,
                topic_name=FILES_NEW_FILE_TOPIC,
                data=message,
                data_content_type="application/json",
            )

    await asyncio.gather(*(publish(member) for member in output.members))


@workflow_activity
async def commit_archive_batch(ctx: WorkflowActivityContext, activity_input: dict) -> dict:
    """Validate a batch the worker returned, publish its members and count it. Returns {"status": "ok", "done",
    "next_cursor", "limit_reached", "archive_failure"} (with "report", the batch's part of a stored file's report, when
    "report_room" is given), or {"status": "violation", "error"} (the output was refused and its members deleted), or
    {"status": "closed"} (the project takes no more data: nothing is published)."""
    pool = _pool()
    job = ArchiveBatchInput.model_validate(activity_input["job"])
    lineage = ArchiveLineage.model_validate(activity_input["lineage"])
    project_id = job.job.project_id
    try:
        output = parse_output(ArchiveBatchOutput, activity_input["output"], "output")
        validate_archive_batch(job, output)
    except ContractViolation as e:
        logger.warning(
            "Refused an archive batch",
            import_id=job.import_id,
            sequence=job.job.sequence,
            violations=sorted(code.value for code in e.codes),
        )
        await _delete_staged(member_objects_of_discarded_batch(job), project_id, "refused batch")
        return {"status": "violation", "error": str(e)}

    if await project_state(pool, project_id) != "active":
        return {"status": "closed"}
    committed = await batches_committed(pool, job.import_id)
    if committed is None:
        return {"status": "closed"}  # deleted with its project
    if committed < job.job.sequence:
        raise RuntimeError("an earlier batch of this import was not committed")

    if committed == job.job.sequence:
        await _publish_children(lineage, output)
        try:
            async with pool.acquire() as conn:
                await record_batch(
                    conn,
                    job.import_id,
                    job.job.sequence,
                    members=len(output.members),
                    member_bytes=sum(member.size for member in output.members),
                    failed=output.failed,
                    skipped=output.skipped_by_filter + output.skipped_empty,
                )
        except Exception as e:
            if is_closed_project_error(e):
                return {"status": "closed"}
            raise
    # Never published, whichever attempt staged them
    await _delete_staged(unreferenced_member_objects(job, output), project_id, "unused slots")
    logger.info(
        "Committed an archive batch",
        import_id=job.import_id,
        sequence=job.job.sequence,
        members=len(output.members),
        failed=output.failed,
        done=output.done,
    )
    result: dict[str, Any] = {
        "status": "ok",
        "done": output.done,
        "next_cursor": output.next_cursor,
        "limit_reached": output.limit_reached,
        "archive_failure": output.archive_failure.value if output.archive_failure else None,
    }
    if (room := activity_input.get("report_room")) is not None:
        report = batch_report(output, path_room=int(room["paths"]), failure_room=int(room["failures"]))
        result["report"] = report.model_dump(mode="json")
    return result


@workflow_activity
async def discard_archive_batch(ctx: WorkflowActivityContext, activity_input: dict) -> None:
    """Delete everything a batch may have staged, for a batch whose output is not committed (the worker failed it, or
    the import's deadline passed first). Only called when no commit of the batch was attempted."""
    job = ArchiveBatchInput.model_validate(activity_input["job"])
    await _delete_staged(member_objects_of_discarded_batch(job), job.job.project_id, "discarded batch")


@workflow_activity
async def finish_archive_import(ctx: WorkflowActivityContext, activity_input: dict) -> dict:
    """Record how the import ended, after deleting what it no longer needs (an upload's staged archive), so the
    import stays active, and the archive worker may read the project, until its cleanup is done.

    "outcome" given: that outcome. Not given: the extraction finished, and the outcome follows from its totals and
    the last batch's "limit_reached" and "archive_failure"."""
    pool = _pool()
    import_id = as_uuid(activity_input["import_id"])
    project_id = as_uuid(activity_input["project_id"])
    if activity_input.get("kind") == ImportKind.UPLOAD and activity_input.get("source_object_id"):
        try:
            await global_vars.storage.delete_object(as_uuid(activity_input["source_object_id"]), project_id=project_id)
        except Exception as e:
            logger.warning("Could not delete an import's uploaded archive", import_id=import_id, error=type(e).__name__)

    if activity_input.get("outcome"):
        outcome, message = ImportOutcome(activity_input["outcome"]), activity_input.get("error_message")
    else:
        row = await pool.fetchrow(
            "SELECT total_files_extracted, members_failed FROM container_processing WHERE container_id = $1", import_id
        )
        if row is None:
            return {"outcome": None}
        outcome, message = outcome_of(
            members=row["total_files_extracted"],
            failed=row["members_failed"],
            limit_reached=activity_input.get("limit_reached"),
            archive_failure=activity_input.get("archive_failure"),
        )
    try:
        await finish_import(pool, import_id, outcome, message)
    except Exception as e:
        if not is_closed_project_error(e):
            raise
        return {"outcome": outcome.value}  # nothing more is written for a closed project
    if activity_input.get("kind") == ImportKind.STORED_OBJECT and activity_input.get("report") is not None:
        await _store_report(
            import_id,
            project_id,
            as_uuid(activity_input["source_object_id"]),
            ExtractionTally.model_validate(activity_input["report"]),
        )
    logger.info("Archive import ended", import_id=import_id, outcome=outcome.value)
    return {"outcome": outcome.value}


async def _store_report(import_id: UUID, project_id: UUID, file_id: UUID, tally: ExtractionTally) -> None:
    """Write a stored file's extraction report on the file, for the outcome the row recorded (the first one: a late
    or repeated finish may have asked for another)."""
    pool = _pool()
    row = await pool.fetchrow(
        "SELECT outcome, error_message FROM container_processing WHERE container_id = $1", import_id
    )
    if row is None or row["outcome"] is None or ImportOutcome(row["outcome"]) not in REPORTED_OUTCOMES:
        return
    summary_id = summary_object_id(import_id)
    markdown = render_report(tally, message=row["error_message"])
    result = report_result(tally, import_id=import_id, outcome=row["outcome"], summary_id=summary_id)
    try:
        await global_vars.storage.upload(markdown.encode("utf-8"), project_id=project_id, object_id=summary_id)
        await store_result(
            pool,
            global_vars.storage,
            file_id,
            REPORT_MODULE,
            result,
            delete_uploads_on_failure=True,
            project_id=project_id,
        )
    except Exception as e:
        # The project closed, or the file was deleted, since: there is nothing to report on. Anything else is retried
        if is_closed_project_error(e) or isinstance(e, asyncpg.ForeignKeyViolationError):
            logger.info("Not storing an extraction report", import_id=import_id, error=type(e).__name__)
            return
        raise
    logger.info("Stored an extraction report", import_id=import_id, object_id=file_id, outcome=row["outcome"])
