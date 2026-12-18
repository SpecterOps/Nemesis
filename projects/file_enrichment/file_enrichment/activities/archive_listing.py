"""The coordinator's side of an archive's listing (the "container" module): the archive worker parses it
(WorkerActivity.LIST_ARCHIVE, the module-run contract with container_analyzer only), the coordinator prepares the job
and validates and stores the result the way a module result is stored (enrichments row "container", its markdown
transform). See import_workflow.archive_listing_workflow.

While the listing runs it counts as archive-worker demand (archive_worker_requests, keyed by the job ID), so a worker
scaled to zero is started for it, and the worker may read the project's objects.
"""

from datetime import timedelta
from uuid import UUID

import file_enrichment.global_vars as global_vars
from common.helpers import as_uuid, is_container
from common.logger import get_logger
from common.models2.api import ensure_utc_datetime
from common.state_helpers import get_file_enriched_async
from common.worker_contracts.base import ContractViolation, parse_output
from common.worker_contracts.identity import WorkerActivity, module_result_object_id
from common.worker_contracts.jobs import JobEnvelope
from common.worker_contracts.limits import MAX_STAGED_RESULT_BYTES
from common.worker_contracts.module_run import (
    ModuleOutcome,
    ModuleRunInput,
    ModuleRunManifest,
    parse_staged_module_result,
    staged_objects_after_commit,
    staged_objects_of_discarded_job,
    validate_module_run_manifest,
)
from common.workflows.setup import workflow_activity
from dapr.ext.workflow.workflow_activity_context import WorkflowActivityContext

from ..transforms_store import store_result
from .enrichment_modules import record_module_outcome

logger = get_logger(__name__)

# The module's name where results are stored and tracked (enrichments.module_name, workflows.enrichments_*), as
# before the listing moved to the archive worker; the worker runs it as container_analyzer
LISTING_MODULE_KEY = "container"
WORKER_LISTING_MODULE = "container_analyzer"
# How a listing the archive worker did not answer in time is recorded (enrichments_failure "container:<reason>")
ABANDONED_REASON = "timed out waiting for the archive worker"
# A demand row outlives the listing's deadline by this much at most, if nothing removes it
DEMAND_SLACK = timedelta(seconds=60)


def _pool():
    if global_vars.asyncpg_pool is None:
        raise RuntimeError("the database pool is not initialized")
    return global_vars.asyncpg_pool


async def _remove_demand(job_id: UUID) -> None:
    try:
        await _pool().execute("DELETE FROM archive_worker_requests WHERE request_id = $1", job_id)
    except Exception as e:  # noqa: BLE001 - it expires on its own
        logger.warning("Could not remove an archive listing's demand", error=type(e).__name__)


@workflow_activity
async def prepare_archive_listing(ctx: WorkflowActivityContext, activity_input: dict) -> dict | None:
    """The listing job for the file (activity_input: object_id, deadline from the workflow's clock), or None when
    the file is not an archive. Registers the job as archive-worker demand before the worker is asked."""
    pool = _pool()
    object_id = as_uuid(activity_input["object_id"])
    deadline = ensure_utc_datetime(activity_input["deadline"])
    file_enriched = await get_file_enriched_async(object_id, pool)
    if not is_container(file_enriched.mime_type):
        return None
    job = ModuleRunInput(
        job=JobEnvelope.create(
            workflow_id=ctx.workflow_id,
            activity=WorkerActivity.LIST_ARCHIVE,
            project_id=file_enriched.project_id,
            object_id=object_id,
            deadline=deadline,
        ),
        file=file_enriched,
        modules=[WORKER_LISTING_MODULE],
    )
    await pool.execute(
        """
        INSERT INTO archive_worker_requests (request_id, project_id, expires_at) VALUES ($1, $2, $3)
        ON CONFLICT (request_id) DO NOTHING
        """,
        job.job.job_id,
        file_enriched.project_id,
        deadline + DEMAND_SLACK,
    )
    return job.model_dump(mode="json")


@workflow_activity
async def store_archive_listing(ctx: WorkflowActivityContext, activity_input: dict) -> dict:
    """Validate the worker's manifest, store the listing as the "container" module's result, record the module's
    outcome on the enrichment workflow (activity_input: job, manifest, parent_workflow_id) and delete what is left
    staged. Returns {"status": "stored" | "no_result" | "failed" | "violation"}."""
    pool = _pool()
    job = ModuleRunInput.model_validate(activity_input["job"])
    parent = activity_input["parent_workflow_id"]
    project_id, object_id = job.job.project_id, job.file.object_id
    try:
        manifest = parse_output(ModuleRunManifest, activity_input["manifest"], "manifest")
        validate_module_run_manifest(job, manifest)
        entry = manifest.entries[0]
        staged = None
        if entry.outcome == ModuleOutcome.SUCCEEDED:
            data = await global_vars.storage.download_bytes(
                module_result_object_id(job.job.job_id, entry.module_name),
                0,
                min(entry.result_bytes, MAX_STAGED_RESULT_BYTES) + 1,  # one more: a longer object is refused
                project_id=project_id,
            )
            staged = parse_staged_module_result(job, entry, data)
    except ContractViolation as e:
        logger.warning(
            "Refused an archive listing", object_id=object_id, violations=sorted(code.value for code in e.codes)
        )
        await _delete(staged_objects_of_discarded_job(job), project_id)
        await record_module_outcome(parent, LISTING_MODULE_KEY, failure=[f"{LISTING_MODULE_KEY}:output refused"])
        await _remove_demand(job.job.job_id)
        return {"status": "violation"}

    if staged is not None:
        await store_result(
            pool,
            global_vars.storage,
            object_id,
            LISTING_MODULE_KEY,
            staged.to_enrichment_result(),
            delete_uploads_on_failure=True,
            project_id=project_id,
        )
        await record_module_outcome(parent, LISTING_MODULE_KEY, success=[LISTING_MODULE_KEY])
        status = "stored"
    elif entry.outcome in (ModuleOutcome.NO_RESULT, ModuleOutcome.NOT_APPLICABLE):
        if entry.outcome == ModuleOutcome.NO_RESULT:
            await record_module_outcome(parent, LISTING_MODULE_KEY, success=[LISTING_MODULE_KEY])
        status = "no_result"
    else:
        # The worker's error text is not stored: only the outcome, which the contract bounds
        await record_module_outcome(parent, LISTING_MODULE_KEY, failure=[f"{LISTING_MODULE_KEY}:{entry.outcome}"])
        status = "failed"
    await _delete(staged_objects_after_commit(job, manifest), project_id)
    await _remove_demand(job.job.job_id)
    return {"status": status}


@workflow_activity
async def discard_archive_listing(ctx: WorkflowActivityContext, activity_input: dict) -> None:
    """The listing's output is not used (the worker failed it, or did not answer in time): delete whatever it may
    have staged and record the module as failed (activity_input: job, parent_workflow_id, reason)."""
    job = ModuleRunInput.model_validate(activity_input["job"])
    reason = activity_input.get("reason") or "failed"
    await _delete(staged_objects_of_discarded_job(job), job.job.project_id)
    await _record_failure_once(activity_input["parent_workflow_id"], reason)
    await _remove_demand(job.job.job_id)


@workflow_activity
async def abandon_archive_listing(ctx: WorkflowActivityContext, activity_input: dict) -> None:
    """The enrichment workflow stopped waiting for its listing child (activity_input: listing_instance_id,
    parent_workflow_id): end the child and record the module as failed, once. The child bounds its own wait with a
    timer, but while no archive worker runs Dapr fails the orchestration step that dispatches the worker's activity,
    and retries the whole step, so the child's timer is never committed and the child can't end on its own."""
    parent = activity_input["parent_workflow_id"]
    client = global_vars.async_workflow_client
    assert client is not None
    try:
        await client.terminate_workflow(activity_input["listing_instance_id"])
    except Exception as e:  # noqa: BLE001 - it ended meanwhile, or was purged: nothing left to stop
        logger.info("Could not terminate an archive listing", instance_id=parent, error=type(e).__name__)
    await _record_failure_once(parent, ABANDONED_REASON)


async def _record_failure_once(parent: str, reason: str) -> None:
    """Record the listing as failed for REASON unless it already is: while no archive worker runs, Dapr retries the
    child's whole step (see abandon_archive_listing), and each retry may run discard_archive_listing again."""
    failure = f"{LISTING_MODULE_KEY}:{reason}"
    if not await _pool().fetchval(
        "SELECT $2 = ANY(enrichments_failure) FROM workflows WHERE wf_id = $1", parent, failure
    ):
        await record_module_outcome(parent, LISTING_MODULE_KEY, failure=[failure])


async def _delete(object_ids: list[UUID], project_id: UUID) -> None:
    try:
        await global_vars.storage.delete_objects(object_ids, project_id=project_id)
    except Exception as e:  # noqa: BLE001 - deleted with the project at the latest
        logger.warning("Could not delete an archive listing's staged objects", error=type(e).__name__)
