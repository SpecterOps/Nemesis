"""The workflows that run archive work on the archive worker: an import (archive_import_workflow) and an archive's
listing (archive_listing_workflow, a child of the enrichment workflows).

Both call the worker's activities across apps (ctx.call_activity(name, app_id=ARCHIVE_WORKER_APP_ID)) and keep the
rest in coordinator activities. Workflow code is replayed, so it does no I/O and reads time only from
ctx.current_utc_datetime: the deadlines in the jobs come from the workflow's clock, and a replay or a retry carries
the same ones.

Waiting for the worker: a worker scaled to zero (or not yet started) does not fail an activity, Dapr keeps it
scheduled and delivers it once the worker runs. So a RetryPolicy only covers real failures (an exception in the
activity); every wait for the worker is bounded instead by a durable timer raced against it (when_any), at the
job's deadline plus a grace for the worker to send what it finished. An activity name the worker does not
register, or one its access policy refuses, fails at once as a TaskFailedError.

That timer only counts once Dapr has committed the step that dispatches the worker's activity. While no archive
worker runs at all, Dapr fails that step (the remote app's activity actor can't be found) and retries the whole step
every few seconds, so the timer of the same step is never committed: an import then waits until the worker comes
or ImportDeadlineSweeper ends it at the row's deadline, and an enrichment workflow bounds its listing child with a
timer of its own (schedule_archive_listing).

**Import.** Start (the row: 'processing', with the deadline) -> per batch: the worker extracts and stages members,
the coordinator validates the batch and publishes the members (commit_archive_batch) -> next batch from the cursor,
until a batch reports done -> finish (outcome, the upload deleted; a stored file's report, extraction_report.py).
A stored file's extraction carries its report's tally in its state: each commit returns the batch's part of it.
Every ARCHIVE_IMPORT_BATCHES_PER_RUN batches the workflow continues as new with its position (sequence, cursor,
deadline, tally), so an import of thousands of batches keeps a small history. A batch the worker failed, or that missed the deadline, is discarded (every object it may
have staged is deleted: none was published); a batch whose commit failed is not (some members may be published).
"""

from datetime import UTC, datetime, timedelta

import dapr.ext.workflow as wf
from common.helpers import as_uuid, jsonable, nesting_limit_reached
from common.logger import get_logger
from common.worker_contracts.archive import StoredObjectSource
from common.worker_contracts.identity import ACTIVITY_APP_IDS, WorkerActivity
from common.workflows.setup import wf_runtime
from dapr.ext.workflow import RetryPolicy, TaskFailedError
from dapr.ext.workflow._durabletask import task

from .activities.archive_import import (
    commit_archive_batch,
    discard_archive_batch,
    finish_archive_import,
    start_archive_import,
)
from .activities.archive_listing import (
    ABANDONED_REASON,
    abandon_archive_listing,
    discard_archive_listing,
    prepare_archive_listing,
    store_archive_listing,
)
from .archive_import import DEADLINE_GRACE, ROW_DEADLINE_SLACK, TIMED_OUT_MESSAGE, ImportOutcome, ImportWorkflowInput
from .extraction_report import BatchReport
from .settings import get_settings

logger = get_logger(__name__)

# Real failures only (see the module docstring): a batch the worker failed is tried twice more
WORKER_RETRY = RetryPolicy(
    first_retry_interval=timedelta(seconds=5),
    max_number_of_attempts=3,
    backoff_coefficient=2.0,
    max_retry_interval=timedelta(seconds=30),
)
# The coordinator's own activities: the database or the broker briefly away
COORDINATOR_RETRY = RetryPolicy(
    first_retry_interval=timedelta(seconds=2),
    max_number_of_attempts=6,
    backoff_coefficient=2.0,
    max_retry_interval=timedelta(seconds=60),
)
# The listing's job deadline is the workflow's; the worker gets this much more to send its answer
LISTING_GRACE = timedelta(seconds=15)
# The enrichment workflow waits this much longer than the listing's own bound before it gives up on the child (see
# schedule_archive_listing)
LISTING_PARENT_MARGIN = timedelta(seconds=15)

REFUSED_NESTED = "The container is nested too deeply to be extracted"
WORKER_FAILED = "The archive worker failed to extract a batch"
OUTPUT_REFUSED = "The archive worker's output was refused"
COMMIT_FAILED = "The extracted files could not be submitted"


def _utc(value: datetime) -> datetime:
    """The workflow clock is naive UTC; the contracts want aware datetimes."""
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _timer_at(value: datetime) -> datetime:
    """Timers are given in the workflow clock's naive UTC."""
    return value.astimezone(UTC).replace(tzinfo=None)


def _now(ctx: wf.DaprWorkflowContext) -> datetime:
    return _utc(ctx.current_utc_datetime)


def archive_import(ctx: wf.DaprWorkflowContext, workflow_input: dict):
    """One run of an import (see the module docstring). Returns {"outcome": ...} when it ends."""
    state = ImportWorkflowInput.model_validate(workflow_input)
    settings = get_settings()
    project_id = state.lineage.project_id
    source_object = state.source.object_id if isinstance(state.source, StoredObjectSource) else None
    base = {
        "import_id": str(state.import_id),
        "project_id": str(project_id),
        "kind": state.kind.value,
        "source_object_id": str(source_object) if source_object else None,
    }

    def finish(outcome: ImportOutcome | None = None, error_message: str | None = None, **last_batch):
        report = state.report.model_dump(mode="json") if state.report is not None else None
        return ctx.call_activity(
            finish_archive_import,
            input={
                **base,
                "outcome": outcome.value if outcome else None,
                "error_message": error_message,
                "report": report,
                **last_batch,
            },
            retry_policy=COORDINATOR_RETRY,
        )

    if state.deadline is None:
        if nesting_limit_reached(state.lineage.nesting_level):
            yield finish(ImportOutcome.REFUSED, REFUSED_NESTED)
            return {"outcome": ImportOutcome.REFUSED.value}
        deadline = _now(ctx) + timedelta(seconds=settings.archive_import_max_seconds)
        started = yield ctx.call_activity(
            start_archive_import,
            input={**base, "row_deadline": (deadline + ROW_DEADLINE_SLACK).isoformat()},
            retry_policy=COORDINATOR_RETRY,
        )
        if started["status"] != "ok":
            return {"outcome": started["status"]}
        state = state.model_copy(update={"deadline": deadline})
    deadline = state.deadline
    assert deadline is not None

    for _ in range(settings.archive_import_batches_per_run):
        if _now(ctx) >= deadline:
            yield finish(ImportOutcome.TIMED_OUT, TIMED_OUT_MESSAGE)
            return {"outcome": ImportOutcome.TIMED_OUT.value}

        job = state.batch_input(ctx.instance_id).model_dump(mode="json")
        batch = ctx.call_activity(
            WorkerActivity.EXTRACT_ARCHIVE_BATCH.value,
            input=job,
            app_id=ACTIVITY_APP_IDS[WorkerActivity.EXTRACT_ARCHIVE_BATCH],
            retry_policy=WORKER_RETRY,
        )
        timer = ctx.create_timer(_timer_at(deadline + DEADLINE_GRACE))
        winner = yield wf.when_any([batch, timer])
        if winner is not batch:
            if not ctx.is_replaying:
                logger.warning("Archive import timed out waiting for the worker", import_id=state.import_id)
            yield ctx.call_activity(discard_archive_batch, input={"job": job}, retry_policy=COORDINATOR_RETRY)
            yield finish(ImportOutcome.TIMED_OUT, TIMED_OUT_MESSAGE)
            return {"outcome": ImportOutcome.TIMED_OUT.value}
        try:
            output = batch.get_result()
        except TaskFailedError:
            # The error's text comes from the worker: not logged or stored
            if not ctx.is_replaying:
                logger.warning("The archive worker failed a batch", import_id=state.import_id, sequence=state.sequence)
            yield ctx.call_activity(discard_archive_batch, input={"job": job}, retry_policy=COORDINATOR_RETRY)
            yield finish(ImportOutcome.FAILED, WORKER_FAILED)
            return {"outcome": ImportOutcome.FAILED.value}

        commit = {"job": job, "output": output, "lineage": state.lineage.model_dump(mode="json")}
        if state.report is not None:
            commit["report_room"] = {"paths": state.report.path_room, "failures": state.report.failure_room}
        try:
            committed = yield ctx.call_activity(commit_archive_batch, input=commit, retry_policy=COORDINATOR_RETRY)
        except TaskFailedError:
            yield finish(ImportOutcome.FAILED, COMMIT_FAILED)
            return {"outcome": ImportOutcome.FAILED.value}

        if committed["status"] == "closed":
            return {"outcome": "closed"}
        if committed["status"] == "violation":
            yield finish(ImportOutcome.FAILED, f"{OUTPUT_REFUSED}: {committed['error']}"[:1000])
            return {"outcome": ImportOutcome.FAILED.value}
        if state.report is not None and committed.get("report") is not None:
            state = state.model_copy(
                update={"report": state.report.add(BatchReport.model_validate(committed["report"]))}
            )
        if committed["done"]:
            result = yield finish(
                limit_reached=committed.get("limit_reached"), archive_failure=committed.get("archive_failure")
            )
            return result
        state = state.model_copy(update={"sequence": state.sequence + 1, "cursor": committed["next_cursor"]})

    # A fresh history for the next batches; the position and deadline travel in the input
    ctx.continue_as_new(state.model_dump(mode="json"))
    return None


def archive_listing(ctx: wf.DaprWorkflowContext, workflow_input: dict):
    """The "container" module of one file, on the archive worker (a child of an enrichment workflow:
    workflow_input holds object_id and parent_workflow_id). Never fails its parent: a worker that fails or does not
    answer in time is recorded as the module's failure."""
    parent = workflow_input["parent_workflow_id"]
    deadline = _now(ctx) + timedelta(seconds=get_settings().archive_listing_timeout_seconds)
    job = yield ctx.call_activity(
        prepare_archive_listing,
        input={"object_id": str(as_uuid(workflow_input["object_id"])), "deadline": deadline.isoformat()},
        retry_policy=COORDINATOR_RETRY,
    )
    if job is None:
        return {"status": "not_applicable"}

    listing = ctx.call_activity(
        WorkerActivity.LIST_ARCHIVE.value,
        input=job,
        app_id=ACTIVITY_APP_IDS[WorkerActivity.LIST_ARCHIVE],
        retry_policy=WORKER_RETRY,
    )
    timer = ctx.create_timer(_timer_at(deadline + LISTING_GRACE))
    winner = yield wf.when_any([listing, timer])
    reason = None
    manifest = None
    if winner is not listing:
        reason = ABANDONED_REASON
    else:
        try:
            manifest = listing.get_result()
        except TaskFailedError:
            reason = "the archive worker failed"
    if reason is not None:
        yield ctx.call_activity(
            discard_archive_listing,
            input={"job": job, "parent_workflow_id": parent, "reason": reason},
            retry_policy=COORDINATOR_RETRY,
        )
        return {"status": "failed"}
    return (
        yield ctx.call_activity(
            store_archive_listing,
            input={"job": job, "manifest": manifest, "parent_workflow_id": parent},
            retry_policy=COORDINATOR_RETRY,
        )
    )


def listing_instance_id(parent_instance_id: str) -> str:
    """The listing child's instance ID: derived from its parent's, so the parent can end it."""
    return f"{parent_instance_id}:archive_listing"


def schedule_archive_listing(ctx: wf.DaprWorkflowContext, object_id) -> tuple[task.Task, task.Task]:
    """Start the listing child of the enrichment workflow CTX; returns (the child, the task to yield). The yielded task
    is the child raced against the parent's own timer: the child's timer bounds its wait only once Dapr has
    committed the step that dispatches the worker's activity, and while no archive worker runs Dapr fails that step
    and retries it, so a child waiting for an absent worker would hold its parent until the parent's execution limit.
    Pass the yielded task's result to finish_archive_listing."""
    child = ctx.call_child_workflow(
        archive_listing_workflow,
        input=jsonable({"object_id": object_id, "parent_workflow_id": ctx.instance_id}),
        instance_id=listing_instance_id(ctx.instance_id),
    )
    wait = timedelta(seconds=get_settings().archive_listing_timeout_seconds) + LISTING_GRACE + LISTING_PARENT_MARGIN
    give_up = ctx.create_timer(_timer_at(_now(ctx) + wait))
    return child, wf.when_any([child, give_up])


def finish_archive_listing(ctx: wf.DaprWorkflowContext, child: task.Task, winner: task.Task):
    """Use with ``yield from``: the child's result when it ended first (raising TaskFailedError if it failed), else
    the listing abandoned (the child ended, the module recorded as failed) and {"status": "failed"}."""
    if winner is child:
        return child.get_result()
    if not ctx.is_replaying:
        logger.warning("Gave up waiting for an archive listing", instance_id=ctx.instance_id)
    yield ctx.call_activity(
        abandon_archive_listing,
        input={"listing_instance_id": listing_instance_id(ctx.instance_id), "parent_workflow_id": ctx.instance_id},
        retry_policy=COORDINATOR_RETRY,
    )
    return {"status": "failed"}


# Registered under these names; the plain functions above are what the tests drive
archive_import_workflow = wf_runtime.workflow(name="archive_import_workflow")(archive_import)
archive_listing_workflow = wf_runtime.workflow(name="archive_listing_workflow")(archive_listing)
