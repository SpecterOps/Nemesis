"""Ending workflows that run past MAX_WORKFLOW_EXECUTION_TIME, once per tick however many replicas run.

Dapr purges a finished workflow's state itself (stateRetentionPolicy in the app's Dapr Configuration), but it puts no
limit on how long a workflow runs. This sweep terminates the workflows of one app still RUNNING in the workflows table
after the limit and marks them TIMEOUT; Dapr then purges them like any terminated workflow.

A Dapr job drives it (the Jobs API, kept by the Scheduler): every replica registers the same job at startup, and the
Scheduler sends each trigger to one replica of the app, as POST /job/workflow-timeouts. A trigger can still reach two
replicas (a redelivery, or one overlapping a slow sweep); that does no harm: terminating twice is a no-op, and a row
becomes TIMEOUT, and its on_timeout hook runs, only while it is still RUNNING.

    sweeper = WorkflowTimeoutSweeper("file_enrichment", pool, workflow_client, max_execution_time=300)
    app.state.workflow_timeout_sweeper = sweeper                  # in the lifespan
    app.state.extra_timeout_sweepers = [other]                    # optional: more rules on the same trigger
    task = asyncio.create_task(register_timeout_job(dapr_client))
    ...
    app.include_router(timeout_job_router)
"""

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any, Protocol

import asyncpg
import grpc
from common.logger import get_logger
from dapr.aio.clients import DaprClient
from dapr.clients import DropFailurePolicy, Job
from dapr.ext.workflow.aio import DaprWorkflowClient
from dapr.ext.workflow.workflow_state import WorkflowStatus as DaprWorkflowStatus
from fastapi import APIRouter, Request, Response

logger = get_logger(__name__)

TIMEOUT_JOB_NAME = "workflow-timeouts"
# How often the sweep runs. A workflow is ended at most this long after its limit.
TIMEOUT_JOB_SCHEDULE = "@every 30s"
# Waits between attempts to register the job while the Scheduler can't be reached
REGISTER_RETRY_SECONDS = (1.0, 2.0, 5.0, 10.0, 30.0)


class Sweeper(Protocol):
    """A rule the timeout job applies: ends what is overdue under it, returns how many it ended. Workflows that run
    under another bound than MAX_WORKFLOW_EXECUTION_TIME and are not tracked in the workflows table (file-enrichment's
    archive imports, with their own deadline) bring their own sweeper (app.state.extra_timeout_sweepers)."""

    async def sweep(self) -> int: ...


# Called with the instance ID of each workflow this sweep marked TIMEOUT (once per workflow, across replicas)
OnTimeout = Callable[[str], Awaitable[None]]

_FINISHED = {DaprWorkflowStatus.COMPLETED, DaprWorkflowStatus.FAILED, DaprWorkflowStatus.TERMINATED}

# One page of overdue workflows, after the last one seen ($3, $4), oldest first. Uses idx_workflows_running_start.
# Only of projects still worked on: a closed project's rows can't be changed, and its expunge cancels its workflows
# (common.workflows.project_cancel).
_OVERDUE_SQL = """
    SELECT wf_id, start_time, EXTRACT(EPOCH FROM (now() - start_time))::float8 AS runtime_seconds
    FROM workflows
    WHERE status = 'RUNNING'
      AND wf_id LIKE $1
      AND start_time < now() - make_interval(secs => $2)
      AND EXISTS (SELECT 1 FROM projects p WHERE p.id = workflows.project_id AND p.state = 'active')
      AND ($3::timestamptz IS NULL OR (start_time, wf_id) > ($3, $4))
    ORDER BY start_time, wf_id
    LIMIT $5
"""

# Only a row still RUNNING: the workflow may have finished meanwhile, or another replica marked it
_MARK_TIMEOUT_SQL = """
    UPDATE workflows
    SET status = 'TIMEOUT',
        enrichments_failure = array_append(enrichments_failure, $2)
    WHERE wf_id = $1 AND status = 'RUNNING'
"""


def _is_missing_instance_error(error: BaseException) -> bool:
    """True when Dapr reports that the workflow instance does not exist."""
    if not isinstance(error, grpc.RpcError):
        return False
    # grpc.RpcError declares neither method; errors raised by a call (grpc.Call) have both
    code_fn = getattr(error, "code", None)
    if callable(code_fn) and code_fn() == grpc.StatusCode.NOT_FOUND:
        return True
    details_fn = getattr(error, "details", None)
    details = details_fn() if callable(details_fn) else None
    return bool(details and "no such instance exists" in details)


class WorkflowTimeoutSweeper:
    """Terminates and marks TIMEOUT the workflows of one app (instance IDs '<workflow_name>.…') that ran too long."""

    def __init__(
        self,
        workflow_name: str,
        db_pool: asyncpg.Pool,
        workflow_client: DaprWorkflowClient,
        *,
        max_execution_time: int,
        on_timeout: OnTimeout | None = None,
        page_size: int = 100,
        concurrency: int = 10,
    ):
        """
        Args:
            workflow_name: the app's instance ID prefix (e.g. 'file_enrichment')
            max_execution_time: seconds a workflow may run, counted from its start_time
            on_timeout: awaited after this sweep marks a workflow TIMEOUT (not when another replica or the workflow
                itself got there first); errors are logged and do not stop the sweep
            page_size: overdue rows read per query
            concurrency: workflows ended at once (each is a Dapr call)
        """
        self._pattern = f"{workflow_name}.%"
        self._db_pool = db_pool
        self._workflow_client = workflow_client
        self._max_execution_time = max_execution_time
        self._on_timeout = on_timeout
        self._page_size = page_size
        self._limit = asyncio.Semaphore(concurrency)

    async def sweep(self) -> int:
        """End every workflow overdue now; returns how many this call marked TIMEOUT. Each overdue row is tried once
        (one that can't be ended now is left for the next sweep). Raises when the database can't be read."""
        marked = 0
        after: tuple[Any, str] = (None, "")  # (start_time, wf_id) of the last row read
        while True:
            async with self._db_pool.acquire() as conn:
                rows = await conn.fetch(
                    _OVERDUE_SQL, self._pattern, float(self._max_execution_time), *after, self._page_size
                )
            if not rows:
                break
            results = await asyncio.gather(*(self._end(row["wf_id"], row["runtime_seconds"]) for row in rows))
            marked += sum(results)
            if len(rows) < self._page_size:
                break
            after = (rows[-1]["start_time"], rows[-1]["wf_id"])
        if marked:
            logger.info("Ended workflows past their execution time", count=marked)
        return marked

    async def _end(self, wf_id: str, runtime_seconds: float) -> bool:
        """Terminate one overdue workflow and mark it TIMEOUT. True when this call marked it."""
        async with self._limit:
            reason = f"Workflow exceeded max execution time ({runtime_seconds:.2f}s > {self._max_execution_time}s)"
            try:
                await self._workflow_client.terminate_workflow(wf_id)
            except Exception as e:
                if not await self._already_ended(wf_id, e):
                    # Still running or unknown (sidecar unavailable, ...): mark it only once it is terminated, or the
                    # workflow would go on running and never be purged
                    logger.warning(
                        "Could not terminate overdue workflow; will retry", wf_id=wf_id, error_class=type(e).__name__
                    )
                    return False
                reason = f"Workflow ended without recording its result (still RUNNING after {runtime_seconds:.0f}s)"

            try:
                async with self._db_pool.acquire() as conn:
                    result = await conn.execute(_MARK_TIMEOUT_SQL, wf_id, reason)
            except Exception:
                logger.exception(message="Could not mark overdue workflow TIMEOUT; will retry", wf_id=wf_id)
                return False
            if result == "UPDATE 0":
                logger.info("Overdue workflow was already finished or marked, left as is", wf_id=wf_id)
                return False

            logger.warning("Marked overdue workflow TIMEOUT", wf_id=wf_id, reason=reason)
            if self._on_timeout is not None:
                try:
                    await self._on_timeout(wf_id)
                except Exception:
                    logger.exception(message="Error in workflow timeout callback", wf_id=wf_id)
            return True

    async def _already_ended(self, wf_id: str, error: BaseException) -> bool:
        """After a failed terminate: True when Dapr has no such workflow or it has finished (only its database row
        was left RUNNING)."""
        if _is_missing_instance_error(error):
            return True
        try:
            state = await self._workflow_client.get_workflow_state(wf_id, fetch_payloads=False)
        except Exception as e:
            return _is_missing_instance_error(e)
        return state is None or state.runtime_status in _FINISHED


async def register_timeout_job(dapr_client: DaprClient) -> None:
    """Register this app's timeout job with the Scheduler, retrying until it is accepted (run it as a task).

    Every replica registers it, overwriting: the job is the app's (one per app ID), so this keeps one job and the
    Scheduler goes on sending each trigger to one replica. A failed sweep is dropped: the next trigger retries it.
    """
    job = Job(name=TIMEOUT_JOB_NAME, schedule=TIMEOUT_JOB_SCHEDULE, failure_policy=DropFailurePolicy())
    attempt = 0
    while True:
        try:
            await dapr_client.schedule_job(job, overwrite=True)
        except Exception as e:
            delay = REGISTER_RETRY_SECONDS[min(attempt, len(REGISTER_RETRY_SECONDS) - 1)]
            log = logger.warning if attempt else logger.info
            log(
                "Could not register the workflow timeout job yet; retrying",
                error_class=type(e).__name__,
                retry_in_seconds=delay,
            )
            attempt += 1
            await asyncio.sleep(delay)
            continue
        logger.info("Registered the workflow timeout job", job=TIMEOUT_JOB_NAME, schedule=TIMEOUT_JOB_SCHEDULE)
        return


timeout_job_router = APIRouter(include_in_schema=False)


@timeout_job_router.post(f"/job/{TIMEOUT_JOB_NAME}")
async def run_timeout_job(request: Request) -> Response:
    """The Scheduler's trigger (through the sidecar). Any status but 200 or 404 counts as a failed trigger. Every
    sweeper runs, even after one failed: they are independent rules."""
    sweeper: Sweeper | None = getattr(request.app.state, "workflow_timeout_sweeper", None)
    if sweeper is None:
        return Response(status_code=503)
    failed = False
    for each in [sweeper, *getattr(request.app.state, "extra_timeout_sweepers", [])]:
        try:
            await each.sweep()
        except Exception:
            logger.exception(message="Workflow timeout sweep failed", sweeper=type(each).__name__)
            failed = True
    return Response(status_code=500 if failed else 200)
