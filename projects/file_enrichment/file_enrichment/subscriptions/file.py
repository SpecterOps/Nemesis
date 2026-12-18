"""Handler for file subscription events.

Backpressure: each replica runs at most MAX_PARALLEL_WORKFLOWS enrichment workflows. A message takes a slot before its
workflow is scheduled and keeps it until that workflow reaches a terminal state, so the limit covers running workflows,
not just the (fast) act of scheduling them. While no slot is free, the handler waits, which holds the message
unacknowledged in RabbitMQ (prefetchCount bounds how many wait here); after WORKFLOW_SLOT_WAIT_SECONDS it returns RETRY
so the broker redelivers it later.

Errors: the message is acknowledged only after its workflow is durably scheduled in Dapr. Transient failures (database,
Dapr) return RETRY so the broker redelivers; messages that can never succeed (malformed payload, invalid values) return
DROP with a log, so they don't loop forever.
"""

import asyncio
import math
from collections.abc import Awaitable, Callable
from typing import Any
from uuid import UUID

import asyncpg
import file_enrichment.global_vars as global_vars
from common.helpers import jsonb_dumps
from common.logger import get_logger
from common.models import CloudEvent, File
from common.project_gate import ProjectGate, is_closed_project_error
from common.tracing import get_tracer, set_object_id_attribute
from fastapi import Body
from file_enrichment.settings import get_settings
from opentelemetry import trace
from opentelemetry.instrumentation.utils import suppress_instrumentation
from opentelemetry.trace import Span
from pydantic import ValidationError

logger = get_logger(__name__)


# Configuration
NUM_WORKERS = get_settings().max_parallel_workflows
SLOT_WAIT_SECONDS = get_settings().workflow_slot_wait_seconds
COMPLETION_RETRY_SECONDS = 2.0  # wait between attempts when the completion wait itself fails
# Pause before answering RETRY for an error: the files component requeues at once, so without it a failure that
# persists (database or Dapr down) would redeliver the same message in a tight loop
ERROR_RETRY_DELAY_SECONDS = get_settings().pubsub_error_retry_delay_seconds

# Dapr pub/sub responses
SUCCESS = {"status": "SUCCESS"}
RETRY = {"status": "RETRY"}
DROP = {"status": "DROP"}

# Errors that retrying the same message can't fix
PERMANENT_ERRORS: tuple[type[BaseException], ...] = (
    ValidationError,
    ValueError,
    asyncpg.DataError,
    asyncpg.IntegrityConstraintViolationError,
)

workflow_slots: asyncio.Semaphore | None = None
slot_holders: set[asyncio.Task] = set()


def start_workflow_slots():
    """Create the workflow slots (one per allowed parallel workflow)."""
    global workflow_slots

    if workflow_slots is not None:
        logger.warning("Workflow slots already created")
        return

    workflow_slots = asyncio.Semaphore(NUM_WORKERS)
    logger.info("Created workflow slots", max_parallel_workflows=NUM_WORKERS)


async def stop_workflow_slots():
    """Stop waiting on running workflows and drop the slots."""
    global workflow_slots

    for task in list(slot_holders):
        task.cancel()
    if slot_holders:
        await asyncio.gather(*slot_holders, return_exceptions=True)
    slot_holders.clear()
    workflow_slots = None

    logger.info("Workflow slots released")


def completion_timeout_seconds() -> float:
    """How long a slot may be held: the timeout sweep terminates running workflows after the max execution time, so this
    only guards against a workflow that never reports a terminal state."""
    return 2 * global_vars.max_workflow_execution_time + 300


async def hold_slot_until_done(instance_id: str) -> None:
    """Keep a slot until the workflow finishes (or disappears, or the safety timeout passes), then release it.

    The sidecar answers the wait as soon as the workflow reaches a terminal state, so the slot is free again at once
    (a fixed-interval poll left each slot idle for up to the poll interval after every workflow).
    """
    assert workflow_slots is not None
    slots = workflow_slots
    loop = asyncio.get_running_loop()
    deadline = loop.time() + completion_timeout_seconds()
    try:
        while (remaining := deadline - loop.time()) > 0:
            client = global_vars.async_workflow_client
            assert client is not None
            try:
                # Returns None when the workflow no longer exists (already purged)
                await client.wait_for_workflow_completion(
                    instance_id, fetch_payloads=False, timeout_in_seconds=max(1, math.ceil(remaining))
                )
                return
            except TimeoutError:
                break
            except Exception as e:
                # State unknown for now (e.g. sidecar restarting); keep waiting until the deadline
                logger.warning(
                    "Could not wait for workflow completion", instance_id=instance_id, error=type(e).__name__
                )
                await asyncio.sleep(min(COMPLETION_RETRY_SECONDS, max(0.0, deadline - loop.time())))
        logger.warning(
            "Workflow did not finish within the slot timeout; releasing its slot",
            instance_id=instance_id,
            timeout_seconds=completion_timeout_seconds(),
        )
    finally:
        slots.release()


async def _hold_slot_untraced(instance_id: str) -> None:
    # The slot holder outlives the delivery; its periodic completion waits would only add noise spans
    with suppress_instrumentation():
        await hold_slot_until_done(instance_id)


async def file_subscription_handler(event: dict[str, Any] = Body(...)) -> dict[str, str]:
    """Handler for incoming file events; returns a Dapr pub/sub status (SUCCESS, RETRY or DROP)."""
    status = await _handle_file_event(event, trace.get_current_span())
    trace.get_current_span().set_attribute("pubsub.status", status["status"])
    return status


async def _handle_file_event(event: dict[str, Any], span: Span) -> dict[str, str]:
    try:
        file = CloudEvent[File].model_validate(event).data
    except ValidationError as e:
        logger.exception("Dropping malformed file event", event_id=event.get("id"), error=type(e).__name__)
        return DROP
    set_object_id_attribute(span, file.object_id)
    if not await project_is_open(file.project_id):
        # Acknowledged, not dropped to the dead-letter queue: a copy there would outlive the project's data
        logger.info("Project is closed; not processing its file", object_id=file.object_id)
        return SUCCESS

    async def schedule() -> str | None:
        await save_file_message(file)
        assert global_vars.workflow_manager is not None
        return await global_vars.workflow_manager.run_workflow(file)

    return await schedule_in_slot(schedule, file.object_id)


_project_gate: ProjectGate | None = None


async def project_is_open(project_id: UUID) -> bool:
    """False once the project's data is being deleted (see common.project_gate): its messages are acknowledged
    without work. Before the database pool exists the answer is yes, and the database decides."""
    global _project_gate
    if global_vars.asyncpg_pool is None:
        return True
    if _project_gate is None or _project_gate.pool is not global_vars.asyncpg_pool:
        _project_gate = ProjectGate(global_vars.asyncpg_pool)
    return await _project_gate.is_open(project_id)


async def schedule_in_slot(schedule: Callable[[], Awaitable[str | None]], object_id: UUID) -> dict[str, str]:
    """Take a workflow slot, run `schedule` (which schedules a workflow and returns its instance ID, or None when it
    started none) and keep the slot
    until that workflow finishes; returns the Dapr pub/sub status for the message. Shared by every subscription that
    starts enrichment workflows, so together they never run more than MAX_PARALLEL_WORKFLOWS per replica."""
    if workflow_slots is None:
        logger.warning("Event received before workflow slots exist; retrying", object_id=object_id)
        return RETRY

    try:
        with get_tracer().start_as_current_span("wait_for_slot"):
            await asyncio.wait_for(workflow_slots.acquire(), timeout=SLOT_WAIT_SECONDS)
    except TimeoutError:
        logger.info("No workflow slot free; asking the broker to redeliver", object_id=object_id)
        return RETRY

    try:
        instance_id = await schedule()
    except PERMANENT_ERRORS:
        workflow_slots.release()
        logger.exception(message="Dropping event that cannot be processed", object_id=object_id)
        return DROP
    except Exception as e:
        workflow_slots.release()
        if is_closed_project_error(e):
            # The database refused the write: the project was claimed for deletion after the check above
            logger.info("Project is closed; not processing its file", object_id=object_id)
            return SUCCESS
        logger.exception(message="Error scheduling workflow; asking for redelivery", object_id=object_id)
        await asyncio.sleep(ERROR_RETRY_DELAY_SECONDS)
        return RETRY

    if instance_id is None:
        # Nothing was started (a submission already admitted): the message is done
        workflow_slots.release()
        return SUCCESS

    task = asyncio.create_task(_hold_slot_untraced(instance_id))
    slot_holders.add(task)
    task.add_done_callback(slot_holders.discard)

    logger.debug("Scheduled workflow", object_id=object_id, instance_id=instance_id)
    return SUCCESS


async def save_file_message(file: File):
    """Save the file message to the database for recovery purposes"""
    try:
        # Only save files that are not nested (originating files)
        if file.nesting_level and file.nesting_level > 0:
            logger.debug(
                "nesting_level > 0, not saving file message",
                nesting_level=file.nesting_level,
                object_id=file.object_id,
            )
            return

        query = """
        INSERT INTO files (
            object_id, agent_id, source, project_id, timestamp,
            path, originating_object_id, originating_container_id, nesting_level,
            file_creation_time, file_access_time, file_modification_time, security_info
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13
        ) ON CONFLICT (object_id) DO UPDATE SET
            agent_id = EXCLUDED.agent_id,
            source = EXCLUDED.source,
            project_id = EXCLUDED.project_id,
            timestamp = EXCLUDED.timestamp,
            path = EXCLUDED.path,
            originating_object_id = EXCLUDED.originating_object_id,
            originating_container_id = EXCLUDED.originating_container_id,
            nesting_level = EXCLUDED.nesting_level,
            file_creation_time = EXCLUDED.file_creation_time,
            file_access_time = EXCLUDED.file_access_time,
            file_modification_time = EXCLUDED.file_modification_time,
            security_info = EXCLUDED.security_info,
            updated_at = CURRENT_TIMESTAMP;
        """

        assert global_vars.asyncpg_pool is not None
        async with global_vars.asyncpg_pool.acquire() as conn:
            await conn.execute(
                query,
                file.object_id,
                file.agent_id,
                file.source,
                file.project_id,
                file.timestamp,
                file.path,
                file.originating_object_id,
                getattr(file, "originating_container_id", None),
                file.nesting_level,
                file.creation_time,
                file.access_time,
                file.modification_time,
                jsonb_dumps(file.security_info, column="files.security_info", object_id=file.object_id)
                if file.security_info is not None
                else None,
            )

        logger.debug("Successfully saved file message to database", object_id=file.object_id)

    except Exception:
        logger.exception(message="Error saving file message to database", object_id=file.object_id)
        raise
