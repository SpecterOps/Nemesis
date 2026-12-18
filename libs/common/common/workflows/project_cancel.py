"""Cancelling a project's workflows, for housekeeping's expunge (common.project_expunge).

Dapr purges a finished workflow's state itself, and the timeout sweep (common.workflows.timeouts) ends the overdue
ones, but neither is at once: an expunge terminates and purges every instance of the project now.
"""

from contextlib import suppress
from uuid import UUID

import asyncpg
import grpc
from common.logger import get_logger
from common.workflows.timeouts import _is_missing_instance_error
from dapr.ext.workflow.aio import DaprWorkflowClient
from dapr.ext.workflow.workflow_state import WorkflowStatus as DaprWorkflowStatus

logger = get_logger(__name__)

# Workflow states in which an instance still runs and must be terminated before it can be purged
_LIVE_STATES = (DaprWorkflowStatus.RUNNING, DaprWorkflowStatus.PENDING, DaprWorkflowStatus.SUSPENDED)
# How long to wait for a terminated instance to stop before purging it
TERMINATE_WAIT_SECONDS = 10


async def cancel_project_workflows(
    db_pool: asyncpg.Pool, workflow_client: DaprWorkflowClient, project_id: UUID, workflow_names: list[str]
) -> int:
    """Terminate and purge every workflow instance of project PROJECT_ID this service started (its wf_id starts with one of
    WORKFLOW_NAMES), wherever it is: running, finished or never purged. Used when housekeeping expunges the project:
    its rows in workflows can't be changed any more (the project is closed), so they are only read.

    Returns how many instances could not be purged (0: nothing of the project's workflows is left in Dapr).
    """
    async with db_pool.acquire() as conn:
        rows = await conn.fetch(
            "SELECT wf_id FROM workflows WHERE project_id = $1 AND wf_id LIKE ANY($2::text[])",
            project_id,
            [f"{name}.%" for name in workflow_names],
        )
    return await cancel_workflow_instances(workflow_client, [row["wf_id"] for row in rows])


async def cancel_workflow_instances(workflow_client: DaprWorkflowClient, wf_ids: list[str]) -> int:
    """Terminate and purge each instance in WF_IDS (and its children); returns how many could not be purged."""
    remaining = 0
    for wf_id in wf_ids:
        if not await _terminate_and_purge(workflow_client, wf_id):
            remaining += 1
    return remaining


async def _terminate_and_purge(workflow_client: DaprWorkflowClient, wf_id: str) -> bool:
    """True once the instance is gone from Dapr."""
    try:
        state = await workflow_client.get_workflow_state(wf_id, fetch_payloads=False)
        if state is None:
            return True
        if state.runtime_status in _LIVE_STATES:
            await workflow_client.terminate_workflow(wf_id, recursive=True)
            with suppress(TimeoutError):  # the purge below then fails and the next expunge run tries again
                await workflow_client.wait_for_workflow_completion(
                    wf_id, fetch_payloads=False, timeout_in_seconds=TERMINATE_WAIT_SECONDS
                )
        await workflow_client.purge_workflow(wf_id, recursive=True)
        return True
    except grpc.RpcError as e:
        if _is_missing_instance_error(e):
            return True
        logger.warning("Could not cancel workflow; will retry", wf_id=wf_id, code=str(getattr(e, "code", "")))
        return False
    except Exception as e:
        logger.warning("Could not cancel workflow; will retry", wf_id=wf_id, error_class=type(e).__name__)
        return False
