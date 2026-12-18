"""POST /internal/projects/expunge: drop what file-enrichment holds of a project housekeeping is expunging (its
workflow instances and archive imports, its scratch files). Only file-enrichment's own sidecar may call it (its app token,
APP_API_TOKEN). See common.project_expunge."""

from uuid import UUID

import file_enrichment.global_vars as global_vars
from common.project_expunge import asyncpg_project_state, expunge_router
from common.workflows.project_cancel import cancel_project_workflows, cancel_workflow_instances

# The name every file-enrichment workflow is registered under (WorkflowTrackingService and WorkflowTimeoutSweeper
# in controller.py): the prefix of its instance IDs
WORKFLOW_NAMES = ["file_enrichment"]


async def cancel_workflows(project_id: UUID) -> int:
    """The project's enrichment workflows (workflows table) and its archive imports (container_processing, which
    names each import's workflow): their instances and children (listings) are terminated and purged."""
    assert global_vars.asyncpg_pool is not None
    assert global_vars.async_workflow_client is not None
    left = await cancel_project_workflows(
        global_vars.asyncpg_pool, global_vars.async_workflow_client, project_id, WORKFLOW_NAMES
    )
    async with global_vars.asyncpg_pool.acquire() as conn:
        rows = await conn.fetch(
            "SELECT workflow_id FROM container_processing WHERE project_id = $1 AND workflow_id IS NOT NULL",
            project_id,
        )
    return left + await cancel_workflow_instances(
        global_vars.async_workflow_client, [row["workflow_id"] for row in rows]
    )


router = expunge_router(asyncpg_project_state(lambda: global_vars.asyncpg_pool), cancel_workflows=cancel_workflows)
