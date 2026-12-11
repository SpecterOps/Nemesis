"""POST /internal/projects/expunge: drop what file-enrichment holds of a project housekeeping is expunging (its
workflow instances, its scratch files). Only file-enrichment's own sidecar may call it (its app token,
APP_API_TOKEN). See common.project_expunge."""

from uuid import UUID

import file_enrichment.global_vars as global_vars
from common.project_expunge import asyncpg_project_state, expunge_router
from common.workflows.project_cancel import cancel_project_workflows

# The name every file-enrichment workflow is registered under (WorkflowTrackingService and WorkflowTimeoutSweeper
# in controller.py): the prefix of its instance IDs
WORKFLOW_NAMES = ["file_enrichment"]


async def cancel_workflows(project_id: UUID) -> int:
    assert global_vars.asyncpg_pool is not None
    assert global_vars.async_workflow_client is not None
    return await cancel_project_workflows(
        global_vars.asyncpg_pool, global_vars.async_workflow_client, project_id, WORKFLOW_NAMES
    )


router = expunge_router(asyncpg_project_state(lambda: global_vars.asyncpg_pool), cancel_workflows=cancel_workflows)
