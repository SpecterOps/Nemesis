"""POST /internal/projects/expunge: housekeeping expunges a project (common.project_expunge). This service drops the
project's document conversion workflows and its scratch files. Only this service's own sidecar may call it (its app
token, APP_API_TOKEN)."""

from uuid import UUID

import document_conversion.global_vars as global_vars
from common.project_expunge import asyncpg_project_state, expunge_router
from common.workflows.project_cancel import cancel_project_workflows

# The prefix of this service's workflow instance IDs (its WorkflowTrackingService name)
WORKFLOW_NAMES = ["document_conversion"]


async def cancel_workflows(project_id: UUID) -> int:
    if global_vars.asyncpg_pool is None or global_vars.async_workflow_client is None:
        raise RuntimeError("document_conversion is not initialized")
    return await cancel_project_workflows(
        global_vars.asyncpg_pool, global_vars.async_workflow_client, project_id, WORKFLOW_NAMES
    )


router = expunge_router(asyncpg_project_state(lambda: global_vars.asyncpg_pool), cancel_workflows)
