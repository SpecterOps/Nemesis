"""Global variables for document_conversion service."""

import asyncpg
from common.workflows.tracking_service import WorkflowTrackingService
from dapr.aio.clients import DaprClient
from dapr.ext.workflow.aio import DaprWorkflowClient as AsyncDaprWorkflowClient

# Global variables that will be initialized during startup
asyncpg_pool: asyncpg.Pool | None = None
gotenberg_url: str | None = None
# Async client (bound to the FastAPI loop) for scheduling workflows and waiting on them
async_workflow_client: AsyncDaprWorkflowClient | None = None
tracking_service: WorkflowTrackingService | None = None
# Shared aio client: each new client checks sidecar health synchronously and opens a gRPC channel
dapr_client: DaprClient | None = None


def get_dapr_client() -> DaprClient:
    """The process-wide aio Dapr client. Use it instead of opening a client per call."""
    if dapr_client is None:
        raise RuntimeError("Dapr client is not initialized (set in the lifespan)")
    return dapr_client
