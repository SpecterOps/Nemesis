import os

import asyncpg
import dapr.ext.workflow as wf
from common.logger import WORKFLOW_CLIENT_LOG_LEVEL
from common.storage import StorageS3
from common.workflows.tracking_service import WorkflowTrackingService
from dapr.aio.clients import DaprClient
from dapr.ext.workflow.aio import DaprWorkflowClient as AsyncDaprWorkflowClient
from dapr.ext.workflow.logger.options import LoggerOptions
from file_enrichment_modules.module_loader import EnrichmentModule
from file_linking import FileLinkingEngine

from .module_runner import ModuleRunner
from .workflow_manager import WorkflowManager

workflow_client = wf.DaprWorkflowClient(
    logger_options=LoggerOptions(
        log_level=WORKFLOW_CLIENT_LOG_LEVEL,
    ),
)

# Set in the controller lifespan (both need the running event loop)
async_workflow_client: AsyncDaprWorkflowClient | None = None
dapr_client: DaprClient | None = None  # shared aio client (trace headers per call) for publishes from activities


def get_dapr_client() -> DaprClient:
    """The process-wide aio Dapr client. Use it instead of opening a client per call."""
    if dapr_client is None:
        raise RuntimeError("Dapr client is not initialized (set in the controller lifespan)")
    return dapr_client


storage = StorageS3()
global_module_map: dict[str, EnrichmentModule] = {}  # Enrichment modules loaded at initialization

_dapr_port = os.getenv("DAPR_HTTP_PORT", 3500)
gotenberg_url = f"http://localhost:{_dapr_port}/v1.0/invoke/gotenberg/method/forms/libreoffice/convert"

nemesis_url = os.getenv("NEMESIS_URL", "http://localhost/")
nemesis_url = f"{nemesis_url}/" if not nemesis_url.endswith("/") else nemesis_url

asyncpg_pool: asyncpg.Pool | None = None  # Connection pool for database operations

# Note: file_linking_engine is initialized after asyncpg_pool is created
# See initialization code that sets this up with the pool
file_linking_engine: FileLinkingEngine | None = None

module_execution_order: list[str] = []
module_runner: ModuleRunner | None = None  # Runs enrichment module calls off the service loop (set in the lifespan)
workflow_manager: WorkflowManager | None = None
tracking_service: WorkflowTrackingService | None = None  # Workflow tracking service for monitoring workflow state

max_workflow_execution_time = int(os.getenv("MAX_WORKFLOW_EXECUTION_TIME", 300))
