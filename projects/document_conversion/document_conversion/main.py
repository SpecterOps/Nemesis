"""Main controller for document_conversion service."""

import asyncio
from contextlib import AsyncExitStack, asynccontextmanager

import asyncpg
import document_conversion.global_vars as global_vars
import jpype
from common.auth.deps import require_sidecar
from common.db import get_postgres_connection_str, skip_session_reset
from common.env_hints import warn_unknown_env
from common.logger import WORKFLOW_CLIENT_LOG_LEVEL, get_logger
from common.queues import DOCUMENT_CONVERSION_INPUT_TOPIC, DOCUMENT_CONVERSION_PUBSUB
from common.tracing import setup_tracing
from common.workflows.setup import set_workflow_runtime_loop, wf_runtime
from common.workflows.timeouts import WorkflowTimeoutSweeper, register_timeout_job, timeout_job_router
from dapr.aio.clients import DaprClient
from dapr.ext.fastapi import DaprApp
from dapr.ext.workflow.aio import DaprWorkflowClient as AsyncDaprWorkflowClient
from dapr.ext.workflow.logger.options import LoggerOptions
from document_conversion.settings import Settings, get_settings
from fastapi import Depends, FastAPI

from .activities.extract_text import close_tika, init_tika
from .routes.expunge import router as expunge_router
from .routes.health import router as health_router
from .subscriptions.conversion_input import conversion_input_subscription_handler
from .workflow_manager import max_parallel_workflows, max_workflow_execution_time

logger = get_logger(__name__)

# Configuration
dapr_port = get_settings().dapr_http_port

logger.info(f"max_parallel_workflows: {max_parallel_workflows}")
logger.info(f"max_workflow_execution_time: {max_workflow_execution_time}")

postgres_connection_string = get_postgres_connection_str()


async def cancel_task(task: asyncio.Task | None, task_name: str) -> None:
    """Cancel an asyncio task gracefully.

    Args:
        task: The asyncio task to cancel
        task_name: Human-readable name for logging purposes
    """
    if task and not task.done():
        logger.info(f"Cancelling {task_name}...")
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            logger.info(f"{task_name} cancelled")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifespan manager for FastAPI - handles startup and shutdown events."""
    logger.info("Initializing application")
    # Variables that look meant for this service but aren't read as written (typos, wrong case or underscores)
    warn_unknown_env(Settings, logger)

    # Set the FastAPI event loop for async workflow activities
    loop = asyncio.get_running_loop()
    set_workflow_runtime_loop(loop)

    # Set Gotenberg URL
    global_vars.gotenberg_url = f"http://localhost:{dapr_port}/v1.0/invoke/gotenberg/method/forms/libreoffice/convert"

    async with AsyncExitStack() as stack:
        stack.callback(lambda: jpype.shutdownJVM() if jpype.isJVMStarted() else None)
        init_tika()
        stack.callback(close_tika)

        # Initialize database pool
        global_vars.asyncpg_pool = await asyncpg.create_pool(
            postgres_connection_string,
            min_size=max_parallel_workflows,
            max_size=(3 * max_parallel_workflows),
            reset=skip_session_reset,
        )
        stack.push_async_callback(global_vars.asyncpg_pool.close)

        wf_runtime.start()
        stack.callback(wf_runtime.shutdown)

        dapr_client = await stack.enter_async_context(DaprClient())
        global_vars.dapr_client = dapr_client
        workflow_client = AsyncDaprWorkflowClient(logger_options=LoggerOptions(log_level=WORKFLOW_CLIENT_LOG_LEVEL))
        global_vars.async_workflow_client = workflow_client

        # Initialize tracking service
        from common.workflows.tracking_service import WorkflowTrackingService

        global_vars.tracking_service = WorkflowTrackingService(
            name="document_conversion",
            pool=global_vars.asyncpg_pool,
        )

        try:
            # Dapr purges finished workflows itself (stateRetentionPolicy); a Dapr job ends the overdue ones
            app.state.workflow_timeout_sweeper = WorkflowTimeoutSweeper(
                "document_conversion",
                global_vars.asyncpg_pool,
                workflow_client,
                max_execution_time=max_workflow_execution_time,
            )
            register_timeout_job_task = asyncio.create_task(register_timeout_job(dapr_client))

            logger.info("Document conversion service initialized successfully")

            yield

        finally:
            logger.info("FastAPI lifespan is shutting down...")

            # Cancel background tasks
            await cancel_task(register_timeout_job_task, "workflow timeout job registration")


app = FastAPI(lifespan=lifespan)
setup_tracing(app, "document_conversion")
dapr_app = DaprApp(app)

app.include_router(health_router)
app.include_router(expunge_router)
# The Scheduler's trigger comes through this app's sidecar, like the expunge route
app.include_router(timeout_job_router, dependencies=[Depends(require_sidecar)])
dapr_app.subscribe(pubsub=DOCUMENT_CONVERSION_PUBSUB, topic=DOCUMENT_CONVERSION_INPUT_TOPIC)(
    conversion_input_subscription_handler
)
