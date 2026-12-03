import asyncio
from contextlib import AsyncExitStack, asynccontextmanager

import file_enrichment.global_vars as global_vars
from common.dapr_auth import dapr_stream_interceptors
from common.db import create_connection_pool, pool_stats_logger
from common.env_hints import warn_unknown_env
from common.logger import WORKFLOW_CLIENT_LOG_LEVEL, get_logger
from common.queues import (
    DECOMPILE_OUTPUT_TOPIC,
    DECOMPILER_PUBSUB,
    DOTNET_OUTPUT_TOPIC,
    DOTNET_PUBSUB,
    FILES_BULK_ENRICHMENT_TASK_TOPIC,
    FILES_NEW_FILE_TOPIC,
    FILES_PUBSUB,
    TITUS_OUTPUT_TOPIC,
    TITUS_PUBSUB,
)
from common.tracing import setup_tracing
from common.workflows.setup import set_workflow_runtime_loop, wf_runtime
from common.workflows.tracking_service import WorkflowTrackingService
from common.workflows.workflow_purger import WorkflowPurger
from dapr.aio.clients import DaprClient
from dapr.ext.fastapi import DaprApp
from dapr.ext.workflow.aio import DaprWorkflowClient as AsyncDaprWorkflowClient
from dapr.ext.workflow.logger.options import LoggerOptions
from fastapi import FastAPI
from file_enrichment.postgres_notifications import postgres_notify_listener
from file_enrichment.settings import Settings, get_settings
from file_linking import FileLinkingEngine
from grpc import Call, RpcError
from nemesis_dpapi import DpapiManager as NemesisDpapiManager
from nemesis_dpapi.eventing import DaprDpapiEventPublisher

from .debug_utils import setup_debug_signals
from .module_runner import ModuleRunner
from .routes.dpapi import dpapi_background_monitor, dpapi_router
from .routes.enrichments import router as enrichments_router
from .routes.health import router as health_router
from .subscriptions.bulk_enrichment import bulk_enrichment_subscription_handler
from .subscriptions.external_results import external_result_subscription_handler
from .subscriptions.file import file_subscription_handler, start_workflow_slots, stop_workflow_slots
from .workflow import initialize_enrichment_modules
from .workflow_completion import publish_workflow_completion
from .workflow_manager import WorkflowManager

logger = get_logger(__name__)
wf_runtime.start()

max_workflow_execution_time = get_settings().max_workflow_execution_time  # seconds until a workflow is killed

logger.info(f"max_workflow_execution_time: {max_workflow_execution_time}")

# Workflow purge interval in seconds
# Dapr purges finished workflows itself (stateRetentionPolicy); this sweep handles timeouts and the DB bookkeeping
workflow_purge_interval = get_settings().workflow_purge_interval_seconds
workflow_purge_grace_seconds = get_settings().workflow_purge_grace_seconds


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


def terminate_workflow_safe(workflow_id: str, workflow_name: str) -> None:
    """Terminate a workflow gracefully, ignoring 'no such instance' errors.

    Args:
        workflow_id: The workflow instance ID to terminate
        workflow_name: Human-readable name for logging purposes
    """
    try:
        global_vars.workflow_client.terminate_workflow(workflow_id)
        logger.info(f"Terminated {workflow_name}")
    except RpcError as e:
        details = e.details() if isinstance(e, Call) else None
        if details and "no such instance exists" in details:
            pass  # Workflow doesn't exist, nothing to terminate
        else:
            logger.exception(f"Error terminating {workflow_name}")


# Initialize FastAPI app with lifespan manager
g_loop = asyncio.get_event_loop()
set_workflow_runtime_loop(g_loop)


async def report_timed_out_workflow(instance_id: str) -> None:
    """Report a workflow the purger timed out as finished-but-failed (for container progress tracking)."""
    await publish_workflow_completion(instance_id, completed=False)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """FastAPI lifespan manager for workflow runtime setup/teardown"""
    logger.info("Initializing workflow runtime...")
    # Variables that look meant for this service but aren't read as written (typos, wrong case or underscores)
    warn_unknown_env(Settings, logger)

    setup_debug_signals()

    loop = asyncio.get_running_loop()
    set_workflow_runtime_loop(loop)

    async with AsyncExitStack() as stack:
        # One client for the process: each new client checks sidecar health synchronously and opens a gRPC channel
        # Its streaming DPAPI subscription needs the API token, which the SDK only sends on unary calls
        dapr_client = await stack.enter_async_context(DaprClient(interceptors=dapr_stream_interceptors()))
        global_vars.dapr_client = dapr_client
        global_vars.async_workflow_client = AsyncDaprWorkflowClient(
            logger_options=LoggerOptions(log_level=WORKFLOW_CLIENT_LOG_LEVEL),
        )

        global_vars.asyncpg_pool = await create_connection_pool(dapr_client)
        global_vars.file_linking_engine = FileLinkingEngine(global_vars.asyncpg_pool)

        stack.push_async_callback(global_vars.asyncpg_pool.close)

        # Enrichment modules run on worker threads, off this loop (set before the modules are initialized)
        global_vars.module_runner = ModuleRunner(global_vars.asyncpg_pool)
        stack.push_async_callback(global_vars.module_runner.aclose)

        dpapi_manager = await stack.enter_async_context(
            NemesisDpapiManager(
                storage_backend=global_vars.asyncpg_pool,
                auto_decrypt=True,
                publisher=DaprDpapiEventPublisher(dapr_client),
            )
        )
        app.state.dpapi_manager = dpapi_manager

        # Initialize workflow runtime and modules
        global_vars.module_execution_order = await initialize_enrichment_modules(dpapi_manager)

        # Initialize workflow tracking service as a global variable
        global_vars.tracking_service = WorkflowTrackingService(
            name="file_enrichment",
            pool=global_vars.asyncpg_pool,
            workflow_client=global_vars.workflow_client,
        )

        logger.info("Workflow purger initialized")

        # Use async context manager for WorkflowManager
        wf_manager = await stack.enter_async_context(
            WorkflowManager(
                pool=global_vars.asyncpg_pool,
                max_execution_time=max_workflow_execution_time,
            )
        )
        global_vars.workflow_manager = wf_manager

        try:
            postgres_notify_listener_task = asyncio.create_task(postgres_notify_listener(global_vars.asyncpg_pool))

            background_dpapi_task = asyncio.create_task(dpapi_background_monitor(app.state.dpapi_manager))

            purger = WorkflowPurger(
                "file_enrichment",
                global_vars.asyncpg_pool,
                global_vars.workflow_client,
                max_execution_time=max_workflow_execution_time,
                batch_size=50,
                interval_seconds=workflow_purge_interval,
                purge_grace_seconds=workflow_purge_grace_seconds,
                # A timed-out container child still counts toward its container's progress (web_api)
                on_timeout=report_timed_out_workflow,
            )
            cleanup_dapr_workflow_state_task = asyncio.create_task(purger.run())

            pool_stats_logger_task = asyncio.create_task(
                pool_stats_logger(global_vars.asyncpg_pool, logger, interval=30)
            )

            start_workflow_slots()

            logger.info(
                "Workflow runtime initialized",
                module_execution_order=global_vars.module_execution_order,
            )

            # Ensure workflow runtime is setup first before importing!
            # await setup_workflow_purger(workflow_purger_monitor)

            yield

        finally:
            logger.info("FastAPI lifespan is shutting down...")

            await stop_workflow_slots()

            # Cancel background tasks
            await cancel_task(background_dpapi_task, "masterkey watcher task")
            await cancel_task(postgres_notify_listener_task, "PostgreSQL NOTIFY listener")
            await cancel_task(cleanup_dapr_workflow_state_task, "Dapr workflow state purger")
            await cancel_task(pool_stats_logger_task, "DB pool stats logger")

            # Terminate the workflow purger monitor
            # terminate_workflow_safe("workflow-purger-monitor", "workflow purger monitor")


app = FastAPI(lifespan=lifespan)
setup_tracing(app, "file_enrichment")  # before the lifespan opens gRPC channels
dapr_app = DaprApp(app)

# Register subscriptions
dapr_app.subscribe(pubsub=FILES_PUBSUB, topic=FILES_NEW_FILE_TOPIC)(file_subscription_handler)
dapr_app.subscribe(pubsub=FILES_PUBSUB, topic=FILES_BULK_ENRICHMENT_TASK_TOPIC)(bulk_enrichment_subscription_handler)
# Results of the external analysis services (they build the findings; one handler stores both)
dapr_app.subscribe(pubsub=TITUS_PUBSUB, topic=TITUS_OUTPUT_TOPIC)(external_result_subscription_handler)
dapr_app.subscribe(pubsub=DOTNET_PUBSUB, topic=DOTNET_OUTPUT_TOPIC)(external_result_subscription_handler)
dapr_app.subscribe(pubsub=DECOMPILER_PUBSUB, topic=DECOMPILE_OUTPUT_TOPIC)(external_result_subscription_handler)

# region API Routers/Endpoints
app.include_router(dpapi_router)
app.include_router(enrichments_router)
app.include_router(health_router)


def setup_workflow_purger(purger_workflow):
    logger.info("Setting up the dapr state purge workflow...")

    workflow_instance_id = "workflow-purger-monitor"

    # Check if the workflow is already running
    try:
        logger.info("Getting workflow purge state...")
        _instance_id = global_vars.workflow_client.schedule_new_workflow(  # noqa: F841
            workflow=purger_workflow,
            input=workflow_purge_interval,
            instance_id=workflow_instance_id,
        )
        # state = global_vars.workflow_client.get_workflow_state(workflow_instance_id)
        logger.info("Got workflow purge state...")
    #     if state and state.runtime_status.name in ["RUNNING", "PENDING"]:
    #         logger.info(
    #             "Workflow purger monitor already running",
    #             instance_id=workflow_instance_id,
    #             status=state.runtime_status.name,
    #         )
    #     else:
    #         # Start new workflow instance
    #         instance_id = global_vars.workflow_client.schedule_new_workflow(
    #             workflow=purger_workflow,
    #             input=workflow_purge_interval,
    #             instance_id=workflow_instance_id,
    #         )
    #         logger.info(
    #             "Started workflow purger monitor",
    #             instance_id=instance_id,
    #             interval_seconds=workflow_purge_interval,
    #         )
    except Exception:
        # Workflow doesn't exist, start it
        logger.info("Dapr purge state workflow does not exist. Scheduling it")
        # instance_id = global_vars.workflow_client.schedule_new_workflow(
        #     workflow=purger_workflow,
        #     input=workflow_purge_interval,
        #     instance_id=workflow_instance_id,
        # )
        # logger.info(
        #     "Started workflow purger monitor",
        #     instance_id=instance_id,
        #     interval_seconds=workflow_purge_interval,
        # )

    logger.warn("Purger setup done!!!!!!!!!!!!!!!!")


# setup_workflow_purger(workflow_purger_monitor)


# endregion
