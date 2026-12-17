# src/workflow/workflow_manager.py
import asyncio

import asyncpg
from common.logger import get_logger
from common.models import File, SingleEnrichmentWorkflowInput
from common.tracing import get_tracer, set_object_id_attribute
from common.workflows.tracking_service import WorkflowStatus
from dapr.ext.workflow.workflow_state import WorkflowStatus as DaprWorkflowStatus

from . import global_vars

logger = get_logger(__name__)


class WorkflowManager:
    """WorkflowManager for workflow execution."""

    def __init__(self, pool: asyncpg.Pool, max_execution_time=300):
        """Initialize the workflow manager

        Args:
            pool: asyncpg connection pool (externally managed)
            max_execution_time: maximum time (in seconds) until a workflow is killed
        """
        self.max_execution_time = max_execution_time
        self.background_tasks = set()  # Track background tasks to prevent GC
        self.pool = pool

    async def __aenter__(self):
        """Async context manager entry. Timed-out workflows are ended by common's timeout sweep (see controller)."""
        logger.info("WorkflowManager fully initialized")

        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit - cleanup background tasks (pool is externally managed)"""
        logger.info("Cleaning up WorkflowManager...")

        # Cancel all background tasks
        for task in self.background_tasks:
            if not task.done():
                task.cancel()

        # Wait for all tasks to complete/cancel
        if self.background_tasks:
            await asyncio.gather(*self.background_tasks, return_exceptions=True)

        self.background_tasks.clear()
        logger.info("WorkflowManager cleanup completed")

        return False  # Don't suppress exceptions

    def _get_status_string(self, state_obj):
        """Convert workflow state to string"""
        if state_obj.runtime_status == DaprWorkflowStatus.FAILED:
            logger.warning(
                "Workflow failed",
                instance_id=state_obj.instance_id,
                error_type=state_obj.failure_details.error_type if state_obj.failure_details else "Unknown",
            )

        return state_obj.runtime_status.name

    async def run_workflow(self, file: File) -> str | None:
        """Start the file's enrichment workflow; returns its instance ID, or None when the file's submission was
        already admitted (file.submission_id: a redelivery or a repeated publish), which starts nothing."""
        from .workflow import enrichment_pipeline_workflow

        tracer = get_tracer()

        object_id = file.object_id
        if file.submission_id is not None:
            return await self._run_submission(file)

        with tracer.start_as_current_span("start_workflow") as current_span:
            current_span.set_attribute("workflow.type", "enrichment_workflow")
            set_object_id_attribute(current_span, object_id, "workflow.object_id")

            try:
                # Start tracking workflow in database
                assert global_vars.tracking_service is not None
                instance_id = await global_vars.tracking_service.register_workflow(
                    object_id=object_id,
                    project_id=file.project_id,
                )

                logger.info(
                    "Scheduling workflow",
                    instance_id=instance_id,
                    object_id=object_id,
                )

                current_span.set_attribute("workflow.instance_id", instance_id)

                # Schedule the workflow in Dapr
                try:
                    assert global_vars.async_workflow_client is not None
                    await global_vars.async_workflow_client.schedule_new_workflow(
                        instance_id=instance_id,
                        workflow=enrichment_pipeline_workflow,
                        input=file.model_dump(exclude_unset=True),
                    )
                except Exception:
                    # The caller retries the message with a new instance; don't leave this row SCHEDULED forever.
                    try:
                        await global_vars.tracking_service.update_status(
                            instance_id, WorkflowStatus.FAILED, error_message="could not schedule workflow"
                        )
                    except Exception:
                        logger.warning("Could not mark unscheduled workflow as failed", instance_id=instance_id)
                    raise

                return instance_id

            except Exception:
                logger.exception(message="Error starting workflow")
                raise

    async def _run_submission(self, file: File) -> str | None:
        """Admission for a message with a submission ID: one workflow per submission, under an instance ID derived
        from it. A first delivery records it SCHEDULED and schedules it; a later delivery of one still SCHEDULED (an
        earlier delivery may have died before or after scheduling) schedules it again, which Dapr refuses if it
        exists; any other status means it ran or runs, and nothing is started."""
        from .workflow import enrichment_pipeline_workflow

        assert global_vars.tracking_service is not None
        assert file.submission_id is not None
        instance_id, existing = await global_vars.tracking_service.admit_submission(
            file.object_id, file.project_id, file.submission_id
        )
        if existing is not None and existing != WorkflowStatus.SCHEDULED:
            logger.info("Submission already admitted; not starting it again", instance_id=instance_id)
            return None
        client = global_vars.async_workflow_client
        assert client is not None
        try:
            await client.schedule_new_workflow(
                instance_id=instance_id,
                workflow=enrichment_pipeline_workflow,
                input=file.model_dump(exclude_unset=True),
            )
        except Exception:
            # Scheduled by an earlier delivery: that workflow is the submission's
            if existing is not None and await self._instance_exists(instance_id):
                return instance_id
            # The row stays SCHEDULED: the broker's redelivery schedules it with the same ID
            raise
        return instance_id

    @staticmethod
    async def _instance_exists(instance_id: str) -> bool:
        client = global_vars.async_workflow_client
        assert client is not None
        try:
            return await client.get_workflow_state(instance_id, fetch_payloads=False) is not None
        except Exception:
            return False

    async def run_single_enrichment_workflow(
        self, workflow_input: SingleEnrichmentWorkflowInput | dict[str, str]
    ) -> str:
        """Start a single enrichment workflow

        Args:
            workflow_input: Input for the single enrichment workflow containing
                enrichment_name and object_id

        Returns:
            The workflow instance ID (UUID string without hyphens)

        Raises:
            Exception: If workflow scheduling fails
        """
        tracer = get_tracer()

        try:
            # Normalize input to SingleEnrichmentWorkflowInput if dict
            if isinstance(workflow_input, dict):
                workflow_input = SingleEnrichmentWorkflowInput.model_validate(workflow_input)

            # Extract metadata for tracking
            object_id = workflow_input.object_id
            enrichment_name = workflow_input.enrichment_name

            with tracer.start_as_current_span("start_single_enrichment_workflow") as span:
                span.set_attribute("workflow.start", True)
                span.set_attribute("workflow.type", "single_enrichment_workflow")
                span.set_attribute("workflow.enrichment_name", enrichment_name)
                set_object_id_attribute(span, object_id, "workflow.object_id")

                # Start tracking workflow in database
                assert global_vars.tracking_service is not None
                instance_id = await global_vars.tracking_service.register_workflow(
                    object_id=object_id,
                )

                # Add workflow ID to trace for trace searches
                span.set_attribute("workflow.instance_id", instance_id)

                logger.debug(
                    "Triggering single enrichment workflow",
                    instance_id=instance_id,
                    enrichment_name=enrichment_name,
                    object_id=object_id,
                )

                # Actually schedule the workflow
                # Import here to avoid circular import
                from .workflow import single_enrichment_workflow

                # Convert Pydantic model to dict for Dapr workflow
                workflow_input_dict = (
                    workflow_input.model_dump()
                    if isinstance(workflow_input, SingleEnrichmentWorkflowInput)
                    else workflow_input
                )

                assert global_vars.async_workflow_client is not None
                await global_vars.async_workflow_client.schedule_new_workflow(
                    instance_id=instance_id,
                    workflow=single_enrichment_workflow,
                    input=workflow_input_dict,
                )

                return instance_id

        except Exception:
            logger.exception(message="Error starting single enrichment workflow")
            raise

    async def cleanup(self):
        """Clean up background tasks during shutdown (pool is externally managed)"""
        logger.info("Cleaning up WorkflowManager background tasks")

        # Cancel all background tasks
        for task in self.background_tasks:
            if not task.done():
                task.cancel()

        # Wait for all tasks to complete/cancel
        if self.background_tasks:
            await asyncio.gather(*self.background_tasks, return_exceptions=True)

        self.background_tasks.clear()

        # Note: Pool is externally managed and will be closed by the caller

        logger.info("WorkflowManager cleanup completed")
