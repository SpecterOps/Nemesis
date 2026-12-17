# src/workflow/workflow_tracking_service.py
from datetime import UTC, datetime
from enum import StrEnum
from uuid import UUID, uuid4

import asyncpg
from common.logger import get_logger

logger = get_logger(__name__)


class WorkflowStatus(StrEnum):
    """Workflow status enumeration."""

    SCHEDULED = "SCHEDULED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    TIMEOUT = "TIMEOUT"


class WorkflowTrackingService:
    """Service for tracking workflow lifecycle states in the database."""

    def __init__(self, name: str, pool: asyncpg.Pool):
        """Initialize the workflow tracking service.

        Args:
            name: Name prefix for workflow instance IDs
            pool: asyncpg connection pool for database operations
        """
        self._name = name
        self.pool = pool

    def _create_instance_id(self, object_id: UUID, project_id: UUID) -> str:
        """Create a workflow instance ID.

        Args:
            object_id: The object_id being processed
            project_id: The ID of the object's project

        Returns:
            Instance ID in format: <NAME>.<project_id>.<uuid>.<object_id>. The project's ID is in every key Dapr
            stores the workflow's state under (dapr_state), so housekeeping can find and verify that state when it
            expunges the project.
        """
        instance_uuid = uuid4().hex
        return f"{self._name}.{project_id}.{instance_uuid}.{object_id}"

    async def register_workflow(self, object_id: UUID, project_id: UUID | None = None) -> str:
        """Create initial workflow record with SCHEDULED status.

        Args:
            object_id: The object_id being processed
            project_id: The ID of the file's project. When not given it is read from the file's row; a workflow for a file
                that has none can't be registered. A project whose data is being deleted registers no workflow
                (common.project_gate.is_closed_project_error tells that refusal apart).

        Returns:
            The generated workflow instance ID
        """
        instance_id = None
        try:
            async with self.pool.acquire() as conn:
                if project_id is None:
                    project_id = await conn.fetchval(
                        """
                        SELECT COALESCE(
                            (SELECT project_id FROM files_enriched WHERE object_id = $1),
                            (SELECT project_id FROM files WHERE object_id = $1)
                        )
                        """,
                        object_id,
                    )
                if project_id is None:
                    raise ValueError("The workflow's project is unknown")
                instance_id = self._create_instance_id(object_id, project_id)
                await conn.execute(
                    """
                    INSERT INTO workflows (wf_id, object_id, status, start_time, project_id)
                    VALUES ($1, $2, $3, $4, $5)
                    """,
                    instance_id,
                    object_id,
                    WorkflowStatus.SCHEDULED,
                    datetime.now(UTC),
                    project_id,
                )

            logger.debug(
                "Started tracking workflow",
                instance_id=instance_id,
                object_id=object_id,
                status="SCHEDULED",
            )

            return instance_id
        except Exception as e:
            logger.exception(
                "Failed to start tracking workflow",
                instance_id=instance_id,
                object_id=object_id,
                error=type(e).__name__,
            )
            raise

    def submission_instance_id(self, object_id: UUID, project_id: UUID, submission_id: UUID) -> str:
        """The instance ID of submission SUBMISSION_ID's workflow: the same for every delivery of the submission."""
        return f"{self._name}.{project_id}.{submission_id.hex}.{object_id}"

    async def admit_submission(
        self, object_id: UUID, project_id: UUID, submission_id: UUID
    ) -> tuple[str, WorkflowStatus | None]:
        """Admit a submission once: (its workflow's instance ID, None) for the first delivery, which recorded it
        SCHEDULED, or (the instance ID, its status) for a later one. The workflows row is the admission record: unlike
        Dapr's own state (purged shortly after a workflow ends), it stays as long as the file, so a message published
        again much later is still recognised. A closed project's refusal (NM001) is raised as for register_workflow.
        """
        instance_id = self.submission_instance_id(object_id, project_id, submission_id)
        async with self.pool.acquire() as conn:
            inserted = await conn.fetchval(
                """
                INSERT INTO workflows (wf_id, object_id, status, start_time, project_id)
                VALUES ($1, $2, $3, $4, $5)
                ON CONFLICT (wf_id) DO NOTHING
                RETURNING true
                """,
                instance_id,
                object_id,
                WorkflowStatus.SCHEDULED,
                datetime.now(UTC),
                project_id,
            )
            if inserted:
                return instance_id, None
            status = await conn.fetchval("SELECT status FROM workflows WHERE wf_id = $1", instance_id)
        return instance_id, WorkflowStatus(status) if status else WorkflowStatus.SCHEDULED

    async def update_status(
        self,
        instance_id: str,
        status: WorkflowStatus,
        error_message: str | None = None,
    ) -> None:
        """Update workflow status and optionally error information.

        Args:
            instance_id: The workflow instance ID
            status: New status (WorkflowStatus enum)
            error_message: Optional error message (appended to enrichments_failure)

        Moving a workflow from SCHEDULED to RUNNING also resets ``start_time`` to now. ``start_time`` is first set at
        registration, and the timeout sweep (common.workflows.timeouts) and the runtime count from it, so without the reset time spent waiting in the queue counted against the execution limit.
        """
        try:
            async with self.pool.acquire() as conn:
                if status == WorkflowStatus.RUNNING and not error_message:
                    await conn.execute(
                        """
                        UPDATE workflows
                        SET start_time = CASE WHEN status = $1 THEN $2 ELSE start_time END,
                            status = $3
                        WHERE wf_id = $4
                        """,
                        WorkflowStatus.SCHEDULED,
                        datetime.now(UTC),
                        status,
                        instance_id,
                    )
                elif error_message:
                    # Update with error message appended to enrichments_failure
                    await conn.execute(
                        """
                        UPDATE workflows
                        SET status = $1,
                            enrichments_failure = array_append(enrichments_failure, $2)
                        WHERE wf_id = $3
                        """,
                        status,
                        error_message[:100],  # Truncate long error messages
                        instance_id,
                    )
                else:
                    # Update without modifying enrichments_failure
                    await conn.execute(
                        """
                        UPDATE workflows
                        SET status = $1
                        WHERE wf_id = $2
                        """,
                        status,
                        instance_id,
                    )

            logger.debug(
                "Updated workflow status",
                instance_id=instance_id,
                status=status,
                has_error=bool(error_message),
            )
        except Exception as e:
            logger.exception(
                "Failed to update workflow status",
                instance_id=instance_id,
                status=status,
                error=type(e).__name__,
            )
            raise

    async def update_enrichment_results(
        self,
        instance_id: str,
        success_list: list[str] | None = None,
        failure_list: list[str] | None = None,
    ) -> None:
        """Update enrichment success/failure arrays by appending to existing values.

        Args:
            instance_id: The workflow instance ID
            success_list: List of successful enrichment module names to append
            failure_list: List of failed enrichment module names to append
        """
        try:
            async with self.pool.acquire() as conn:
                if success_list is not None and failure_list is not None:
                    await conn.execute(
                        """
                        UPDATE workflows
                        SET enrichments_success = enrichments_success || $1,
                            enrichments_failure = enrichments_failure || $2
                        WHERE wf_id = $3
                        """,
                        success_list,
                        failure_list,
                        instance_id,
                    )
                elif success_list is not None:
                    await conn.execute(
                        """
                        UPDATE workflows
                        SET enrichments_success = enrichments_success || $1
                        WHERE wf_id = $2
                        """,
                        success_list,
                        instance_id,
                    )
                elif failure_list is not None:
                    await conn.execute(
                        """
                        UPDATE workflows
                        SET enrichments_failure = enrichments_failure || $1
                        WHERE wf_id = $2
                        """,
                        failure_list,
                        instance_id,
                    )

            logger.debug(
                "Updated enrichment results",
                instance_id=instance_id,
                success_count=len(success_list) if success_list else 0,
                failure_count=len(failure_list) if failure_list else 0,
            )
        except Exception as e:
            logger.exception(
                "Failed to update enrichment results",
                instance_id=instance_id,
                error=type(e).__name__,
            )
            raise

    async def get_workflow_status(self, instance_id: str) -> dict | None:
        """Query current workflow state from database.

        Args:
            instance_id: The workflow instance ID

        Returns:
            Dictionary with workflow information or None if not found
        """
        try:
            async with self.pool.acquire() as conn:
                row = await conn.fetchrow(
                    """
                    SELECT wf_id, object_id, status, runtime_seconds,
                           enrichments_success, enrichments_failure, start_time
                    FROM workflows
                    WHERE wf_id = $1
                    """,
                    instance_id,
                )

                if row:
                    return {
                        "wf_id": row["wf_id"],
                        "object_id": row["object_id"],
                        "status": row["status"],
                        "runtime_seconds": row["runtime_seconds"],
                        "enrichments_success": row["enrichments_success"],
                        "enrichments_failure": row["enrichments_failure"],
                        "start_time": row["start_time"],
                    }
                return None
        except Exception as e:
            logger.exception(
                "Failed to get workflow status",
                instance_id=instance_id,
                error=type(e).__name__,
            )
            raise

    async def update_enrichment_results_by_object_id(
        self,
        object_id: UUID,
        success_list: list[str] | None = None,
        failure_list: list[str] | None = None,
    ) -> None:
        """Update enrichment success/failure arrays by object_id (for subscription handlers).

        Args:
            object_id: The object_id being processed
            success_list: List of successful enrichment module names to append
            failure_list: List of failed enrichment module names to append
        """
        try:
            async with self.pool.acquire() as conn:
                if success_list is not None and failure_list is not None:
                    await conn.execute(
                        """
                        UPDATE workflows
                        SET enrichments_success = enrichments_success || $1,
                            enrichments_failure = enrichments_failure || $2
                        WHERE object_id = $3
                        """,
                        success_list,
                        failure_list,
                        object_id,
                    )
                elif success_list is not None:
                    await conn.execute(
                        """
                        UPDATE workflows
                        SET enrichments_success = enrichments_success || $1
                        WHERE object_id = $2
                        """,
                        success_list,
                        object_id,
                    )
                elif failure_list is not None:
                    await conn.execute(
                        """
                        UPDATE workflows
                        SET enrichments_failure = enrichments_failure || $1
                        WHERE object_id = $2
                        """,
                        failure_list,
                        object_id,
                    )

            logger.debug(
                "Updated enrichment results by object_id",
                object_id=object_id,
                success_count=len(success_list) if success_list else 0,
                failure_count=len(failure_list) if failure_list else 0,
            )
        except Exception as e:
            logger.exception(
                "Failed to update enrichment results by object_id",
                object_id=object_id,
                error=type(e).__name__,
            )
            raise

    async def finalize_workflow(self, instance_id: str) -> None:
        """Finalize workflow by setting status to COMPLETED and calculating runtime.

        Queries the database for the workflow start_time, calculates the runtime,
        and updates the status to COMPLETED.

        Args:
            instance_id: The workflow instance ID
        """
        try:
            async with self.pool.acquire() as conn:
                # Get the start time
                row = await conn.fetchrow(
                    """
                    SELECT start_time
                    FROM workflows
                    WHERE wf_id = $1
                    """,
                    instance_id,
                )

                if not row:
                    logger.error(
                        "Cannot finalize workflow - workflow not found",
                        instance_id=instance_id,
                    )
                    return

                start_time = row["start_time"]
                end_time = datetime.now(UTC)
                runtime_seconds = (end_time - start_time).total_seconds()

                # Update status to COMPLETED and set runtime_seconds
                await conn.execute(
                    """
                    UPDATE workflows
                    SET status = $1,
                        runtime_seconds = $2
                    WHERE wf_id = $3
                    """,
                    WorkflowStatus.COMPLETED,
                    runtime_seconds,
                    instance_id,
                )

            logger.info(
                "Finalized workflow as completed",
                instance_id=instance_id,
                runtime_seconds=runtime_seconds,
            )
        except Exception as e:
            logger.exception(
                "Failed to finalize workflow",
                instance_id=instance_id,
                error=type(e).__name__,
            )
            raise
