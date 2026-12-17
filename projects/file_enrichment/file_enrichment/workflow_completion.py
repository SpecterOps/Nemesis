from datetime import UTC, datetime

from common.logger import get_logger
from common.models import WorkflowCompletion
from common.project_gate import is_closed_project_error
from common.queues import WORKFLOW_MONITOR_COMPLETED_TOPIC, WORKFLOW_MONITOR_PUBSUB

from .archive_import import record_child_completion

logger = get_logger(__name__)


async def publish_workflow_completion(instance_id, completed=True):
    """
    Count a container child's enrichment toward its import (container_processing, which completes the import after
    its last child) and publish the workflow completion event (the agents service follows them).

    Args:
        instance_id: The workflow instance ID
        completed: True if workflow completed successfully, False if failed
    """

    from . import global_vars

    assert global_vars.asyncpg_pool is not None
    try:
        async with global_vars.asyncpg_pool.acquire() as conn:
            # Get workflow data with a single optimized JOIN query
            row = await conn.fetchrow(
                """
                SELECT
                    w.object_id,
                    w.project_id,
                    COALESCE(fe.originating_container_id, f.originating_container_id) as originating_container_id,
                    COALESCE(fe.size, 0) as file_size
                FROM workflows w
                LEFT JOIN files_enriched fe ON fe.object_id = w.object_id
                LEFT JOIN files f ON f.object_id = w.object_id
                WHERE w.wf_id = $1
                """,
                instance_id,
            )

            if not row or not row["object_id"]:
                object_id, originating_container_id, file_size, project_id = None, None, 0, None
            else:
                object_id = row["object_id"]
                project_id = row["project_id"]
                originating_container_id = row["originating_container_id"]
                file_size = row["file_size"] or 0
        logger.debug(
            f"publish_workflow_completion - object_id: {object_id}, originating_container_id: {originating_container_id}, file_size: {file_size}",
        )

        # Only publish if we have a container ID to track
        if object_id and originating_container_id and project_id:
            try:
                async with global_vars.asyncpg_pool.acquire() as conn:
                    await record_child_completion(
                        conn, originating_container_id, completed=completed, file_size=file_size
                    )
            except Exception as e:
                # A closed project's row can't change (its expunge deletes it); anything else is logged and the
                # import's progress stays short of this child
                if not is_closed_project_error(e):
                    logger.exception("Could not count a container child", container_id=originating_container_id)
            client = global_vars.get_dapr_client()
            completion = WorkflowCompletion(
                object_id=object_id,
                project_id=project_id,
                originating_container_id=originating_container_id,
                workflow_id=instance_id,
                completed=completed,
                file_size=file_size,
                timestamp=datetime.now(UTC),
            )

            await client.publish_event(
                pubsub_name=WORKFLOW_MONITOR_PUBSUB,
                topic_name=WORKFLOW_MONITOR_COMPLETED_TOPIC,
                data=completion.model_dump_json(),
                data_content_type="application/json",
            )

            logger.debug(
                "Published workflow completion event",
                object_id=object_id,
                container_id=originating_container_id,
                completed=completed,
                workflow_id=instance_id,
            )

    except Exception as e:
        logger.exception("Error publishing workflow completion event", workflow_id=instance_id, error=type(e).__name__)
