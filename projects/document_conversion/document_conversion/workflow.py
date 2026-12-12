"""Workflow definitions for document conversion."""

from datetime import timedelta

from common.logger import get_logger
from common.workflows.setup import wf_runtime
from dapr.ext.workflow import DaprWorkflowContext, RetryPolicy, TaskFailedError

from .activities.extract_strings import extract_strings
from .activities.extract_text import extract_text
from .activities.finalize_workflow import (
    finalize_workflow_failure,
    finalize_workflow_success,
    update_workflow_status_to_running,
)
from .activities.pdf_conversion import convert_to_pdf
from .activities.publish_file import publish_file_message
from .activities.store_transform import store_transform

logger = get_logger(__name__)


@wf_runtime.workflow
def document_conversion_workflow(ctx: DaprWorkflowContext, workflow_input: dict):
    """Main workflow for document conversion processing."""
    start_time = ctx.current_utc_datetime

    try:
        object_id = workflow_input["object_id"]

        if not ctx.is_replaying:
            logger.info("Document conversion workflow has started", object=object_id)

        # Update workflow status to RUNNING
        yield ctx.call_activity(
            update_workflow_status_to_running,
            input={},
        )

        # Define retry policy for extraction activities
        retry_policy = RetryPolicy(
            first_retry_interval=timedelta(seconds=10),
            max_retry_interval=timedelta(seconds=50),
            backoff_coefficient=2.0,
            max_number_of_attempts=3,
            retry_timeout=timedelta(minutes=10),
        )

        # Run the extraction steps in parallel: text (Tika), strings and PDF (Gotenberg). An encrypted or protected
        # document only gets strings (its raw bytes still reach Titus and search).
        steps = [("extract_strings", extract_strings)]
        if not workflow_input.get("strings_only"):
            steps = [("extract_text", extract_text), *steps, ("convert_to_pdf", convert_to_pdf)]
        enrichment_tasks = [
            (name, ctx.call_activity(activity, input={"object_id": object_id}, retry_policy=retry_policy))
            for name, activity in steps
        ]

        # Each step is waited on (and may fail) on its own: one failure (a Gotenberg timeout, a huge strings line)
        # no longer discards the transforms the other steps produced (audit #83)
        valid_transforms = []
        failed_steps = []
        for name, task in enrichment_tasks:
            try:
                result = yield task
            except TaskFailedError as e:
                failed_steps.append(name)
                if not ctx.is_replaying:
                    logger.warning(
                        "Document conversion step failed", step=name, object_id=object_id, error=e.details.error_type
                    )
                continue
            if result is not None:
                valid_transforms.append(result)

        if len(failed_steps) == len(enrichment_tasks):
            raise RuntimeError(f"every document conversion step failed: {', '.join(failed_steps)}")

        # Store and publish each transform on its own, so one failure doesn't drop the others
        store_and_publish_tasks = []
        for transform in valid_transforms:
            for activity in (store_transform, publish_file_message):
                store_and_publish_tasks.append(
                    ctx.call_activity(
                        activity,
                        input={"object_id": object_id, "transform": transform},
                        retry_policy=retry_policy,
                    )
                )
        failed_outputs = 0
        for task in store_and_publish_tasks:
            try:
                yield task
            except TaskFailedError as e:
                failed_outputs += 1
                if not ctx.is_replaying:
                    logger.warning(
                        "Storing or publishing a transform failed", object_id=object_id, error=e.details.error_type
                    )
        if store_and_publish_tasks and failed_outputs == len(store_and_publish_tasks):
            raise RuntimeError("storing and publishing every transform failed")

        # Mark workflow as completed
        yield ctx.call_activity(
            finalize_workflow_success,
            input={"start_time": start_time.isoformat()},
        )

        return {
            "status": "completed",
            "transforms_count": len(valid_transforms),
            "failed_steps": failed_steps,
        }

    except Exception as e:
        logger.exception(message="Error in document conversion workflow")

        # Mark workflow as failed
        try:
            yield ctx.call_activity(
                finalize_workflow_failure,
                input={
                    "error_message": str(e)[:200],
                    "start_time": start_time.isoformat(),
                },
            )
        except Exception:
            logger.exception("Failed to finalize workflow failure status")

        raise
