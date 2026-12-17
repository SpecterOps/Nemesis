"""Handler for bulk enrichment task subscription events (re-running one module over many files).

Each task takes a workflow slot like a new file does (subscriptions/file.py), so a bulk run is throttled with the
regular traffic instead of scheduling a workflow per file at once.

The files pubsub component requeues failed messages (RETRY is backpressure for new files, see file.py), so this
handler answers with an explicit status instead of raising: DROP for a task that can never succeed (malformed payload,
unknown module, invalid values), RETRY after a short pause for transient failures (modules still loading, Dapr or the
database unavailable), so one bad task can't loop forever and a persistent outage doesn't spin.
"""

import asyncio
from typing import Any

from common.logger import get_logger
from common.models import BulkEnrichmentEvent, CloudEvent, SingleEnrichmentWorkflowInput
from fastapi import Body
from file_enrichment.activities.archive_listing import LISTING_MODULE_KEY
from pydantic import ValidationError

from . import file as file_subscription
from .file import DROP, RETRY

logger = get_logger(__name__)


async def bulk_enrichment_subscription_handler(event: dict[str, Any] = Body(...)) -> dict[str, str]:
    """Handler for individual bulk enrichment tasks; returns a Dapr pub/sub status (SUCCESS, RETRY or DROP)."""
    import file_enrichment.global_vars as global_vars

    try:
        evnt = CloudEvent[BulkEnrichmentEvent].model_validate(event).data
    except ValidationError as e:
        logger.exception("Dropping malformed bulk enrichment task", event_id=event.get("id"), error=type(e).__name__)
        return DROP

    logger.debug("Received bulk enrichment task", enrichment_name=evnt.enrichment_name, object_id=evnt.object_id)

    if not global_vars.global_module_map:
        logger.warning("Modules not initialized yet; retrying bulk enrichment task", object_id=evnt.object_id)
        await asyncio.sleep(file_subscription.ERROR_RETRY_DELAY_SECONDS)
        return RETRY

    # The listing runs on the archive worker (single_enrichment_workflow handles it); bulk extraction is not offered
    if evnt.enrichment_name not in global_vars.global_module_map and evnt.enrichment_name != LISTING_MODULE_KEY:
        logger.error("Dropping bulk enrichment task for unknown module", enrichment_name=evnt.enrichment_name)
        return DROP

    workflow_input = SingleEnrichmentWorkflowInput(enrichment_name=evnt.enrichment_name, object_id=evnt.object_id)

    async def schedule() -> str:
        assert global_vars.workflow_manager is not None
        return await global_vars.workflow_manager.run_single_enrichment_workflow(workflow_input)

    # Same slots as new files: a bulk run publishes one task per file, and must not run more workflows at once
    return await file_subscription.schedule_in_slot(schedule, evnt.object_id)
