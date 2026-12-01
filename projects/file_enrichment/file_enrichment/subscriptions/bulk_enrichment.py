"""Handler for bulk enrichment task subscription events.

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
from pydantic import ValidationError

from . import file as file_subscription
from .file import DROP, PERMANENT_ERRORS, RETRY, SUCCESS

logger = get_logger(__name__)


async def bulk_enrichment_subscription_handler(event: dict[str, Any] = Body(...)) -> dict[str, str]:
    """Handler for individual bulk enrichment tasks; returns a Dapr pub/sub status (SUCCESS, RETRY or DROP)."""
    import file_enrichment.global_vars as global_vars

    try:
        evnt = CloudEvent[BulkEnrichmentEvent].model_validate(event).data
    except ValidationError as e:
        logger.error("Dropping malformed bulk enrichment task", event_id=event.get("id"), error=str(e))
        return DROP

    logger.debug("Received bulk enrichment task", enrichment_name=evnt.enrichment_name, object_id=evnt.object_id)

    if not global_vars.global_module_map:
        logger.warning("Modules not initialized yet; retrying bulk enrichment task", object_id=evnt.object_id)
        await asyncio.sleep(file_subscription.ERROR_RETRY_DELAY_SECONDS)
        return RETRY

    if evnt.enrichment_name not in global_vars.global_module_map:
        logger.error("Dropping bulk enrichment task for unknown module", enrichment_name=evnt.enrichment_name)
        return DROP

    try:
        workflow_input = SingleEnrichmentWorkflowInput(enrichment_name=evnt.enrichment_name, object_id=evnt.object_id)
        # This will block if we're at max capacity, providing natural backpressure
        assert global_vars.workflow_manager is not None
        await global_vars.workflow_manager.run_single_enrichment_workflow(workflow_input)
    except PERMANENT_ERRORS:
        logger.exception("Dropping bulk enrichment task that cannot be processed", object_id=evnt.object_id)
        return DROP
    except Exception:
        logger.exception("Error running bulk enrichment task; asking for redelivery", object_id=evnt.object_id)
        await asyncio.sleep(file_subscription.ERROR_RETRY_DELAY_SECONDS)
        return RETRY

    return SUCCESS
