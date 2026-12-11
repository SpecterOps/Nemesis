"""Stores results that external analysis services publish (titus_scanner on titus_output, dotnet_service on
dotnet_output, decompiler_service on decompile_output).

The services build the findings, summaries and transforms themselves; this handler only stores what they send (with
the same writer as the enrichment modules), records the module's outcome on the workflow, submits derived files (the
decompiled sources' zips) for enrichment, and alerts on the new findings. A failure raises, so Dapr redelivers the result
instead of it being lost; a payload that can never be stored is dropped with a log.
"""

import json
from typing import Any

import file_enrichment.global_vars as global_vars
from common.helpers import nesting_limit_reached
from common.logger import get_logger
from common.models import (
    CloudEvent,
    DecompilerEnrichmentResult,
    DerivedFile,
    DotNetEnrichmentResult,
    ExternalEnrichmentResult,
    File,
    FileEnriched,
    TitusEnrichmentResult,
)
from common.object_keys import NoObjectKeyError
from common.project_gate import is_closed_project_error
from common.queues import FILES_NEW_FILE_TOPIC, FILES_PUBSUB
from common.state_helpers import get_file_enriched_async
from fastapi import Body
from pydantic import TypeAdapter, ValidationError

from ..activities.publish_findings import publish_alerts_for_findings
from ..transforms_store import delete_unused_transform_files, file_project_id, store_enrichment_result

logger = get_logger(__name__)

_EVENT = TypeAdapter(CloudEvent[ExternalEnrichmentResult])

DROP = {"status": "DROP"}
SUCCESS = {"status": "SUCCESS"}


async def external_result_subscription_handler(event: dict[str, Any] = Body(...)) -> dict[str, str]:
    """Handler for titus_output and dotnet_output: stores the result, then alerts on its findings."""
    try:
        result = _EVENT.validate_python(event).data
    except ValidationError as e:
        logger.exception("Dropping malformed external result", event_id=event.get("id"), error=type(e).__name__)
        return DROP
    if mismatched := [f for f in result.findings if f.object_id != result.object_id]:
        logger.error(
            "Dropping external result with findings for another file",
            object_id=result.object_id,
            module_name=result.module_name,
            mismatched_count=len(mismatched),
        )
        return DROP

    try:
        await store_external_result(result)
    except Exception as e:
        # NoObjectKeyError: the project's object key is gone with its data
        if not (is_closed_project_error(e) or isinstance(e, NoObjectKeyError)):
            raise
        # Acknowledged: the file's project was claimed for deletion while the scan ran, and takes no results
        logger.info("Project is closed; discarding the external result", object_id=result.object_id)
    return SUCCESS


async def store_external_result(
    result: TitusEnrichmentResult | DotNetEnrichmentResult | DecompilerEnrichmentResult,
) -> None:
    """Store a result, track the module's success, submit derived files and alert. Raises on failure."""
    assert global_vars.asyncpg_pool is not None and global_vars.tracking_service is not None
    pool = global_vars.asyncpg_pool
    object_id = result.object_id
    # A decompilation is stored per backend (decompiler:<name>), so re-running one backend replaces only its output
    module_name = result.storage_module_name if isinstance(result, DecompilerEnrichmentResult) else result.module_name

    if result.has_results:
        enrichment_result = result.to_enrichment_result()
        async with pool.acquire() as conn:
            async with conn.transaction():
                replaced_files = await store_enrichment_result(conn, object_id, module_name, enrichment_result)
        if replaced_files:
            await delete_unused_transform_files(
                pool, global_vars.storage, replaced_files, await file_project_id(pool, object_id)
            )

    # After the commit: the workflow shows the module as done only once its results are stored. A decompilation is
    # requested later, from the file's page: its outcome is in its transforms, not on the file's (finished) workflow.
    if isinstance(result, DecompilerEnrichmentResult):
        pass
    elif isinstance(result, TitusEnrichmentResult):
        await global_vars.tracking_service.update_enrichment_results(
            instance_id=result.workflow_id, success_list=[module_name]
        )
    else:
        await global_vars.tracking_service.update_enrichment_results_by_object_id(
            object_id=object_id, success_list=[module_name]
        )

    if isinstance(result, DotNetEnrichmentResult | DecompilerEnrichmentResult) and result.derived_files:
        parent = await get_file_enriched_async(object_id, pool)
        for derived in result.derived_files:
            await submit_derived_file(parent, derived)

    logger.info(
        "Stored external result", object_id=object_id, module_name=module_name, finding_count=len(result.findings)
    )
    if result.findings:
        await publish_alerts_for_findings(object_id=object_id, origin_include=[module_name])


async def submit_derived_file(parent: FileEnriched, derived: DerivedFile) -> None:
    """Submit an output file (e.g. decompiled sources) as a new file derived from `parent`, unless nested too deep."""
    if nesting_limit_reached(parent.nesting_level):
        logger.warning(
            "File is nested too deeply, not submitting its derived file",
            object_id=parent.object_id,
            derived_object_id=derived.object_id,
            nesting_level=parent.nesting_level,
        )
        return
    file_message = File(
        object_id=derived.object_id,
        agent_id=parent.agent_id,
        source=parent.source,
        project_id=parent.project_id,
        timestamp=parent.timestamp,
        path=f"{parent.path}/{derived.path_suffix}",
        originating_object_id=parent.object_id,
        nesting_level=(parent.nesting_level or 0) + 1,
    )
    await global_vars.get_dapr_client().publish_event(
        pubsub_name=FILES_PUBSUB,
        topic_name=FILES_NEW_FILE_TOPIC,
        data=json.dumps(file_message.model_dump(exclude_unset=True, mode="json")),
        data_content_type="application/json",
    )
    logger.info("Submitted derived file", derived_object_id=derived.object_id, originating_object_id=parent.object_id)
