"""Publish findings alerts activity.

Each new finding is claimed once (findings.alerted_at) and handed to the alerting service as a FindingAlert; alerting
builds the message and decides whether LLM triage takes the finding instead.
"""

from typing import Any
from uuid import UUID

from common.finding_alert import finding_alert
from common.finding_alert import titus_details as _titus_details  # noqa: F401  (tests read it here)
from common.helpers import as_uuid
from common.logger import get_logger
from common.queues import ALERTING_FINDING_ALERT_TOPIC, ALERTING_PUBSUB
from common.state_helpers import get_file_enriched_async
from common.workflows.setup import workflow_activity
from dapr.ext.workflow.workflow_activity_context import WorkflowActivityContext

from .. import global_vars

logger = get_logger(__name__)


async def publish_alerts_for_findings(
    object_id: UUID, origin_include: list[str] | None = None, origin_exclude: list[str] | None = None
) -> None:
    """
    Claim the file's findings not alerted yet and publish a FindingAlert for each, with optional origin filtering.

    Args:
        object_id: The object_id to fetch findings for
        origin_include: If provided, only alert on findings from these origins
        origin_exclude: If provided, skip alerting on findings from these origins
    """
    file_enriched = await get_file_enriched_async(object_id, global_vars.asyncpg_pool)

    # Build SQL query with origin filters
    where_clauses = ["object_id = $1"]
    params: list[Any] = [object_id]
    if origin_include:
        where_clauses.append("origin_name = ANY($2)")
        params.append(origin_include)
    elif origin_exclude:
        where_clauses.append("origin_name != ALL($2)")
        params.append(origin_exclude)

    # Claim the findings not alerted yet: a replayed workflow or a redelivered titus/dotnet result runs this again for
    # the same file, and must not re-send what was already sent (audit #84). A claim is released if publishing fails.
    where_clauses.append("alerted_at IS NULL")
    query = f"""
        UPDATE findings SET alerted_at = now()
        WHERE {" AND ".join(where_clauses)}
        RETURNING finding_id, finding_name, category, severity, origin_name, raw_data
    """  # noqa: S608  # constant clauses; values are parameters

    assert global_vars.asyncpg_pool is not None
    async with global_vars.asyncpg_pool.acquire() as conn:
        findings = await conn.fetch(query, *params)

    logger.info(
        f"Fetched {len(findings)} findings for object_id {object_id}",
        origin_include=origin_include,
        origin_exclude=origin_exclude,
    )
    if not findings:
        return

    client = global_vars.get_dapr_client()
    file_path = file_enriched.path or "UNKNOWN"
    for row in findings:
        alert = finding_alert(row, file_enriched.object_id, file_path)
        try:
            await client.publish_event(
                pubsub_name=ALERTING_PUBSUB,
                topic_name=ALERTING_FINDING_ALERT_TOPIC,
                data=alert.model_dump_json(),
                data_content_type="application/json",
            )
        except Exception:
            # Not sent: release the claim so the next run (a retry of this activity) alerts it
            async with global_vars.asyncpg_pool.acquire() as conn:
                await conn.execute("UPDATE findings SET alerted_at = NULL WHERE finding_id = $1", row["finding_id"])
            raise
        logger.debug("Published finding alert", finding_id=alert.finding_id, finding_name=alert.finding_name)


@workflow_activity
async def publish_findings_alerts(ctx: WorkflowActivityContext, activity_input: str):
    """
    Workflow activity to publish alerts for findings, excluding async service origins.

    This is called at the end of the main enrichment workflow and handles findings
    from synchronous enrichment modules. Async services (dotnet, titus) handle
    their own alerting when their results arrive.
    """
    object_id = as_uuid(activity_input)
    logger.info("Executing activity: publish_findings_alerts", object_id=object_id)

    # Exclude async service origins to prevent double-alerting
    await publish_alerts_for_findings(object_id=object_id, origin_exclude=["dotnet_service", "titus"])
