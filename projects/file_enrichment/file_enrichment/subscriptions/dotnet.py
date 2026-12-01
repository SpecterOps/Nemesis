"""Handler for .NET output subscription events."""

import json
import uuid
from typing import Any

import file_enrichment.global_vars as global_vars
from common.helpers import jsonb_dumps, nesting_limit_reached
from common.logger import get_logger
from common.models import (
    CloudEvent,
    DotNetAssemblyAnalysis,
    DotNetOutput,
    EnrichmentResult,
    File,
    FileEnriched,
    FileObject,
    Finding,
    FindingCategory,
    FindingOrigin,
    Transform,
)
from common.queues import FILES_NEW_FILE_TOPIC, FILES_PUBSUB
from common.state_helpers import get_file_enriched_async
from file_enrichment.activities.publish_findings import publish_alerts_for_findings

logger = get_logger(__name__)


async def dotnet_subscription_handler(event: CloudEvent[DotNetOutput]) -> None:
    """Handler for incoming .NET processing results from the dotnet_service."""
    dotnet_output = event.data

    logger.debug("Received DotNet output event", data=dotnet_output.model_dump_json())

    # Try to parse the event data into our DotNetOutput model
    try:
        logger.debug("Processing dotnet results for object", object_id=dotnet_output.object_id)

        file_enriched = await get_file_enriched_async(dotnet_output.object_id, global_vars.asyncpg_pool)

        await store_dotnet_results(
            dotnet_output=dotnet_output,
            file_enriched=file_enriched,
        )

    except Exception:
        logger.error(
            "Failed to process DotNet output for object_id",
            object_id=dotnet_output.object_id,
        )


def create_dotnet_finding_summary(analysis: DotNetAssemblyAnalysis) -> str:
    """
    Creates a markdown summary of DotNet assembly analysis findings.

    Args:
        analysis (DotNetAssemblyAnalysis): The assembly analysis results

    Returns:
        str: A markdown formatted summary of the findings
    """
    # Generate a finding ID (using a UUID)
    finding_id = str(uuid.uuid4())

    summary = f"# .NET Assembly Analysis: {analysis.AssemblyName}\n\n"
    summary += "### Metadata\n"
    summary += f"* **Finding ID**: {finding_id}\n"
    summary += f"* **Assembly Name**: {analysis.AssemblyName}\n"
    summary += f"* **WCF Server**: {analysis.IsWCFServer}\n"
    summary += f"* **WCF Client**: {analysis.IsWCFClient}\n\n"

    # Remoting channels
    if analysis.RemotingChannels:
        summary += "### Remoting Channels\n"
        for channel in analysis.RemotingChannels:
            summary += f"* {channel}\n"
        summary += "\n"

    # Helper function to add method calls section
    def add_method_section(title: str, method_dict: dict[str, list[Any]]):
        if method_dict:
            summary_content = f"### {title}\n"
            for category, methods in method_dict.items():
                if methods:
                    summary_content += f"\n#### {category}\n"
                    for method in methods:
                        if hasattr(method, "MethodName"):
                            summary_content += f"* `{method.MethodName}` (Level: {method.FilterLevel})\n"
                        else:
                            summary_content += f"* `{method}`\n"
            summary_content += "\n"
            return summary_content
        return ""

    # Add various method call sections
    if analysis.SerializationGadgetCalls:
        summary += add_method_section("Serialization Gadget Calls", analysis.SerializationGadgetCalls)

    if analysis.WcfServerCalls:
        summary += add_method_section("WCF Server Calls", analysis.WcfServerCalls)

    if analysis.ClientCalls:
        summary += add_method_section("Client Calls", analysis.ClientCalls)

    if analysis.RemotingCalls:
        summary += add_method_section("Remoting Calls", analysis.RemotingCalls)

    if analysis.ExecutionCalls:
        summary += add_method_section("Execution Calls", analysis.ExecutionCalls)

    return summary


async def store_dotnet_results(
    dotnet_output: DotNetOutput,
    file_enriched: FileEnriched,
):
    """
    Store DotNet analysis results in the database, including creating findings and transforms.

    Args:
        dotnet_output (DotNetOutput): The DotNet output containing object_id, decompilation, and analysis
        file_enriched: The FileEnriched object for the original file
    """
    object_id = dotnet_output.object_id
    decompilation_object_id = dotnet_output.decompilation
    analysis = dotnet_output.analysis
    try:
        # Create an enrichment result to store
        enrichment_result = EnrichmentResult(module_name="dotnet_service")
        enrichment_result.results = {}

        # Handle decompilation results
        if decompilation_object_id:
            if not file_enriched:
                logger.warning("file_enriched is None, cannot create decompilation transform")
            else:
                # Create decompilation transform
                decompilation = Transform(
                    type="decompilation",
                    object_id=decompilation_object_id,
                    metadata={
                        "file_name": f"{file_enriched.file_name}.zip",
                        "offer_as_download": True,
                        "display_title": "Decompiled Source Code",
                    },
                )
                enrichment_result.transforms = [decompilation]

                # Publish the decompiled file as a new file message
                if nesting_limit_reached(file_enriched.nesting_level):
                    logger.warning(
                        "Assembly is nested too deeply, not publishing its decompiled source",
                        object_id=object_id,
                        nesting_level=file_enriched.nesting_level,
                    )
                else:
                    file_message = File(
                        object_id=decompilation_object_id,
                        agent_id=file_enriched.agent_id,
                        source=file_enriched.source,
                        project=file_enriched.project,
                        timestamp=file_enriched.timestamp,
                        expiration=file_enriched.expiration,
                        path=f"{file_enriched.path}/decompiled.zip",
                        originating_object_id=file_enriched.object_id,
                        nesting_level=(file_enriched.nesting_level or 0) + 1,
                    )

                    await global_vars.get_dapr_client().publish_event(
                        pubsub_name=FILES_PUBSUB,
                        topic_name=FILES_NEW_FILE_TOPIC,
                        data=json.dumps(file_message.model_dump(exclude_unset=True, mode="json")),
                        data_content_type="application/json",
                    )

                    logger.info(
                        "Submitted decompiled source ZIP to Nemesis",
                        decompiled_object_id=decompilation_object_id,
                        originating_object_id=object_id,
                    )

        # Handle analysis results
        findings_list = []
        if analysis:
            # Store the analysis results
            enrichment_result.results["inspect_assembly"] = analysis.model_dump()

            # Check if there was an error during analysis
            if analysis.Error:
                logger.error(
                    "DotNet assembly finished, but analysis failed",
                    object_id=object_id,
                    error=analysis.Error,
                    path=file_enriched.file_name,
                )
                # Do not create a finding for errors - just log them

            # Check if there are any significant findings worth creating a finding for
            has_significant_findings = (
                analysis.IsWCFServer
                or analysis.IsWCFClient
                or analysis.RemotingChannels
                or analysis.SerializationGadgetCalls
                or analysis.WcfServerCalls
                or analysis.ClientCalls
                or analysis.RemotingCalls
                or analysis.ExecutionCalls
            )

            if has_significant_findings and not analysis.Error:
                # Generate summary for the finding
                summary_markdown = create_dotnet_finding_summary(analysis)

                # Create display data
                display_data = FileObject(
                    type="finding_summary",
                    metadata={"summary": summary_markdown},
                )

                # Create the finding
                finding = Finding(
                    category=FindingCategory.VULNERABILITY,
                    finding_name="dotnet_vulns",
                    origin_type=FindingOrigin.ENRICHMENT_MODULE,
                    origin_name="dotnet_service",
                    object_id=object_id,
                    severity=8,
                    raw_data=analysis.model_dump(),
                    data=[display_data],
                )

                findings_list.append(finding)

        # Add findings to enrichment result
        enrichment_result.findings = findings_list

        # Store in database
        assert global_vars.asyncpg_pool is not None
        assert global_vars.tracking_service is not None
        async with global_vars.asyncpg_pool.acquire() as conn:
            async with conn.transaction():
                # Update workflow success status first
                await global_vars.tracking_service.update_enrichment_results_by_object_id(
                    object_id=object_id,
                    success_list=["dotnet_service"],
                )

                # Store main enrichment result
                results_escaped = jsonb_dumps(
                    enrichment_result, column="enrichments.result_data", object_id=object_id, module="dotnet_service"
                )
                await conn.execute(
                    """
                    INSERT INTO enrichments (object_id, module_name, result_data)
                    VALUES ($1, $2, $3)
                    ON CONFLICT (object_id, module_name)
                    DO UPDATE SET result_data = EXCLUDED.result_data, updated_at = CURRENT_TIMESTAMP
                    """,
                    object_id,
                    "dotnet_service",
                    results_escaped,
                )

                # Store any transforms
                if enrichment_result.transforms:
                    for transform in enrichment_result.transforms:
                        await conn.execute(
                            """
                            INSERT INTO transforms (object_id, type, transform_object_id, metadata)
                            VALUES ($1, $2, $3, $4)
                            """,
                            object_id,
                            transform.type,
                            transform.object_id,
                            jsonb_dumps(
                                transform.metadata,
                                column="transforms.metadata",
                                object_id=object_id,
                                module="dotnet_service",
                            )
                            if transform.metadata
                            else None,
                        )

                # Store any findings
                for finding in findings_list:
                    # findings.data is an array of objects (one per FileObject)
                    data_objects = [obj.model_dump(mode="json") for obj in finding.data]

                    await conn.execute(
                        """
                        INSERT INTO findings (
                            finding_name, category, severity, object_id,
                            origin_type, origin_name, raw_data, data
                        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                        ON CONFLICT DO NOTHING
                        """,
                        finding.finding_name,
                        finding.category,
                        finding.severity,
                        object_id,
                        finding.origin_type,
                        finding.origin_name,
                        jsonb_dumps(
                            finding.raw_data,
                            column="findings.raw_data",
                            object_id=object_id,
                            finding_name=finding.finding_name,
                        ),
                        jsonb_dumps(
                            data_objects,
                            column="findings.data",
                            object_id=object_id,
                            finding_name=finding.finding_name,
                        ),
                    )

        logger.info("Successfully stored DotNet results", object_id=object_id, has_findings=len(findings_list) > 0)

        # Publish alerts for dotnet findings (only for this origin)
        if findings_list:
            await publish_alerts_for_findings(object_id=object_id, origin_include=["dotnet_service"])

        return enrichment_result

    except Exception:
        logger.exception(message="Error storing DotNet results", object_id=object_id)
        return None
