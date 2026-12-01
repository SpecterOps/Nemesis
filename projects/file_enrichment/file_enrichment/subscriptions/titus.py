"""Handler for Titus output subscription events."""

import base64
import json
import re
import time
import uuid
from datetime import datetime
from typing import Any
from uuid import UUID

import file_enrichment.global_vars as global_vars
from common.helpers import jsonb_dumps
from common.log_safety import mask
from common.logger import get_logger
from common.models import (
    CloudEvent,
    EnrichmentResult,
    FileObject,
    Finding,
    FindingCategory,
    FindingOrigin,
    MatchInfo,
    ScanStats,
    TitusOutput,
)
from file_enrichment.activities.publish_findings import publish_alerts_for_findings

logger = get_logger(__name__)


async def titus_subscription_handler(event: CloudEvent[TitusOutput]):
    """Handler for incoming Titus scan results"""
    titus_output = event.data

    try:
        object_id = titus_output.object_id
        workflow_id = titus_output.workflow_id
        matches = titus_output.scan_result.matches
        stats = titus_output.scan_result.stats

        logger.debug(f"Found {len(matches)} matches for object {object_id}")

        await store_titus_results(
            object_id=object_id,
            workflow_id=workflow_id,
            matches=matches,
            scan_stats=stats,
        )

    except Exception:
        logger.exception(message="Error processing Titus output event")
        raise


def is_jwt_expired(jwt_token: str) -> tuple[bool, dict[str, Any]]:
    """
    Decode a JWT token and check if it's expired.

    Args:
        jwt_token (str): The JWT token to check

    Returns:
        Tuple[bool, Dict[str, Any]]: A tuple containing:
            - Boolean indicating if the token is expired (True) or valid (False)
            - Dictionary containing the decoded payload
    """
    # Split the token into header, payload, and signature
    try:
        header_b64, payload_b64, signature = jwt_token.split(".")
    except Exception:
        logger.error("Invalid JWT format. Expected three parts separated by dots.", jwt_token=mask(jwt_token))
        return False, {}

    # Decode the payload
    # JWT uses base64url encoding, so we need to add padding
    payload_b64 += "=" * ((4 - len(payload_b64) % 4) % 4)
    # Replace URL-safe characters
    payload_b64 = payload_b64.replace("-", "+").replace("_", "/")

    try:
        payload_json = base64.b64decode(payload_b64).decode("utf-8")
        payload = json.loads(payload_json)
    except Exception:
        logger.error("Error decoding JWT payload", jwt_token=mask(jwt_token))
        return True, {}

    # Check if token is expired
    current_time = int(time.time())

    try:
        # Check for "exp" claim
        if "exp" not in payload:
            # If no expiration time is specified, token doesn't expire
            return False, payload

        return current_time > int(payload["exp"]), payload
    except Exception:
        logger.error("Error processing jwt_token", jwt_token=mask(jwt_token))
        return True, payload


def format_commit_date(commit_date_str):
    """
    Convert git commit date from Unix timestamp format to human-readable format.

    Args:
        commit_date_str (str): Commit date in format "timestamp timezone" (e.g., "1753487005 -0700")

    Returns:
        str: Human-readable date string, or original value if conversion fails
    """
    try:
        # Parse the timestamp and timezone using regex
        match = re.match(r"^(\d+)\s*([-+]\d{4})$", commit_date_str.strip())
        if not match:
            return commit_date_str

        timestamp_str, tz_offset = match.groups()
        timestamp = int(timestamp_str)

        # Convert Unix timestamp to datetime object
        dt = datetime.fromtimestamp(timestamp)

        # Format as human-readable string
        formatted_date = dt.strftime("%Y-%m-%d %H:%M:%S")

        # Add timezone offset to the formatted string
        return f"{formatted_date} {tz_offset}"

    except (ValueError, OSError, OverflowError):
        # Return original value if any conversion fails
        return commit_date_str


def create_finding_summary(match_info):
    """
    Creates a markdown summary of a single Titus finding.

    Args:
        match_info (MatchInfo): The match information from Titus

    Returns:
        str: A markdown formatted summary of the finding
    """
    # Generate a finding ID (using a UUID)
    finding_id = str(uuid.uuid4())

    summary = f"# {match_info.rule_name}\n\n"
    summary += "### Metadata\n"
    summary += f"* **Finding ID**: {finding_id}\n"
    summary += f"* **Rule Type**: {match_info.rule_type}\n"
    if match_info.rule_id:
        summary += f"* **Rule ID**: `{match_info.rule_id}`\n"

    # Add file path if available
    if match_info.file_path:
        summary += f"* **File Path**: `{match_info.file_path}`\n"

    # Add git commit information if available
    if match_info.git_commit:
        summary += f"* **Git Commit**: `{match_info.git_commit.commit_id}`\n"
        summary += f"* **Author**: {match_info.git_commit.author} ({match_info.git_commit.author_email})\n"

        # Format the commit date with fallback
        formatted_date = format_commit_date(match_info.git_commit.commit_date)
        summary += f"* **Commit Date**: {formatted_date}\n"

        summary += f"* **Commit Message**: {match_info.git_commit.message[:100]}{'...' if len(match_info.git_commit.message) > 100 else ''}\n"

    summary += "\n"

    summary += "### Detected Match\n\n"
    summary += f"**Location**: Line {match_info.location.line}, Column {match_info.location.column}\n\n"
    summary += "**Match**:\n"
    summary += "```\n"
    summary += f"{match_info.matched_content}\n"
    summary += "```\n"
    summary += "**Context**:\n"
    summary += "```\n"
    summary += f"{match_info.snippet}\n"
    summary += "```\n"

    # Add validation result if available
    if match_info.validation_result:
        vr = match_info.validation_result
        status_label = {
            "valid": "CONFIRMED ACTIVE",
            "invalid": "INACTIVE",
            "undetermined": "UNVERIFIED",
        }.get(vr.status, "UNVERIFIED")

        summary += "\n### Validation Result\n\n"
        summary += f"* **Status**: {status_label}\n"
        if vr.confidence > 0:
            summary += f"* **Confidence**: {vr.confidence:.0%}\n"
        if vr.message:
            summary += f"* **Message**: {vr.message}\n"
        if vr.details:
            summary += "\n**Details**:\n\n"
            for key, value in vr.details.items():
                summary += f"  - {key}: {value}\n"

    # Check if this is a JWT
    if match_info.rule_type == "secret" and "json web token" in match_info.rule_name.lower():
        jwt_token = match_info.matched_content.strip()
        is_expired, payload = is_jwt_expired(jwt_token)

        # Add JWT expiration status and decoded payload to the summary
        summary += "\n### JWT Analysis\n\n"
        summary += f"**Expired**: {is_expired}\n\n"
        summary += "**Decoded Payload**:\n"
        summary += "```\n"
        summary += json.dumps(payload, indent=2)
        summary += "\n```\n"

    return summary


async def store_titus_results(
    object_id: UUID,
    workflow_id: str,
    matches: list[MatchInfo],
    scan_stats: ScanStats,
):
    """
    Store Titus results in the database, including creating findings.

    Args:
        object_id (str): The object ID of the file that was scanned
        matches (List[MatchInfo]): List of match information from Titus
        scan_stats (dict, optional): Statistics about the scan
        pool (asyncpg.Pool): Database connection pool
    """
    try:
        assert global_vars.tracking_service is not None
        if not matches:
            logger.debug("No matches found, nothing to store", object_id=object_id)
            await global_vars.tracking_service.update_enrichment_results(
                instance_id=workflow_id,
                success_list=["titus"],
            )
            return

        # Create an enrichment result to store
        enrichment_result = EnrichmentResult(module_name="titus")
        enrichment_result.results = {
            "matches": [match.model_dump() if hasattr(match, "model_dump") else match for match in matches],
            "stats": scan_stats.model_dump() if scan_stats and hasattr(scan_stats, "model_dump") else scan_stats,
        }

        # Create findings for each match
        findings_list = []
        for match in matches:
            # Skip expired JWTs - don't create findings for them
            if match.rule_type == "secret" and "json web token" in match.rule_name.lower():
                jwt_token = match.matched_content.strip()
                is_expired, _ = is_jwt_expired(jwt_token)
                if is_expired:
                    logger.debug(
                        "Skipping expired JWT finding",
                        object_id=object_id,
                        rule_name=match.rule_name,
                        file_path=match.file_path if hasattr(match, "file_path") else None,
                    )
                    continue

            # Generate summary for the finding
            summary_markdown = create_finding_summary(match)

            # Create display data
            display_data = FileObject(
                type="finding_summary",
                metadata={"summary": summary_markdown},
            )

            # Determine severity based on rule type and name
            severity = 7  # Default severity
            if match.rule_type == "secret" and "generic secret" in match.rule_name.lower():
                severity = 4

            # Adjust severity based on validation status
            if match.validation_result:
                if match.validation_result.status == "valid":
                    severity = 9
                    if match.rule_type == "secret" and "generic secret" in match.rule_name.lower():
                        severity = 7
                elif match.validation_result.status == "invalid":
                    severity = max(severity - 3, 2)

            # Create the finding with sanitized raw_data
            finding = Finding(
                category=FindingCategory.CREDENTIAL,
                finding_name=f"titus_{match.rule_type if hasattr(match, 'rule_type') else 'match'}",
                origin_type=FindingOrigin.ENRICHMENT_MODULE,
                origin_name="titus",
                object_id=object_id,
                severity=severity,
                raw_data={"match": match.model_dump() if hasattr(match, "model_dump") else match},
                data=[display_data],
            )

            findings_list.append(finding)

        # Add findings to enrichment result
        enrichment_result.findings = findings_list

        # Store in database
        assert global_vars.asyncpg_pool is not None
        async with global_vars.asyncpg_pool.acquire() as conn:
            async with conn.transaction():
                # Store main enrichment result
                results_escaped = jsonb_dumps(
                    enrichment_result, column="enrichments.result_data", object_id=object_id, module="titus"
                )
                await conn.execute(
                    """
                    INSERT INTO enrichments (object_id, module_name, result_data)
                    VALUES ($1, $2, $3)
                    ON CONFLICT (object_id, module_name)
                    DO UPDATE SET result_data = EXCLUDED.result_data, updated_at = CURRENT_TIMESTAMP
                    """,
                    object_id,
                    "titus",
                    results_escaped,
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

        # Update workflow enrichment status
        await global_vars.tracking_service.update_enrichment_results(
            instance_id=workflow_id,
            success_list=["titus"],
        )

        logger.info("Successfully stored Titus results", object_id=object_id, match_count=len(matches))

        # Publish alerts for titus findings (only for this origin)
        if findings_list:
            await publish_alerts_for_findings(object_id=object_id, origin_include=["titus"])

        return enrichment_result

    except Exception:
        logger.exception(message="Error storing Titus results", object_id=object_id)
        return None
