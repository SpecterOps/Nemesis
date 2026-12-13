"""A finding as the FindingAlert alerting builds its message from: file_enrichment's new findings, and alerting's own
reading of a finding whose LLM triage was cancelled."""

import json
from typing import Any, Literal, get_args
from uuid import UUID

from common.models import FindingAlert

ValidationStatus = Literal["valid", "invalid", "undetermined"]


def titus_details(raw_data: Any) -> tuple[str | None, str | None, ValidationStatus | None]:
    """(rule name, rule ID, validation status) from a Titus finding's raw_data ({"match": MatchInfo}); Nones when absent.
    An unrecognized validation status counts as undetermined."""
    if isinstance(raw_data, str):
        try:
            raw_data = json.loads(raw_data)
        except json.JSONDecodeError:
            return None, None, None
    match = raw_data.get("match") if isinstance(raw_data, dict) else None
    if not isinstance(match, dict):
        return None, None, None
    rule_name = match.get("rule_name")
    rule_id = match.get("rule_id") or None
    validation = match.get("validation_result")
    status: ValidationStatus | None = None
    if isinstance(validation, dict) and validation:
        raw_status = validation.get("status", "undetermined")
        status = raw_status if raw_status in get_args(ValidationStatus) else "undetermined"
    return (str(rule_name) if rule_name is not None else None), (str(rule_id) if rule_id else None), status


def finding_alert(row: Any, object_id: UUID, project_id: UUID, file_path: str) -> FindingAlert:
    """The FindingAlert for a findings row (finding_id, finding_name, category, severity, origin_name, raw_data) of a
    file in project PROJECT_ID."""
    rule_name = rule_id = validation_status = None
    if row["finding_name"].startswith("titus_"):
        rule_name, rule_id, validation_status = titus_details(row["raw_data"])
    return FindingAlert(
        finding_id=row["finding_id"],
        finding_name=row["finding_name"],
        category=row["category"],
        severity=row["severity"],
        origin_name=row["origin_name"],
        object_id=object_id,
        project_id=project_id,
        file_path=file_path,
        rule_name=rule_name,
        rule_id=rule_id,
        validation_status=validation_status,
    )
