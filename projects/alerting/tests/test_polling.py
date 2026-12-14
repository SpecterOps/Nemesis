"""Feedback, LLM triage results and the alert settings are read from the database each round (alerting.main)."""

from unittest.mock import AsyncMock
from uuid import UUID

import alerting.main as service
import pytest
from alerting.finding_alerts import build_triage_alert
from common.alert_filters import AlertFilters
from common.helpers import sanitize_file_path

PROJECT_ID = UUID("8c4ad9b5-3c1a-4c55-9f5e-1f8f2a6e0c11")
OBJECT_ID = UUID("1d6a3f4e-0000-4000-8000-000000000001")
FEEDBACK = {
    "object_id": OBJECT_ID,
    "project_id": PROJECT_ID,
    "username": "alice",
    "missing_parser": True,
    "missing_file_viewer": False,
    "sensitive_info_not_detected": None,
}

PROJECT = "3f2a9c4e-1b7d-4e8a-9c6f-2d5b8a1e7c30"


def triage(**changes):
    row = {
        "triage_id": 1,
        "finding_id": 2,
        "value": "true_positive",
        "confidence": 0.875,
        "finding_name": "aws_key",
        "object_id": OBJECT_ID,
        "category": "credential",
        "severity": 8,
        "origin_name": "noseyparker",
        "file_path": "/share/keys.txt",
        "project_id": PROJECT_ID,
    }
    return row | changes


@pytest.fixture
def feedback_round(monkeypatch):
    mark = AsyncMock(return_value=True)
    monkeypatch.setattr(service, "pending_feedback", AsyncMock(return_value=[FEEDBACK]))
    monkeypatch.setattr(service, "read_project_name", AsyncMock(return_value="op-blue"))
    monkeypatch.setattr(service, "mark_feedback_sent", mark)
    return mark


@pytest.mark.asyncio
@pytest.mark.parametrize(("result", "marked"), [("sent", True), ("filtered", True), ("failed", False)])
async def test_feedback_is_marked_handled_unless_sending_failed(monkeypatch, feedback_round, result, marked):
    """Filtered feedback is handled too: left pending, it would be filtered again every round."""
    send = AsyncMock(return_value=result)
    monkeypatch.setattr(service, "send_alert_with_retries", send)
    await service.send_pending_feedback()
    alert = send.await_args.args[0]
    assert alert.tag == "feedback" and "*project:* op-blue" in alert.body and "*user*: alice" in alert.body
    assert feedback_round.await_count == (1 if marked else 0)
    if marked:
        assert feedback_round.await_args.args == (OBJECT_ID,)


@pytest.mark.asyncio
async def test_a_failed_mark_does_not_stop_the_round(monkeypatch, feedback_round):
    monkeypatch.setattr(service, "send_alert_with_retries", AsyncMock(return_value="sent"))
    feedback_round.side_effect = OSError("down")
    await service.send_pending_feedback()


@pytest.mark.asyncio
async def test_triage_values_not_asked_for_send_nothing(monkeypatch):
    send = AsyncMock(return_value="sent")
    monkeypatch.setattr(service, "claim_triaged_findings", AsyncMock(return_value=[triage(value="false_positive")]))
    monkeypatch.setattr(service, "send_alert_with_retries", send)
    monkeypatch.setattr(service, "project_filters", AsyncMock(return_value=AlertFilters()))
    await service.send_triaged_findings()
    send.assert_not_awaited()


@pytest.mark.asyncio
async def test_each_project_chooses_its_triage_values(monkeypatch):
    send = AsyncMock(return_value="sent")
    reviewing = AlertFilters(llm_triage_values_to_alert=["needs_review"])
    monkeypatch.setattr(service, "claim_triaged_findings", AsyncMock(return_value=[triage(value="needs_review")]))
    monkeypatch.setattr(service, "send_alert_with_retries", send)
    monkeypatch.setattr(service, "project_filters", AsyncMock(return_value=reviewing))
    await service.send_triaged_findings()
    assert send.await_args.kwargs["filters"] is reviewing


@pytest.mark.asyncio
async def test_unreadable_filters_send_no_triage_alert(monkeypatch):
    send = AsyncMock(return_value="sent")
    monkeypatch.setattr(service, "claim_triaged_findings", AsyncMock(return_value=[triage()]))
    monkeypatch.setattr(service, "send_alert_with_retries", send)
    monkeypatch.setattr(service, "project_filters", AsyncMock(side_effect=OSError("down")))
    await service.send_triaged_findings()
    send.assert_not_awaited()


def test_the_triage_alert_says_what_the_old_one_did():
    alert = build_triage_alert(triage(), "https://nemesis.example/")
    assert alert.title == "aws_key" and alert.service == "noseyparker"
    assert (alert.category, alert.severity, alert.file_path) == ("credential", 8, "/share/keys.txt")
    assert alert.body.splitlines() == [
        "- *Category:* credential / *Severity:* 8",
        f"- *File Path:* {sanitize_file_path('/share/keys.txt')}",
        "- *Triage Value:* true_positive (*Confidence:* 0.88)",
        (
            f"*<https://nemesis.example/findings?object_id={OBJECT_ID}|View Finding in Nemesis>* / "
            f"*<https://nemesis.example/files?object_id={OBJECT_ID}|View File in Nemesis>*"
        ),
    ]


def test_the_triage_alert_leaves_out_what_is_missing():
    alert = build_triage_alert(triage(confidence=None, file_path=None), "https://nemesis.example/")
    assert "Confidence" not in alert.body and "File Path" not in alert.body


@pytest.mark.asyncio
async def test_a_project_without_filters_of_its_own_has_the_defaults(monkeypatch):
    monkeypatch.setattr(service, "read_alert_settings", AsyncMock(return_value=None))
    assert await service.project_filters(PROJECT) == AlertFilters()
    row = AlertFilters(minimum_severity=7, llm_triage_values_to_alert=["needs_review"]).model_dump()
    monkeypatch.setattr(service, "read_alert_settings", AsyncMock(return_value=row))
    filters = await service.project_filters(PROJECT)
    assert (filters.minimum_severity, filters.llm_triage_values_to_alert) == (7, ["needs_review"])
