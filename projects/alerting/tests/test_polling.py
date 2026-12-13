"""Feedback, LLM triage results and the alert settings are read from the database each round (alerting.main)."""

from unittest.mock import AsyncMock
from uuid import UUID

import alerting.main as service
import pytest
from alerting.finding_alerts import build_triage_alert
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
    monkeypatch.setattr(service, "claim_feedback", AsyncMock(return_value=True))
    monkeypatch.setattr(service, "finish_feedback", mark)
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
    feedback_round.assert_awaited_once()
    assert feedback_round.await_args.args[0] == OBJECT_ID
    assert feedback_round.await_args.args[2] is marked


@pytest.mark.asyncio
async def test_a_failed_mark_does_not_stop_the_round(monkeypatch, feedback_round):
    monkeypatch.setattr(service, "send_alert_with_retries", AsyncMock(return_value="sent"))
    feedback_round.side_effect = OSError("down")
    await service.send_pending_feedback()


@pytest.mark.asyncio
async def test_triage_values_not_asked_for_send_nothing(monkeypatch):
    send = AsyncMock(return_value="sent")
    monkeypatch.setattr(service, "claim_finding_alert", AsyncMock(return_value=True))
    monkeypatch.setattr(service, "finish_finding_alert", AsyncMock())
    monkeypatch.setattr(service, "pending_triaged_findings", AsyncMock(return_value=[triage(value="false_positive")]))
    monkeypatch.setattr(service, "send_alert_with_retries", send)
    monkeypatch.setattr(service, "alert_settings", {"llm_triage_values_to_alert": ["true_positive"]})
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


def test_settings_take_a_default_for_a_missing_value(monkeypatch):
    monkeypatch.setattr(service, "alert_settings", dict(service.SETTINGS_DEFAULTS))
    row = dict(service.SETTINGS_DEFAULTS) | {"minimum_severity": 7, "category_excluded": None}
    assert service.apply_alert_settings(row) is True
    assert service.alert_settings["minimum_severity"] == 7 and service.alert_settings["category_excluded"] == []
    assert service.apply_alert_settings(row) is False  # unchanged: not logged as an update


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [None, OSError("down")])
async def test_settings_keep_the_defaults_when_there_are_none(monkeypatch, failure):
    monkeypatch.setattr(service, "alert_settings", dict(service.SETTINGS_DEFAULTS))
    monkeypatch.setattr(service, "read_alert_settings", AsyncMock(return_value=None, side_effect=failure))
    await service.load_alert_settings()
    assert service.alert_settings == service.SETTINGS_DEFAULTS
