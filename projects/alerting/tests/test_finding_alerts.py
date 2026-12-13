"""Finding alerts: the message alerting builds from a FindingAlert, and the LLM-triage gate.

The message format is the one file_enrichment used to build (kept byte for byte: users' Slack/Discord filters and
habits rely on it).
"""

from unittest.mock import AsyncMock
from uuid import UUID

import alerting.finding_alerts as finding_alerts
import alerting.main as alerting_main
import pytest
from common.models import CloudEvent, FindingAlert

OBJECT_ID = UUID("8c4ad9b5-3c1a-4c55-9f5e-1f8f2a6e0c11")
PROJECT_ID = UUID("3f2a9c4e-1b7d-4e8a-9c6f-2d5b8a1e7c30")
URL = "https://nemesis.example/"
SEP = "⎯" * 38
LINKS = (
    f"*<{URL}findings?object_id={OBJECT_ID}|View Finding in Nemesis>* / "
    f"*<{URL}files?object_id={OBJECT_ID}|View File in Nemesis>*\n"
)


def finding(**over) -> FindingAlert:
    fields = {
        "finding_id": 1,
        "project_id": PROJECT_ID,
        "finding_name": "titus_secret",
        "category": "credential",
        "severity": 7,
        "origin_name": "titus",
        "object_id": OBJECT_ID,
        "file_path": "/corp/deploy_secrets.txt",
    }
    return FindingAlert(**(fields | over))


class TestBuildFindingAlert:
    def test_titus_finding_with_rule_and_validation(self):
        alert = finding_alerts.build_finding_alert(
            finding(rule_name="AWS API Credentials", rule_id="np.aws.6", validation_status="valid"), URL
        )
        assert alert.body == (
            "- *Category:* credential / *Severity:* 7\n"
            "- *Rule name:* AWS API Credentials (`np.aws.6`)\n"
            "- *Validation:* CONFIRMED ACTIVE\n"
            "- *File Path:* /corp***************.txt\n" + LINKS + SEP
        )
        assert (alert.title, alert.service, alert.category, alert.severity, alert.file_path) == (
            "titus_secret",
            "titus",
            "credential",
            7,
            "/corp/deploy_secrets.txt",
        )

    def test_rule_without_id_and_no_validation(self):
        body = finding_alerts.build_finding_alert(finding(rule_name="Generic Password"), URL).body
        assert "- *Rule name:* Generic Password\n- *File Path:*" in body
        assert "Validation" not in body

    @pytest.mark.parametrize(
        ("status", "label"), [("valid", "CONFIRMED ACTIVE"), ("invalid", "INACTIVE"), ("undetermined", "UNVERIFIED")]
    )
    def test_validation_labels(self, status, label):
        body = finding_alerts.build_finding_alert(finding(rule_name="R", validation_status=status), URL).body
        assert f"- *Validation:* {label}\n" in body

    def test_non_titus_finding(self):
        alert = finding_alerts.build_finding_alert(
            finding(finding_name="yara_match", category="yara_match", severity=6, origin_name="yara_scanner"), URL
        )
        assert alert.body == (
            "- *Category:* yara_match / *Severity:* 6\n- *File Path:* /corp***************.txt\n" + LINKS + SEP
        )

    def test_unknown_path(self):
        body = finding_alerts.build_finding_alert(finding(file_path="UNKNOWN"), URL).body
        assert "- *File Path:* UNKNO**\n" in body


class TestLlmTriageGate:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("category", ["extracted_hash", "yara_match", "extracted_data"])
    async def test_excluded_categories_always_alert(self, monkeypatch, category):
        check = AsyncMock(return_value=True)
        monkeypatch.setattr(finding_alerts, "is_llm_enabled", check)
        assert await finding_alerts.left_to_llm_triage(finding(category=category)) is False
        check.assert_not_awaited()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(("llm", "expected"), [(True, True), (False, False)])
    async def test_other_categories_follow_llm_availability(self, monkeypatch, llm, expected):
        monkeypatch.setattr(finding_alerts, "is_llm_enabled", AsyncMock(return_value=llm))
        assert await finding_alerts.left_to_llm_triage(finding(category="credential")) is expected


def _loaded():
    import asyncio

    event = asyncio.Event()
    event.set()
    return event


def _event(f: FindingAlert) -> CloudEvent[FindingAlert]:
    return CloudEvent[FindingAlert](
        data=f,
        datacontenttype="application/json",
        id="e1",
        pubsubname="alerting",
        source="file-enrichment",
        specversion="1.0",
        topic="finding_alert",
        traceid="t",
        traceparent="t",
        tracestate="",
        type="com.dapr.event.sent",
    )


class TestHandleFindingAlert:
    @pytest.fixture(autouse=True)
    def _wired(self, monkeypatch):
        self.send = AsyncMock(return_value="sent")
        monkeypatch.setattr(alerting_main, "send_alert_with_retries", self.send)
        monkeypatch.setattr(alerting_main, "nemesis_url", URL)
        monkeypatch.setattr(alerting_main, "settings_loaded", _loaded())
        self.enqueue = AsyncMock(return_value=True)
        monkeypatch.setattr(alerting_main, "enqueue_finding_alert", self.enqueue)
        monkeypatch.setattr(alerting_main, "claim_finding_alert", AsyncMock(return_value=True))
        monkeypatch.setattr(alerting_main, "finish_finding_alert", AsyncMock())

    @pytest.mark.asyncio
    async def test_nothing_is_sent_while_alerts_are_off_in_the_project(self, monkeypatch):
        self.enqueue.return_value = False
        monkeypatch.setattr(alerting_main, "left_to_llm_triage", AsyncMock(return_value=False))
        assert await alerting_main.handle_finding_alert(_event(finding())) == {}
        self.enqueue.assert_awaited_once()
        self.send.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_sends_the_built_alert(self, monkeypatch):
        monkeypatch.setattr(alerting_main, "left_to_llm_triage", AsyncMock(return_value=False))
        assert await alerting_main.handle_finding_alert(_event(finding(rule_name="AWS"))) == {}
        (alert,) = self.send.await_args.args
        assert self.send.await_args.kwargs == {"project_id": PROJECT_ID}
        assert alert.title == "titus_secret" and "- *Rule name:* AWS\n" in alert.body

    @pytest.mark.asyncio
    async def test_finding_left_to_llm_triage_is_not_sent(self, monkeypatch):
        monkeypatch.setattr(alerting_main, "left_to_llm_triage", AsyncMock(return_value=True))
        assert await alerting_main.handle_finding_alert(_event(finding())) == {}
        self.send.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_unexpected_error_is_raised_for_redelivery(self, monkeypatch):
        monkeypatch.setattr(alerting_main, "left_to_llm_triage", AsyncMock(return_value=False))
        self.enqueue.side_effect = RuntimeError("boom")
        with pytest.raises(RuntimeError):
            await alerting_main.handle_finding_alert(_event(finding()))
