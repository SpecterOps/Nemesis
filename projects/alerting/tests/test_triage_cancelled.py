"""A cancelled triage run hands its finding back (plan D19): the agents service publishes FindingTriageCancelled, and
alerting sends the alert it held for LLM triage, as an untriaged finding, once, unless the finding is gone or has been
triaged since. Hasura and Apprise are mocked."""

import asyncio
from unittest.mock import AsyncMock
from uuid import UUID

import alerting.finding_alerts as finding_alerts
import alerting.main as alerting_main
import pytest
from common.models import CloudEvent, FindingTriageCancelled
from common.queues import ALERTING_PUBSUB, ALERTING_TRIAGE_CANCELLED_TOPIC

OBJECT_ID = UUID("8c4ad9b5-3c1a-4c55-9f5e-1f8f2a6e0c11")
URL = "https://nemesis.example/"


def row(**over):
    """findings_by_pk as Hasura answers it."""
    return {
        "finding_id": 42,
        "finding_name": "titus_secret",
        "category": "credential",
        "severity": 7,
        "origin_name": "titus",
        "object_id": str(OBJECT_ID),
        "raw_data": {"match": {"rule_name": "AWS API Credentials", "rule_id": "np.aws.6"}},
        "file_path": "/corp/deploy_secrets.txt",
        "triage_id": None,
        **over,
    }


def _event(finding_id: int = 42) -> CloudEvent[FindingTriageCancelled]:
    return CloudEvent[FindingTriageCancelled](
        data=FindingTriageCancelled(finding_id=finding_id),
        datacontenttype="application/json",
        id="e1",
        pubsubname=ALERTING_PUBSUB,
        source="agents",
        specversion="1.0",
        topic=ALERTING_TRIAGE_CANCELLED_TOPIC,
        traceid="t",
        traceparent="t",
        tracestate="",
        type="com.dapr.event.sent",
    )


def _loaded():
    event = asyncio.Event()
    event.set()
    return event


# --- reading the finding ---


class TestLoadUntriagedFinding:
    @pytest.fixture(autouse=True)
    def _hasura(self, monkeypatch):
        self.hasura = AsyncMock()
        monkeypatch.setattr(finding_alerts, "_hasura", self.hasura)

    @pytest.mark.asyncio
    async def test_an_untriaged_finding_is_its_finding_alert(self):
        self.hasura.return_value = {"findings_by_pk": row()}
        finding, why = await finding_alerts.load_untriaged_finding(42, "admin-secret")
        assert why == "untriaged"
        assert (finding.finding_id, finding.object_id, finding.file_path) == (42, OBJECT_ID, "/corp/deploy_secrets.txt")
        assert (finding.rule_name, finding.rule_id) == ("AWS API Credentials", "np.aws.6")  # as file_enrichment's
        query, variables, secret = self.hasura.await_args.args
        assert "findings_by_pk(finding_id: $finding_id)" in query and "triage_id" in query
        assert (variables, secret) == ({"finding_id": 42}, "admin-secret")

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("answer", "reason"),
        [
            ({"findings_by_pk": None}, "no longer exists"),
            ({"findings_by_pk": row(triage_id=7)}, "triaged since"),
            ({"findings_by_pk": row(category="yara_match")}, "alerted at once"),
        ],
    )
    async def test_nothing_is_owed_for_a_deleted_triaged_or_excluded_finding(self, answer, reason):
        self.hasura.return_value = answer
        finding, why = await finding_alerts.load_untriaged_finding(42, "s")
        assert finding is None and reason in why

    @pytest.mark.asyncio
    async def test_a_finding_without_a_path(self):
        self.hasura.return_value = {"findings_by_pk": row(file_path=None)}
        finding, _ = await finding_alerts.load_untriaged_finding(42, "s")
        assert finding.file_path == "UNKNOWN"


class _Response:
    def __init__(self, status, body):
        self.status, self.body = status, body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    def raise_for_status(self):
        if self.status >= 400:
            raise RuntimeError(f"HTTP {self.status}")

    async def json(self):
        return self.body


def _session(status, body, seen):
    class Session:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        def post(self, url, json=None, headers=None, timeout=None):
            seen.append((url, json, headers))
            return _Response(status, body)

    return Session


@pytest.mark.asyncio
async def test_hasura_is_asked_as_the_admin(monkeypatch):
    seen = []
    monkeypatch.setattr(finding_alerts.aiohttp, "ClientSession", _session(200, {"data": {"x": 1}}, seen))
    assert await finding_alerts._hasura("query", {"a": 1}, "admin-secret") == {"x": 1}
    ((url, body, headers),) = seen
    assert url == "http://hasura:8080/v1/graphql" and body == {"query": "query", "variables": {"a": 1}}
    assert headers == {"x-hasura-admin-secret": "admin-secret"}


@pytest.mark.asyncio
@pytest.mark.parametrize(("status", "body"), [(500, {}), (200, {"errors": [{"message": "no"}]})])
async def test_a_hasura_error_raises(monkeypatch, status, body):
    monkeypatch.setattr(finding_alerts.aiohttp, "ClientSession", _session(status, body, []))
    with pytest.raises(RuntimeError):
        await finding_alerts._hasura("query", {}, "s")


# --- once per finding ---


def test_released_findings_claim_once_forget_and_stay_bounded():
    released = finding_alerts.ReleasedFindings(size=2)
    assert released.claim(1) is True
    assert released.claim(1) is False
    released.forget(1)
    assert released.claim(1) is True
    released.claim(2)
    released.claim(3)  # the oldest (1) is dropped
    assert released.claim(1) is True and released.claim(3) is False


# --- the handler ---


class TestHandleFindingTriageCancelled:
    @pytest.fixture(autouse=True)
    def _wired(self, monkeypatch):
        self.send = AsyncMock(return_value="sent")
        self.hasura = AsyncMock(return_value={"findings_by_pk": row()})
        monkeypatch.setattr(alerting_main, "send_alert_with_retries", self.send)
        monkeypatch.setattr(alerting_main, "nemesis_url", URL)
        monkeypatch.setattr(alerting_main, "settings_loaded", _loaded())
        monkeypatch.setattr(alerting_main, "hasura_admin_secret", "admin-secret")
        monkeypatch.setattr(alerting_main, "released_findings", finding_alerts.ReleasedFindings())
        monkeypatch.setattr(finding_alerts, "_hasura", self.hasura)

    @pytest.mark.asyncio
    async def test_sends_the_untriaged_alert_with_the_note(self):
        assert await alerting_main.handle_finding_triage_cancelled(_event()) == {}
        (alert,) = self.send.await_args.args
        assert alert.title == "titus_secret" and alert.category == "credential" and alert.severity == 7
        assert "- *Rule name:* AWS API Credentials (`np.aws.6`)\n" in alert.body
        assert "- *Note:* LLM triage was cancelled\n" in alert.body
        assert f"{URL}findings?object_id={OBJECT_ID}" in alert.body
        # Routed like any finding alert: to the finding's project destination, if it has one
        assert self.send.await_args.kwargs == {"object_id": OBJECT_ID}

    @pytest.mark.asyncio
    async def test_a_duplicate_message_sends_nothing(self):
        await alerting_main.handle_finding_triage_cancelled(_event())
        await alerting_main.handle_finding_triage_cancelled(_event())
        assert self.send.await_count == 1
        assert self.hasura.await_count == 1

    @pytest.mark.asyncio
    async def test_duplicates_at_once_send_once(self):
        await asyncio.gather(*(alerting_main.handle_finding_triage_cancelled(_event()) for _ in range(3)))
        assert self.send.await_count == 1

    @pytest.mark.asyncio
    async def test_another_finding_is_sent_too(self):
        await alerting_main.handle_finding_triage_cancelled(_event(42))
        self.hasura.return_value = {"findings_by_pk": row(finding_id=43)}
        await alerting_main.handle_finding_triage_cancelled(_event(43))
        assert self.send.await_count == 2

    @pytest.mark.asyncio
    @pytest.mark.parametrize("answer", [{"findings_by_pk": None}, {"findings_by_pk": row(triage_id=9)}])
    async def test_a_deleted_or_since_triaged_finding_sends_nothing(self, answer):
        self.hasura.return_value = answer
        assert await alerting_main.handle_finding_triage_cancelled(_event()) == {}
        self.send.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_a_failed_read_is_raised_for_redelivery_and_then_sent(self):
        self.hasura.side_effect = RuntimeError("hasura down")
        with pytest.raises(RuntimeError):
            await alerting_main.handle_finding_triage_cancelled(_event())
        self.send.assert_not_awaited()
        self.hasura.side_effect = None
        await alerting_main.handle_finding_triage_cancelled(_event())  # the redelivery
        assert self.send.await_count == 1

    @pytest.mark.asyncio
    async def test_a_failed_delivery_is_not_retried_by_the_message(self):
        self.send.return_value = "failed"  # send_alert_with_retries has already retried
        assert await alerting_main.handle_finding_triage_cancelled(_event()) == {}
        await alerting_main.handle_finding_triage_cancelled(_event())
        assert self.send.await_count == 1


def test_the_topic_is_subscribed_on_the_alerting_component():
    routes = {(s["pubsubname"], s["topic"]): s["route"] for s in alerting_main.dapr_app._subscriptions}
    assert (ALERTING_PUBSUB, ALERTING_TRIAGE_CANCELLED_TOPIC) in routes
