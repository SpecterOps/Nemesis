"""A cancelled triage run hands its finding back (plan D19): the agents service publishes FindingTriageCancelled, and
alerting sends the alert it held for LLM triage, as an untriaged finding, once, unless the finding is gone or has been
triaged since. The database (alerting.claim_untriaged_finding, which claims each finding once: test_alerting_schema.py
runs it on Postgres) and Apprise are mocked."""

import asyncio
from unittest.mock import AsyncMock
from uuid import UUID

import alerting.database as database
import alerting.finding_alerts as finding_alerts
import alerting.main as alerting_main
import pytest
from common.models import CloudEvent, FindingTriageCancelled
from common.queues import ALERTING_PUBSUB, ALERTING_TRIAGE_CANCELLED_TOPIC

OBJECT_ID = UUID("8c4ad9b5-3c1a-4c55-9f5e-1f8f2a6e0c11")
PROJECT_ID = UUID("1d6a3f4e-0000-4000-8000-0000000000aa")
URL = "https://nemesis.example/"


def row(**over):
    """A row of alerting.claim_untriaged_finding() (asyncpg hands jsonb over as text)."""
    return {
        "finding_id": 42,
        "finding_name": "titus_secret",
        "category": "credential",
        "severity": 7,
        "origin_name": "titus",
        "raw_data": '{"match": {"rule_name": "AWS API Credentials", "rule_id": "np.aws.6"}}',
        "object_id": OBJECT_ID,
        "file_path": "/corp/deploy_secrets.txt",
        "project_id": PROJECT_ID,
        **over,
    }


def _event(finding_id: int = 42) -> CloudEvent[FindingTriageCancelled]:
    return CloudEvent[FindingTriageCancelled](
        data=FindingTriageCancelled(finding_id=finding_id, project_id=PROJECT_ID),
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


class FakeClaim:
    """alerting.claim_untriaged_finding as the database runs it: the row while the finding is owed and unclaimed, once
    per finding; None for a finding it withholds (WITHHELD) or has claimed already."""

    def __init__(self) -> None:
        self.claimed: set[int] = set()
        self.withheld: set[int] = set()
        self.calls: list[tuple[int, frozenset]] = []

    async def __call__(self, finding_id: int, excluded_categories) -> dict | None:
        self.calls.append((finding_id, frozenset(excluded_categories)))
        await asyncio.sleep(0)  # a database round trip: concurrent handlers interleave here
        if finding_id in self.withheld or finding_id in self.claimed:
            return None
        self.claimed.add(finding_id)
        return row(finding_id=finding_id)


# --- claiming the finding ---


class TestLoadUntriagedFinding:
    @pytest.fixture(autouse=True)
    def _database(self, monkeypatch):
        self.read = AsyncMock()
        monkeypatch.setattr(finding_alerts, "claim_untriaged_finding", self.read)

    @pytest.mark.asyncio
    async def test_an_untriaged_finding_is_its_finding_alert(self):
        self.read.return_value = row()
        finding, why = await finding_alerts.load_untriaged_finding(42)
        assert why == "untriaged"
        assert (finding.finding_id, finding.object_id, finding.file_path) == (42, OBJECT_ID, "/corp/deploy_secrets.txt")
        assert finding.project_id == PROJECT_ID
        assert (finding.rule_name, finding.rule_id) == ("AWS API Credentials", "np.aws.6")  # as file_enrichment's
        # The categories LLM triage never takes are left to the database, so it never claims one of them
        assert self.read.await_args.args == (42, finding_alerts.LLM_EXCLUDED_CATEGORIES)

    @pytest.mark.asyncio
    async def test_nothing_is_owed_when_the_database_claims_nothing(self):
        self.read.return_value = None  # withheld, excluded, or claimed already
        finding, why = await finding_alerts.load_untriaged_finding(42)
        assert finding is None
        assert "triaged or queued for triage since" in why and "sent already" in why

    @pytest.mark.asyncio
    async def test_a_failed_claim_is_raised(self):
        self.read.side_effect = OSError("database down")
        with pytest.raises(OSError):
            await finding_alerts.load_untriaged_finding(42)

    @pytest.mark.asyncio
    async def test_a_finding_without_a_path(self):
        self.read.return_value = row(file_path=None)
        finding, _ = await finding_alerts.load_untriaged_finding(42)
        assert finding.file_path == "UNKNOWN"

    @pytest.mark.asyncio
    async def test_a_validated_secret_keeps_its_outcome(self):
        self.read.return_value = row(raw_data='{"match": {"rule_name": "r", "validation_result": {"status": "valid"}}}')
        finding, _ = await finding_alerts.load_untriaged_finding(42)
        assert finding.validation_status == "valid"


class _Pool:
    def __init__(self, answer):
        self.answer, self.seen = answer, []

    async def fetchrow(self, query, *args):
        self.seen.append((query, args))
        return self.answer


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [row(), None])
async def test_the_database_is_asked_through_the_alerting_function(monkeypatch, answer):
    pool = _Pool(answer)
    monkeypatch.setattr(database, "_get_pool", AsyncMock(return_value=pool))
    assert await database.claim_untriaged_finding(42, {"yara_match", "extracted_hash"}) == answer
    assert pool.seen == [
        ("SELECT * FROM alerting.claim_untriaged_finding($1, $2)", (42, ["extracted_hash", "yara_match"]))
    ]


@pytest.mark.asyncio
async def test_the_excluded_categories_go_as_plain_text(monkeypatch):
    pool = _Pool(None)
    monkeypatch.setattr(database, "_get_pool", AsyncMock(return_value=pool))
    await database.claim_untriaged_finding(42, finding_alerts.LLM_EXCLUDED_CATEGORIES)
    ((_, (_, categories)),) = pool.seen
    assert categories == ["extracted_data", "extracted_hash", "yara_match"]
    assert all(type(c) is str for c in categories)


# --- the handler ---


class TestHandleFindingTriageCancelled:
    @pytest.fixture(autouse=True)
    def _wired(self, monkeypatch):
        self.send = AsyncMock(return_value="sent")
        self.claim = FakeClaim()
        monkeypatch.setattr(alerting_main, "send_alert_with_retries", self.send)
        monkeypatch.setattr(alerting_main, "nemesis_url", URL)
        monkeypatch.setattr(finding_alerts, "claim_untriaged_finding", self.claim)

    @pytest.mark.asyncio
    async def test_sends_the_untriaged_alert_with_the_note(self):
        assert await alerting_main.handle_finding_triage_cancelled(_event()) == {}
        (alert,) = self.send.await_args.args
        assert alert.title == "titus_secret" and alert.category == "credential" and alert.severity == 7
        assert "- *Rule name:* AWS API Credentials (`np.aws.6`)\n" in alert.body
        assert "- *Note:* LLM triage was cancelled\n" in alert.body
        assert f"{URL}findings?object_id={OBJECT_ID}" in alert.body
        # Routed like any finding alert: to the finding's project destination, if it has one
        assert self.send.await_args.kwargs == {"project_id": PROJECT_ID}

    @pytest.mark.asyncio
    async def test_a_duplicate_message_sends_nothing(self):
        await alerting_main.handle_finding_triage_cancelled(_event())
        await alerting_main.handle_finding_triage_cancelled(_event())
        assert self.send.await_count == 1
        assert [finding_id for finding_id, _ in self.claim.calls] == [42, 42]  # the second claim got nothing

    @pytest.mark.asyncio
    async def test_a_redelivery_after_a_restart_sends_nothing(self):
        """The database is the only record: a finding claimed before (by an earlier process, or another replica) is
        not sent again, though this process has never seen it."""
        self.claim.claimed.add(42)
        assert await alerting_main.handle_finding_triage_cancelled(_event()) == {}
        self.send.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_second_cancellation_releases_a_previously_withheld_alert(self):
        self.claim.withheld.add(42)
        await alerting_main.handle_finding_triage_cancelled(_event())
        self.send.assert_not_awaited()
        self.claim.withheld.clear()  # e.g. the project's alerts were switched on
        await alerting_main.handle_finding_triage_cancelled(_event())
        self.send.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_duplicates_at_once_send_once(self):
        await asyncio.gather(*(alerting_main.handle_finding_triage_cancelled(_event()) for _ in range(3)))
        assert self.send.await_count == 1

    @pytest.mark.asyncio
    async def test_another_finding_is_sent_too(self):
        await alerting_main.handle_finding_triage_cancelled(_event(42))
        await alerting_main.handle_finding_triage_cancelled(_event(43))
        assert self.send.await_count == 2

    @pytest.mark.asyncio
    async def test_a_finding_the_database_withholds_sends_nothing(self):
        self.claim.withheld.add(42)  # deleted, triaged or queued for triage since, or its project's alerts are off
        assert await alerting_main.handle_finding_triage_cancelled(_event()) == {}
        self.send.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_a_failed_claim_is_raised_for_redelivery_and_then_sent(self, monkeypatch):
        down = AsyncMock(side_effect=OSError("database down"))
        monkeypatch.setattr(finding_alerts, "claim_untriaged_finding", down)
        with pytest.raises(OSError):
            await alerting_main.handle_finding_triage_cancelled(_event())
        self.send.assert_not_awaited()
        monkeypatch.setattr(finding_alerts, "claim_untriaged_finding", self.claim)
        await alerting_main.handle_finding_triage_cancelled(_event())  # the redelivery
        assert self.send.await_count == 1

    @pytest.mark.asyncio
    async def test_a_failed_delivery_is_not_retried_by_the_message(self):
        """The claim comes before the send, as for LLM triage results: a delivery that failed after the retries is
        logged, and its finding stays claimed."""
        self.send.return_value = "failed"  # send_alert_with_retries has already retried
        assert await alerting_main.handle_finding_triage_cancelled(_event()) == {}
        await alerting_main.handle_finding_triage_cancelled(_event())
        assert self.send.await_count == 1


def test_the_topic_is_subscribed_on_the_alerting_component():
    routes = {(s["pubsubname"], s["topic"]): s["route"] for s in alerting_main.dapr_app._subscriptions}
    assert (ALERTING_PUBSUB, ALERTING_TRIAGE_CANCELLED_TOPIC) in routes
