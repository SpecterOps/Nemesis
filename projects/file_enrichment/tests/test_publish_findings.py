"""publish_alerts_for_findings claims new findings and publishes one FindingAlert each (alerting builds the message)."""

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import UUID

import pytest
from common.models import FindingAlert

with patch("common.storage.StorageS3", MagicMock()):
    import file_enrichment.activities.publish_findings as publish_findings

OBJECT_ID = UUID("00000000-0000-0000-0000-0000000000ab")
PROJECT_ID = UUID("00000000-0000-0000-0000-0000000000cd")


def _row(finding_name="titus_secret", raw_data=None, **over):
    return {
        "finding_id": 7,
        "finding_name": finding_name,
        "category": "credential",
        "severity": 9,
        "origin_name": "titus",
        "raw_data": raw_data,
        **over,
    }


class TestTitusDetails:
    """Rule and validation details come from raw_data, which asyncpg may return as a JSON string."""

    def test_raw_data_as_dict(self):
        raw = {
            "match": {"rule_name": "AWS Access Key", "rule_id": "aws-key-001", "validation_result": {"status": "valid"}}
        }
        assert publish_findings._titus_details(raw) == ("AWS Access Key", "aws-key-001", "valid")

    def test_raw_data_as_json_string(self):
        raw = json.dumps({"match": {"rule_name": "GitHub Token", "validation_result": {"status": "invalid"}}})
        assert publish_findings._titus_details(raw) == ("GitHub Token", None, "invalid")

    @pytest.mark.parametrize(
        "raw",
        [
            json.dumps({"some_other_key": "value"}),
            None,
            {},
            json.dumps(json.dumps({"match": {"rule_name": "Test Rule"}})),  # double-encoded
            "not json",
            {"match": "not an object"},
        ],
    )
    def test_no_details(self, raw):
        assert publish_findings._titus_details(raw) == (None, None, None)

    @pytest.mark.parametrize(
        ("validation", "expected"),
        [
            ({"status": "undetermined"}, "undetermined"),
            ({"confidence": 0.5}, "undetermined"),  # no status
            ({"status": "something-new"}, "undetermined"),
            ({}, None),  # empty result: no validation line, as before
            (None, None),
        ],
    )
    def test_validation_status(self, validation, expected):
        assert (
            publish_findings._titus_details({"match": {"rule_name": "R", "validation_result": validation}})[2]
            == expected
        )

    def test_empty_rule_id_is_none(self):
        assert publish_findings._titus_details({"match": {"rule_name": "R", "rule_id": ""}}) == ("R", None, None)


class TestFindingAlert:
    def test_titus_finding_carries_rule_details(self):
        raw = {"match": {"rule_name": "AWS", "rule_id": "np.aws.6", "validation_result": {"status": "valid"}}}
        alert = publish_findings.finding_alert(_row(raw_data=raw), OBJECT_ID, PROJECT_ID, "C:/loot/a.txt")
        assert alert == FindingAlert(
            finding_id=7,
            finding_name="titus_secret",
            category="credential",
            severity=9,
            origin_name="titus",
            object_id=OBJECT_ID,
            project_id=PROJECT_ID,
            file_path="C:/loot/a.txt",
            rule_name="AWS",
            rule_id="np.aws.6",
            validation_status="valid",
        )

    def test_other_findings_have_no_rule_details(self):
        raw = {"match": {"rule_name": "looks like titus"}}
        alert = publish_findings.finding_alert(
            _row("yara_match", raw, category="yara_match", origin_name="yara_scanner"), OBJECT_ID, PROJECT_ID, "/a"
        )
        assert (alert.rule_name, alert.rule_id, alert.validation_status) == (None, None, None)

    def test_invalid_category_is_rejected(self):
        with pytest.raises(ValueError):
            publish_findings.finding_alert(_row(category="not-a-category"), OBJECT_ID, PROJECT_ID, "/a")


# --- publish_alerts_for_findings itself (storage, Dapr and Postgres mocked) ---


class _Pool:
    """asyncpg-like pool returning `rows` from the claim and recording released claims."""

    def __init__(self, rows):
        self.rows = rows
        self.released = []

    def acquire(self):
        pool = self

        class _Conn:
            async def __aenter__(self):
                async def execute(query, finding_id):
                    pool.released.append(finding_id)

                return SimpleNamespace(fetch=AsyncMock(return_value=pool.rows), execute=execute)

            async def __aexit__(self, *exc):
                return False

        return _Conn()


@pytest.fixture
def wired(monkeypatch):
    rows = [
        _row(raw_data=json.dumps({"match": {"rule_name": "AWS", "rule_id": "np.aws.6"}})),
        _row("yara_x", None, finding_id=8, category="yara_match", severity=5, origin_name="yara"),
    ]
    pool = _Pool(rows)
    monkeypatch.setattr(publish_findings.global_vars, "asyncpg_pool", pool)
    monkeypatch.setattr(
        publish_findings,
        "get_file_enriched_async",
        AsyncMock(return_value=SimpleNamespace(path="C:/loot/a.txt", object_id=OBJECT_ID, project_id=PROJECT_ID)),
    )
    dapr = MagicMock()
    dapr.publish_event = AsyncMock()
    monkeypatch.setattr(publish_findings.global_vars, "dapr_client", dapr)
    return pool, dapr


def _published(dapr):
    return [FindingAlert.model_validate_json(call.kwargs["data"]) for call in dapr.publish_event.await_args_list]


@pytest.mark.asyncio
async def test_each_claimed_finding_is_published_to_alerting(wired):
    _, dapr = wired
    await publish_findings.publish_alerts_for_findings(OBJECT_ID)

    assert {call.kwargs["topic_name"] for call in dapr.publish_event.await_args_list} == {"finding_alert"}
    assert {call.kwargs["pubsub_name"] for call in dapr.publish_event.await_args_list} == {"alerting"}
    titus, yara = _published(dapr)
    assert (titus.finding_id, titus.rule_name, titus.rule_id, titus.file_path) == (
        7,
        "AWS",
        "np.aws.6",
        "C:/loot/a.txt",
    )
    assert (yara.finding_id, yara.category, yara.rule_name) == (8, "yara_match", None)


@pytest.mark.asyncio
async def test_file_without_a_path_is_unknown(wired, monkeypatch):
    _, dapr = wired
    monkeypatch.setattr(
        publish_findings,
        "get_file_enriched_async",
        AsyncMock(return_value=SimpleNamespace(path=None, object_id=OBJECT_ID, project_id=PROJECT_ID)),
    )
    await publish_findings.publish_alerts_for_findings(OBJECT_ID)
    assert {alert.file_path for alert in _published(dapr)} == {"UNKNOWN"}


@pytest.mark.asyncio
async def test_no_findings_publishes_nothing(wired):
    pool, dapr = wired
    pool.rows = []
    await publish_findings.publish_alerts_for_findings(OBJECT_ID)
    dapr.publish_event.assert_not_awaited()


@pytest.mark.asyncio
async def test_failed_publish_releases_the_claim_and_raises(wired):
    pool, dapr = wired
    dapr.publish_event.side_effect = [None, RuntimeError("pubsub down")]
    with pytest.raises(RuntimeError):
        await publish_findings.publish_alerts_for_findings(OBJECT_ID)
    assert pool.released == [8]  # only the one that wasn't sent
