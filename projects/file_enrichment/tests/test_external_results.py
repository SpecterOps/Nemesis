"""Results published by titus_scanner and dotnet_service: the cross-language contract, and the handler storing them.

fixtures/external_results/*.json are written by the services' own tests (titus_scanner: internal/findings,
TestWriteContractFixture; dotnet_service: FindingBuilderTests.WriteContractFixture), so a field or enum value that
drifts between the Go/C# producers and common.models fails here.
"""

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import UUID

import pytest
from common.models import CloudEvent, DotNetEnrichmentResult, ExternalEnrichmentResult, TitusEnrichmentResult
from pydantic import TypeAdapter, ValidationError

with patch("common.storage.StorageS3", MagicMock()):
    import file_enrichment.global_vars as global_vars
    import file_enrichment.subscriptions.external_results as external
    import file_enrichment.transforms_store as transforms_store

FIXTURES = Path(__file__).parent / "fixtures" / "external_results"
OBJECT_ID = UUID("8c4ad9b5-3c1a-4c55-9f5e-1f8f2a6e0c11")
PROJECT_ID = UUID("00000000-0000-0000-0000-0000000000cd")
_RESULT = TypeAdapter(ExternalEnrichmentResult)


def fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


def event(data: dict, topic: str = "titus_output") -> dict:
    return {
        "id": "evt-1",
        "source": "producer",
        "specversion": "1.0",
        "type": "com.dapr.event.sent",
        "datacontenttype": "application/json",
        "pubsubname": topic.split("_")[0],
        "topic": topic,
        "traceid": "t",
        "traceparent": "t",
        "tracestate": "",
        "data": data,
    }


# --- contract ---


class TestTitusContract:
    def test_fixture_validates(self):
        result = _RESULT.validate_python(fixture("titus_result.json"))
        assert isinstance(result, TitusEnrichmentResult)
        assert result.object_id == OBJECT_ID and result.workflow_id
        assert len(result.results.matches) == 2 and len(result.findings) == 2

    def test_stored_shape_is_unchanged(self):
        """What gets stored is what the Python handler used to build: results {matches, stats}, raw_data {match}."""
        stored = _RESULT.validate_python(fixture("titus_result.json")).to_enrichment_result()
        assert stored.module_name == "titus"
        assert set(stored.results or {}) == {"matches", "stats"}
        finding = stored.findings[0]
        assert (finding.finding_name, finding.category, finding.origin_type, finding.origin_name) == (
            "titus_secret",
            "credential",
            "enrichment_module",
            "titus",
        )
        assert finding.severity == 4  # invalid AWS key: 7 - 3
        assert set(finding.raw_data) == {"match"} and finding.raw_data["match"]["rule_id"] == "np.aws.6"
        assert finding.data[0].type == "finding_summary"
        assert finding.data[0].metadata["summary"].startswith("# AWS API Credentials\n")
        assert stored.transforms == []

    def test_unknown_module_is_rejected(self):
        data = fixture("titus_result.json") | {"module_name": "something_else"}
        with pytest.raises(ValidationError):
            _RESULT.validate_python(data)

    def test_bad_category_is_rejected(self):
        data = fixture("titus_result.json")
        data["findings"][0]["category"] = "secretz"
        with pytest.raises(ValidationError):
            _RESULT.validate_python(data)

    def test_raw_data_must_be_a_match(self):
        data = fixture("titus_result.json")
        data["findings"][0]["raw_data"] = {"anything": 1}
        with pytest.raises(ValidationError):
            _RESULT.validate_python(data)

    def test_titus_needs_its_workflow(self):
        data = fixture("titus_result.json")
        del data["workflow_id"]
        with pytest.raises(ValidationError):
            _RESULT.validate_python(data)


class TestDotNetContract:
    def test_fixture_validates(self):
        result = _RESULT.validate_python(fixture("dotnet_result.json"))
        assert isinstance(result, DotNetEnrichmentResult)
        assert result.results is not None and result.results.inspect_assembly.AssemblyName == "GadgetLib"
        assert [d.path_suffix for d in result.derived_files] == ["decompiled.zip"]

    def test_stored_shape_is_unchanged(self):
        """Nulls the C# analysis carries are normalized like the previous dotnet_output payload was (lists/dicts, not None)."""
        stored = _RESULT.validate_python(fixture("dotnet_result.json")).to_enrichment_result()
        analysis = stored.results["inspect_assembly"]  # type: ignore[index]
        assert analysis["RemotingChannels"] == [] and analysis["WcfServerCalls"] == {}
        (transform,) = stored.transforms
        assert transform.type == "decompilation"
        assert transform.metadata == {
            "file_name": "GadgetLib.dll.zip",
            "offer_as_download": True,
            "display_title": "Decompiled Source Code",
        }
        (finding,) = stored.findings
        assert (finding.finding_name, finding.category, finding.severity) == ("dotnet_vulns", "vulnerability", 8)
        assert finding.raw_data["ClientCalls"] == {}
        assert "### Serialization Gadget Calls" in finding.data[0].metadata["summary"]

    def test_no_analysis_stores_empty_results(self):
        stored = DotNetEnrichmentResult(
            object_id=OBJECT_ID, project_id=PROJECT_ID, module_name="dotnet_service"
        ).to_enrichment_result()
        assert stored.results == {} and stored.findings == [] and stored.transforms == []

    @pytest.mark.parametrize("suffix", ["", "a/b.zip", "..\\x"])
    def test_derived_file_must_be_one_name(self, suffix):
        data = fixture("dotnet_result.json")
        data["derived_files"][0]["path_suffix"] = suffix
        with pytest.raises(ValidationError):
            _RESULT.validate_python(data)


# --- handler ---


class _Conn:
    def __init__(self, fail=False):
        self.executed = []
        self.fail = fail

    async def execute(self, query, *params):
        if self.fail:
            raise ConnectionError("db down")
        self.executed.append((" ".join(query.split()), params))

    async def fetch(self, query, *params):
        return []

    def transaction(self):
        return self

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class _Pool:
    def __init__(self, conn):
        self.conn = conn

    def acquire(self):
        return self.conn


@pytest.fixture
def env(monkeypatch):
    conn = _Conn()
    monkeypatch.setattr(global_vars, "asyncpg_pool", _Pool(conn))
    tracking = SimpleNamespace(
        update_enrichment_results=AsyncMock(), update_enrichment_results_by_object_id=AsyncMock()
    )
    monkeypatch.setattr(global_vars, "tracking_service", tracking)
    monkeypatch.setattr(global_vars, "storage", MagicMock())
    dapr = SimpleNamespace(publish_event=AsyncMock())
    monkeypatch.setattr(global_vars, "get_dapr_client", lambda: dapr)
    alerts = AsyncMock()
    monkeypatch.setattr(external, "publish_alerts_for_findings", alerts)
    monkeypatch.setattr(transforms_store, "delete_unused_transform_files", AsyncMock())
    parent = SimpleNamespace(
        object_id=OBJECT_ID,
        agent_id="agent",
        source="host://x",
        project_id=PROJECT_ID,
        timestamp="2026-01-01T00:00:00Z",
        path="/c/GadgetLib.dll",
        nesting_level=0,
    )
    monkeypatch.setattr(external, "get_file_enriched_async", AsyncMock(return_value=parent))
    return SimpleNamespace(conn=conn, tracking=tracking, dapr=dapr, alerts=alerts, parent=parent)


def _inserted(conn, table):
    return [params for query, params in conn.executed if query.startswith(f"INSERT INTO {table}")]


@pytest.mark.asyncio
async def test_titus_result_is_stored_tracked_and_alerted(env):
    status = await external.external_result_subscription_handler(event(fixture("titus_result.json")))

    assert status == external.SUCCESS
    (enrichment,) = _inserted(env.conn, "enrichments")
    assert enrichment[:2] == (OBJECT_ID, "titus")
    findings = _inserted(env.conn, "findings")
    assert len(findings) == 2
    for params in findings:  # findings.data is an array of objects
        data = json.loads(params[-1])
        assert isinstance(data, list) and data[0]["type"] == "finding_summary"
    env.tracking.update_enrichment_results.assert_awaited_once_with(
        instance_id="file_enrichment.8c4ad9b5", success_list=["titus"]
    )
    env.alerts.assert_awaited_once_with(object_id=OBJECT_ID, origin_include=["titus"])
    env.dapr.publish_event.assert_not_awaited()


@pytest.mark.asyncio
async def test_titus_without_matches_only_tracks_the_scan(env):
    data = fixture("titus_result.json")
    data["results"]["matches"], data["findings"] = [], []

    assert await external.external_result_subscription_handler(event(data)) == external.SUCCESS
    assert env.conn.executed == []
    env.tracking.update_enrichment_results.assert_awaited_once()
    env.alerts.assert_not_awaited()


@pytest.mark.asyncio
async def test_dotnet_result_stores_tracks_submits_and_alerts(env):
    status = await external.external_result_subscription_handler(event(fixture("dotnet_result.json"), "dotnet_output"))

    assert status == external.SUCCESS
    (transform,) = _inserted(env.conn, "transforms")
    assert transform[1:3] == ("decompilation", UUID("4f7a2b9c-0d1e-5f60-8a7b-9c0d1e2f3a4b"))
    env.tracking.update_enrichment_results_by_object_id.assert_awaited_once_with(
        object_id=OBJECT_ID, success_list=["dotnet_service"]
    )
    (call,) = env.dapr.publish_event.await_args_list
    assert (call.kwargs["pubsub_name"], call.kwargs["topic_name"]) == ("files", "new_file")
    submitted = json.loads(call.kwargs["data"])
    assert submitted["object_id"] == "4f7a2b9c-0d1e-5f60-8a7b-9c0d1e2f3a4b"
    assert submitted["path"] == "/c/GadgetLib.dll/decompiled.zip"
    assert submitted["originating_object_id"] == str(OBJECT_ID)
    assert submitted["nesting_level"] == 1
    env.alerts.assert_awaited_once_with(object_id=OBJECT_ID, origin_include=["dotnet_service"])


@pytest.mark.asyncio
async def test_derived_file_is_not_submitted_at_the_nesting_limit(env, monkeypatch):
    monkeypatch.setattr(external, "nesting_limit_reached", lambda level: True)
    await external.external_result_subscription_handler(event(fixture("dotnet_result.json"), "dotnet_output"))
    env.dapr.publish_event.assert_not_awaited()
    assert _inserted(env.conn, "transforms")  # the transform is still stored


@pytest.mark.asyncio
async def test_storage_failure_raises_for_redelivery(env):
    """A failed store must not be acknowledged (the old handlers swallowed it and the result was lost)."""
    env.conn.fail = True
    with pytest.raises(ConnectionError):
        await external.external_result_subscription_handler(event(fixture("titus_result.json")))
    env.tracking.update_enrichment_results.assert_not_awaited()
    env.alerts.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "data",
    [
        {"object_id": str(OBJECT_ID)},  # no module_name
        {"object_id": "not-a-uuid", "module_name": "dotnet_service"},
        {"object_id": str(OBJECT_ID), "module_name": "titus", "workflow_id": "wf"},  # no results
        None,
    ],
)
async def test_malformed_result_is_dropped(env, data):
    assert await external.external_result_subscription_handler(event(data)) == external.DROP
    assert env.conn.executed == []


@pytest.mark.asyncio
async def test_findings_for_another_file_are_dropped(env):
    data = fixture("titus_result.json")
    data["findings"][0]["object_id"] = "00000000-0000-0000-0000-000000000099"
    assert await external.external_result_subscription_handler(event(data)) == external.DROP
    assert env.conn.executed == []


def test_cloud_event_typing():
    """The handler's event model accepts both producers' payloads."""
    adapter = TypeAdapter(CloudEvent[ExternalEnrichmentResult])
    assert isinstance(adapter.validate_python(event(fixture("dotnet_result.json"))).data, DotNetEnrichmentResult)


# --- decompiler_service results ---


def _decompiler_result(status="completed"):
    meta = {
        "decompiler": "kuna",
        "status": status,
        "file_name": "a.dll.kuna.zip",
        "display_title": "Decompilation (kuna)",
    }
    return {
        "object_id": str(OBJECT_ID),
        "project_id": str(PROJECT_ID),
        "module_name": "decompiler",
        "decompiler": "kuna",
        "status": status,
        "transforms": [
            {"type": "decompilation", "object_id": "4f7a2b9c-0d1e-5f60-8a7b-9c0d1e2f3a4b", "metadata": meta}
        ],
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["completed", "failed"])
async def test_decompilation_is_stored_per_backend_without_workflow_tracking(env, status):
    assert (
        await external.external_result_subscription_handler(event(_decompiler_result(status), "decompile_output"))
        == external.SUCCESS
    )

    (enrichment,) = _inserted(env.conn, "enrichments")
    assert enrichment[:2] == (OBJECT_ID, "decompiler:kuna")
    (transform,) = _inserted(env.conn, "transforms")
    assert transform[1] == "decompilation" and transform[4] == "decompiler:kuna"
    assert json.loads(transform[3])["status"] == status
    # The file's workflows finished long before; a decompilation doesn't touch them, submits nothing and alerts nothing
    env.tracking.update_enrichment_results.assert_not_awaited()
    env.tracking.update_enrichment_results_by_object_id.assert_not_awaited()
    env.dapr.publish_event.assert_not_awaited()
    env.alerts.assert_not_awaited()


@pytest.mark.asyncio
async def test_decompilation_zip_is_submitted_as_a_derived_file(env):
    data = _decompiler_result()
    zip_id = data["transforms"][0]["object_id"]
    data["derived_files"] = [{"object_id": zip_id, "path_suffix": "a.dll.kuna.zip"}]

    assert await external.external_result_subscription_handler(event(data, "decompile_output")) == external.SUCCESS
    assert len(_inserted(env.conn, "transforms")) == 1  # the zip stays a transform too (its View button)
    (call,) = env.dapr.publish_event.await_args_list
    assert (call.kwargs["pubsub_name"], call.kwargs["topic_name"]) == ("files", "new_file")
    submitted = json.loads(call.kwargs["data"])
    assert submitted["object_id"] == zip_id
    assert submitted["path"] == "/c/GadgetLib.dll/a.dll.kuna.zip"
    assert (submitted["originating_object_id"], submitted["nesting_level"]) == (str(OBJECT_ID), 1)
    env.tracking.update_enrichment_results_by_object_id.assert_not_awaited()


@pytest.mark.asyncio
async def test_decompilation_zip_is_not_submitted_at_the_nesting_limit(env, monkeypatch):
    monkeypatch.setattr(external, "nesting_limit_reached", lambda level: True)
    data = _decompiler_result() | {"derived_files": [{"object_id": str(OBJECT_ID), "path_suffix": "a.zip"}]}
    assert await external.external_result_subscription_handler(event(data, "decompile_output")) == external.SUCCESS
    env.dapr.publish_event.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_result_for_a_closed_project_is_acknowledged_and_discarded(env, monkeypatch):
    """The database refuses writes for a project whose data is being deleted: nothing to retry."""

    class ClosedProject(Exception):
        sqlstate = "NM001"

    monkeypatch.setattr(external, "store_external_result", AsyncMock(side_effect=ClosedProject()))
    status = await external.external_result_subscription_handler(event(fixture("titus_result.json")))
    assert status == external.SUCCESS
    env.alerts.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_refused_upload_for_a_closed_project_is_acknowledged(env, monkeypatch):
    """Storage refuses a closed project's upload with the database's closed-project code: dropped the same way."""
    from common.object_keys import ProjectClosedError

    monkeypatch.setattr(external, "store_external_result", AsyncMock(side_effect=ProjectClosedError("closed")))
    assert await external.external_result_subscription_handler(event(fixture("titus_result.json"))) == external.SUCCESS


@pytest.mark.asyncio
async def test_a_result_for_a_project_whose_key_is_gone_is_acknowledged(env, monkeypatch):
    from common.object_keys import NoObjectKeyError

    monkeypatch.setattr(external, "store_external_result", AsyncMock(side_effect=NoObjectKeyError("gone")))
    assert await external.external_result_subscription_handler(event(fixture("titus_result.json"))) == external.SUCCESS


@pytest.mark.asyncio
async def test_other_failures_still_ask_for_redelivery(env, monkeypatch):
    monkeypatch.setattr(external, "store_external_result", AsyncMock(side_effect=RuntimeError("db down")))
    with pytest.raises(RuntimeError):
        await external.external_result_subscription_handler(event(fixture("titus_result.json")))
