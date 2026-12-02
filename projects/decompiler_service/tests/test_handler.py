"""The decompile_request subscription: DROP for malformed requests, publish the run's result, raise on transient
failures (Dapr redelivers)."""

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from common.models import DecompilerEnrichmentResult
from decompiler_service import main

OID = "00000000-0000-0000-0000-0000000000aa"


def event(data):
    return {
        "id": "e1", "source": "web-api", "specversion": "1.0", "type": "com.dapr.event.sent",
        "datacontenttype": "application/json", "pubsubname": "decompiler", "topic": "decompile_request",
        "traceid": "t", "traceparent": "t", "tracestate": "", "data": data,
    }  # fmt: skip


@pytest.fixture
def wired(monkeypatch):
    result = DecompilerEnrichmentResult.model_validate(
        {
            "object_id": OID, "module_name": "decompiler", "decompiler": "kuna", "status": "completed",
            "transforms": [{"type": "decompilation", "object_id": OID, "metadata": {
                "decompiler": "kuna", "status": "completed", "file_name": "a.zip", "display_title": "t"}}],
        }
    )  # fmt: skip
    runner = SimpleNamespace(run=AsyncMock(return_value=result))
    dapr = SimpleNamespace(publish_event=AsyncMock())
    monkeypatch.setattr(main, "state", {"runner": runner, "dapr": dapr})
    return runner, dapr


@pytest.mark.asyncio
async def test_result_is_published(wired):
    runner, dapr = wired
    status = await main.decompile_request_handler(event({"object_id": OID, "decompiler": "kuna"}))
    assert status == main.SUCCESS
    (request,) = runner.run.await_args.args
    assert request.resolve_symbols is True
    kwargs = dapr.publish_event.await_args.kwargs
    assert (kwargs["pubsub_name"], kwargs["topic_name"]) == ("decompiler", "decompile_output")
    assert json.loads(kwargs["data"])["module_name"] == "decompiler"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "data",
    [None, {"object_id": "nope", "decompiler": "kuna"}, {"object_id": OID, "decompiler": "../x"}, {"object_id": OID}],
)
async def test_malformed_requests_are_dropped(wired, data):
    runner, dapr = wired
    assert await main.decompile_request_handler(event(data)) == main.DROP
    runner.run.assert_not_awaited()
    dapr.publish_event.assert_not_awaited()


@pytest.mark.asyncio
async def test_transient_failure_raises(wired):
    runner, dapr = wired
    runner.run.side_effect = ConnectionError("storage down")
    with pytest.raises(ConnectionError):
        await main.decompile_request_handler(event({"object_id": OID, "decompiler": "kuna"}))
    dapr.publish_event.assert_not_awaited()


@pytest.mark.asyncio
async def test_decompilers_list_their_options(monkeypatch):
    from decompiler_service.backends import Registry
    from decompiler_service.backends.kuna import KunaBackend

    monkeypatch.setattr(main, "registry", Registry([KunaBackend("/nonexistent/kuna")]))
    (kuna,) = (await main.list_decompilers())["decompilers"]
    assert (kuna["name"], kuna["available"], kuna["version"]) == ("kuna", False, None)
    assert kuna["formats"] == ["elf", "macho", "pe"]
    mode, language = kuna["options"]
    assert (mode["name"], mode["label"], mode["default"]) == ("mode", "Effort", "auto")
    assert [c["value"] for c in language["choices"]] == ["auto", "c", "rust"]
    assert all(set(c) == {"value", "label", "description"} for c in mode["choices"])
