"""POST /enrichments/{name} starts a single_enrichment_workflow instead of running the module in the request."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from common.models2.enrichments import EnrichmentRequest
from fastapi import HTTPException
from pydantic import ValidationError

with patch("common.storage.StorageS3", MagicMock()):
    import file_enrichment.global_vars as global_vars
    from file_enrichment.routes.enrichments import run_enrichment

OBJECT_ID = "00000000-0000-0000-0000-000000000001"


@pytest.fixture
def env(monkeypatch):
    pool = MagicMock()
    pool.fetchval = AsyncMock(return_value=1)
    manager = MagicMock()
    manager.run_single_enrichment_workflow = AsyncMock(return_value="file_enrichment.abc")
    monkeypatch.setattr(global_vars, "asyncpg_pool", pool)
    monkeypatch.setattr(global_vars, "workflow_manager", manager)
    monkeypatch.setattr(global_vars, "global_module_map", {"yara": object(), "container_contents": object()})
    return None, pool, manager


async def post(_client, name="yara", object_id=OBJECT_ID):
    """Call the route; returns (status code, JSON body)."""
    try:
        response = await run_enrichment(name, EnrichmentRequest(object_id=object_id))
    except HTTPException as e:
        return e.status_code, {"detail": e.detail}
    return 200, response.model_dump()


@pytest.mark.asyncio
async def test_schedules_the_workflow_and_returns_its_instance(env):
    client, _, manager = env
    status, body = await post(client, "container_contents")

    assert status == 200
    assert body == {
        "status": "started",
        "message": "Started enrichment with module 'container_contents'",
        "object_id": OBJECT_ID,
        "instance_id": "file_enrichment.abc",
    }
    (call,) = manager.run_single_enrichment_workflow.await_args_list
    assert call.args[0].enrichment_name == "container_contents"
    assert str(call.args[0].object_id) == OBJECT_ID


@pytest.mark.asyncio
async def test_unknown_module_is_404(env):
    client, _, manager = env
    status, body = await post(client, "nope")
    assert status == 404
    assert "nope" in body["detail"]
    manager.run_single_enrichment_workflow.assert_not_awaited()


@pytest.mark.asyncio
async def test_unknown_file_is_404(env):
    client, pool, manager = env
    pool.fetchval.return_value = None
    status, body = await post(client)
    assert status == 404
    assert OBJECT_ID in body["detail"]
    manager.run_single_enrichment_workflow.assert_not_awaited()


@pytest.mark.asyncio
async def test_modules_not_loaded_is_503(env, monkeypatch):
    client, _, manager = env
    monkeypatch.setattr(global_vars, "global_module_map", {})
    assert (await post(client))[0] == 503
    manager.run_single_enrichment_workflow.assert_not_awaited()


@pytest.mark.asyncio
async def test_scheduling_failure_is_500(env):
    client, _, manager = env
    manager.run_single_enrichment_workflow.side_effect = RuntimeError("dapr unavailable")
    status, body = await post(client)
    assert status == 500
    assert "dapr unavailable" in body["detail"]


@pytest.mark.asyncio
async def test_invalid_object_id_is_422(env):
    client, _, manager = env
    with pytest.raises(ValidationError):
        await post(client, object_id="not-a-uuid")
    manager.run_single_enrichment_workflow.assert_not_awaited()
