"""Bulk enrichment subscription answers explicit Dapr statuses (#224).

The files component requeues failures, so the handler must DROP what can never succeed instead of raising.
"""

from unittest.mock import AsyncMock, MagicMock, patch

import asyncpg
import pytest

with patch("common.storage.StorageS3", MagicMock()):
    import file_enrichment.global_vars as global_vars
    import file_enrichment.subscriptions.bulk_enrichment as bulk
    import file_enrichment.subscriptions.file as file_sub

OBJECT_ID = "00000000-0000-0000-0000-000000000001"


def event(**data):
    return {
        "id": "evt-1",
        "source": "web-api",
        "specversion": "1.0",
        "type": "com.dapr.event.sent",
        "datacontenttype": "application/json",
        "pubsubname": "files",
        "topic": "bulk_enrichment_task",
        "traceid": "t",
        "traceparent": "t",
        "tracestate": "",
        "data": {"enrichment_name": "yara", "object_id": OBJECT_ID, **data},
    }


@pytest.fixture
def env(monkeypatch):
    manager = MagicMock()
    manager.run_single_enrichment_workflow = AsyncMock()
    monkeypatch.setattr(global_vars, "workflow_manager", manager)
    monkeypatch.setattr(global_vars, "global_module_map", {"yara": object()})
    monkeypatch.setattr(file_sub, "ERROR_RETRY_DELAY_SECONDS", 0)
    return manager


@pytest.mark.asyncio
async def test_runs_the_workflow_and_succeeds(env):
    assert await bulk.bulk_enrichment_subscription_handler(event()) == file_sub.SUCCESS
    (call,) = env.run_single_enrichment_workflow.await_args_list
    assert call.args[0].enrichment_name == "yara"
    assert str(call.args[0].object_id) == OBJECT_ID


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad",
    [
        {"data": None},
        {"data": {"enrichment_name": "yara"}},
        {"data": {"enrichment_name": "yara", "object_id": "not-a-uuid"}},
        {},
    ],
)
async def test_malformed_task_is_dropped(env, bad):
    ev = event()
    if bad == {}:
        ev = {"id": "x"}
    else:
        ev.update(bad)
    assert await bulk.bulk_enrichment_subscription_handler(ev) == file_sub.DROP
    env.run_single_enrichment_workflow.assert_not_awaited()


@pytest.mark.asyncio
async def test_unknown_module_is_dropped(env):
    assert await bulk.bulk_enrichment_subscription_handler(event(enrichment_name="nope")) == file_sub.DROP
    env.run_single_enrichment_workflow.assert_not_awaited()


@pytest.mark.asyncio
async def test_modules_not_loaded_yet_retries(env, monkeypatch):
    monkeypatch.setattr(global_vars, "global_module_map", {})
    assert await bulk.bulk_enrichment_subscription_handler(event()) == file_sub.RETRY


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [RuntimeError("dapr unavailable"), ConnectionError("db down")])
async def test_transient_error_retries(env, error):
    env.run_single_enrichment_workflow.side_effect = error
    assert await bulk.bulk_enrichment_subscription_handler(event()) == file_sub.RETRY


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [ValueError("bad"), asyncpg.DataError("bad value")])
async def test_permanent_error_is_dropped(env, error):
    env.run_single_enrichment_workflow.side_effect = error
    assert await bulk.bulk_enrichment_subscription_handler(event()) == file_sub.DROP
