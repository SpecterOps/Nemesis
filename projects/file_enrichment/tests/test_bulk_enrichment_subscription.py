"""Bulk enrichment subscription answers explicit Dapr statuses (#224).

The files component requeues failures, so the handler must DROP what can never succeed instead of raising.
"""

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import asyncpg
import pytest
import pytest_asyncio

with patch("common.storage.StorageS3", MagicMock()):
    import file_enrichment.global_vars as global_vars
    import file_enrichment.subscriptions.bulk_enrichment as bulk
    import file_enrichment.subscriptions.file as file_sub

OBJECT_ID = "00000000-0000-0000-0000-000000000001"
PROJECT_ID = "00000000-0000-0000-0000-0000000000cd"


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
        "data": {"enrichment_name": "yara", "object_id": OBJECT_ID, "project_id": PROJECT_ID, **data},
    }


class _NeverFinishes:
    """Workflow client whose workflows run until the test ends (the slot stays taken)."""

    async def wait_for_workflow_completion(self, instance_id, *, fetch_payloads=True, timeout_in_seconds=0):
        await asyncio.sleep(3600)


@pytest_asyncio.fixture
async def env(monkeypatch):
    manager = MagicMock()
    manager.run_single_enrichment_workflow = AsyncMock(return_value="wf-1")
    monkeypatch.setattr(global_vars, "workflow_manager", manager)
    monkeypatch.setattr(global_vars, "global_module_map", {"yara": object()})
    monkeypatch.setattr(global_vars, "async_workflow_client", _NeverFinishes())
    monkeypatch.setattr(file_sub, "ERROR_RETRY_DELAY_SECONDS", 0)
    monkeypatch.setattr(file_sub, "SLOT_WAIT_SECONDS", 0.05)
    monkeypatch.setattr(file_sub, "NUM_WORKERS", 1)
    file_sub.start_workflow_slots()
    try:
        yield manager
    finally:
        await file_sub.stop_workflow_slots()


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


@pytest.mark.asyncio
async def test_task_holds_a_workflow_slot(env):
    """A bulk task takes the same slots as new files: with the only slot taken, the next task is redelivered."""
    assert await bulk.bulk_enrichment_subscription_handler(event()) == file_sub.SUCCESS
    assert file_sub.workflow_slots is not None and file_sub.workflow_slots.locked()

    assert await bulk.bulk_enrichment_subscription_handler(event()) == file_sub.RETRY
    assert env.run_single_enrichment_workflow.await_count == 1


@pytest.mark.asyncio
async def test_failed_scheduling_frees_the_slot(env):
    env.run_single_enrichment_workflow.side_effect = RuntimeError("dapr unavailable")
    assert await bulk.bulk_enrichment_subscription_handler(event()) == file_sub.RETRY
    assert file_sub.workflow_slots is not None and not file_sub.workflow_slots.locked()
