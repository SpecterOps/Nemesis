"""The workflow_completed message carries the file's project ID (every pub/sub payload does)."""

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest

with patch("common.storage.StorageS3", MagicMock()):
    import file_enrichment.global_vars as global_vars
    from file_enrichment.workflow_completion import publish_workflow_completion


class FakeConn:
    def __init__(self, row):
        self.row = row

    async def fetchrow(self, query, *args):
        return self.row

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


@pytest.mark.asyncio
async def test_completion_carries_the_project(monkeypatch):
    row = {"object_id": uuid4(), "project_id": uuid4(), "originating_container_id": uuid4(), "file_size": 3}
    monkeypatch.setattr(global_vars, "asyncpg_pool", SimpleNamespace(acquire=lambda: FakeConn(row)))
    client = SimpleNamespace(publish_event=AsyncMock())
    monkeypatch.setattr(global_vars, "get_dapr_client", lambda: client)

    await publish_workflow_completion("file_enrichment.x")

    data = json.loads(client.publish_event.await_args.kwargs["data"])
    assert data["project_id"] == str(row["project_id"])
    assert "project" not in data
    assert data["object_id"] == str(row["object_id"])


class CountingConn(FakeConn):
    def __init__(self, row, error=None):
        super().__init__(row)
        self.executed, self.error = [], error

    async def execute(self, query, *args):
        if self.error:
            raise self.error
        self.executed.append((query, args))


@pytest.mark.asyncio
@pytest.mark.parametrize("completed", [True, False])
async def test_a_container_child_is_counted_toward_its_import(monkeypatch, completed):
    row = {"object_id": uuid4(), "project_id": uuid4(), "originating_container_id": uuid4(), "file_size": 3}
    conn = CountingConn(row)
    monkeypatch.setattr(global_vars, "asyncpg_pool", SimpleNamespace(acquire=lambda: conn))
    monkeypatch.setattr(global_vars, "get_dapr_client", lambda: SimpleNamespace(publish_event=AsyncMock()))

    await publish_workflow_completion("file_enrichment.x", completed=completed)

    ((query, args),) = conn.executed
    assert "UPDATE container_processing" in query and "workflows_complete" in query
    assert args == (row["originating_container_id"], completed, 3)


@pytest.mark.asyncio
async def test_a_counting_failure_still_publishes(monkeypatch):
    row = {"object_id": uuid4(), "project_id": uuid4(), "originating_container_id": uuid4(), "file_size": 3}
    conn = CountingConn(row, error=RuntimeError("db"))
    monkeypatch.setattr(global_vars, "asyncpg_pool", SimpleNamespace(acquire=lambda: conn))
    client = SimpleNamespace(publish_event=AsyncMock())
    monkeypatch.setattr(global_vars, "get_dapr_client", lambda: client)
    await publish_workflow_completion("file_enrichment.x")
    client.publish_event.assert_awaited_once()
