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
