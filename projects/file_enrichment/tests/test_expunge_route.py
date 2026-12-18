"""POST /internal/projects/expunge: file-enrichment drops its workflows and scratch files of a closed project."""

import asyncio
import warnings
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import grpc
import pytest
from common.project_expunge import EXPUNGE_ROUTE, ExpungeRequest, asyncpg_project_state, expunge_router
from dapr.ext.workflow.workflow_state import WorkflowStatus
from fastapi import FastAPI, HTTPException

# The tests turn warnings into errors (conftest.py); the test client warns that it runs on httpx (not httpx2)
with warnings.catch_warnings():
    warnings.filterwarnings("ignore", message="Using `httpx` with `starlette.testclient` is deprecated")
    from fastapi.testclient import TestClient

with patch("common.storage.StorageS3", MagicMock()):
    import file_enrichment.global_vars as global_vars
    from file_enrichment.routes import expunge

PROJECT_ID = uuid4()


class FakeConn:
    def __init__(self, state: str | None, wf_ids: list[str], import_wf_ids: list[str] | None = None):
        self.state = state
        self.wf_ids = wf_ids
        self.import_wf_ids = import_wf_ids or []
        self.fetched: list[tuple] = []

    async def fetchrow(self, query, *args):
        if self.state is None or PROJECT_ID not in args:
            return None
        return {"id": PROJECT_ID, "state": self.state}

    async def fetchval(self, query, *args):
        row = await self.fetchrow(query, *args)
        return row and row["state"]

    async def fetch(self, query, *args):
        if "container_processing" in query:
            return [{"workflow_id": wf_id} for wf_id in self.import_wf_ids]
        self.fetched.append(args)
        return [{"wf_id": wf_id} for wf_id in self.wf_ids]

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class FakePool:
    def __init__(self, conn):
        self.conn = conn

    def acquire(self):
        return self.conn


class FakeWorkflowClient:
    """Dapr's workflow client: RUNNING instances, and one that the sidecar can't purge."""

    def __init__(self, failing: set[str] = frozenset()):
        self.failing = failing
        self.terminated: list[str] = []
        self.purged: list[str] = []

    async def get_workflow_state(self, wf_id, fetch_payloads=False):
        return SimpleNamespace(runtime_status=WorkflowStatus.RUNNING)

    async def terminate_workflow(self, wf_id, recursive=True):
        self.terminated.append(wf_id)

    async def wait_for_workflow_completion(self, wf_id, fetch_payloads=False, timeout_in_seconds=0):
        return None

    async def purge_workflow(self, wf_id, recursive=True):
        if wf_id in self.failing:
            raise RuntimeError("sidecar unavailable")
        self.purged.append(wf_id)


@pytest.fixture
def make_client(monkeypatch, tmp_path):
    def make(state: str | None, wf_ids: list[str], failing: set[str] = frozenset(), import_wf_ids=None):
        conn = FakeConn(state, wf_ids, import_wf_ids)
        workflows = FakeWorkflowClient(failing)
        monkeypatch.setattr(global_vars, "asyncpg_pool", FakePool(conn))
        monkeypatch.setattr(global_vars, "async_workflow_client", workflows)
        router = expunge_router(
            asyncpg_project_state(lambda: global_vars.asyncpg_pool),
            cancel_workflows=expunge.cancel_workflows,
            scratch_root=tmp_path,
        )
        endpoint = next(route.endpoint for route in router.routes if route.path == EXPUNGE_ROUTE)
        return endpoint, conn, workflows

    return make


def post(endpoint, project_id=PROJECT_ID) -> tuple[int, dict]:
    """Call the route as FastAPI would: (status, body)."""
    try:
        result = asyncio.run(endpoint(ExpungeRequest(project_id=project_id)))
    except HTTPException as e:
        return e.status_code, {}
    return 200, result.model_dump()


def test_an_active_project_is_refused(make_client):
    client, _conn, workflows = make_client("active", ["file_enrichment.x"])
    assert post(client)[0] == 409
    assert workflows.terminated == []


def test_an_unknown_project_is_not_found(make_client):
    client, _conn, _workflows = make_client(None, [])
    assert post(client)[0] == 404


def test_another_project_id_is_not_found(make_client):
    client, _conn, _workflows = make_client("expunging_raw", [])
    assert post(client, project_id=uuid4())[0] == 404


def test_a_closed_projects_workflows_are_cancelled_and_scratch_removed(make_client, tmp_path):
    scratch = tmp_path / str(PROJECT_ID)
    scratch.mkdir()
    (scratch / "download").write_bytes(b"x")
    client, conn, workflows = make_client("expunging_raw", ["file_enrichment.a", "file_enrichment.b"])

    assert post(client) == (200, {"workflows": 0, "scratch": False})
    assert workflows.terminated == workflows.purged == ["file_enrichment.a", "file_enrichment.b"]
    assert not scratch.exists()
    # Only file-enrichment's own workflows, of that project
    assert conn.fetched == [(PROJECT_ID, ["file_enrichment.%"])]


def test_a_closed_projects_imports_are_cancelled_too(make_client):
    client, _conn, workflows = make_client("expunging_raw", ["file_enrichment.a"], import_wf_ids=["archive_import.p.i"])
    assert post(client) == (200, {"workflows": 0, "scratch": False})
    assert workflows.purged == ["file_enrichment.a", "archive_import.p.i"]


def test_an_import_that_could_not_be_purged_is_reported(make_client):
    client, _conn, _workflows = make_client(
        "expunging_raw", [], failing={"archive_import.p.i"}, import_wf_ids=["archive_import.p.i"]
    )
    assert post(client) == (200, {"workflows": 1, "scratch": False})


def test_what_could_not_be_purged_is_reported(make_client):
    client, _conn, _workflows = make_client(
        "expunging_raw", ["file_enrichment.a", "file_enrichment.b"], failing={"file_enrichment.b"}
    )
    assert post(client) == (200, {"workflows": 1, "scratch": False})


def test_an_instance_already_gone_counts_as_purged(make_client):
    client, _conn, workflows = make_client("raw_expunged", ["file_enrichment.a"])

    class Missing(grpc.RpcError):
        def code(self):
            return grpc.StatusCode.NOT_FOUND

    workflows.get_workflow_state = AsyncMock(side_effect=Missing())
    assert post(client) == (200, {"workflows": 0, "scratch": False})


def test_the_route_is_mounted_on_the_service():
    # Importing the controller starts the service's Dapr clients: read its source instead
    controller = (Path(expunge.__file__).parent.parent / "controller.py").read_text()
    assert "app.include_router(expunge_router)" in controller
    assert EXPUNGE_ROUTE in {getattr(route, "path", None) for route in expunge.router.routes}


def test_cancel_uses_the_service_pool(monkeypatch):
    cancel = AsyncMock(return_value=0)
    monkeypatch.setattr(expunge, "cancel_project_workflows", cancel)
    pool = FakePool(FakeConn("expunging_raw", []))
    monkeypatch.setattr(global_vars, "asyncpg_pool", pool)
    monkeypatch.setattr(global_vars, "async_workflow_client", "client")

    assert asyncio.run(expunge.cancel_workflows(PROJECT_ID)) == 0
    cancel.assert_awaited_once_with(pool, "client", PROJECT_ID, ["file_enrichment"])


@pytest.fixture
def service_client(monkeypatch):
    """The service's own router, called over HTTP: only file-enrichment's sidecar (its app token) may call it."""
    monkeypatch.setenv("APP_API_TOKEN", "sidecar-secret")
    workflows = FakeWorkflowClient()
    monkeypatch.setattr(global_vars, "asyncpg_pool", FakePool(FakeConn("expunging_raw", ["file_enrichment.a"])))
    monkeypatch.setattr(global_vars, "async_workflow_client", workflows)
    app = FastAPI()
    app.include_router(expunge.router)
    return TestClient(app), workflows


BODY = {"project_id": str(PROJECT_ID)}


def test_the_sidecar_can_expunge(service_client):
    client, workflows = service_client
    response = client.post(EXPUNGE_ROUTE, json=BODY, headers={"dapr-api-token": "sidecar-secret"})
    assert response.status_code == 200
    assert workflows.purged == ["file_enrichment.a"]


@pytest.mark.parametrize("headers", [{}, {"dapr-api-token": "wrong"}], ids=["no token", "wrong token"])
def test_anyone_but_the_sidecar_is_refused(service_client, headers):
    client, workflows = service_client
    assert client.post(EXPUNGE_ROUTE, json=BODY, headers=headers).status_code == 401
    assert workflows.terminated == []


def test_without_an_app_token_the_route_is_closed(service_client, monkeypatch):
    client, workflows = service_client
    monkeypatch.delenv("APP_API_TOKEN")
    assert client.post(EXPUNGE_ROUTE, json=BODY, headers={"dapr-api-token": ""}).status_code == 401
    assert workflows.terminated == []
