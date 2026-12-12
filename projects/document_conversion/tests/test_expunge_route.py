"""POST /internal/projects/expunge: cancels this service's workflows of a claimed project and removes its scratch
files; an active or unknown project is refused."""

from contextlib import asynccontextmanager
from unittest.mock import AsyncMock
from uuid import uuid4

import document_conversion.global_vars as global_vars
import pytest
from common import project_expunge
from document_conversion.routes import expunge
from fastapi import FastAPI
from fastapi.testclient import TestClient

PROJECT_ID = uuid4()
SIDECAR = {"dapr-api-token": "sidecar-secret"}


class _Pool:
    def __init__(self, state: str | None):
        self.state = state

    @asynccontextmanager
    async def acquire(self):
        pool = self

        class Conn:
            async def fetchrow(self, sql, project_id):
                if pool.state is None or project_id != PROJECT_ID:
                    return None
                return {"id": PROJECT_ID, "state": pool.state}

            async def fetchval(self, sql, project_id):
                row = await self.fetchrow(sql, project_id)
                return row and row["state"]

        yield Conn()


@pytest.fixture
def client(monkeypatch, tmp_path):
    # Only document-conversion's own sidecar may call the route: its app token
    monkeypatch.setenv("APP_API_TOKEN", "sidecar-secret")
    monkeypatch.setattr(project_expunge, "SCRATCH_ROOT", tmp_path)
    cancel = AsyncMock(return_value=0)
    monkeypatch.setattr(expunge, "cancel_project_workflows", cancel)
    monkeypatch.setattr(global_vars, "async_workflow_client", object())
    app = FastAPI()
    router = project_expunge.expunge_router(
        project_expunge.asyncpg_project_state(lambda: global_vars.asyncpg_pool),
        expunge.cancel_workflows,
        scratch_root=tmp_path,
    )
    app.include_router(router)
    return TestClient(app, headers=SIDECAR), cancel, tmp_path


def test_a_claimed_project_loses_its_workflows_and_scratch(client, monkeypatch):
    test_client, cancel, root = client
    monkeypatch.setattr(global_vars, "asyncpg_pool", _Pool("expunging_raw"))
    (root / str(PROJECT_ID)).mkdir()
    (root / str(PROJECT_ID) / "left.bin").write_bytes(b"x")
    response = test_client.post("/internal/projects/expunge", json={"project_id": str(PROJECT_ID)})
    assert response.status_code == 200
    assert response.json() == {"workflows": 0, "scratch": False}
    assert not (root / str(PROJECT_ID)).exists()
    assert cancel.await_args.args[2:] == (PROJECT_ID, ["document_conversion"])


def test_workflows_that_could_not_be_purged_are_reported(client, monkeypatch):
    test_client, cancel, _ = client
    monkeypatch.setattr(global_vars, "asyncpg_pool", _Pool("expunging_raw"))
    cancel.return_value = 2
    response = test_client.post("/internal/projects/expunge", json={"project_id": str(PROJECT_ID)})
    assert response.json()["workflows"] == 2


@pytest.mark.parametrize(("state", "status"), [("active", 409), (None, 404)])
def test_an_active_or_unknown_project_is_refused(client, monkeypatch, state, status):
    test_client, cancel, _ = client
    monkeypatch.setattr(global_vars, "asyncpg_pool", _Pool(state))
    response = test_client.post("/internal/projects/expunge", json={"project_id": str(PROJECT_ID)})
    assert response.status_code == status
    cancel.assert_not_awaited()


def test_an_unknown_project_id_is_refused(client, monkeypatch):
    test_client, cancel, _ = client
    monkeypatch.setattr(global_vars, "asyncpg_pool", _Pool("expunging_raw"))
    response = test_client.post("/internal/projects/expunge", json={"project_id": str(uuid4())})
    assert response.status_code == 404
    cancel.assert_not_awaited()


@pytest.fixture
def service_client(monkeypatch):
    """The service's own router (the one main mounts)."""
    monkeypatch.setenv("APP_API_TOKEN", "sidecar-secret")
    monkeypatch.setattr(global_vars, "asyncpg_pool", _Pool("expunging_raw"))
    monkeypatch.setattr(global_vars, "async_workflow_client", object())
    cancel = AsyncMock(return_value=0)
    monkeypatch.setattr(expunge, "cancel_project_workflows", cancel)
    app = FastAPI()
    app.include_router(expunge.router)
    return TestClient(app), cancel


BODY = {"project_id": str(PROJECT_ID)}


def test_the_sidecar_can_expunge(service_client):
    test_client, cancel = service_client
    assert test_client.post("/internal/projects/expunge", json=BODY, headers=SIDECAR).status_code == 200
    cancel.assert_awaited_once()


@pytest.mark.parametrize("headers", [{}, {"dapr-api-token": "wrong"}], ids=["no token", "wrong token"])
def test_anyone_but_the_sidecar_is_refused(service_client, headers):
    test_client, cancel = service_client
    assert test_client.post("/internal/projects/expunge", json=BODY, headers=headers).status_code == 401
    cancel.assert_not_awaited()


def test_without_an_app_token_the_route_is_closed(service_client, monkeypatch):
    test_client, cancel = service_client
    monkeypatch.delenv("APP_API_TOKEN")
    response = test_client.post("/internal/projects/expunge", json=BODY, headers={"dapr-api-token": ""})
    assert response.status_code == 401
    cancel.assert_not_awaited()


def test_the_service_mounts_the_route():
    assert any(getattr(r, "path", None) == "/internal/projects/expunge" for r in expunge.router.routes)
