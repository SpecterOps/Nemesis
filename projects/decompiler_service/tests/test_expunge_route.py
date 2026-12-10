"""POST /internal/projects/expunge on decompiler-service: only through its own sidecar (its app token)."""

from contextlib import asynccontextmanager
from uuid import uuid4

import pytest
from decompiler_service import main
from fastapi.testclient import TestClient

PROJECT_ID = uuid4()
BODY = {"project": "p1", "project_id": str(PROJECT_ID)}
SIDECAR = {"dapr-api-token": "sidecar-secret"}


class _Pool:
    def __init__(self):
        self.asked: list[str] = []

    @asynccontextmanager
    async def acquire(self):
        pool = self

        class Conn:
            async def fetchrow(self, sql, project):
                pool.asked.append(project)
                return {"id": PROJECT_ID, "state": "expunging_raw"}

        yield Conn()


@pytest.fixture
def wired(monkeypatch):
    monkeypatch.setenv("APP_API_TOKEN", "sidecar-secret")
    pool = _Pool()
    monkeypatch.setattr(main, "state", {"pool": pool})
    # Not entered as a context manager: the lifespan (Dapr, the database) doesn't run
    return TestClient(main.app), pool


def test_the_sidecar_can_expunge(wired):
    client, pool = wired
    response = client.post("/internal/projects/expunge", json=BODY, headers=SIDECAR)
    assert response.status_code == 200
    assert response.json() == {"workflows": 0, "scratch": False}
    assert pool.asked == ["p1"]


@pytest.mark.parametrize("headers", [{}, {"dapr-api-token": "wrong"}], ids=["no token", "wrong token"])
def test_anyone_but_the_sidecar_is_refused(wired, headers):
    client, pool = wired
    assert client.post("/internal/projects/expunge", json=BODY, headers=headers).status_code == 401
    assert pool.asked == []


def test_without_an_app_token_the_route_is_closed(wired, monkeypatch):
    client, pool = wired
    monkeypatch.delenv("APP_API_TOKEN")
    assert client.post("/internal/projects/expunge", json=BODY, headers={"dapr-api-token": ""}).status_code == 401
    assert pool.asked == []
