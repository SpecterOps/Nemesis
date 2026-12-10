"""POST /internal/projects/expunge on agents: only through agents' own sidecar (the app token), and it cancels the
project's triage workflows."""

from unittest.mock import AsyncMock
from uuid import uuid4

import agents.main as agents_main
import pytest
from agents import expunge
from fastapi.testclient import TestClient

PROJECT_ID = uuid4()
BODY = {"project": "p1", "project_id": str(PROJECT_ID)}


@pytest.fixture
def wired(monkeypatch):
    monkeypatch.setenv("APP_API_TOKEN", "sidecar-secret")
    states = {"p1": (PROJECT_ID, "expunging_raw")}

    def fake_state(pool_getter):
        async def state(project):
            return states.get(project)

        return state

    cancel = AsyncMock(return_value=0)
    monkeypatch.setattr(expunge, "asyncpg_project_state", fake_state)
    monkeypatch.setattr(expunge, "get_pool", AsyncMock(return_value=object()))
    monkeypatch.setattr(expunge, "cancel_project_workflows", cancel)
    monkeypatch.setattr(agents_main, "workflow_client", object())
    return states, cancel


def test_the_sidecar_can_expunge_a_claimed_projects_triage(wired):
    _, cancel = wired
    response = TestClient(agents_main.app).post(
        "/internal/projects/expunge", json=BODY, headers={"dapr-api-token": "sidecar-secret"}
    )
    assert response.status_code == 200
    assert response.json() == {"workflows": 0, "scratch": False}
    assert cancel.await_args.args[2:] == ("p1", ["FindingTriage"])


@pytest.mark.parametrize("headers", [{}, {"dapr-api-token": "wrong"}])
def test_anyone_but_the_sidecar_is_refused(wired, headers):
    _, cancel = wired
    response = TestClient(agents_main.app).post("/internal/projects/expunge", json=BODY, headers=headers)
    assert response.status_code == 401
    cancel.assert_not_awaited()


def test_an_active_project_is_refused(wired):
    states, cancel = wired
    states["p1"] = (PROJECT_ID, "active")
    response = TestClient(agents_main.app).post(
        "/internal/projects/expunge", json=BODY, headers={"dapr-api-token": "sidecar-secret"}
    )
    assert response.status_code == 409
    cancel.assert_not_awaited()
