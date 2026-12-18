"""POST /internal/projects/expunge on agents: only through agents' own sidecar (the app token), and it cancels the
project's queued and running runs and its running batches."""

from contextlib import asynccontextmanager
from uuid import uuid4

import agents.main as agents_main
import pytest
from agents import expunge
from fastapi.testclient import TestClient

PROJECT_ID = uuid4()
OTHER_PROJECT_ID = uuid4()
BODY = {"project_id": str(PROJECT_ID)}
SIDECAR = {"dapr-api-token": "sidecar-secret"}


class FakeConnection:
    def __init__(self, states: dict, runs_left: int):
        self.states = states
        self.runs_left = runs_left
        self.cancelled: list[dict] = []  # the rows the runs' UPDATE ... RETURNING answers
        self.executed: list[tuple[str, tuple]] = []

    async def execute(self, query: str, *args):
        self.executed.append((" ".join(query.split()), args))

    async def fetch(self, query: str, *args):
        self.executed.append((" ".join(query.split()), args))
        return self.cancelled

    async def fetchval(self, query: str, *args):
        if "FROM projects" in query:
            return self.states.get(args[0])
        assert "FROM agent_runs" in query and args == (PROJECT_ID,)
        return self.runs_left


class FakePool:
    def __init__(self, conn: FakeConnection):
        self.conn = conn

    @asynccontextmanager
    async def acquire(self):
        yield self.conn


@pytest.fixture
def wired(monkeypatch):
    """The route's database: the projects' states, and a connection that records what the route ran on it."""
    monkeypatch.setenv("APP_API_TOKEN", "sidecar-secret")
    conn = FakeConnection({PROJECT_ID: "expunging_raw", OTHER_PROJECT_ID: "active"}, runs_left=0)

    async def get_pool():
        return FakePool(conn)

    monkeypatch.setattr(expunge, "get_pool", get_pool)
    return conn


def expunge_project(body=BODY, headers=SIDECAR):
    return TestClient(agents_main.app).post("/internal/projects/expunge", json=body, headers=headers)


def test_the_sidecar_can_expunge_a_claimed_projects_runs(wired):
    response = expunge_project()
    assert response.status_code == 200
    assert response.json() == {"workflows": 0, "scratch": False}
    runs, batches = wired.executed
    assert runs[0].startswith("UPDATE agent_runs SET status = 'cancelled'") and runs[1] == (PROJECT_ID,)
    assert "status IN ('queued', 'running')" in runs[0]
    assert batches[0].startswith("UPDATE agent_batches SET status = 'cancelled'") and batches[1] == (PROJECT_ID,)


def test_each_run_it_cancels_is_counted(wired):
    from prometheus_client import REGISTRY

    wired.cancelled = [{"agent_name": "expunge-agent", "trigger_type": "file"}] * 2
    expunge_project()
    labels = {"agent": "expunge-agent", "outcome": "cancelled", "trigger_type": "file", "failure_class": "none"}
    assert REGISTRY.get_sample_value("nemesis_agent_runs_finished_total", labels) == 2


def test_only_the_named_projects_runs_are_cancelled(wired):
    expunge_project()
    assert all("WHERE project_id = $1" in query and args == (PROJECT_ID,) for query, args in wired.executed)


def test_runs_created_meanwhile_are_reported_as_left(wired):
    """Housekeeping asks again until nothing is left."""
    wired.runs_left = 2
    assert expunge_project().json() == {"workflows": 2, "scratch": False}


@pytest.mark.parametrize("headers", [{}, {"dapr-api-token": "wrong"}, {"Authorization": "Bearer user-token"}])
def test_anyone_but_the_sidecar_is_refused(wired, headers):
    assert expunge_project(headers=headers).status_code == 401
    assert wired.executed == []


def test_an_active_project_is_refused(wired):
    response = expunge_project({"project_id": str(OTHER_PROJECT_ID)})
    assert response.status_code == 409
    assert wired.executed == []


def test_an_unknown_project_is_not_found(wired):
    assert expunge_project({"project_id": str(uuid4())}).status_code == 404
    assert wired.executed == []


@pytest.mark.parametrize("body", [{}, {"project_id": "alpha"}])
def test_the_project_is_named_by_its_id(wired, body):
    assert expunge_project(body).status_code == 422
    assert wired.executed == []
