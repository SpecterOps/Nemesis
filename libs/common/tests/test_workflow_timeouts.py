"""common.workflows.timeouts: the sweep that ends overdue workflows, its job registration and its trigger route.

The last tests run the sweep's SQL against a real Postgres (opt-in: NEMESIS_TEST_POSTGRES_URL, the database owner's URL
of a database loaded from infra/postgres/01-schema.sql).
"""

import asyncio
import os
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import asyncpg
import grpc
import pytest
from common.projects import EXAMPLE_PROJECT_ID
from common.workflows import timeouts
from common.workflows.timeouts import (
    TIMEOUT_JOB_NAME,
    TIMEOUT_JOB_SCHEDULE,
    WorkflowTimeoutSweeper,
    register_timeout_job,
    timeout_job_router,
)
from dapr.clients import DropFailurePolicy
from dapr.ext.workflow.workflow_state import WorkflowStatus as DaprWorkflowStatus
from fastapi import FastAPI
from fastapi.testclient import TestClient

T0 = datetime(2026, 5, 21, tzinfo=UTC)


class _RpcError(grpc.RpcError):
    def __init__(self, code, details=None):
        self._code, self._details = code, details

    def code(self):
        return self._code

    def details(self):
        return self._details


class _Conn:
    """Serves the overdue pages in order and records the TIMEOUT updates."""

    def __init__(self, pages, update_result="UPDATE 1"):
        self.pages = list(pages)
        self.fetches = []
        self.updates = []
        self.update_result = update_result

    async def fetch(self, query, *args):
        self.fetches.append(args)
        return self.pages.pop(0) if self.pages else []

    async def execute(self, query, *args):
        assert "WHERE wf_id = $1 AND status = 'RUNNING'" in " ".join(query.split())
        self.updates.append(args)
        return self.update_result


class _Pool:
    def __init__(self, conn):
        self.conn = conn

    def acquire(self):
        conn = self.conn

        class _Acquire:
            async def __aenter__(self):
                return conn

            async def __aexit__(self, *exc):
                return False

        return _Acquire()


class _Client:
    def __init__(self, terminate_error=None, state=None, state_error=None):
        self.terminate_error, self.state, self.state_error = terminate_error, state, state_error
        self.terminated = []

    async def terminate_workflow(self, wf_id):
        self.terminated.append(wf_id)
        if self.terminate_error:
            raise self.terminate_error

    async def get_workflow_state(self, wf_id, fetch_payloads=False):
        if self.state_error:
            raise self.state_error
        return self.state


def _row(wf_id, seconds_ago=900):
    return {"wf_id": wf_id, "start_time": T0 - timedelta(seconds=seconds_ago), "runtime_seconds": float(seconds_ago)}


def _sweeper(conn, client, **kwargs):
    return WorkflowTimeoutSweeper("test", _Pool(conn), client, max_execution_time=300, **kwargs)


# --- ending overdue workflows ---


@pytest.mark.asyncio
async def test_overdue_workflow_is_terminated_marked_and_reported():
    calls = []

    async def on_timeout(wf_id):
        calls.append(wf_id)

    conn, client = _Conn([[_row("test.a")]]), _Client()
    assert await _sweeper(conn, client, on_timeout=on_timeout).sweep() == 1
    assert client.terminated == ["test.a"] and calls == ["test.a"]
    ((wf_id, reason),) = conn.updates
    assert wf_id == "test.a" and "exceeded max execution time (900.00s > 300s)" in reason
    # Reads only this app's workflows, past the limit
    assert conn.fetches[0][:2] == ("test.%", 300.0)


@pytest.mark.asyncio
async def test_a_row_no_longer_running_is_left_as_is():
    """Another replica marked it, or the workflow finished meanwhile: no second failure message, no second report."""
    calls = []

    async def on_timeout(wf_id):
        calls.append(wf_id)

    conn = _Conn([[_row("test.a")]], update_result="UPDATE 0")
    assert await _sweeper(conn, _Client(), on_timeout=on_timeout).sweep() == 0
    assert calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "client",
    [
        _Client(terminate_error=_RpcError(grpc.StatusCode.UNAVAILABLE), state=None, state_error=RuntimeError("down")),
        _Client(
            terminate_error=_RpcError(grpc.StatusCode.DEADLINE_EXCEEDED),
            state=SimpleNamespace(runtime_status=DaprWorkflowStatus.RUNNING),
        ),
    ],
)
async def test_a_workflow_that_could_not_be_terminated_stays_running(client):
    """Marking it TIMEOUT while it goes on running would leave its Dapr state unpurged: the next sweep retries."""
    conn = _Conn([[_row("test.a")]])
    assert await _sweeper(conn, client).sweep() == 0
    assert conn.updates == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "client",
    [
        _Client(terminate_error=_RpcError(grpc.StatusCode.NOT_FOUND, "workflow not found")),
        _Client(terminate_error=_RpcError(grpc.StatusCode.UNKNOWN, "no such instance exists")),
        _Client(terminate_error=_RpcError(grpc.StatusCode.UNKNOWN, "boom"), state=None),
        _Client(
            terminate_error=_RpcError(grpc.StatusCode.UNKNOWN, "boom"),
            state=SimpleNamespace(runtime_status=DaprWorkflowStatus.COMPLETED),
        ),
    ],
)
async def test_a_workflow_dapr_no_longer_runs_is_marked(client):
    """Dapr has no such workflow (purged, or never started) or it finished, but its row stayed RUNNING."""
    conn = _Conn([[_row("test.a")]])
    assert await _sweeper(conn, client).sweep() == 1
    ((_, reason),) = conn.updates
    assert "ended without recording its result" in reason


@pytest.mark.asyncio
async def test_on_timeout_error_does_not_stop_the_sweep():
    async def failing(wf_id):
        raise RuntimeError("pubsub down")

    conn = _Conn([[_row("test.a"), _row("test.b")]])
    assert await _sweeper(conn, _Client(), on_timeout=failing).sweep() == 2


@pytest.mark.asyncio
async def test_sweep_pages_through_every_overdue_workflow_once():
    page1 = [_row("test.a", 1000), _row("test.b", 900)]
    page2 = [_row("test.c", 800)]
    conn = _Conn([page1, page2])
    client = _Client()
    assert await _sweeper(conn, client, page_size=2).sweep() == 3
    assert client.terminated == ["test.a", "test.b", "test.c"]
    # The first page starts at the beginning, the next after the last row seen (a short page ends the sweep)
    assert [f[2:4] for f in conn.fetches] == [(None, ""), (page1[-1]["start_time"], "test.b")]


@pytest.mark.asyncio
async def test_sweep_raises_when_the_database_cannot_be_read():
    class _Broken(_Conn):
        async def fetch(self, query, *args):
            raise OSError("connection refused")

    with pytest.raises(OSError):
        await _sweeper(_Broken([]), _Client()).sweep()


# --- the job ---


class _DaprClient:
    def __init__(self, failures):
        self.failures = failures
        self.calls = []

    async def schedule_job(self, job, overwrite=False):
        self.calls.append((job, overwrite))
        if len(self.calls) <= self.failures:
            raise RuntimeError("scheduler unavailable")


@pytest.mark.asyncio
async def test_job_registration_retries_until_the_scheduler_accepts_it(monkeypatch):
    monkeypatch.setattr(timeouts, "REGISTER_RETRY_SECONDS", (0.0,))
    client = _DaprClient(failures=2)
    await asyncio.wait_for(register_timeout_job(client), timeout=5)
    assert len(client.calls) == 3
    job, overwrite = client.calls[-1]
    assert overwrite  # every replica registers the one job of the app
    assert (job.name, job.schedule) == (TIMEOUT_JOB_NAME, TIMEOUT_JOB_SCHEDULE)
    assert isinstance(job.failure_policy, DropFailurePolicy)


def _app(sweeper, extra=None):
    app = FastAPI()
    app.include_router(timeout_job_router)
    if sweeper is not None:
        app.state.workflow_timeout_sweeper = sweeper
    if extra is not None:
        app.state.extra_timeout_sweepers = extra
    return TestClient(app)


class _Sweeper:
    def __init__(self, error=None):
        self.error, self.runs = error, 0

    async def sweep(self):
        self.runs += 1
        if self.error:
            raise self.error
        return 0


def test_trigger_runs_the_sweep():
    sweeper = _Sweeper()
    assert _app(sweeper).post(f"/job/{TIMEOUT_JOB_NAME}").status_code == 200
    assert sweeper.runs == 1


@pytest.mark.parametrize(("sweeper", "status"), [(None, 503), (_Sweeper(OSError("db down")), 500)])
def test_trigger_fails_when_the_sweep_cannot_run(sweeper, status):
    """Not 200 or 404: the sidecar reports a failed trigger (404 would count as success)."""
    assert _app(sweeper).post(f"/job/{TIMEOUT_JOB_NAME}").status_code == status


def test_trigger_runs_the_extra_sweepers_too():
    sweeper, extra = _Sweeper(), _Sweeper()
    assert _app(sweeper, [extra]).post(f"/job/{TIMEOUT_JOB_NAME}").status_code == 200
    assert (sweeper.runs, extra.runs) == (1, 1)


def test_a_failing_sweeper_does_not_skip_the_others():
    sweeper, extra = _Sweeper(OSError("db down")), _Sweeper()
    assert _app(sweeper, [extra]).post(f"/job/{TIMEOUT_JOB_NAME}").status_code == 500
    assert extra.runs == 1


# --- against Postgres ---

URL = os.getenv("NEMESIS_TEST_POSTGRES_URL")
pg = pytest.mark.skipif(not URL, reason="NEMESIS_TEST_POSTGRES_URL not set")


@pg
@pytest.mark.asyncio
async def test_sweep_sql_selects_only_this_apps_overdue_running_workflows():
    prefix = f"timeouts_test_{uuid.uuid4().hex[:8]}"
    rows = {
        f"{prefix}.old1": ("RUNNING", 1000),
        f"{prefix}.old2": ("RUNNING", 1000),  # same start_time: the page key's wf_id tells them apart
        f"{prefix}.old3": ("RUNNING", 600),
        f"{prefix}.young": ("RUNNING", 10),
        f"{prefix}.done": ("COMPLETED", 1000),
        f"{prefix}.waiting": ("SCHEDULED", 1000),
        f"other_{prefix}.old": ("RUNNING", 1000),
    }
    # An overdue workflow of a project that has closed: its rows can't be changed, its expunge cancels it
    closed, closed_wf = f"{prefix}-closed", f"{prefix}.closed"
    pool = await asyncpg.create_pool(URL, min_size=1, max_size=4)
    try:
        async with pool.acquire() as conn:
            now = await conn.fetchval("SELECT now()")
            await conn.execute(  # web-api creates it at startup; a bare test database has none
                "INSERT INTO projects (id, name) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                EXAMPLE_PROJECT_ID,
                f"{prefix}-example",
            )
            for wf_id, (status, ago) in rows.items():
                await conn.execute(
                    "INSERT INTO workflows (wf_id, project_id, status, start_time) VALUES ($1, $2, $3, $4)",
                    wf_id,
                    EXAMPLE_PROJECT_ID,
                    status,
                    now - timedelta(seconds=ago),
                )
            closed_id = await conn.fetchval(
                "INSERT INTO projects (name, ends_at) VALUES ($1, now() + interval '1 day') RETURNING id", closed
            )
            await conn.execute(
                "INSERT INTO workflows (wf_id, project_id, status, start_time) VALUES ($1, $2, 'RUNNING', $3)",
                closed_wf,
                closed_id,
                now - timedelta(seconds=1000),
            )
            await conn.execute("UPDATE projects SET state = 'expunging_raw' WHERE name = $1", closed)
        client = _Client()
        # Pages of 2 over 3 overdue rows, two sharing a start_time
        sweeper = WorkflowTimeoutSweeper(prefix, pool, client, max_execution_time=300, page_size=2)
        assert await sweeper.sweep() == 3
        assert sorted(client.terminated) == [f"{prefix}.old1", f"{prefix}.old2", f"{prefix}.old3"]
        async with pool.acquire() as conn:
            got = dict(
                await conn.fetch(
                    "SELECT wf_id, status FROM workflows WHERE wf_id = ANY($1::text[])",
                    list(rows),
                )
            )
            failures = await conn.fetchval(
                "SELECT enrichments_failure FROM workflows WHERE wf_id = $1", f"{prefix}.old1"
            )
        assert got == {
            f"{prefix}.old1": "TIMEOUT",
            f"{prefix}.old2": "TIMEOUT",
            f"{prefix}.old3": "TIMEOUT",
            f"{prefix}.young": "RUNNING",
            f"{prefix}.done": "COMPLETED",
            f"{prefix}.waiting": "SCHEDULED",
            f"other_{prefix}.old": "RUNNING",
        }
        assert len(failures) == 1 and "exceeded max execution time" in failures[0]

        # A second sweep (another replica, or a redelivered trigger) finds nothing left
        assert await sweeper.sweep() == 0
        assert closed_wf not in client.terminated
        async with pool.acquire() as conn:
            assert await conn.fetchval("SELECT status FROM workflows WHERE wf_id = $1", closed_wf) == "RUNNING"
    finally:
        async with pool.acquire() as conn:
            await conn.execute("DELETE FROM workflows WHERE wf_id = ANY($1::text[])", [*rows, closed_wf])
            await conn.execute("DELETE FROM projects WHERE name = $1", closed)
        await pool.close()
