"""Finding triage workflows are recorded in the workflows table under their project, so an expunge can cancel them;
a finding of a closed project is not triaged."""

import asyncio
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from agents import triage_tracking

PROJECT_ID = uuid.UUID("00000000-0000-0000-0000-0000000000cc")


class _Conn:
    def __init__(self, row=None, fail_on=None):
        self.row = row
        self.fail_on = fail_on
        self.executed: list[tuple[str, tuple]] = []

    def execute(self, query, params=None):
        self.executed.append((query, params))
        if self.fail_on is not None and self.fail_on in query:
            raise self.error
        return SimpleNamespace(fetchone=lambda: self.row)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _Closed(Exception):
    sqlstate = "NM001"


@pytest.fixture
def conn(monkeypatch):
    c = _Conn()
    monkeypatch.setattr(triage_tracking.psycopg, "connect", lambda _dsn: c)
    return c


def test_a_triage_is_registered_under_its_project(conn):
    conn.row = ("p1", PROJECT_ID, "active", True)
    oid = uuid.uuid4()
    instance_id = triage_tracking.register_triage("dsn", 42, oid)
    assert instance_id == f"FindingTriage.{PROJECT_ID}.42"
    query, params = conn.executed[-1]
    assert "INSERT INTO workflows" in query and "'RUNNING'" in query
    assert params == (instance_id, oid, "p1")


@pytest.mark.parametrize(
    "row",
    [None, ("p1", PROJECT_ID, "expunging_raw", True), ("p1", PROJECT_ID, "active", False)],
    ids=["finding gone", "closed", "assistants switched off"],
)
def test_no_triage_for_a_gone_finding_or_closed_project(conn, row):
    conn.row = row
    assert triage_tracking.register_triage("dsn", 42, uuid.uuid4()) is None
    assert not any("INSERT" in q for q, _ in conn.executed)


def test_the_assistants_switch_is_read_for_the_deployment_and_the_findings_project(conn):
    conn.row = None
    triage_tracking.register_triage("dsn", 42, uuid.uuid4())
    query = " ".join(conn.executed[0][0].split())
    assert "auth.tool_settings ts ON ts.tool = 'assistants'" in query
    assert "auth.project_tools pt ON pt.project = f.project AND pt.tool = 'assistants'" in query
    assert "COALESCE(ts.enabled AND pt.enabled, FALSE)" in query


def test_a_project_closed_while_registering_skips_the_finding(conn):
    conn.row = ("p1", PROJECT_ID, "active", True)
    conn.fail_on, conn.error = "INSERT", _Closed()
    assert triage_tracking.register_triage("dsn", 42, uuid.uuid4()) is None


def test_other_database_errors_are_raised(conn):
    conn.row = ("p1", PROJECT_ID, "active", True)
    conn.fail_on, conn.error = "INSERT", RuntimeError("db down")
    with pytest.raises(RuntimeError):
        triage_tracking.register_triage("dsn", 42, uuid.uuid4())


@pytest.mark.parametrize("status", ["COMPLETED", "FAILED", "TIMEOUT"])
def test_the_end_of_a_triage_is_recorded(conn, status):
    triage_tracking.finish_triage("dsn", "FindingTriage.x.1", status)
    query, params = conn.executed[-1]
    assert "UPDATE workflows" in query and params == (status, "FindingTriage.x.1")


def test_an_unknown_status_is_refused(conn):
    with pytest.raises(ValueError):
        triage_tracking.finish_triage("dsn", "FindingTriage.x.1", "RUNNING")


def test_a_closed_projects_row_is_left_as_is(conn):
    conn.fail_on, conn.error = "UPDATE", _Closed()
    triage_tracking.finish_triage("dsn", "FindingTriage.x.1", "COMPLETED")  # no error


# --- the triage loop's use of it ---

import agents.main as agents_main  # noqa: E402


def _request():
    return SimpleNamespace(model_dump=lambda: {"finding_id": 42})


def test_the_workflow_runs_under_the_registered_id_and_its_end_is_recorded(monkeypatch):
    finished = []
    monkeypatch.setattr(agents_main, "get_postgres_connection_str", lambda: "dsn")
    monkeypatch.setattr(agents_main, "register_triage", lambda dsn, fid, oid: "FindingTriage.p.42")
    monkeypatch.setattr(agents_main, "finish_triage", lambda dsn, iid, status: finished.append((iid, status)))
    client = MagicMock(
        schedule_new_workflow=AsyncMock(),
        wait_for_workflow_completion=AsyncMock(
            return_value=SimpleNamespace(runtime_status=SimpleNamespace(name="COMPLETED"))
        ),
    )
    monkeypatch.setattr(agents_main, "workflow_client", client)
    asyncio.run(agents_main.run_triage_workflow(_request(), 42, uuid.uuid4()))  # pyright: ignore[reportArgumentType]
    assert client.schedule_new_workflow.call_args.kwargs["instance_id"] == "FindingTriage.p.42"
    assert finished == [("FindingTriage.p.42", "COMPLETED")]


def test_a_failed_workflow_is_recorded_as_failed(monkeypatch):
    finished = []
    monkeypatch.setattr(agents_main, "get_postgres_connection_str", lambda: "dsn")
    monkeypatch.setattr(agents_main, "register_triage", lambda dsn, fid, oid: "FindingTriage.p.42")
    monkeypatch.setattr(agents_main, "finish_triage", lambda dsn, iid, status: finished.append(status))
    client = MagicMock(schedule_new_workflow=AsyncMock(side_effect=RuntimeError("sidecar down")))
    monkeypatch.setattr(agents_main, "workflow_client", client)
    with pytest.raises(RuntimeError):
        asyncio.run(agents_main.run_triage_workflow(_request(), 42, uuid.uuid4()))  # pyright: ignore[reportArgumentType]
    assert finished == ["FAILED"]


def test_a_closed_projects_finding_is_not_scheduled(monkeypatch):
    monkeypatch.setattr(agents_main, "get_postgres_connection_str", lambda: "dsn")
    monkeypatch.setattr(agents_main, "register_triage", lambda dsn, fid, oid: None)
    client = MagicMock(schedule_new_workflow=AsyncMock())
    monkeypatch.setattr(agents_main, "workflow_client", client)
    asyncio.run(agents_main.run_triage_workflow(_request(), 42, uuid.uuid4()))  # pyright: ignore[reportArgumentType]
    client.schedule_new_workflow.assert_not_awaited()
