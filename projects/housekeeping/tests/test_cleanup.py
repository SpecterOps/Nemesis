"""Housekeeping: projects are expunged step by step when their retention ends, and verified across every store."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import housekeeping.main as hk
import pytest
from common.data_registry import STORES, StoreKind, project_tables
from common.project_expunge import ExpungeCallError, ExpungeResult
from common.rabbitmq import QueueInfo


class FakeTransaction:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class FakeConn:
    """Records SQL; fetch/fetchval/fetchrow results come from tables keyed by a SQL substring."""

    def __init__(self, fetch_results=None, fetchval_result=False, fail_on=None, deleted_rows=0):
        self.executed: list[tuple[str, tuple]] = []
        self.deleted_rows = deleted_rows
        self.fetch_results = fetch_results or {}
        self.fetchval_result = fetchval_result
        self.fetchval_results: dict[str, object] = {}
        self.fetchrow_result: dict | None = None
        self.fail_on = fail_on

    def _record(self, sql, args):
        self.executed.append((" ".join(sql.split()), args))
        if self.fail_on and self.fail_on in sql:
            raise RuntimeError("database down")

    async def execute(self, sql, *args):
        self._record(sql, args)
        return f"DELETE {self.deleted_rows}"

    async def fetch(self, sql, *args):
        self._record(sql, args)
        for key, rows in self.fetch_results.items():
            if key in sql:
                return rows
        return []

    async def fetchval(self, sql, *args):
        self._record(sql, args)
        for key, value in self.fetchval_results.items():
            if key in sql:
                return value
        return self.fetchval_result

    async def fetchrow(self, sql, *args):
        self._record(sql, args)
        return self.fetchrow_result

    def transaction(self):
        return FakeTransaction()

    def sql(self, needle):
        return [s for s, _ in self.executed if needle in s]


class FakePool:
    def __init__(self, conn):
        self.conn = conn

    def acquire(self):
        conn = self.conn

        class Ctx:
            async def __aenter__(self):
                return conn

            async def __aexit__(self, *exc):
                return False

        return Ctx()


@pytest.fixture
def conn(monkeypatch):
    connection = FakeConn()
    connection.fetchval_results = {"pg_try_advisory_lock": True}
    connection.fetchrow_result = {"step": "cancel_workflows", "attempts": 1, "due_at": datetime.now(UTC)}
    monkeypatch.setattr(hk, "db_pool", FakePool(connection))
    return connection


@pytest.fixture
def storage(monkeypatch):
    fake = AsyncMock()
    fake.delete_objects_modified_before.return_value = (0, 0)
    fake.delete_project_objects.return_value = (0, 0)
    fake.project_has_objects.return_value = False
    monkeypatch.setattr(hk, "storage", fake)
    monkeypatch.setattr(hk, "is_initialized", True)
    monkeypatch.setattr(hk, "_WIPE_ROUNDS", 1)
    monkeypatch.setattr(hk, "OBJECT_SETTLE_SECONDS", 0)
    return fake


PROJECT_ID = uuid4()


class Services:
    """The services' answers to the expunge request, by app ID."""

    def __init__(self, monkeypatch, answers=None, failing=None):
        self.answers = answers or {}
        self.failing = failing or set()
        self.calls: list[tuple[str, object]] = []
        monkeypatch.setattr(hk, "invoke_expunge", self.invoke)

    def invoke(self, app_id, project_id, port):
        self.calls.append((app_id, project_id))
        if app_id in self.failing:
            raise ExpungeCallError(f"{app_id} can't be reached")
        return self.answers.get(app_id, ExpungeResult())


class FakeQueues:
    """RabbitMQManagement over fixed queues; a consumed queue empties after `empties_after` looks."""

    def __init__(self, queues, project_messages=None, empties_after=1):
        self._queues = {q.name: q for q in queues}
        self.project_messages = project_messages or {}
        self.empties_after = empties_after
        self.looks: dict[str, int] = {}
        self.drained: list[str] = []
        self.policy_set = False

    def ensure_dlq_policy(self):
        self.policy_set = True

    def queues(self):
        return list(self._queues.values())

    def queue(self, name):
        self.looks[name] = self.looks.get(name, 0) + 1
        queue = self._queues[name]
        if self.looks[name] >= self.empties_after:
            return QueueInfo(name, 0, queue.consumers)
        return queue

    def count_project_messages(self, queue, project_id):
        return self.project_messages.get(queue.name, 0)

    def drain_project(self, queue, project_id):
        self.drained.append(queue.name)
        return self.project_messages.pop(queue.name, 0)


# --- rows ---


@pytest.mark.asyncio
async def test_project_rows_deleted_from_every_table_for_that_project(conn):
    conn.deleted_rows = 2
    assert await hk.delete_project_rows(PROJECT_ID) == 2 * len(hk.PROJECT_TABLES)
    for table in hk.PROJECT_TABLES:
        (sql,) = conn.sql(f"DELETE FROM {table} WHERE")
        assert "project_id = $1" in sql
    assert all(args == (PROJECT_ID, hk.DELETE_BATCH_ROWS) for _, args in conn.executed)
    assert not conn.sql("DELETE FROM project_keys")  # the key has its own step


@pytest.mark.asyncio
async def test_project_rows_are_deleted_in_batches_until_a_short_one(conn, monkeypatch):
    monkeypatch.setattr(hk, "DELETE_BATCH_ROWS", 2)
    batches = iter(["DELETE 2", "DELETE 2", "DELETE 1"])

    async def execute(sql, *args):
        conn.executed.append((sql, args))
        return next(batches)

    conn.execute = execute
    assert await hk.delete_project_rows(PROJECT_ID, ("findings",)) == 5
    assert len(conn.executed) == 3 and "LIMIT $2" in conn.executed[0][0]


def test_the_tables_come_from_the_registry():
    assert hk.PROJECT_TABLES == project_tables()
    assert hk.KEY_TABLES == ("project_keys",)
    assert set(hk.ALL_PROJECT_TABLES) == set(project_tables()) | {"project_keys"}


@pytest.mark.asyncio
async def test_project_rows_failure_still_tries_the_other_tables(conn):
    conn.fail_on = "dpapi.masterkeys"
    assert await hk.delete_project_rows(PROJECT_ID) is None
    assert conn.sql("DELETE FROM file_linkings")


@pytest.mark.asyncio
async def test_the_rows_step_vacuums_and_fails_when_a_table_fails(conn):
    await hk.step_rows(PROJECT_ID)
    assert conn.sql("VACUUM (ANALYZE) files")
    conn.fail_on = "DELETE FROM findings"
    with pytest.raises(hk.DataRemains):
        await hk.step_rows(PROJECT_ID)


# --- claiming ---


@pytest.mark.asyncio
async def test_due_projects_are_claimed_by_their_own_dates(conn):
    conn.fetch_results = {"expunging_raw": [{"id": PROJECT_ID}]}
    await hk.claim_due_projects()
    (raw,) = conn.sql("SET state = 'expunging_raw'")
    assert "state = 'active' AND ends_at + make_interval(days => raw_retention_days) <= now()" in raw
    (retained,) = conn.sql("SET state = 'expunging_retained'")
    assert "state = 'raw_expunged' AND ends_at + make_interval(days => retained_retention_days) <= now()" in retained


# --- workflows and the services ---


def test_agents_is_asked_only_when_it_is_deployed(monkeypatch):
    monkeypatch.setattr(
        hk,
        "get_settings",
        lambda: SimpleNamespace(llm_enabled=False, enable_mounted_containers=False, dapr_http_port=3510),
    )
    assert hk.expunge_services() == ("web-api", "file-enrichment", "document-conversion", "decompiler-service")
    monkeypatch.setattr(
        hk,
        "get_settings",
        lambda: SimpleNamespace(llm_enabled=True, enable_mounted_containers=False, dapr_http_port=3510),
    )
    assert "agents" in hk.expunge_services()


def test_the_folder_watcher_is_asked_only_when_the_mounted_folder_is_on(monkeypatch):
    on = SimpleNamespace(llm_enabled=False, enable_mounted_containers=True, dapr_http_port=3510)
    monkeypatch.setattr(hk, "get_settings", lambda: on)
    assert hk.expunge_services()[-1] == "folder-watcher"
    off = SimpleNamespace(llm_enabled=False, enable_mounted_containers=False, dapr_http_port=3510)
    monkeypatch.setattr(hk, "get_settings", lambda: off)
    assert "folder-watcher" not in hk.expunge_services()


@pytest.fixture
def settings(monkeypatch):
    monkeypatch.setattr(
        hk,
        "get_settings",
        lambda: SimpleNamespace(llm_enabled=True, enable_mounted_containers=False, dapr_http_port=3510),
    )


@pytest.mark.asyncio
async def test_cancelling_workflows_asks_every_service_then_clears_the_dapr_state(conn, settings, monkeypatch):
    services = Services(monkeypatch)
    await hk.step_cancel_workflows(PROJECT_ID)
    assert [c[0] for c in services.calls] == [
        "web-api",
        "file-enrichment",
        "document-conversion",
        "decompiler-service",
        "agents",
    ]
    assert all(c[1:] == (PROJECT_ID,) for c in services.calls)
    (_, args) = next(e for e in conn.executed if e[0].startswith("DELETE FROM dapr.dapr_state WHERE"))
    assert args == (f"%{PROJECT_ID}%",)


@pytest.mark.asyncio
async def test_the_state_is_checked_in_daprs_own_schema(conn, settings, monkeypatch):
    # Dapr writes to dapr.dapr_state; an unqualified name would be another (or no) table
    conn.fetchval_results = {"FROM dapr.dapr_state WHERE": True}
    assert await hk.dapr_state_rows(PROJECT_ID)
    assert conn.sql("SELECT EXISTS (SELECT 1 FROM dapr.dapr_state WHERE key LIKE $1)")


@pytest.mark.asyncio
async def test_workflows_left_keep_the_step_open(conn, settings, monkeypatch):
    Services(monkeypatch, {"file-enrichment": ExpungeResult(workflows=2)})
    with pytest.raises(hk.WorkflowsRemain):
        await hk.step_cancel_workflows(PROJECT_ID)
    assert not conn.sql("DELETE FROM dapr.dapr_state")


@pytest.mark.asyncio
async def test_a_service_that_does_not_answer_keeps_the_step_open(conn, settings, monkeypatch):
    Services(monkeypatch, failing={"document-conversion"})
    with pytest.raises(hk.ServiceUnanswered):
        await hk.step_cancel_workflows(PROJECT_ID)


@pytest.mark.asyncio
async def test_scratch_left_keeps_the_step_open(conn, settings, monkeypatch):
    Services(monkeypatch, {"web-api": ExpungeResult(scratch=True)})
    with pytest.raises(hk.ScratchRemains):
        await hk.step_scratch(PROJECT_ID)
    Services(monkeypatch)
    await hk.step_scratch(PROJECT_ID)


# --- queues ---


@pytest.mark.asyncio
async def test_dead_letters_and_unconsumed_queues_lose_the_projects_messages(monkeypatch):
    queues = FakeQueues(
        [
            QueueInfo("dlq-files-new_file", 3, 0),
            QueueInfo("titus-titus_input", 2, 0),
            QueueInfo("files-new_file", 0, 1),
        ],
        {"dlq-files-new_file": 2, "titus-titus_input": 1},
    )
    monkeypatch.setattr(hk, "_management", AsyncMock(return_value=queues))
    await hk.step_queues(PROJECT_ID)
    assert queues.policy_set
    assert queues.drained == ["dlq-files-new_file", "titus-titus_input"]


@pytest.mark.asyncio
async def test_a_consumed_queue_must_be_seen_empty(monkeypatch):
    monkeypatch.setattr(hk, "QUEUE_POLL_SECONDS", 0)
    queues = FakeQueues([QueueInfo("files-new_file", 5, 2)], empties_after=3)
    monkeypatch.setattr(hk, "_management", AsyncMock(return_value=queues))
    await hk.step_queues(PROJECT_ID)
    assert queues.looks["files-new_file"] == 3 and queues.drained == []


@pytest.mark.asyncio
async def test_a_queue_never_seen_empty_keeps_the_step_open(monkeypatch):
    monkeypatch.setattr(hk, "QUEUE_POLL_SECONDS", 0)
    monkeypatch.setattr(hk, "QUEUE_WAIT_SECONDS", 0)
    queues = FakeQueues([QueueInfo("files-new_file", 5, 2)], empties_after=10**6)
    monkeypatch.setattr(hk, "_management", AsyncMock(return_value=queues))
    with pytest.raises(hk.QueuesBusy):
        await hk.step_queues(PROJECT_ID)


@pytest.mark.asyncio
async def test_an_unreachable_broker_keeps_the_step_open(monkeypatch):
    from common.rabbitmq import ManagementError

    class Down:
        def ensure_dlq_policy(self):
            raise ManagementError("down")

    monkeypatch.setattr(hk, "_management", AsyncMock(return_value=Down()))
    with pytest.raises(hk.QueuesUnreachable):
        await hk.step_queues(PROJECT_ID)


# --- objects and the key ---


@pytest.mark.asyncio
async def test_objects_are_deleted_until_two_listings_find_nothing(storage):
    storage.delete_project_objects.side_effect = [(5, 0), (1, 0), (0, 0), (0, 0)]  # a late upload lands in between
    await hk.step_objects(PROJECT_ID)
    assert storage.delete_project_objects.await_count == 4
    storage.delete_project_objects.assert_awaited_with(PROJECT_ID)


@pytest.mark.asyncio
async def test_objects_that_fail_or_keep_appearing_keep_the_step_open(storage):
    storage.delete_project_objects.side_effect = [(3, 1)]
    with pytest.raises(hk.ObjectsRemain):
        await hk.step_objects(PROJECT_ID)
    storage.delete_project_objects.side_effect = None
    storage.delete_project_objects.return_value = (1, 0)
    with pytest.raises(hk.ObjectsRemain):
        await hk.step_objects(PROJECT_ID)
    assert storage.delete_project_objects.await_count == 1 + hk.OBJECT_ROUNDS


@pytest.mark.asyncio
async def test_the_key_step_deletes_the_projects_key(conn):
    await hk.step_key(PROJECT_ID)
    (_, args) = next(e for e in conn.executed if e[0].startswith("DELETE FROM project_keys"))
    assert args == (PROJECT_ID, hk.DELETE_BATCH_ROWS)


# --- verification ---


def test_every_store_has_a_check():
    assert set(hk.STORE_CHECKS) == set(StoreKind) == {store.kind for store in STORES}


@pytest.mark.asyncio
async def test_verification_lists_every_table_and_store_with_something_left(conn, storage, settings, monkeypatch):
    Services(monkeypatch, {"agents": ExpungeResult(scratch=True)})
    monkeypatch.setattr(hk, "_management", AsyncMock(return_value=FakeQueues([QueueInfo("dlq-q", 1, 0)], {"dlq-q": 1})))
    storage.project_has_objects.return_value = True
    conn.fetchval_results = {"FROM findings WHERE": True, "FROM dapr.dapr_state": True}
    left = await hk.stores_with_data(PROJECT_ID)
    assert left == ["findings", "objects", "workflow_state", "queues", "scratch"]
    with pytest.raises(hk.DataRemains):
        await hk.step_verify(PROJECT_ID)


@pytest.mark.asyncio
async def test_verification_passes_when_nothing_is_left(conn, storage, settings, monkeypatch):
    Services(monkeypatch)
    monkeypatch.setattr(hk, "_management", AsyncMock(return_value=FakeQueues([QueueInfo("dlq-q", 1, 0)])))
    conn.fetchval_result = False
    assert await hk.stores_with_data(PROJECT_ID) == []
    await hk.step_verify(PROJECT_ID)


# --- the procedure ---


def record_steps(monkeypatch, fail_at: str | None = None, error: type[Exception] = hk.ObjectsRemain) -> list[str]:
    ran: list[str] = []

    def step(name):
        async def run(project_id):
            ran.append(name)
            if name == fail_at:
                raise error("stop")

        return run

    monkeypatch.setattr(hk, "STEPS", {name: step(name) for name in hk.EXPUNGE_STEPS})
    return ran


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("stage", "expunging", "done"),
    [("raw", "expunging_raw", "raw_expunged"), ("retained", "expunging_retained", "expunged")],
)
async def test_every_step_runs_in_order_then_the_stage_is_verified(conn, monkeypatch, stage, expunging, done):
    ran = record_steps(monkeypatch)
    assert await hk.expunge_project(PROJECT_ID, stage) is True
    assert ran == list(hk.EXPUNGE_STEPS)
    steps = [args[2] for s, args in conn.executed if s.startswith("UPDATE project_expunge_runs SET step")]
    assert steps == list(hk.EXPUNGE_STEPS[1:])  # each reached step
    # Verified and marked done together
    (_, args) = next(e for e in conn.executed if "SET finished_at = now(), verified_at = now()" in e[0])
    assert args == (PROJECT_ID, stage, hk.STEP_DONE)
    (_, args) = next(e for e in conn.executed if "UPDATE projects SET state" in e[0])
    assert args == (PROJECT_ID, expunging, done)
    assert conn.sql("pg_advisory_unlock")


@pytest.mark.asyncio
async def test_a_failed_step_stops_the_run_and_records_only_its_kind(conn, monkeypatch):
    ran = record_steps(monkeypatch, fail_at="objects")
    assert await hk.expunge_project(PROJECT_ID, "raw") is False
    assert ran == ["cancel_workflows", "queues", "rows", "objects"]
    (_, args) = next(e for e in conn.executed if "SET last_error_class" in e[0])
    assert args == (PROJECT_ID, "raw", "ObjectsRemain")
    assert not conn.sql("verified_at = now()") and not conn.sql("UPDATE projects SET state")
    assert conn.sql("pg_advisory_unlock")


@pytest.mark.asyncio
async def test_a_run_resumes_at_the_step_it_reached(conn, monkeypatch):
    conn.fetchrow_result = {"step": "key", "attempts": 3, "due_at": datetime.now(UTC)}
    ran = record_steps(monkeypatch)
    assert await hk.expunge_project(PROJECT_ID, "raw") is True
    assert ran == ["key", "scratch", "verify"]


@pytest.mark.asyncio
async def test_a_project_locked_by_another_run_is_left_alone(conn, monkeypatch):
    conn.fetchval_results = {"pg_try_advisory_lock": False}
    ran = record_steps(monkeypatch)
    assert await hk.expunge_project(PROJECT_ID, "raw") is False
    assert ran == [] and not conn.sql("INSERT INTO project_expunge_runs")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("attempts", "due_ago", "level"),
    [
        (1, timedelta(hours=1), "warning"),
        (hk.ALERT_ATTEMPTS, timedelta(hours=1), "error"),
        (1, timedelta(days=2), "error"),
    ],
)
async def test_a_failing_expunge_becomes_an_error_after_attempts_or_a_day(conn, monkeypatch, attempts, due_ago, level):
    conn.fetchrow_result = {"step": "cancel_workflows", "attempts": attempts, "due_at": datetime.now(UTC) - due_ago}
    record_steps(monkeypatch, fail_at="cancel_workflows", error=hk.WorkflowsRemain)
    logged: list[str] = []
    monkeypatch.setattr(hk.logger, "warning", lambda *a, **k: logged.append("warning"))
    monkeypatch.setattr(hk.logger, "error", lambda *a, **k: logged.append("error"))
    await hk.expunge_project(PROJECT_ID, "raw")
    assert logged == [level]


# --- the job ---


@pytest.mark.asyncio
async def test_job_claims_then_expunges_projects_in_both_stages(conn, storage, monkeypatch):
    conn.fetch_results = {"WHERE state = $1": [{"id": PROJECT_ID}]}
    expunge = AsyncMock(return_value=True)
    monkeypatch.setattr(hk, "expunge_project", expunge)
    await hk.run_cleanup_job()
    assert conn.sql("SET state = 'expunging_raw'")
    assert [c.args for c in expunge.await_args_list] == [
        (PROJECT_ID, "raw"),
        (PROJECT_ID, "retained"),
    ]


@pytest.mark.asyncio
async def test_job_touches_no_data_when_no_project_is_due(conn, storage):
    await hk.run_cleanup_job()
    # only the agents' own retention runs (old runs about no file, spend)
    assert all("agent_" in sql or "chat_" in sql for sql in conn.sql("DELETE FROM"))
    assert not conn.sql("project_id = $1")
    storage.delete_project_objects.assert_not_awaited()


@pytest.mark.asyncio
async def test_job_survives_a_database_failure(conn, storage):
    conn.fail_on = "UPDATE projects"
    await hk.run_cleanup_job()  # logged, not raised
    assert not conn.sql("DELETE FROM")


@pytest.mark.asyncio
async def test_all_wipes_every_project_and_sweeps_objects_written_before_the_job(conn, storage):
    before = datetime.now(UTC)
    await hk.run_cleanup_job(wipe_all=True)
    storage.delete_objects_modified_before.assert_awaited_once()
    cutoff = storage.delete_objects_modified_before.call_args.args[0]
    assert before <= cutoff <= datetime.now(UTC)
    for table in hk.PROJECT_TABLES:
        (_, args) = next(e for e in conn.executed if f"DELETE FROM {table} " in e[0])
        assert args == (None, hk.DELETE_BATCH_ROWS)  # every project
    assert not conn.sql("UPDATE projects")  # project dates and states are left alone
    assert not conn.sql("DELETE FROM project_keys")  # the projects go on, with their keys


@pytest.mark.asyncio
async def test_cleanup_job_aborts_without_storage(monkeypatch):
    monkeypatch.setattr(hk, "is_initialized", True)
    monkeypatch.setattr(hk, "storage", None)
    claim = AsyncMock()
    monkeypatch.setattr(hk, "claim_due_projects", claim)
    await hk.run_cleanup_job()
    claim.assert_not_called()


@pytest.mark.asyncio
async def test_the_dead_letter_ttl_is_set_at_startup_and_a_failure_is_only_logged(monkeypatch):
    queues = FakeQueues([])
    monkeypatch.setattr(hk, "_management", AsyncMock(return_value=queues))
    await hk.set_dead_letter_ttl()
    assert queues.policy_set

    monkeypatch.setattr(hk, "_management", AsyncMock(side_effect=RuntimeError("down")))
    await hk.set_dead_letter_ttl()


# --- trigger ---


@pytest.mark.asyncio
@pytest.mark.parametrize(("wipe", "mode"), [(False, "projects"), (True, "all")])
async def test_trigger_runs_the_job_in_the_requested_mode(monkeypatch, wipe, mode):
    job = AsyncMock()
    monkeypatch.setattr(hk, "run_cleanup_job", job)
    monkeypatch.setattr(hk, "is_initialized", True)
    result = await hk.trigger_cleanup(hk.CleanupRequest(all=wipe))
    for task in list(hk.background_tasks):
        await task
    assert result["mode"] == mode
    job.assert_awaited_once_with(wipe)


@pytest.mark.asyncio
async def test_trigger_refused_before_startup(monkeypatch):
    job = AsyncMock()
    monkeypatch.setattr(hk, "run_cleanup_job", job)
    monkeypatch.setattr(hk, "is_initialized", False)
    assert (await hk.trigger_cleanup(hk.CleanupRequest()))["status"] == "error"
    job.assert_not_called()


def _trigger_guards():
    """The dependencies of the /trigger-cleanup route, as FastAPI runs them before the handler."""
    (route,) = [r for r in hk.app.routes if getattr(r, "path", None) == "/trigger-cleanup"]
    return [d.dependency for d in route.dependencies]


def _request(headers: dict[str, str]):
    from starlette.requests import Request

    raw = [(k.lower().encode(), v.encode()) for k, v in headers.items()]
    return Request({"type": "http", "method": "POST", "path": "/trigger-cleanup", "headers": raw})


def test_trigger_route_admits_the_sidecar(monkeypatch):
    monkeypatch.setenv("APP_API_TOKEN", "sidecar-token")
    guards = _trigger_guards()
    assert guards
    for guard in guards:
        guard(_request({"dapr-api-token": "sidecar-token"}))


@pytest.mark.parametrize("headers", [{}, {"dapr-api-token": "wrong"}, {"Authorization": "Bearer sidecar-token"}])
def test_trigger_route_refuses_anything_but_the_sidecar(monkeypatch, headers):
    from fastapi import HTTPException

    monkeypatch.setenv("APP_API_TOKEN", "sidecar-token")
    (guard,) = _trigger_guards()
    with pytest.raises(HTTPException) as refused:
        guard(_request(headers))
    assert refused.value.status_code == 401


def test_trigger_route_is_closed_without_a_configured_token(monkeypatch):
    from fastapi import HTTPException

    monkeypatch.delenv("APP_API_TOKEN", raising=False)
    (guard,) = _trigger_guards()
    with pytest.raises(HTTPException) as refused:
        guard(_request({"dapr-api-token": ""}))
    assert refused.value.status_code == 401


# --- agent runs, batches and spend; MCP actions ---

RETENTION_DAYS = hk.get_settings().default_expiration_days


def test_runs_batches_and_actions_are_deleted_with_their_project_and_by_the_reset():
    for table in ("agent_runs", "agent_batches", "mcp_actions"):
        assert table in hk.PROJECT_TABLES
    # what the agents are and what they spent belongs to the deployment
    assert not {"agent_definitions", "agent_spend", "agent_global_pause"} & set(hk.ALL_PROJECT_TABLES)


@pytest.mark.asyncio
async def test_a_scheduled_run_trims_the_agent_records_and_the_reset_keeps_spend(conn, storage):
    await hk.run_cleanup_job()
    assert conn.sql("DELETE FROM agent_runs WHERE object_id IS NULL")
    assert conn.sql("UPDATE mcp_actions")
    assert conn.sql("DELETE FROM agent_spend")

    conn.executed.clear()
    await hk.run_cleanup_job(wipe_all=True)
    assert not conn.sql("agent_spend") and not conn.sql("agent_definitions") and not conn.sql("agent_global_pause")


@pytest.mark.asyncio
async def test_a_failing_trim_leaves_the_others_running(conn, storage):
    conn.fail_on = "DELETE FROM agent_runs"
    await hk.run_cleanup_job()
    assert conn.sql("UPDATE mcp_actions") and conn.sql("DELETE FROM agent_spend")


def _args_of(conn, needle):
    return next(args for sql, args in conn.executed if needle in sql)


@pytest.mark.asyncio
async def test_agent_runs_without_a_file_or_finding_go_once_over_for_the_retention(conn):
    before = datetime.now(UTC)
    assert await hk.delete_expired_agent_runs() is True
    runs_sql = conn.sql("DELETE FROM agent_runs")[0]
    assert "object_id IS NULL AND finding_id IS NULL" in runs_sql
    assert "COALESCE(finished_at, created_at) < $1" in runs_sql
    assert "status = ANY($2::text[])" in runs_sql
    cutoff, statuses = _args_of(conn, "DELETE FROM agent_runs")
    expected = before - timedelta(days=RETENTION_DAYS)
    assert expected <= cutoff <= datetime.now(UTC) - timedelta(days=RETENTION_DAYS)
    assert set(statuses) == {"succeeded", "failed", "cancelled", "budget_exceeded", "skipped"}  # never queued/running
    # then the batches: empty ones, and old ones with nothing left to run
    batches_sql = conn.sql("DELETE FROM agent_batches")[0]
    assert "NOT EXISTS (SELECT 1 FROM agent_runs r WHERE r.batch_id = b.id)" in batches_sql
    assert "b.created_at < $1" in batches_sql and "r.status IN ('queued', 'running')" in batches_sql
    assert _args_of(conn, "DELETE FROM agent_batches") == (cutoff,)
    order = [s for s, _ in conn.executed]
    assert order.index(conn.sql("DELETE FROM agent_runs")[0]) < order.index(batches_sql)


@pytest.mark.asyncio
async def test_the_retention_follows_the_setting(conn, monkeypatch):
    monkeypatch.setattr(hk, "get_settings", lambda: SimpleNamespace(default_expiration_days=7))
    before = datetime.now(UTC)
    assert await hk.delete_expired_agent_runs() is True
    assert await hk.strip_expired_mcp_actions() is True
    for needle in ("DELETE FROM agent_runs", "UPDATE mcp_actions"):
        cutoff = _args_of(conn, needle)[0]
        assert before - timedelta(days=7) <= cutoff <= datetime.now(UTC) - timedelta(days=7)


@pytest.mark.asyncio
async def test_agent_runs_failure_returns_false(conn):
    conn.fail_on = "DELETE FROM agent_runs"
    assert await hk.delete_expired_agent_runs() is False


@pytest.mark.asyncio
async def test_chats_go_once_over_for_the_retention_with_the_runs_of_their_turns(conn, monkeypatch):
    monkeypatch.setattr(hk, "get_settings", lambda: SimpleNamespace(chat_retention_days=30))
    ids = [uuid4(), uuid4()]
    conn.fetch_results = {"FROM chat_sessions s": [{"id": i} for i in ids]}
    before = datetime.now(UTC)
    assert await hk.delete_expired_chats() is True
    select = conn.sql("FROM chat_sessions s")[0]
    assert "s.updated_at < $1" in select
    assert "p.state = 'active'" in select  # a project being expunged takes no changes
    assert "r.status IN ('queued', 'running')" in select  # a turn in progress
    assert "r.input->>'session_id' = s.id::text" in select and "r.trigger_type = 'chat'" in select
    cutoff = _args_of(conn, "FROM chat_sessions s")[0]
    assert before - timedelta(days=30) <= cutoff <= datetime.now(UTC) - timedelta(days=30)
    runs_sql = conn.sql("DELETE FROM agent_runs")[0]
    assert "m.run_id" in runs_sql and "status = ANY($2::text[])" in runs_sql
    run_ids, statuses = _args_of(conn, "DELETE FROM agent_runs")
    assert run_ids == ids and set(statuses) == {"succeeded", "failed", "cancelled", "budget_exceeded", "skipped"}
    assert _args_of(conn, "DELETE FROM chat_sessions") == (ids,)
    order = [s for s, _ in conn.executed]
    assert order.index(runs_sql) < order.index(conn.sql("DELETE FROM chat_sessions")[0])  # runs first, then sessions


@pytest.mark.asyncio
async def test_chat_retention_zero_deletes_nothing(conn, monkeypatch):
    monkeypatch.setattr(hk, "get_settings", lambda: SimpleNamespace(chat_retention_days=0))
    assert await hk.delete_expired_chats() is True
    assert conn.executed == []


@pytest.mark.asyncio
async def test_chats_failure_returns_false_and_the_others_still_run(conn, monkeypatch):
    monkeypatch.setattr(hk, "get_settings", lambda: SimpleNamespace(chat_retention_days=30, default_expiration_days=7))
    conn.fail_on = "FROM chat_sessions s"
    assert await hk.delete_expired_chats() is False
    await hk.trim_agent_records()
    assert conn.sql("UPDATE mcp_actions") and conn.sql("DELETE FROM agent_spend")


@pytest.mark.asyncio
async def test_decided_mcp_actions_lose_their_content_and_keep_their_record(conn):
    assert await hk.strip_expired_mcp_actions() is True
    sql = conn.sql("UPDATE mcp_actions")[0]
    assert (
        "SET arguments = '{}'::jsonb, summary = $3, decision_note = NULL, result = NULL, error = NULL, "
        "downstream_ref = NULL, content_expired_at = now()"
    ) in sql
    assert "content_expired_at IS NULL" in sql  # once
    assert "COALESCE(decided_at, executed_at, created_at) < $1" in sql
    # a project whose data is being deleted takes no more changes: its actions go with it
    assert "project_id IN (SELECT p.id FROM projects p WHERE p.state = 'active')" in sql
    # the audit trail is not in the SET list
    set_list = sql[sql.index("SET") : sql.index("WHERE")]
    for kept in ("user_id", "username", "principal_kind", "credential_kind", "agent_name", "tool_name", "policy",
                 "status", "decided_by", "decided_at", "project_id", "created_at", "executed_at"):  # fmt: skip
        assert f" {kept} =" not in set_list, kept
    _cutoff, statuses, summary = _args_of(conn, "UPDATE mcp_actions")
    assert set(statuses) == {"executed", "failed", "rejected", "expired", "denied"}  # never pending/awaiting_upload
    assert summary == hk.EXPIRED_SUMMARY == "[expired]"


@pytest.mark.asyncio
async def test_mcp_actions_failure_returns_false(conn):
    conn.fail_on = "UPDATE mcp_actions"
    assert await hk.strip_expired_mcp_actions() is False


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("30d", timedelta(days=30)),
        ("12h", timedelta(hours=12)),
        ("90m", timedelta(minutes=90)),
        ("45s", timedelta(seconds=45)),
        ("2w", timedelta(days=14)),
        ("3mo", timedelta(days=90)),
        (" 7d ", timedelta(days=7)),
        ("", None),
        ("thirty days", None),
        ("-5d", None),
        ("5y", None),
        (30, None),
        (None, None),
    ],
)
def test_budget_durations_are_read_as_litellm_writes_them(value, expected):
    assert hk.parse_budget_duration(value) == expected


@pytest.mark.parametrize(
    ("durations", "days"),
    [([], 30), (["7d"], 30), (["90d", "45d"], 90), (["2mo"], 60), (["nonsense", "40d"], 40), (["nonsense"], 30)],
)
def test_spend_is_kept_for_the_longest_budget_and_at_least_30_days(durations, days):
    assert hk.spend_retention(durations) == timedelta(days=days)


@pytest.mark.asyncio
async def test_spend_older_than_the_longest_budget_is_trimmed(conn):
    conn.fetch_results = {"FROM agent_definitions": [{"duration": "90d"}, {"duration": None}, {"duration": "bad"}]}
    before = datetime.now(UTC)
    assert await hk.trim_agent_spend() is True
    (cutoff,) = _args_of(conn, "DELETE FROM agent_spend")
    assert before - timedelta(days=90) <= cutoff <= datetime.now(UTC) - timedelta(days=90)


@pytest.mark.asyncio
async def test_spend_is_kept_30_days_without_any_budget(conn):
    before = datetime.now(UTC)
    assert await hk.trim_agent_spend() is True
    (cutoff,) = _args_of(conn, "DELETE FROM agent_spend")
    assert before - timedelta(days=30) <= cutoff <= datetime.now(UTC) - timedelta(days=30)


@pytest.mark.asyncio
async def test_spend_failure_returns_false(conn):
    conn.fail_on = "FROM agent_definitions"
    assert await hk.trim_agent_spend() is False
    assert not conn.sql("DELETE FROM agent_spend")  # nothing deleted without knowing the budgets


# --- one run at a time, and its record ---

GLOBAL_LOCK = "pg_try_advisory_lock($1, $2)"


@pytest.fixture
def schedule():
    """The default CLEANUP_SCHEDULE, which the thresholds below assume."""
    assert hk.get_settings().cleanup_schedule == "*/5 * * * *"


def status_writes(conn):
    return [(sql, args) for sql, args in conn.executed if "INSERT INTO housekeeping_status" in sql]


@pytest.mark.parametrize(
    ("schedule_", "stale"),
    [
        ("*/5 * * * *", timedelta(minutes=15) + hk.STALE_GRACE),
        ("0 3 * * *", timedelta(days=3) + hk.STALE_GRACE),
        # Twice a day, unevenly: the longest gap (17:00 to 09:00) counts
        ("0 9,17 * * *", timedelta(hours=48) + hk.STALE_GRACE),
    ],
)
def test_cleanup_goes_stale_after_three_of_its_longest_intervals_and_the_grace(schedule_, stale):
    assert hk.stale_after(schedule_, datetime(2026, 6, 1, 12, tzinfo=UTC)) == stale


@pytest.mark.asyncio
async def test_a_run_takes_the_global_lock_records_its_start_and_success_and_releases_it(conn, storage, schedule):
    await hk.run_cleanup_job()
    assert conn.sql(GLOBAL_LOCK)
    writes = status_writes(conn)
    assert ["last_started_at" in w[0] for w in writes] == [True, False]
    assert (
        "VALUES (TRUE, now()) ON CONFLICT (id) DO UPDATE SET last_succeeded_at = EXCLUDED.last_succeeded_at"
        in (writes[1][0])
    )
    assert writes[1][1] == ()
    assert conn.sql("pg_advisory_unlock($1, $2)")


@pytest.mark.asyncio
async def test_a_scheduled_run_skips_its_turn_while_another_replica_holds_the_lock(conn, storage, monkeypatch):
    conn.fetchval_results = {GLOBAL_LOCK: False, "pg_try_advisory_lock": True}
    claim = AsyncMock()
    monkeypatch.setattr(hk, "claim_due_projects", claim)
    await hk.run_cleanup_job()
    claim.assert_not_called()
    assert not status_writes(conn)  # a skipped turn is neither a success nor a failure
    assert not conn.sql("pg_advisory_unlock($1, $2)")  # it never held the lock


@pytest.mark.asyncio
async def test_a_wipe_waits_for_the_run_in_progress_instead_of_skipping(conn, storage, schedule, monkeypatch):
    answers = iter([False, False, True])
    plain = conn.fetchval

    async def fetchval(sql, *args):
        if GLOBAL_LOCK in sql:
            conn._record(sql, args)
            return next(answers)
        return await plain(sql, *args)

    monkeypatch.setattr(conn, "fetchval", fetchval)
    monkeypatch.setattr(hk, "CLEANUP_LOCK_RETRY_SECONDS", 0)
    await hk.run_cleanup_job(wipe_all=True)
    assert len(conn.sql(GLOBAL_LOCK)) == 3
    storage.delete_objects_modified_before.assert_awaited_once()
    assert "last_succeeded_at" in status_writes(conn)[-1][0]


@pytest.mark.asyncio
async def test_a_failed_run_records_the_kind_of_error_and_still_releases_the_lock(conn, storage, schedule):
    conn.fail_on = "UPDATE projects"
    await hk.run_cleanup_job()
    sql, args = status_writes(conn)[-1]
    assert "last_failed_at = EXCLUDED.last_failed_at, last_error_class = EXCLUDED.last_error_class" in sql
    assert args == ("RuntimeError",)  # the class, never the message
    assert not any("last_succeeded_at" in s for s, _ in status_writes(conn))
    assert conn.sql("pg_advisory_unlock($1, $2)")


@pytest.mark.asyncio
async def test_a_status_that_cant_be_written_does_not_stop_the_cleanup(conn, storage, schedule, monkeypatch):
    conn.fail_on = "housekeeping_status"
    warned = []
    monkeypatch.setattr(hk.logger, "warning", lambda *a, **k: warned.append(k.get("run_event")))
    await hk.run_cleanup_job(wipe_all=True)
    storage.delete_objects_modified_before.assert_awaited_once()
    assert warned == ["started", "succeeded"]


@pytest.mark.asyncio
async def test_registering_at_startup_makes_the_row_and_leaves_one_already_there(conn):
    await hk.note_run("registered")
    ((sql, args),) = status_writes(conn)
    assert "INSERT INTO housekeeping_status (id) VALUES (TRUE) ON CONFLICT (id) DO NOTHING" in sql
    assert args == ()


# The default schedule's threshold (*/5: three intervals plus the grace)
DEFAULT_STALE = 4500


def _status_row(succeeded_ago, first_seen_ago=100_000):
    now = datetime(2026, 6, 1, 12, tzinfo=UTC)
    return {
        "first_seen_at": now - timedelta(seconds=first_seen_ago),
        "last_started_at": now,
        "last_succeeded_at": None if succeeded_ago is None else now - timedelta(seconds=succeeded_ago),
        "last_failed_at": None,
        "last_error_class": None,
        "now": now,
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("row", "age", "stale"),
    [
        (_status_row(succeeded_ago=60), 60, False),
        (_status_row(succeeded_ago=DEFAULT_STALE), DEFAULT_STALE, False),
        (_status_row(succeeded_ago=DEFAULT_STALE + 1), DEFAULT_STALE + 1, True),
        # Never succeeded: counted from housekeeping's first start
        (_status_row(succeeded_ago=None, first_seen_ago=300), 300, False),
        (_status_row(succeeded_ago=None, first_seen_ago=DEFAULT_STALE + 1), DEFAULT_STALE + 1, True),
    ],
)
async def test_cleanup_status_is_stale_once_the_last_success_is_older_than_the_threshold(
    conn, schedule, row, age, stale
):
    conn.fetchrow_result = row
    status = await hk.cleanup_status()
    assert (status["age_seconds"], status["stale"]) == (age, stale)
    assert status["stale_after_seconds"] == DEFAULT_STALE


@pytest.mark.asyncio
async def test_each_replica_judges_staleness_by_its_own_schedule(conn, monkeypatch):
    """The threshold isn't stored: a replica on a daily schedule doesn't call a 2-hour-old success stale because
    another replica runs every five minutes, nor the other way round."""
    daily = hk.get_settings().model_copy(update={"cleanup_schedule": "0 3 * * *"})
    monkeypatch.setattr(hk, "get_settings", lambda: daily)
    conn.fetchrow_result = _status_row(succeeded_ago=2 * 3600)
    status = await hk.cleanup_status()
    assert status["stale_after_seconds"] == int((timedelta(days=3) + hk.STALE_GRACE).total_seconds())
    assert status["stale"] is False


@pytest.mark.asyncio
async def test_cleanup_status_without_a_row_is_an_error(conn):
    conn.fetchrow_result = None
    with pytest.raises(LookupError):
        await hk.cleanup_status()


@pytest.mark.asyncio
async def test_metrics_report_the_age_and_the_threshold(conn, schedule):
    conn.fetchrow_result = _status_row(succeeded_ago=120)
    response = await hk.metrics()
    body = response.body.decode()
    assert response.status_code == 200
    assert "nemesis_housekeeping_cleanup_age_seconds 120.0" in body
    assert "nemesis_housekeeping_cleanup_stale_after_seconds 4500.0" in body


@pytest.mark.asyncio
async def test_metrics_and_status_fail_rather_than_report_old_values_when_the_database_cant_be_read(conn):
    conn.fail_on = "housekeeping_status"
    assert (await hk.metrics()).status_code == 503
    assert (await hk.get_cleanup_status()).status_code == 503
