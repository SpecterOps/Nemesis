"""Housekeeping cleanup: storage/database ordering (#199) and the DPAPI, listing and linking cleanups (#200)."""

import asyncio
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import housekeeping.main as hk
import pytest


class FakeTransaction:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class FakeConn:
    """Records SQL; fetch/fetchval results come from queues keyed by a SQL substring."""

    def __init__(self, fetch_results=None, fetchval_result=False, fail_on=None):
        self.executed: list[tuple[str, tuple]] = []
        self.fetch_results = fetch_results or {}
        self.fetchval_result = fetchval_result
        self.fail_on = fail_on

    def _record(self, sql, args):
        self.executed.append((" ".join(sql.split()), args))
        if self.fail_on and self.fail_on in sql:
            raise RuntimeError("database down")

    async def execute(self, sql, *args):
        self._record(sql, args)

    async def fetch(self, sql, *args):
        self._record(sql, args)
        for key, rows in self.fetch_results.items():
            if key in sql:
                return rows
        return []

    async def fetchval(self, sql, *args):
        self._record(sql, args)
        return self.fetchval_result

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
    monkeypatch.setattr(hk, "db_pool", FakePool(connection))
    return connection


@pytest.fixture
def storage(monkeypatch):
    fake = AsyncMock()
    fake.delete_objects_with_status.side_effect = lambda ids: set(ids)
    fake.delete_objects_modified_before.return_value = (0, 0)
    monkeypatch.setattr(hk, "storage", fake)
    monkeypatch.setattr(hk, "is_initialized", True)
    monkeypatch.setattr(hk, "_CLEANUP_RETRY_COUNT", 1)
    return fake


# --- #199: storage first, database rows only for objects that are gone ---


@pytest.mark.asyncio
async def test_rows_deleted_only_when_object_and_transforms_are_gone(storage):
    storage.delete_objects_with_status.side_effect = lambda ids: set(ids) - {"t-b"}
    deletable, kept = await hk.delete_expired_objects_from_storage(["a", "b", "c"], {"a": ["t-a"], "b": ["t-b"]})
    assert deletable == ["a", "c"]
    assert kept == ["b"]  # its transform object failed, so its rows (and transform row) must stay
    assert set(storage.delete_objects_with_status.call_args.args[0]) == {"a", "b", "c", "t-a", "t-b"}


@pytest.mark.asyncio
async def test_failed_file_object_keeps_its_rows(storage):
    storage.delete_objects_with_status.side_effect = lambda ids: set()
    deletable, kept = await hk.delete_expired_objects_from_storage(["a"], {})
    assert (deletable, kept) == ([], ["a"])


@pytest.mark.asyncio
async def test_storage_error_keeps_all_rows(conn, storage, monkeypatch):
    monkeypatch.setattr(hk, "get_expired_object_ids", AsyncMock(return_value=["a"]))
    monkeypatch.setattr(hk, "get_transform_object_map", AsyncMock(return_value={}))
    storage.delete_objects_with_status.side_effect = ConnectionError("s3 down")
    deleted = AsyncMock(return_value=True)
    monkeypatch.setattr(hk, "delete_database_entries", deleted)

    await hk.run_cleanup_job()  # logged, not raised

    deleted.assert_not_awaited()


@pytest.mark.asyncio
async def test_storage_delete_requires_initialized_storage(monkeypatch):
    monkeypatch.setattr(hk, "storage", None)
    with pytest.raises(RuntimeError):
        await hk.delete_expired_objects_from_storage(["a"], {})


@pytest.mark.asyncio
async def test_transform_map_groups_by_object(conn):
    conn.fetch_results = {
        "FROM transforms": [
            {"object_id": "a", "transform_object_id": "t1"},
            {"object_id": "a", "transform_object_id": "t2"},
            {"object_id": "b", "transform_object_id": "t3"},
        ]
    }
    assert await hk.get_transform_object_map(["a", "b"]) == {"a": ["t1", "t2"], "b": ["t3"]}


@pytest.mark.asyncio
async def test_transform_map_failure_returns_none(conn):
    conn.fail_on = "FROM transforms"
    assert await hk.get_transform_object_map(["a"]) is None


@pytest.mark.asyncio
async def test_cleanup_job_deletes_rows_only_for_removed_objects(conn, storage, monkeypatch):
    monkeypatch.setattr(hk, "get_expired_object_ids", AsyncMock(return_value=["a", "b"]))
    monkeypatch.setattr(hk, "get_transform_object_map", AsyncMock(return_value={}))
    storage.delete_objects_with_status.side_effect = lambda ids: {"a"}
    deleted = AsyncMock(return_value=True)
    monkeypatch.setattr(hk, "delete_database_entries", deleted)

    await hk.run_cleanup_job()

    deleted.assert_awaited_once_with(["a"])
    storage.delete_objects_modified_before.assert_not_awaited()  # no sweep outside "all"


@pytest.mark.asyncio
async def test_cleanup_job_skips_file_deletion_when_transform_lookup_fails(conn, storage, monkeypatch):
    monkeypatch.setattr(hk, "get_expired_object_ids", AsyncMock(return_value=["a"]))
    monkeypatch.setattr(hk, "get_transform_object_map", AsyncMock(return_value=None))
    deleted = AsyncMock(return_value=True)
    monkeypatch.setattr(hk, "delete_database_entries", deleted)

    await hk.run_cleanup_job()

    storage.delete_objects_with_status.assert_not_awaited()
    deleted.assert_awaited_once_with([])


@pytest.mark.asyncio
async def test_database_failure_after_storage_delete_is_reported(conn, storage, monkeypatch):
    """Rows stay; the next run deletes them because already-absent objects count as deleted."""
    monkeypatch.setattr(hk, "get_expired_object_ids", AsyncMock(return_value=["a"]))
    monkeypatch.setattr(hk, "get_transform_object_map", AsyncMock(return_value={}))
    conn.fail_on = "DELETE FROM files_enriched\n"
    assert await hk.delete_database_entries(["a"]) is False


@pytest.mark.asyncio
async def test_all_cleanup_sweeps_objects_written_before_the_job(conn, storage, monkeypatch):
    monkeypatch.setattr(hk, "get_expired_object_ids", AsyncMock(return_value=[]))
    before = datetime.now(UTC)
    await hk.run_cleanup_job(hk.EXPIRE_ALL)
    storage.delete_objects_modified_before.assert_awaited_once()
    cutoff = storage.delete_objects_modified_before.call_args.args[0]
    assert before <= cutoff <= datetime.now(UTC)
    # every table family is cleared in "all" mode
    assert conn.sql("DELETE FROM dpapi.masterkeys")
    assert conn.sql("DELETE FROM chromium.cookies")
    assert conn.sql("DELETE FROM file_listings RETURNING")
    assert conn.sql("DELETE FROM file_linkings RETURNING")
    # agent runs, batches and MCP actions with no age limit; spend keeps its own (it is never purged)
    runs = conn.executed[[i for i, (s, _) in enumerate(conn.executed) if "DELETE FROM agent_runs" in s][0]]
    assert runs[1][0] is hk.EXPIRE_ALL
    stripped = next(args for s, args in conn.executed if "UPDATE mcp_actions" in s)
    assert stripped[0] is hk.EXPIRE_ALL
    spend = next(args for s, args in conn.executed if "DELETE FROM agent_spend" in s)
    assert spend[0] < datetime.now(UTC) - timedelta(days=29)


@pytest.mark.asyncio
async def test_cleanup_job_runs_all_table_cleanups(conn, storage, monkeypatch):
    monkeypatch.setattr(hk, "get_expired_object_ids", AsyncMock(return_value=[]))
    calls = {}
    for name in (
        "delete_expired_containers",
        "delete_expired_dpapi_data",
        "delete_expired_chromium_data",
        "delete_expired_file_listings",
        "delete_expired_file_linkings",
        "delete_expired_agent_runs",
        "strip_expired_mcp_actions",
    ):
        calls[name] = AsyncMock(return_value=True)
        monkeypatch.setattr(hk, name, calls[name])
    calls["trim_agent_spend"] = AsyncMock(return_value=True)
    monkeypatch.setattr(hk, "trim_agent_spend", calls["trim_agent_spend"])
    await hk.run_cleanup_job()
    for mock in calls.values():
        mock.assert_awaited_once()
    calls["delete_expired_agent_runs"].assert_awaited_once_with(None)
    calls["strip_expired_mcp_actions"].assert_awaited_once_with(None)
    calls["trim_agent_spend"].assert_awaited_once_with()  # no cutoff: spend follows the budgets, not the cleanup


@pytest.mark.asyncio
async def test_a_failing_agent_cleanup_does_not_stop_the_others(conn, storage, monkeypatch):
    monkeypatch.setattr(hk, "get_expired_object_ids", AsyncMock(return_value=[]))
    monkeypatch.setattr(hk, "delete_expired_agent_runs", AsyncMock(side_effect=RuntimeError("boom")))
    monkeypatch.setattr(hk, "strip_expired_mcp_actions", AsyncMock(return_value=False))
    containers = AsyncMock(return_value=True)
    spend = AsyncMock(return_value=True)
    monkeypatch.setattr(hk, "delete_expired_containers", containers)
    monkeypatch.setattr(hk, "trim_agent_spend", spend)
    await hk.run_cleanup_job()  # logged, not raised
    containers.assert_awaited_once()
    spend.assert_awaited_once()


@pytest.mark.asyncio
async def test_cleanup_job_aborts_without_storage(monkeypatch):
    monkeypatch.setattr(hk, "is_initialized", True)
    monkeypatch.setattr(hk, "storage", None)
    get_ids = AsyncMock()
    monkeypatch.setattr(hk, "get_expired_object_ids", get_ids)
    await hk.run_cleanup_job()
    get_ids.assert_not_called()


# --- #200: DPAPI, file_listings and file_linkings ---


@pytest.mark.asyncio
async def test_dpapi_deleted_per_project_once_its_files_expired(conn):
    """Each project's DPAPI rows go only once that project has no unexpired files; other projects keep theirs."""
    cutoff = datetime(2026, 11, 24, tzinfo=UTC)
    assert await hk.delete_expired_dpapi_data(cutoff) is True
    deletes = [(s, a) for s, a in conn.executed if s.startswith("DELETE FROM dpapi")]
    assert [s.split()[2] for s, _ in deletes] == [
        "dpapi.masterkeys",
        "dpapi.domain_backup_keys",
        "dpapi.system_credentials",
    ]
    for sql, args in deletes:
        assert args == (cutoff, cutoff - timedelta(days=hk.DEFAULT_EXPIRATION_DAYS))
        assert "d.updated_at < $1" in sql
        # keys of a project without any file rows (submitted before its first upload) wait for the default retention
        assert "EXISTS (SELECT 1 FROM files f WHERE f.project = d.project)" in sql
        assert "OR d.updated_at < $2" in sql
        # live files are matched on the DPAPI row's own project, in both file tables
        assert "FROM files f WHERE f.project = d.project AND f.expiration >= $1" in sql
        assert "FROM files_enriched fe WHERE fe.project = d.project AND fe.expiration >= $1" in sql
    # no global "any unexpired file anywhere" check any more
    assert not [s for s, _ in conn.executed if s.startswith("SELECT EXISTS")]


@pytest.mark.asyncio
async def test_dpapi_all_mode_deletes_everything(conn):
    assert await hk.delete_expired_dpapi_data(hk.EXPIRE_ALL) is True
    assert conn.sql("DELETE FROM dpapi.masterkeys") and conn.sql("DELETE FROM dpapi.system_credentials")
    assert not [s for s, _ in conn.executed if "EXISTS" in s]


@pytest.mark.asyncio
async def test_dpapi_failure_returns_false(conn):
    conn.fail_on = "DELETE FROM dpapi.masterkeys"
    assert await hk.delete_expired_dpapi_data() is False


@pytest.mark.parametrize(
    ("func", "table"),
    [(hk.delete_expired_file_listings, "file_listings"), (hk.delete_expired_file_linkings, "file_linkings")],
)
@pytest.mark.asyncio
async def test_listings_and_linkings_deleted_by_source_without_live_files(conn, func, table):
    cutoff = datetime(2026, 11, 24, tzinfo=UTC)
    assert await func(cutoff) is True
    sql, args = conn.executed[-1]
    assert sql.startswith(f"DELETE FROM {table} WHERE NOT")
    assert f"files.source = {table}.source AND files.expiration >= $1" in sql
    assert f"fe.source = {table}.source AND fe.expiration >= $1" in sql
    assert "created_at" not in sql  # the old rule deleted every row on each nightly run
    assert args == (cutoff,)


@pytest.mark.parametrize(
    ("func", "table"),
    [(hk.delete_expired_file_listings, "file_listings"), (hk.delete_expired_file_linkings, "file_linkings")],
)
@pytest.mark.asyncio
async def test_listings_and_linkings_all_mode(conn, func, table):
    assert await func(hk.EXPIRE_ALL) is True
    assert conn.executed[-1][0].startswith(f"DELETE FROM {table} RETURNING")


@pytest.mark.parametrize("func", [hk.delete_expired_file_listings, hk.delete_expired_file_linkings])
@pytest.mark.asyncio
async def test_listings_and_linkings_failure_returns_false(conn, func):
    conn.fail_on = "DELETE"
    assert await func() is False


@pytest.mark.asyncio
async def test_chromium_only_cleared_in_all_mode(conn):
    assert await hk.delete_expired_chromium_data() is True
    assert not conn.executed  # ON DELETE CASCADE handles expiring files
    assert await hk.delete_expired_chromium_data(hk.EXPIRE_ALL) is True
    assert conn.sql("DELETE FROM chromium.logins")


# --- trigger_cleanup expiration must carry a timezone ---------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("value", ["2026-01-01T00:00:00", "not a date"])
async def test_trigger_rejects_naive_or_invalid_expiration(monkeypatch, value):
    from common import data_issues

    calls = []
    monkeypatch.setattr(data_issues, "logger", type("L", (), {"warning": lambda self, e, **kw: calls.append(kw)})())
    monkeypatch.setattr(hk, "is_initialized", True)
    run = AsyncMock()
    monkeypatch.setattr(hk, "run_cleanup_job", run)
    result = await hk.trigger_cleanup(hk.CleanupRequest(expiration=value))
    assert result["status"] == "error" and "timezone" in result["message"]
    run.assert_not_called()
    assert calls and calls[0]["kind"] == "rejected_input" and calls[0]["field"] == "cleanup.expiration"


@pytest.mark.asyncio
@pytest.mark.parametrize("value", ["2026-01-01T00:00:00Z", "2026-01-01T02:00:00+02:00"])
async def test_trigger_accepts_aware_expiration_as_utc(monkeypatch, value):
    monkeypatch.setattr(hk, "is_initialized", True)
    run = AsyncMock()
    monkeypatch.setattr(hk, "run_cleanup_job", run)
    result = await hk.trigger_cleanup(hk.CleanupRequest(expiration=value))
    await asyncio.sleep(0)
    assert result["expiration_mode"] == "custom"
    assert run.call_args.args[0] == datetime(2026, 1, 1, tzinfo=UTC)


@pytest.mark.asyncio
@pytest.mark.parametrize("value", ["all", "ALL"])
async def test_trigger_all_uses_aware_expire_all_sentinel(monkeypatch, value):
    monkeypatch.setattr(hk, "is_initialized", True)
    run = AsyncMock()
    monkeypatch.setattr(hk, "run_cleanup_job", run)
    result = await hk.trigger_cleanup(hk.CleanupRequest(expiration=value))
    await asyncio.sleep(0)
    assert result["expiration_mode"] == "all"
    cutoff = run.call_args.args[0]
    assert cutoff is hk.EXPIRE_ALL
    assert cutoff.tzinfo is UTC  # aware, so it compares with the other (aware) cutoffs and expirations
    assert cutoff > datetime(9999, 12, 31, tzinfo=UTC)


# --- agent runs, batches and spend; MCP actions ---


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
    expected = before - timedelta(days=hk.DEFAULT_EXPIRATION_DAYS)
    assert expected <= cutoff <= datetime.now(UTC) - timedelta(days=hk.DEFAULT_EXPIRATION_DAYS)
    assert set(statuses) == {"succeeded", "failed", "cancelled", "budget_exceeded", "skipped"}  # never queued/running
    # then the batches: empty ones, and old ones with nothing left to run
    batches_sql = conn.sql("DELETE FROM agent_batches")[0]
    assert "NOT EXISTS (SELECT 1 FROM agent_runs r WHERE r.batch_id = b.id)" in batches_sql
    assert "b.created_at < $1" in batches_sql and "r.status IN ('queued', 'running')" in batches_sql
    assert _args_of(conn, "DELETE FROM agent_batches") == (cutoff,)
    order = [s for s, _ in conn.executed]
    assert order.index(conn.sql("DELETE FROM agent_runs")[0]) < order.index(batches_sql)


@pytest.mark.asyncio
async def test_agent_runs_cutoff_follows_a_given_comparison_date(conn):
    date = datetime(2026, 6, 1, tzinfo=UTC)
    assert await hk.delete_expired_agent_runs(date) is True
    assert _args_of(conn, "DELETE FROM agent_runs")[0] == date - timedelta(days=hk.DEFAULT_EXPIRATION_DAYS)
    assert await hk.strip_expired_mcp_actions(date) is True
    assert _args_of(conn, "UPDATE mcp_actions")[0] == date - timedelta(days=hk.DEFAULT_EXPIRATION_DAYS)


@pytest.mark.asyncio
async def test_agent_runs_failure_returns_false(conn):
    conn.fail_on = "DELETE FROM agent_runs"
    assert await hk.delete_expired_agent_runs() is False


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
    # the audit trail is not in the SET list
    set_list = sql[sql.index("SET") : sql.index("WHERE")]
    for kept in ("user_id", "username", "principal_kind", "credential_kind", "agent_name", "tool_name", "policy",
                 "status", "decided_by", "decided_at", "project", "created_at", "executed_at"):  # fmt: skip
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
