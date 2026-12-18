"""Project expunge against a real Postgres with the Nemesis schema (opt-in).

Run with a throwaway database named "enrichment" that has infra/postgres/01-schema.sql loaded, e.g.
    docker run -d --rm --name hk-test-pg -e POSTGRES_PASSWORD=test -e POSTGRES_DB=enrichment -p 127.0.0.1:55432:5432 \
        -v "$PWD/infra/postgres/01-schema.sql:/docker-entrypoint-initdb.d/01-schema.sql:ro" postgres:18.7
    NEMESIS_HOUSEKEEPING_TEST_POSTGRES_DSN=postgresql://postgres:test@127.0.0.1:55432/enrichment uv run pytest -q
Set NEMESIS_HOUSEKEEPING_TEST_SERVICE_DSN as well (nemesis_housekeeping's URL, once it has a password) to run
housekeeping's own queries as its role.

The services, RabbitMQ and the object store are stood in for; the steps, the run record and the tables are real.
"""

import os
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import asyncpg
import housekeeping.main as hk
import pytest
import pytest_asyncio
from common.project_expunge import ExpungeResult

DSN = os.getenv("NEMESIS_HOUSEKEEPING_TEST_POSTGRES_DSN")
# Housekeeping's own connection string (nemesis_housekeeping) for the code under test; the owner's when not given
SERVICE_DSN = os.getenv("NEMESIS_HOUSEKEEPING_TEST_SERVICE_DSN") or DSN
pytestmark = pytest.mark.skipif(not DSN, reason="NEMESIS_HOUSEKEEPING_TEST_POSTGRES_DSN not set")

NOW = datetime.now(UTC)
DUE = "hk-test-due"  # ended, retention over
EXTENDED = "hk-test-extended"  # ended, still within retention
LIVE = "hk-test-live"


class NoQueues:
    def ensure_dlq_policy(self):
        pass

    def queues(self):
        return []


@pytest_asyncio.fixture
async def pool(monkeypatch):
    pool = await asyncpg.create_pool(DSN, min_size=1, max_size=2)
    async with pool.acquire() as conn:
        test_ids = "project_id IN (SELECT id FROM projects WHERE name LIKE 'hk-test-%')"
        await conn.execute(f"DELETE FROM dpapi.domain_backup_keys WHERE {test_ids}")  # noqa: S608  # constant
        await conn.execute(f"DELETE FROM project_keys WHERE {test_ids}")  # noqa: S608  # constant
        await conn.execute("DELETE FROM dapr.dapr_state WHERE key LIKE 'hk-test-%'")
        await conn.execute(f"DELETE FROM files WHERE {test_ids}")  # noqa: S608  # constant
        await conn.execute("DELETE FROM projects WHERE name LIKE 'hk-test-%'")  # its expunge runs go with it
        for name, ended_days_ago, retention in ((DUE, 10, 5), (EXTENDED, 10, 30), (LIVE, -30, 5)):
            project_id = await conn.fetchval(
                "INSERT INTO projects (name, starts_at, ends_at, raw_retention_days, retained_retention_days) "
                "VALUES ($1, $2, $3, $4, $4) RETURNING id",
                name,
                NOW - timedelta(days=100),
                NOW - timedelta(days=ended_days_ago),
                retention,
            )
            await conn.execute(
                "INSERT INTO files (object_id, agent_id, source, project_id, timestamp, path) "
                "VALUES ($1, 'agent', 'host://test', $2, $3, '/x')",
                uuid.uuid4(),
                project_id,
                NOW,
            )
            await conn.execute(
                "INSERT INTO dpapi.domain_backup_keys (project_id, guid, key_data) VALUES ($1, $2, $3)",
                project_id,
                str(uuid.uuid4()),
                b"key",
            )
            await conn.execute(
                "INSERT INTO project_keys (project_id, wrapped_key) VALUES ($1, $2)", project_id, b"wrapped"
            )
            # A workflow's state, under a key that carries the project's id
            await conn.execute(
                "INSERT INTO dapr.dapr_state (key, value) VALUES ($1, $2)",
                f"hk-test-wf||ENRICH.{project_id}.x||state",
                b"{}",
            )
    storage = AsyncMock()
    storage.delete_project_objects.return_value = (0, 0)
    storage.project_has_objects.return_value = False
    monkeypatch.setattr(hk, "invoke_expunge", lambda app_id, project_id, port: ExpungeResult())
    monkeypatch.setattr(hk, "_management", AsyncMock(return_value=NoQueues()))
    settings = hk.get_settings().model_dump()  # the defaults, CLEANUP_SCHEDULE "*/5 * * * *" among them
    overrides = {"llm_enabled": False, "enable_mounted_containers": False, "dapr_http_port": 3500}
    monkeypatch.setattr(hk, "get_settings", lambda: SimpleNamespace(**{**settings, **overrides}))
    monkeypatch.setattr(hk, "OBJECT_SETTLE_SECONDS", 0)
    # A run holds up to three at once: the cleanup lock, a project's lock and its work
    service = await asyncpg.create_pool(SERVICE_DSN, min_size=1, max_size=4)
    monkeypatch.setattr(hk, "db_pool", service)
    monkeypatch.setattr(hk, "storage", storage)
    monkeypatch.setattr(hk, "is_initialized", True)
    yield pool
    await service.close()
    await pool.close()


async def clear_status(pool) -> None:
    async with pool.acquire() as conn:
        await conn.execute("DELETE FROM housekeeping_status")


async def snapshot(pool) -> dict[str, tuple]:
    """Per project: state, files, DPAPI keys, object keys, workflow state."""
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            """
            SELECT name, state,
                   (SELECT count(*) FROM files f WHERE f.project_id = p.id) AS files,
                   (SELECT count(*) FROM dpapi.domain_backup_keys k WHERE k.project_id = p.id) AS keys,
                   (SELECT count(*) FROM project_keys o WHERE o.project_id = p.id) AS object_keys,
                   (SELECT count(*) FROM dapr.dapr_state d WHERE d.key LIKE '%' || p.id::text || '%') AS workflow_state
            FROM projects p WHERE name LIKE 'hk-test-%'
            """
        )
    return {r["name"]: (r["state"], r["files"], r["keys"], r["object_keys"], r["workflow_state"]) for r in rows}


# A project's raw-stage expunge run, by the project's name
RUN_BY_NAME = (
    "SELECT * FROM project_expunge_runs WHERE project_id = (SELECT id FROM projects WHERE name = $1) AND stage = 'raw'"
)
KEPT = ("active", 1, 1, 1, 1)
GONE = (0, 0, 0, 0)


@pytest.mark.asyncio
async def test_only_the_project_past_its_retention_is_expunged(pool):
    await hk.run_cleanup_job()
    # One run goes through every step and verifies the stage
    assert await snapshot(pool) == {DUE: ("raw_expunged", *GONE), EXTENDED: KEPT, LIVE: KEPT}
    async with pool.acquire() as conn:
        run = await conn.fetchrow(RUN_BY_NAME, DUE)
    assert run["verified_at"] is not None and run["finished_at"] is not None
    assert run["step"] == hk.STEP_DONE and run["attempts"] == 1 and run["last_error_class"] is None
    async with pool.acquire() as conn:
        due_id = await conn.fetchval("SELECT id FROM projects WHERE name = $1", DUE)
    assert {call.args[0] for call in hk.storage.delete_project_objects.await_args_list} == {due_id}

    # Retained retention equals raw retention here, so the next run claims the retained stage and finishes it
    await hk.run_cleanup_job()
    assert await snapshot(pool) == {DUE: ("expunged", *GONE), EXTENDED: KEPT, LIVE: KEPT}  # the project row stays


@pytest.mark.asyncio
async def test_a_failed_step_is_resumed_on_the_next_run(pool):
    hk.storage.delete_project_objects.return_value = (1, 1)
    await hk.run_cleanup_job()
    async with pool.acquire() as conn:
        run = await conn.fetchrow(RUN_BY_NAME, DUE)
    assert (run["step"], run["last_error_class"], run["verified_at"]) == ("objects", "ObjectsRemain", None)
    # The steps before it are done; the key is kept until the objects are gone
    assert await snapshot(pool) == {DUE: ("expunging_raw", 0, 0, 1, 0), EXTENDED: KEPT, LIVE: KEPT}

    hk.storage.delete_project_objects.return_value = (0, 0)
    await hk.run_cleanup_job()
    assert (await snapshot(pool))[DUE] == ("raw_expunged", *GONE)
    async with pool.acquire() as conn:
        run = await conn.fetchrow(RUN_BY_NAME, DUE)
    assert run["attempts"] == 2 and run["verified_at"] is not None and run["last_error_class"] is None


@pytest.mark.asyncio
async def test_a_project_locked_by_another_run_is_left_alone(pool):
    async with pool.acquire() as conn:
        await conn.execute("UPDATE projects SET state = 'expunging_raw' WHERE name = $1", DUE)
        project_id = await conn.fetchval("SELECT id FROM projects WHERE name = $1", DUE)
        await conn.execute("SELECT pg_advisory_lock($1)", hk._lock_key(project_id))
        try:
            assert await hk.expunge_project(project_id, "raw") is False
        finally:
            await conn.execute("SELECT pg_advisory_unlock($1)", hk._lock_key(project_id))
    assert (await snapshot(pool))[DUE] == ("expunging_raw", 1, 1, 1, 1)


@pytest.mark.asyncio
async def test_an_expunged_project_takes_no_more_data_nor_a_new_key(pool):
    from common.project_gate import is_closed_project_error

    await hk.run_cleanup_job()  # claims DUE and expunges it
    async with pool.acquire() as conn:
        with pytest.raises(asyncpg.PostgresError) as late:  # work that was still running writes a result
            await conn.execute(
                "INSERT INTO files (object_id, agent_id, source, project_id, timestamp, path) "
                "SELECT $1, 'agent', 'host://test', id, now(), '/late' FROM projects WHERE name = $2",
                uuid.uuid4(),
                DUE,
            )
        assert is_closed_project_error(late.value)
        assert DUE not in str(late.value)  # the message ends up in logs
        # A project that has only ended still takes the results of work in progress
        await conn.execute(
            "INSERT INTO files (object_id, agent_id, source, project_id, timestamp, path) "
            "SELECT $1, 'agent', 'host://test', id, now(), '/late' FROM projects WHERE name = $2",
            uuid.uuid4(),
            EXTENDED,
        )
        # Nor can a new object key be made for it: its objects stay unreadable
        with pytest.raises(asyncpg.PostgresError) as key:
            await conn.execute(
                "INSERT INTO project_keys (project_id, wrapped_key) SELECT id, $2 FROM projects WHERE name = $1",
                DUE,
                b"wrapped",
            )
        assert is_closed_project_error(key.value)


@pytest.mark.asyncio
async def test_moving_the_end_date_before_the_claim_keeps_the_data(pool):
    async with pool.acquire() as conn:
        await conn.execute("UPDATE projects SET ends_at = $2 WHERE name = $1", DUE, NOW + timedelta(days=1))
    await hk.run_cleanup_job()
    assert (await snapshot(pool))[DUE] == KEPT


@pytest.mark.asyncio
async def test_all_mode_deletes_every_projects_data_and_keeps_the_projects(pool, monkeypatch):
    monkeypatch.setattr(hk, "_WIPE_ROUNDS", 1)
    hk.storage.delete_objects_modified_before.return_value = (0, 0)
    await hk.run_cleanup_job(wipe_all=True)
    # The projects go on, with their keys (workflow state is the workflow owners' to clear)
    assert await snapshot(pool) == dict.fromkeys((DUE, EXTENDED, LIVE), ("active", 0, 0, 1, 1))


@pytest.mark.asyncio
async def test_a_run_while_another_replica_holds_the_cleanup_lock_skips_its_turn(pool):
    await clear_status(pool)
    before = await snapshot(pool)
    async with pool.acquire() as other_replica:
        assert await other_replica.fetchval("SELECT pg_try_advisory_lock($1, $2)", *hk.CLEANUP_LOCK)
        try:
            await hk.run_cleanup_job()
        finally:
            await other_replica.execute("SELECT pg_advisory_unlock($1, $2)", *hk.CLEANUP_LOCK)
    assert await snapshot(pool) == before  # DUE is still there
    async with pool.acquire() as conn:
        assert await conn.fetchval("SELECT count(*) FROM housekeeping_status") == 0


@pytest.mark.asyncio
async def test_a_run_records_its_success_and_the_status_reads_fresh(pool):
    await clear_status(pool)
    await hk.note_run("registered")
    await hk.run_cleanup_job()
    async with pool.acquire() as conn:
        row = await conn.fetchrow("SELECT * FROM housekeeping_status")
        # The lock is free again for the next run, whichever replica it is
        assert await conn.fetchval("SELECT pg_try_advisory_lock($1, $2)", *hk.CLEANUP_LOCK)
        await conn.execute("SELECT pg_advisory_unlock($1, $2)", *hk.CLEANUP_LOCK)
    assert row["last_succeeded_at"] >= row["last_started_at"] >= row["first_seen_at"]
    status = await hk.cleanup_status()
    assert status["stale"] is False and status["age_seconds"] < 60
    assert status["stale_after_seconds"] == int(hk.stale_after("*/5 * * * *").total_seconds())

    # A replica starting later leaves the record as it is
    await hk.note_run("registered")
    async with pool.acquire() as conn:
        assert dict(await conn.fetchrow("SELECT * FROM housekeeping_status")) == dict(row)

    # Its last success long ago: stale, as the alert and verify.sh see it
    async with pool.acquire() as conn:
        await conn.execute("UPDATE housekeeping_status SET last_succeeded_at = now() - interval '1 day'")
    assert (await hk.cleanup_status())["stale"] is True
