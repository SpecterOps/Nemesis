"""Agent runs, batches, spend and MCP actions cleanup against a real Postgres with the Nemesis schema (opt-in).

Run with a throwaway database named "enrichment" that has infra/postgres/01-schema.sql loaded (see
test_dpapi_cleanup_postgres.py), e.g.
    NEMESIS_HOUSEKEEPING_TEST_POSTGRES_DSN=postgresql://postgres:test@127.0.0.1:55432/enrichment uv run pytest -q
Set NEMESIS_HOUSEKEEPING_TEST_SERVICE_DSN as well (nemesis_housekeeping's URL, once it has a password) to run
housekeeping's own queries as its role.
The cleanups work on the whole tables, so don't point it at a database whose agent rows you want to keep.

Runs, batches and actions are project data as well: they go with their project (the last tests here).
"""

import json
import os
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import asyncpg
import housekeeping.main as hk
import pytest
import pytest_asyncio

DSN = os.getenv("NEMESIS_HOUSEKEEPING_TEST_POSTGRES_DSN")
# Housekeeping's own connection string (nemesis_housekeeping) for the code under test; the owner's when not given
SERVICE_DSN = os.getenv("NEMESIS_HOUSEKEEPING_TEST_SERVICE_DSN") or DSN
pytestmark = pytest.mark.skipif(not DSN, reason="NEMESIS_HOUSEKEEPING_TEST_POSTGRES_DSN not set")

NOW = datetime.now(UTC)
OLD = NOW - timedelta(days=hk.get_settings().default_expiration_days + 5)
RECENT = NOW - timedelta(days=1)
PROJECT = "hk-test-agents"


class Db:
    """The pool housekeeping uses and the test's project (every run, batch and action has one)."""

    def __init__(self, pool: asyncpg.Pool, project_id: uuid.UUID):
        self.pool = pool
        self.project_id = project_id

    def acquire(self):
        return self.pool.acquire()


@pytest_asyncio.fixture
async def pool(monkeypatch):
    pool = await asyncpg.create_pool(DSN, min_size=1, max_size=2)
    async with pool.acquire() as conn:
        mine = "project_id IN (SELECT id FROM projects WHERE name = $1)"
        for table in ("chat_sessions", "mcp_actions", "agent_runs", "agent_batches", "findings", "files_enriched"):
            await conn.execute(f"DELETE FROM {table} WHERE {mine}", PROJECT)  # noqa: S608  # constant names
        await conn.execute("DELETE FROM agent_spend WHERE agent_name LIKE 'hk-test-%'")
        await conn.execute("DELETE FROM auth.users WHERE username = 'hk-test-chat'")
        await conn.execute("DELETE FROM agent_definitions WHERE name LIKE 'hk-test-%'")
        await conn.execute("DELETE FROM projects WHERE name = $1", PROJECT)
        project_id = await conn.fetchval(
            "INSERT INTO projects (name, starts_at, ends_at) VALUES ($1, $2, $3) RETURNING id",
            PROJECT,
            NOW - timedelta(days=1),
            NOW + timedelta(days=30),
        )
    # A run holds up to three at once: the cleanup lock, a project's lock and its work
    service = await asyncpg.create_pool(SERVICE_DSN, min_size=1, max_size=4)
    monkeypatch.setattr(hk, "db_pool", service)
    yield Db(pool, project_id)
    await service.close()
    async with pool.acquire() as conn:  # leave nothing behind for the other suites (the project can't be deleted else)
        for table in ("chat_sessions", "mcp_actions", "agent_runs", "agent_batches"):
            await conn.execute(f"DELETE FROM {table} WHERE project_id = $1", project_id)  # noqa: S608  # constants
        await conn.execute("DELETE FROM auth.users WHERE username = 'hk-test-chat'")
    await pool.close()


async def add_file(pool) -> tuple[uuid.UUID, int]:
    """A file with one finding: (object_id, finding_id)."""
    object_id = uuid.uuid4()
    async with pool.acquire() as conn:
        await conn.execute(
            "INSERT INTO files_enriched (object_id, agent_id, source, project_id, timestamp, path, file_name, "
            "size, magic_type, mime_type, is_plaintext, is_container, hashes) VALUES ($1, 'a', 'host://x', $2, now(), "
            "'/x.txt', 'x.txt', 1, 'text', 'text/plain', true, false, '{}')",
            object_id,
            pool.project_id,
        )
        finding_id = await conn.fetchval(
            "INSERT INTO findings (finding_name, category, severity, object_id, project_id, origin_type, origin_name, "
            "raw_data, data) VALUES ('f', 'misc', 1, $1, $2, 'manual', 'test', '{}', '[]') RETURNING finding_id",
            object_id,
            pool.project_id,
        )
    return object_id, finding_id


async def add_run(pool, status="succeeded", created_at=OLD, finished_at=OLD, **columns) -> uuid.UUID:
    values = {
        "agent_name": "hk-test-agent",
        "definition_snapshot": "{}",
        "trigger_type": "manual",
        "started_by": "tester",
        "principal_user_id": uuid.uuid4(),
        "project_id": pool.project_id,
        "status": status,
        "created_at": created_at,
        "finished_at": finished_at,
        **columns,
    }
    names = ", ".join(values)
    marks = ", ".join(f"${i}" for i in range(1, len(values) + 1))
    async with pool.acquire() as conn:
        sql = f"INSERT INTO agent_runs ({names}) VALUES ({marks}) RETURNING id"  # noqa: S608  # test column names
        return await conn.fetchval(sql, *values.values())


async def add_batch(pool, created_at=OLD) -> uuid.UUID:
    async with pool.acquire() as conn:
        return await conn.fetchval(
            "INSERT INTO agent_batches (agent_name, started_by, principal_user_id, project_id, selection, created_at) "
            "VALUES ('hk-test-agent', 'tester', $1, $2, '{}', $3) RETURNING id",
            uuid.uuid4(),
            pool.project_id,
            created_at,
        )


async def add_action(pool, status="executed", created_at=OLD, decided_at=OLD, executed_at=None, agent_run_id=None):
    async with pool.acquire() as conn:
        return await conn.fetchval(
            "INSERT INTO mcp_actions (tool_name, arguments, summary, user_id, username, principal_kind, "
            "credential_kind, client_label, agent_name, agent_run_id, project_id, policy, status, decided_by_user_id, "
            "decided_by, decided_at, decision_note, executed_at, result, error, downstream_ref, created_at) "
            "VALUES ('triage_finding', $1, 'Triage 1 finding: from the file', $2, 'alice', 'user', 'session', 'cli', "
            "'hk-test-agent', $3, $4, 'approve', $5, $6, 'boss', $7, 'note from the file', $8, $9, 'error text', "
            "$10, $11) RETURNING id",
            json.dumps({"finding_ids": [1], "explanation": "text from the file"}),
            uuid.uuid4(),
            agent_run_id,
            pool.project_id,
            status,
            uuid.uuid4() if decided_at else None,
            decided_at,
            executed_at,
            json.dumps({"ok": True}),
            json.dumps({"workflow": "wf"}),
            created_at,
        )


async def ids(pool, table) -> set:
    async with pool.acquire() as conn:
        rows = await conn.fetch(f"SELECT id FROM {table} WHERE project_id = $1", pool.project_id)  # noqa: S608
        return {r["id"] for r in rows}


async def action_row(pool, action_id) -> dict:
    async with pool.acquire() as conn:
        return dict(await conn.fetchrow("SELECT * FROM mcp_actions WHERE id = $1", action_id))


# --- runs and batches ------------------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_runs_about_nothing_go_once_over_for_the_retention_and_everything_else_stays(pool):
    object_id, finding_id = await add_file(pool)
    old_done = await add_run(pool)
    old_failed = await add_run(pool, status="failed")
    old_cancelled_never_started = await add_run(pool, status="cancelled", finished_at=None)
    recent_done = await add_run(pool, finished_at=RECENT)
    finished_lately_started_long_ago = await add_run(pool, created_at=OLD, finished_at=RECENT)
    old_queued = await add_run(pool, status="queued", finished_at=None)
    old_running = await add_run(pool, status="running", finished_at=None)
    on_file = await add_run(pool, object_id=object_id)
    on_finding = await add_run(pool, finding_id=finding_id)

    assert await hk.delete_expired_agent_runs() is True

    assert await ids(pool, "agent_runs") == {
        recent_done, finished_lately_started_long_ago, old_queued, old_running, on_file, on_finding,
    }  # fmt: skip
    assert not {old_done, old_failed, old_cancelled_never_started} & await ids(pool, "agent_runs")


@pytest.mark.asyncio
async def test_every_run_and_batch_has_a_project(pool):
    with pytest.raises(asyncpg.NotNullViolationError):
        await add_run(pool, project_id=None)
    with pytest.raises(asyncpg.ForeignKeyViolationError):
        await add_run(pool, project_id=uuid.uuid4())
    async with pool.acquire() as conn:
        with pytest.raises(asyncpg.NotNullViolationError):
            await conn.execute(
                "INSERT INTO agent_batches (agent_name, started_by, principal_user_id, selection) "
                "VALUES ('hk-test-agent', 'tester', $1, '{}')",
                uuid.uuid4(),
            )


@pytest.mark.asyncio
async def test_a_deleted_run_leaves_its_actions_and_children(pool):
    parent = await add_run(pool)
    child = await add_run(pool, status="queued", finished_at=None, parent_run_id=parent, depth=1)
    action_id = await add_action(pool, status="pending", decided_at=None, agent_run_id=parent)

    assert await hk.delete_expired_agent_runs() is True

    assert await ids(pool, "agent_runs") == {child}
    async with pool.acquire() as conn:
        assert await conn.fetchval("SELECT parent_run_id FROM agent_runs WHERE id = $1", child) is None
    assert (await action_row(pool, action_id))["agent_run_id"] is None


@pytest.mark.asyncio
async def test_batches_go_when_empty_or_old_with_nothing_left_to_run(pool):
    empty = await add_batch(pool, created_at=RECENT)
    old_finished = await add_batch(pool)
    finished_run = await add_run(pool, batch_id=old_finished, finished_at=RECENT, priority=2)
    object_id, _finding_id = await add_file(pool)
    old_file_run = await add_run(
        pool, batch_id=old_finished, object_id=object_id, priority=2
    )  # old, finished, on a file
    old_with_queued = await add_batch(pool)
    queued_run = await add_run(pool, batch_id=old_with_queued, status="queued", finished_at=None, priority=2)
    recent = await add_batch(pool, created_at=RECENT)
    recent_run = await add_run(pool, batch_id=recent, finished_at=RECENT, priority=2)
    emptied = await add_batch(pool, created_at=RECENT)
    await add_run(pool, batch_id=emptied, priority=2)  # old and finished: deleted first, leaving the batch empty

    assert await hk.delete_expired_agent_runs() is True

    assert await ids(pool, "agent_batches") == {old_with_queued, recent}
    assert not {empty, old_finished, emptied} & await ids(pool, "agent_batches")
    # deleting the old batch only detached its runs: each follows its own rule (the recent one and the one about a
    # file that still exists both stay); the others' runs stay in their batches
    assert await ids(pool, "agent_runs") == {queued_run, recent_run, finished_run, old_file_run}
    async with pool.acquire() as conn:
        detached = await conn.fetch(
            "SELECT id FROM agent_runs WHERE id = ANY($1::uuid[]) AND batch_id IS NULL", [finished_run, old_file_run]
        )
    assert {r["id"] for r in detached} == {finished_run, old_file_run}


# --- MCP actions -----------------------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_old_decided_actions_lose_their_content_and_keep_their_record(pool):
    stripped = {status: await add_action(pool, status=status) for status in hk._DECIDED_ACTION_STATUSES}
    executed_long_ago_undecided = await add_action(pool, decided_at=None, executed_at=OLD, created_at=OLD)
    decided_lately = await add_action(pool, decided_at=RECENT, created_at=OLD)
    pending = await add_action(pool, status="pending", decided_at=None)
    running = await add_action(pool, status="pending", decided_at=OLD)  # approved and still running
    awaiting_upload = await add_action(pool, status="awaiting_upload", decided_at=None)

    assert await hk.strip_expired_mcp_actions() is True

    for status, action_id in stripped.items():
        row = await action_row(pool, action_id)
        assert row["status"] == status
        assert json.loads(row["arguments"]) == {} and row["summary"] == "[expired]"
        assert row["decision_note"] is None and row["result"] is None and row["error"] is None
        assert row["downstream_ref"] is None and row["content_expired_at"] is not None
        # the audit trail
        assert (row["username"], row["principal_kind"], row["credential_kind"], row["client_label"]) == (
            "alice", "user", "session", "cli"
        )  # fmt: skip
        assert (row["agent_name"], row["tool_name"], row["policy"], row["project_id"], row["decided_by"]) == (
            "hk-test-agent", "triage_finding", "approve", pool.project_id, "boss"
        )  # fmt: skip
        assert row["decided_at"] == OLD and row["created_at"] == OLD and row["user_id"] is not None
    assert (await action_row(pool, executed_long_ago_undecided))["content_expired_at"] is not None
    for untouched in (decided_lately, pending, running, awaiting_upload):
        row = await action_row(pool, untouched)
        assert row["content_expired_at"] is None, row["status"]
        assert row["summary"] != "[expired]" and json.loads(row["arguments"])["explanation"] == "text from the file"


@pytest.mark.asyncio
async def test_an_action_is_stripped_once(pool):
    action_id = await add_action(pool)
    assert await hk.strip_expired_mcp_actions() is True
    first = (await action_row(pool, action_id))["content_expired_at"]
    assert await hk.strip_expired_mcp_actions() is True
    assert (await action_row(pool, action_id))["content_expired_at"] == first


@pytest.mark.asyncio
async def test_actions_of_a_project_being_deleted_are_left_for_its_deletion(pool):
    action_id = await add_action(pool)
    async with pool.acquire() as conn:
        await conn.execute("UPDATE projects SET state = 'expunging_raw' WHERE id = $1", pool.project_id)

    assert await hk.strip_expired_mcp_actions() is True  # the closed project's rows refuse every change

    assert (await action_row(pool, action_id))["content_expired_at"] is None


# --- spend -----------------------------------------------------------------------------------------------------------


async def add_spend(pool, age: timedelta) -> int:
    async with pool.acquire() as conn:
        return await conn.fetchval(
            "INSERT INTO agent_spend (agent_name, run_id, cost, created_at) VALUES ('hk-test-agent', $1, 0.5, $2) "
            "RETURNING id",
            uuid.uuid4(),
            NOW - age,
        )


async def spend_ids(pool) -> set:
    async with pool.acquire() as conn:
        return {r["id"] for r in await conn.fetch("SELECT id FROM agent_spend WHERE agent_name = 'hk-test-agent'")}


@pytest.mark.asyncio
async def test_spend_is_kept_30_days_without_longer_budgets(pool):
    recent, month_old = await add_spend(pool, timedelta(days=10)), await add_spend(pool, timedelta(days=29))
    old = await add_spend(pool, timedelta(days=31))
    assert await hk.trim_agent_spend() is True
    assert await spend_ids(pool) == {recent, month_old}
    assert old not in await spend_ids(pool)


@pytest.mark.asyncio
async def test_spend_is_kept_for_the_longest_budget_duration(pool):
    async with pool.acquire() as conn:
        for name, budget in (
            ("hk-test-short", {"budget_duration": "7d"}),
            ("hk-test-long", {"budget_duration": "90d"}),
        ):
            await conn.execute(
                "INSERT INTO agent_definitions (name, display_name, input_kind, budget) VALUES ($1, 'T', 'text', $2)",
                name,
                json.dumps(budget),
            )
    kept = await add_spend(pool, timedelta(days=60))
    gone = await add_spend(pool, timedelta(days=95))
    assert await hk.trim_agent_spend() is True
    assert await spend_ids(pool) == {kept}
    assert gone not in await spend_ids(pool)


# --- with the project, and the reset -----------------------------------------------------------------------------------


async def _everything(pool):
    """A recent run of each kind, a batch, an action and some spend: (project rows by table, spend)."""
    object_id, finding_id = await add_file(pool)
    batch = await add_batch(pool, created_at=RECENT)
    runs = {
        await add_run(pool, finished_at=RECENT),
        await add_run(pool, status="queued", finished_at=None, created_at=RECENT, batch_id=batch, priority=2),
        await add_run(pool, status="running", finished_at=None, created_at=RECENT, object_id=object_id),
        await add_run(pool, finished_at=RECENT, finding_id=finding_id),
    }
    action = await add_action(pool, status="pending", decided_at=None, created_at=RECENT, agent_run_id=min(runs))
    spend = await add_spend(pool, timedelta(days=1))
    return {"agent_runs": runs, "agent_batches": {batch}, "mcp_actions": {action}}, spend


@pytest.mark.asyncio
async def test_a_projects_runs_batches_and_actions_go_with_it_whatever_their_state(pool):
    rows, spend = await _everything(pool)
    for table, expected in rows.items():
        assert await ids(pool, table) == expected
    async with pool.acquire() as conn:
        await conn.execute("UPDATE projects SET state = 'expunging_raw' WHERE id = $1", pool.project_id)

    assert await hk.delete_project_rows(pool.project_id) is not None

    assert await hk.tables_with_rows(pool.project_id) == []
    for table in rows:
        assert await ids(pool, table) == set()
    assert spend in await spend_ids(pool)


@pytest.mark.asyncio
async def test_the_reset_deletes_every_run_and_keeps_spend(pool):
    """Deletes the agent rows of every project: only for a throwaway database (as the module says)."""
    rows, spend = await _everything(pool)

    assert await hk.delete_project_rows(None) is not None

    for table in rows:
        assert await ids(pool, table) == set()
    assert spend in await spend_ids(pool)


# --- chats ------------------------------------------------------------------------------------------------------------


async def add_chat(pool, updated_at=OLD, run_id=None) -> uuid.UUID:
    """A chat of the test user with one turn (naming run_id, if given)."""
    async with pool.acquire() as conn:
        user_id = await conn.fetchval("SELECT id FROM auth.users WHERE username = 'hk-test-chat'")
        if user_id is None:
            user_id = await conn.fetchval(
                "INSERT INTO auth.users (username, password_hash) VALUES ('hk-test-chat', 'x') RETURNING id"
            )
        project_id = pool.project_id
        session_id = await conn.fetchval(
            "INSERT INTO chat_sessions (user_id, project_id, created_at, updated_at) VALUES ($1, $2, $3, $3) "
            "RETURNING id",
            user_id,
            project_id,
            updated_at,
        )
        await conn.execute(
            "INSERT INTO chat_messages (session_id, project_id, sequence, status, message, run_id) "
            "VALUES ($1, $2, 1, 'succeeded', 'hello', $3)",
            session_id,
            project_id,
            run_id,
        )
    return session_id


async def chat_ids(pool) -> set:
    return await ids(pool, "chat_sessions")


async def message_count(pool) -> int:
    async with pool.acquire() as conn:
        return await conn.fetchval("SELECT count(*) FROM chat_messages WHERE project_id = $1", pool.project_id)


def chat_run(pool, **columns):
    return add_run(pool, trigger_type="chat", **columns)


@pytest.mark.asyncio
async def test_an_old_chat_goes_with_its_messages_and_the_runs_of_its_turns(pool):
    run = await chat_run(pool)
    await add_chat(pool, run_id=run)
    unrelated = await add_run(pool)  # a run of another kind, finished long ago, kept by this rule

    assert await hk.delete_expired_chats() is True

    assert await chat_ids(pool) == set() and await message_count(pool) == 0
    assert await ids(pool, "agent_runs") == {unrelated}


@pytest.mark.asyncio
async def test_a_recent_chat_stays(pool):
    run = await chat_run(pool, created_at=RECENT, finished_at=RECENT)
    recent = await add_chat(pool, updated_at=RECENT, run_id=run)

    assert await hk.delete_expired_chats() is True

    assert await chat_ids(pool) == {recent} and await message_count(pool) == 1
    assert await ids(pool, "agent_runs") == {run}


@pytest.mark.asyncio
async def test_a_chat_with_a_turn_in_progress_stays(pool):
    # a running turn some message names
    running = await chat_run(pool, status="running", finished_at=None)
    named = await add_chat(pool, run_id=running)
    # a running turn no message names yet: its input holds the session id
    finished = await chat_run(pool)
    unnamed = await add_chat(pool, run_id=finished)
    in_progress = await chat_run(
        pool, status="running", finished_at=None, input=json.dumps({"session_id": str(unnamed)})
    )
    # a chat with nothing going on
    done = await chat_run(pool)
    idle = await add_chat(pool, run_id=done)

    assert await hk.delete_expired_chats() is True

    assert await chat_ids(pool) == {named, unnamed}
    assert idle not in await chat_ids(pool)
    assert await ids(pool, "agent_runs") == {running, finished, in_progress}


@pytest.mark.asyncio
async def test_retention_zero_deletes_nothing(pool, monkeypatch):
    run = await chat_run(pool)
    chat = await add_chat(pool, run_id=run)
    monkeypatch.setattr(hk, "get_settings", lambda: SimpleNamespace(chat_retention_days=0))

    assert await hk.delete_expired_chats() is True

    assert await chat_ids(pool) == {chat} and await ids(pool, "agent_runs") == {run}


@pytest.mark.asyncio
async def test_a_chat_of_a_project_being_expunged_is_left_alone(pool):
    run = await chat_run(pool)
    chat = await add_chat(pool, run_id=run)
    async with pool.acquire() as conn:
        await conn.execute("UPDATE projects SET state = 'expunging_raw' WHERE id = $1", pool.project_id)

    try:
        assert await hk.delete_expired_chats() is True
        assert await chat_ids(pool) == {chat} and await ids(pool, "agent_runs") == {run}
    finally:
        async with pool.acquire() as conn:
            await conn.execute("UPDATE projects SET state = 'active' WHERE id = $1", pool.project_id)


@pytest.mark.asyncio
async def test_a_chat_run_still_to_finish_is_kept_when_its_chat_goes(pool):
    queued = await chat_run(pool, status="queued", finished_at=None)
    await add_chat(pool, run_id=queued)

    assert await hk.delete_expired_chats() is True

    # the chat has a queued turn named by a message: nothing goes
    assert len(await chat_ids(pool)) == 1 and await ids(pool, "agent_runs") == {queued}
