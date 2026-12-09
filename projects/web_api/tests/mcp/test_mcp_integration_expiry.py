"""The expiry timer's pass (web_api/mcp/expiry.py) against a real PostgreSQL: two passes at once (two web-api processes
or replicas) end each overdue action once and publish it once; an upload that never came expires too; a database
without the mcp_actions table is survived.

Needs the database variables of mcp_pg.py.
"""

import asyncio
import threading
import uuid
from contextlib import contextmanager
from contextvars import ContextVar

import mcp_pg
import psycopg
import pytest
from mcp_pg import OWNER_URL, needs_postgres
from psycopg_pool import ConnectionPool
from web_api.mcp import actions, expiry

pytestmark = needs_postgres

WHICH: ContextVar[int] = ContextVar("which", default=0)


@pytest.fixture(scope="module")
def pg():
    with mcp_pg.harness() as h:
        yield h


@contextmanager
def owner():
    conn = psycopg.connect(OWNER_URL, autocommit=True)
    try:
        yield conn
    finally:
        conn.close()


def overdue(pg, count: int, *, status: str = "pending", tool: str = "create_finding") -> list[int]:
    """COUNT actions of user a in project A whose time is up, written straight into the table."""
    with owner() as conn:
        return [
            conn.execute(
                "INSERT INTO mcp_actions (tool_name, arguments, summary, user_id, username, principal_kind, "
                "credential_kind, project, policy, status, expires_at, upload_token_hash) VALUES (%s, %s, 's', %s, %s, "
                "'user', 'api', %s, %s, %s, now() - interval '1 minute', %s) RETURNING id",
                (
                    tool,
                    '{"object_id": "x", "secret": "s3cret"}',
                    pg.world.users["a"],
                    f"mcpit-a-{pg.world.tag}",
                    pg.world.a.name,
                    "auto" if status == "awaiting_upload" else "approve",
                    status,
                    uuid.uuid4().hex * 2 if status == "awaiting_upload" else None,
                ),
            ).fetchone()[0]
            for _ in range(count)
        ]


def statuses(ids: list[int]) -> dict[int, tuple]:
    with owner() as conn:
        rows = conn.execute(
            "SELECT id, status, upload_token_hash FROM mcp_actions WHERE id = ANY(%s)", (ids,)
        ).fetchall()
    return {r[0]: (r[1], r[2]) for r in rows}


def test_two_passes_at_once_end_each_action_once_and_publish_it_once(pg, monkeypatch):
    ids = overdue(pg, 60)
    published: list[int] = []
    lock = threading.Lock()

    async def publish(action):
        with lock:
            published.append(action.id)

    monkeypatch.setattr(actions, "publish_decided", publish)
    # Each pass with its own pool, as two processes would have; both start together
    pools = [ConnectionPool(OWNER_URL, min_size=1, max_size=1, open=True) for _ in range(2)]
    start = threading.Barrier(2)
    ended: list[list[int]] = [[], []]
    # Each pass's database work (in asyncio.to_thread, which carries the context along) uses its own pool
    monkeypatch.setattr(actions, "_owner_pool", lambda: pools[WHICH.get()])

    def worker(n):
        WHICH.set(n)
        start.wait()
        ended[n] = [a.id for a in asyncio.run(expiry.expire_once({}))]

    threads = [threading.Thread(target=worker, args=(n,), name=f"expiry-{n}") for n in range(2)]
    try:
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    finally:
        for p in pools:
            p.close()
    mine = set(ids)
    both = [i for i in ended[0] + ended[1] if i in mine]
    assert sorted(both) == sorted(ids)  # every one ended, none twice
    assert sorted(i for i in published if i in mine) == sorted(ids)  # and published once
    assert {s for s, _h in statuses(ids).values()} == {"expired"}


def test_a_pass_skips_the_rows_another_pass_holds_and_does_not_wait_for_them(pg, monkeypatch):
    """What makes two passes safe: rows another transaction holds are skipped (not waited for, not ended twice)."""
    ids = overdue(pg, 6)
    monkeypatch.setattr(actions, "publish_decided", lambda action: asyncio.sleep(0))
    with psycopg.connect(OWNER_URL) as holder:  # one transaction, open until the block ends
        holder.execute("SELECT id FROM mcp_actions WHERE id = ANY(%s) FOR UPDATE", (ids[:3],))
        first = {a.id for a in asyncio.run(expiry.expire_once({}))} & set(ids)
        assert first == set(ids[3:])
    second = {a.id for a in asyncio.run(expiry.expire_once({}))} & set(ids)
    assert second == set(ids[:3])
    assert {s for s, _h in statuses(ids).values()} == {"expired"}


def test_an_upload_that_never_came_expires_and_its_token_is_cleared(pg, monkeypatch):
    ids = overdue(pg, 1, status="awaiting_upload", tool="add_transform")
    monkeypatch.setattr(actions, "publish_decided", lambda action: asyncio.sleep(0))
    ended = asyncio.run(expiry.expire_once({}))
    assert ids[0] in [a.id for a in ended]
    assert statuses(ids)[ids[0]] == ("expired", None)


def test_a_database_without_the_table_is_survived(pg, monkeypatch):
    """The table missing (an older database): expire_due fails with UndefinedTable, which the pass logs once."""
    missing = f"mcp_actions_missing_{uuid.uuid4().hex[:8]}"
    monkeypatch.setattr(actions, "_DUE", actions._DUE.replace("mcp_actions", missing))
    state: dict = {}
    assert asyncio.run(expiry.expire_once(state)) == []
    assert state["no_table"] is True
    assert asyncio.run(expiry.expire_once(state)) == []
