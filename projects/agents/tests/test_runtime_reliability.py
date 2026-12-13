"""Agent runtime failures and recovery with mocked database operations."""

import asyncio
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import psycopg
import pytest
from agents import runtime
from agents.dispatcher import Dispatcher
from agents.settings import RuntimeSettings
from agents.worker import Worker

pytestmark = pytest.mark.asyncio


async def test_renewal_keeps_a_run_claimed_while_the_query_is_in_flight():
    renewed, lost, newly_claimed = uuid4(), uuid4(), uuid4()
    conn = AsyncMock()
    cursor = AsyncMock()
    conn.execute.return_value = cursor

    @asynccontextmanager
    async def connect():
        yield conn

    worker = Worker(connect, AsyncMock(), RuntimeSettings())
    worker.held.update((renewed, lost))
    fetching = asyncio.Event()
    reply_ready = asyncio.Event()

    async def fetchall():
        fetching.set()
        await reply_ready.wait()
        return [(renewed,)]

    cursor.fetchall.side_effect = fetchall
    async with asyncio.TaskGroup() as tasks:
        renewal = tasks.create_task(worker.renew_leases())
        await asyncio.wait_for(fetching.wait(), timeout=1)
        assert set(conn.execute.await_args.args[1]["ids"]) == {renewed, lost}
        worker.held.add(newly_claimed)
        reply_ready.set()

    assert renewal.result() == worker.held == {renewed, newly_claimed}


@pytest.mark.parametrize("component", ["worker", "dispatcher"])
async def test_the_timer_retries_after_a_database_error_without_a_wake_up(monkeypatch, component):
    settings = RuntimeSettings()
    connect = MagicMock()
    if component == "worker":
        loop = Worker(connect, AsyncMock(), settings, tick_seconds=0.01)
        method = "run_pass"
    else:
        loop = Dispatcher(connect, settings, tick_seconds=0.01)
        method = "dispatch_once"

    retried = asyncio.Event()

    attempts = 0

    async def fail_then_succeed():
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise psycopg.OperationalError("database down")
        retried.set()

    monkeypatch.setattr(loop, method, fail_then_succeed)
    await loop.start()
    try:
        await asyncio.wait_for(retried.wait(), timeout=2)
        assert loop.running
        assert attempts >= 2
    finally:
        await loop.stop()


async def test_health_recovers_when_the_database_answers_again(monkeypatch):
    rt = runtime.build_runtime(
        RuntimeSettings(), "postgresql://test", None, MagicMock(), enforce_budget=False, seeds=[]
    )
    conn = AsyncMock()
    conn.__aenter__.return_value = conn
    conn.execute.side_effect = [psycopg.OperationalError("database down"), None]
    connect = AsyncMock(return_value=conn)
    monkeypatch.setattr(runtime.psycopg.AsyncConnection, "connect", connect)

    assert await rt.health() == (False, "The agent run worker is not running")
    connect.assert_not_awaited()
    monkeypatch.setattr(rt, "worker", MagicMock(running=True))

    assert await rt.health() == (False, "Postgres is not reachable: OperationalError")
    assert await rt.health() == (True, None)
    assert conn.execute.await_count == 2
    conn.execute.assert_awaited_with("SELECT 1")
