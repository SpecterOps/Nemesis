"""The expiry timer (web_api/mcp/expiry.py) without a database: when it runs, that it never raises, logs a missing
table once, publishes what it ended, and stops without waiting. Two timers against one real database are in
test_mcp_integration_expiry.py."""

import asyncio
import threading
from types import SimpleNamespace

import psycopg
import pytest
from web_api.mcp import actions, expiry


class Calls:
    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.count = 0
        self.published: list = []

    def expire_due(self):
        self.count += 1
        outcome = self.outcomes.pop(0) if self.outcomes else []
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    async def publish(self, action):
        self.published.append(action)


@pytest.fixture
def calls(monkeypatch):
    def install(*outcomes):
        found = Calls(outcomes)
        monkeypatch.setattr(actions, "expire_due", found.expire_due)
        monkeypatch.setattr(actions, "publish_decided", found.publish)
        return found

    return install


class Logged:
    def __init__(self):
        self.records: list[tuple[str, str]] = []

    def __getattr__(self, level):
        return lambda message, *args, **kwargs: self.records.append((level, message))


@pytest.fixture
def logged(monkeypatch):
    log = Logged()
    monkeypatch.setattr(expiry, "logger", log)
    return log


def test_a_pass_publishes_what_it_ended(calls, logged):
    first, second = SimpleNamespace(id=1), SimpleNamespace(id=2)
    found = calls([first, second])
    ended = asyncio.run(expiry.expire_once({}))
    assert ended == [first, second] and found.published == [first, second]


def test_a_missing_table_is_logged_once_and_never_raises(calls, logged):
    calls(*[psycopg.errors.UndefinedTable("relation mcp_actions does not exist")] * 3, [])
    state: dict = {}
    for _ in range(3):
        assert asyncio.run(expiry.expire_once(state)) == []
    warnings = [m for level, m in logged.records if level == "warning"]
    assert len(warnings) == 1 and "does not exist" in warnings[0]
    asyncio.run(expiry.expire_once(state))  # the table is there now
    assert any("working again" in m for _level, m in logged.records)


def test_other_failures_are_logged_once_per_streak(calls, logged):
    calls(psycopg.OperationalError("down"), RuntimeError("boom"), [], psycopg.OperationalError("down"))
    state: dict = {}
    for _ in range(4):
        assert asyncio.run(expiry.expire_once(state)) == []
    warnings = [m for level, m in logged.records if level == "warning"]
    assert len(warnings) == 2  # the first of each streak


def test_it_runs_only_with_write_tools_on(calls, monkeypatch):
    found = calls()
    monkeypatch.setattr(expiry, "FIRST_DELAY_SECONDS", 0)
    monkeypatch.setattr(expiry, "INTERVAL_SECONDS", 0.01)

    async def run(enabled):
        async with expiry.periodic_expiry(enabled=enabled) as task:
            await asyncio.sleep(0.1)
            return task

    assert asyncio.run(run(False)) is None and found.count == 0
    task = asyncio.run(run(True))
    assert task is not None and task.done() and found.count >= 2


def test_a_failing_pass_does_not_stop_the_timer(calls, monkeypatch):
    found = calls(RuntimeError("x"), RuntimeError("y"), [])
    monkeypatch.setattr(expiry, "FIRST_DELAY_SECONDS", 0)
    monkeypatch.setattr(expiry, "INTERVAL_SECONDS", 0.01)

    async def run():
        async with expiry.periodic_expiry(enabled=True):
            await asyncio.sleep(0.15)

    asyncio.run(run())
    assert found.count >= 4


def test_leaving_does_not_wait_for_a_pass_in_progress(monkeypatch):
    """A pass stuck in the database (its worker thread blocked) doesn't hold up shutdown past the stop timeout."""
    release = threading.Event()
    monkeypatch.setattr(actions, "expire_due", lambda: release.wait(1) and [])
    monkeypatch.setattr(expiry, "FIRST_DELAY_SECONDS", 0)
    monkeypatch.setattr(expiry, "STOP_TIMEOUT_SECONDS", 0.2)

    async def run():
        loop = asyncio.get_running_loop()
        async with expiry.periodic_expiry(enabled=True):
            await asyncio.sleep(0.05)
        return loop.time()

    async def timed():
        loop = asyncio.get_running_loop()
        start = loop.time()
        end = await run()
        return end - start

    try:
        assert asyncio.run(timed()) < 2
    finally:
        release.set()
