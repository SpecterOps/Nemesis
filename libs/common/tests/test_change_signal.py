"""The listener for the database's change wake-ups (common/change_signal.py), against a stand-in connection."""

import asyncio

import pytest
from common import change_signal
from common.change_signal import Listening, listen_connection_str, listen_for_changes
from psycopg.conninfo import conninfo_to_dict

CONNINFO = "postgresql://nemesis:pw@pgbouncer:5432/enrichment?sslmode=disable"


def test_the_listening_connection_goes_to_the_listen_host_with_keepalives(monkeypatch):
    monkeypatch.setenv("POSTGRES_LISTEN_HOST", "postgres")
    params = conninfo_to_dict(listen_connection_str(CONNINFO))
    assert (params["host"], params["port"], params["dbname"], params["user"]) == (
        "postgres",
        "5432",
        "enrichment",
        "nemesis",
    )
    assert params["sslmode"] == "disable" and str(params["keepalives"]) == "1"


def test_without_a_listen_host_the_listening_connection_goes_to_the_same_server(monkeypatch):
    monkeypatch.delenv("POSTGRES_LISTEN_HOST", raising=False)
    assert conninfo_to_dict(listen_connection_str(CONNINFO))["host"] == "pgbouncer"


class Connection:
    """Delivers its own probe notification when DELIVERS, then what the test puts in `arriving`; `drop` ends it."""

    def __init__(self, delivers=True):
        self.delivers = delivers
        self.executed = []
        self.arriving: asyncio.Queue = asyncio.Queue()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def execute(self, statement):
        self.executed.append(statement)

    async def notifies(self, *, timeout=None, stop_after=None):  # noqa: ASYNC109  # psycopg's signature
        if stop_after:  # the probe
            if self.delivers:
                yield "probe"
            return
        while True:
            item = await self.arriving.get()
            if isinstance(item, Exception):
                raise item
            yield item


@pytest.fixture
def connections(monkeypatch):
    made, to_make = [], []

    async def connect(conninfo, **kwargs):
        conn = to_make.pop(0) if to_make else Connection()
        made.append(conn)
        return conn

    monkeypatch.setattr(change_signal.psycopg.AsyncConnection, "connect", connect)
    monkeypatch.delenv("POSTGRES_LISTEN_HOST", raising=False)
    return made, to_make


async def started(*, state, calls, **kwargs):
    task = asyncio.create_task(
        listen_for_changes(lambda: CONNINFO, lambda: calls.append(1), state, retry_seconds=0.01, **kwargs)
    )
    await asyncio.sleep(0.05)
    return task


async def stopped(task):
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_it_listens_calls_back_once_connected_and_at_every_wake_up_and_once_more_after(connections):
    made, _ = connections
    state, calls = Listening(), []
    task = await started(state=state, calls=calls, trailing_seconds=0.05)
    (conn,) = made
    assert conn.executed == ["LISTEN nemesis_changes", "NOTIFY nemesis_changes"]
    assert state.hears and len(calls) == 1  # connected: what was written before is looked for
    conn.arriving.put_nowait("n")
    conn.arriving.put_nowait("n")
    await asyncio.sleep(0.02)
    assert len(calls) == 3
    await asyncio.sleep(0.1)
    assert len(calls) == 4  # one trailing look after the last wake-up, not one per wake-up
    await stopped(task)
    assert not state.hears


@pytest.mark.asyncio
async def test_a_connection_that_never_delivers_is_not_counted_as_hearing(connections):
    _, to_make = connections
    to_make.append(Connection(delivers=False))
    state, calls = Listening(), []
    task = await started(state=state, calls=calls)
    assert not state.hears and len(calls) == 1
    await stopped(task)


@pytest.mark.asyncio
async def test_a_lost_connection_is_made_again_and_calls_back(connections):
    made, _ = connections
    state, calls = Listening(), []
    task = await started(state=state, calls=calls)
    made[0].arriving.put_nowait(OSError("connection reset"))
    await asyncio.sleep(0.1)
    assert len(made) == 2 and state.hears and len(calls) == 2
    await stopped(task)


@pytest.mark.asyncio
async def test_cancelling_drops_the_trailing_look(connections):
    made, _ = connections
    state, calls = Listening(), []
    task = await started(state=state, calls=calls, trailing_seconds=0.05)
    made[0].arriving.put_nowait("n")
    await asyncio.sleep(0.01)
    await stopped(task)
    await asyncio.sleep(0.1)
    assert len(calls) == 2
