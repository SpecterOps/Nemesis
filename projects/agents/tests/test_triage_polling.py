"""Untriaged findings are read from the database each round (agents.main.triage_pending_findings): each one looked at
is left alone for TRIAGE_RECHECK_SECONDS, whatever came of it, so one that stays untriaged isn't run every round."""

import asyncio
from unittest.mock import AsyncMock
from uuid import UUID

import agents.main as service
import pytest

OBJECT_ID = UUID("1d6a3f4e-0000-4000-8000-000000000001")
DETAILS = {
    "finding_name": "aws_key",
    "category": "credential",
    "severity": 8,
    "object_id": OBJECT_ID,
    "origin_type": "enrichment_module",
    "origin_name": "noseyparker",
    "data": None,
    "raw_data": {},
    "file_path": "/share/keys.txt",
}


@pytest.fixture
def round_(monkeypatch):
    pending = AsyncMock(return_value=[1, 2, 3])
    details = AsyncMock(side_effect=lambda _conninfo, finding_id: None if finding_id == 2 else DETAILS)
    run = AsyncMock(side_effect=[True, OSError("dapr down")])
    monkeypatch.setattr(service, "pending_finding_ids", pending)
    monkeypatch.setattr(service, "finding_details", details)
    monkeypatch.setattr(service, "run_triage_workflow", run)
    return pending, run


@pytest.mark.asyncio
async def test_every_finding_looked_at_waits_before_the_next_look(round_):
    pending, run = round_
    recent: dict[int, float] = {}
    await service.triage_pending_findings("dsn", recent)
    assert run.await_count == 2  # finding 2 is gone
    request = run.await_args_list[0].args[0]
    assert (request.finding_id, request.file_path, request.data) == (1, "/share/keys.txt", [])
    assert set(recent) == {1, 2, 3}

    pending.return_value = []
    await service.triage_pending_findings("dsn", recent)
    assert sorted(pending.await_args.args[1]) == [1, 2, 3]  # not listed again


@pytest.mark.asyncio
async def test_the_wait_ends(round_):
    pending, _ = round_
    pending.return_value = []
    recent = {7: asyncio.get_running_loop().time() - 1}
    await service.triage_pending_findings("dsn", recent)
    assert recent == {} and pending.await_args.args[1] == []


class Rounds:
    """Stands in for listen_for_changes and triage_pending_findings: records the rounds, the waits and the listener."""

    def __init__(self, monkeypatch, takes):
        self.takes = list(takes)
        self.rounds = 0
        self.state = None
        self.wake = None
        self.timeouts = []

        async def listen(_conninfo, on_change, state):
            self.state, self.wake = state, on_change
            await asyncio.Event().wait()

        async def round_(_conninfo, _recent):
            self.rounds += 1
            return self.takes.pop(0) if self.takes else 0

        real_wait_for = asyncio.wait_for

        async def wait_for(awaitable, seconds):
            self.timeouts.append(seconds)
            return await real_wait_for(awaitable, 1)

        monkeypatch.setattr(service, "listen_for_changes", listen)
        monkeypatch.setattr(service, "triage_pending_findings", round_)
        monkeypatch.setattr(service, "get_postgres_connection_str", lambda: "dsn")
        monkeypatch.setattr(service.asyncio, "wait_for", wait_for)
        monkeypatch.setattr(service, "TRIAGE_MIN_SECONDS_BETWEEN_ROUNDS", 0.0)


async def settle():
    # Long enough for the loop's worker-thread hop (reading the connection string) and everything that follows
    await asyncio.sleep(0.1)


async def stop(task):
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_a_wake_up_starts_a_round_without_waiting_for_the_timer(monkeypatch):
    r = Rounds(monkeypatch, [])
    task = asyncio.create_task(service.triage_untriaged_findings())
    await settle()
    assert r.rounds == 1
    r.wake()
    await settle()
    assert r.rounds == 2
    await stop(task)


@pytest.mark.asyncio
async def test_a_full_batch_runs_the_next_round_at_once(monkeypatch):
    r = Rounds(monkeypatch, [service.TRIAGE_POLL_BATCH, service.TRIAGE_POLL_BATCH, 3])
    task = asyncio.create_task(service.triage_untriaged_findings())
    await settle()
    assert r.rounds == 3
    assert len(r.timeouts) == 1  # it waited only after the short batch
    await stop(task)


@pytest.mark.asyncio
async def test_the_timer_is_long_only_while_notifications_arrive(monkeypatch):
    r = Rounds(monkeypatch, [])
    task = asyncio.create_task(service.triage_untriaged_findings())
    await settle()
    assert r.timeouts == [service.TRIAGE_FALLBACK_SECONDS]  # hears is false
    r.state.hears = True
    r.wake()
    await settle()
    assert r.timeouts[-1] == service.TRIAGE_SWEEP_SECONDS
    await stop(task)


@pytest.mark.asyncio
async def test_a_failed_round_is_retried_and_the_listener_stops_with_the_task(monkeypatch):
    r = Rounds(monkeypatch, [])
    calls = []

    async def failing(_conninfo, _recent):
        calls.append(1)
        raise OSError("db down")

    monkeypatch.setattr(service, "triage_pending_findings", failing)
    task = asyncio.create_task(service.triage_untriaged_findings())
    await settle()
    r.wake()
    await settle()
    assert len(calls) == 2
    await stop(task)
    assert task.cancelled()


@pytest.mark.asyncio
async def test_rounds_start_no_closer_together_than_the_minimum(monkeypatch):
    r = Rounds(monkeypatch, [])
    monkeypatch.setattr(service, "TRIAGE_MIN_SECONDS_BETWEEN_ROUNDS", 0.3)
    task = asyncio.create_task(service.triage_untriaged_findings())
    await settle()
    r.wake()
    r.wake()
    await settle()
    assert r.rounds == 1  # woken, but the last round was a moment ago
    await asyncio.sleep(0.3)
    assert r.rounds == 2  # one round for both wake-ups
    await stop(task)
