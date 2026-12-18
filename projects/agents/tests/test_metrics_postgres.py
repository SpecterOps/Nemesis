"""The agent run metrics against a real Postgres (pg_support.py says how to run them): the gauges from agent_runs and
agent_definitions, and a counter bump wherever a run ends."""

from uuid import uuid4

import pytest
import pytest_asyncio
from agents import limits, metrics, runs
from agents.worker import Worker
from pg_support import PROJECT_A, connect, definition, needs_postgres, reset, settings, store_definition
from prometheus_client import REGISTRY

pytestmark = [needs_postgres, pytest.mark.asyncio]


@pytest_asyncio.fixture
async def conn():
    async with connect() as c:
        await reset(c)
        yield c


def gauge(name, **labels):
    return REGISTRY.get_sample_value(name, labels)


def finished(agent, outcome, trigger_type, failure_class="none"):
    return (
        REGISTRY.get_sample_value(
            "nemesis_agent_runs_finished_total",
            {"agent": agent, "outcome": outcome, "trigger_type": trigger_type, "failure_class": failure_class},
        )
        or 0.0
    )


async def make(conn, defn, trigger_type="manual", **fields):
    values = {
        "started_by": "trigger",
        "principal_user_id": uuid4(),
        "token_project_ids": None,
        "project_id": PROJECT_A,
        "input": {},
        "trigger_type": trigger_type,
        **fields,
    }
    return (await runs.create_run(conn, defn, settings(), **values)).run_id


async def hold(conn, run_id, worker="w1"):
    await conn.execute(
        "UPDATE agent_runs SET status = 'running', attempt = attempt + 1, locked_by = %s, "
        "locked_until = CURRENT_TIMESTAMP + interval '2 minutes' WHERE id = %s",
        (worker, run_id),
    )


async def test_gauges_count_queued_and_running_per_agent_and_skip_test_runs(conn):
    alpha = await store_definition(conn, definition("m-alpha"))
    await store_definition(conn, definition("m-beta"))
    await make(conn, alpha)
    await make(conn, alpha)
    await hold(conn, await make(conn, alpha))
    await make(conn, alpha, trigger_type=runs.TEST)
    await make(conn, alpha, trigger_type="chat")
    await metrics.refresh(lambda: connect(), settings(), force=True)
    assert gauge("nemesis_agent_runs_queued", agent="m-alpha") == 3  # two manual and a chat turn; the test run is out
    assert gauge("nemesis_agent_runs_running", agent="m-alpha") == 1
    assert gauge("nemesis_agent_runs_queued", agent="m-beta") == 0
    assert gauge("nemesis_agent_runs_running", agent="m-beta") == 0


async def test_gauges_show_each_pause_and_its_reason(conn):
    await store_definition(conn, definition("p-breaker"))
    await store_definition(conn, definition("p-budget"))
    await store_definition(conn, definition("p-hand"))
    await store_definition(conn, definition("p-free"))
    await limits.pause(conn, "p-breaker", "Paused after 3 failed runs in a row")
    await limits.pause(conn, "p-budget", limits.budget_reason(1.0, 1.0, "1d"))
    await limits.pause(conn, "p-hand", "Paused by an operator")
    await metrics.refresh(lambda: connect(), settings(), force=True)
    assert [gauge("nemesis_agent_paused", agent=a) for a in ("p-breaker", "p-budget", "p-hand", "p-free")] == [
        1,
        1,
        1,
        0,
    ]
    assert gauge("nemesis_agent_paused_info", agent="p-breaker", reason="breaker") == 1
    assert gauge("nemesis_agent_paused_info", agent="p-budget", reason="budget") == 1
    assert gauge("nemesis_agent_paused_info", agent="p-hand", reason="manual") == 1
    assert gauge("nemesis_agent_paused_info", agent="p-free", reason="manual") is None
    assert gauge("nemesis_agents_globally_paused") == 0
    await limits.set_global_pause(conn, settings(), paused=True, reason="freeze", username="agents-test-x")
    await metrics.refresh(lambda: connect(), settings(), force=True)
    assert gauge("nemesis_agents_globally_paused") == 1


async def test_finish_run_counts_the_outcome_once_and_only_when_it_wrote(conn):
    defn = await store_definition(conn, definition("c-fin"))
    ok, bad, lost = await make(conn, defn, "finding"), await make(conn, defn, "chat"), await make(conn, defn, "file")
    for run_id in (ok, bad, lost):
        await hold(conn, run_id)
    await runs.finish_run(conn, ok, "w1", runs.SUCCEEDED)
    await runs.finish_run(conn, bad, "w1", runs.FAILED, error_kind="model", error="x")
    assert not await runs.finish_run(conn, lost, "someone-else", runs.FAILED, error_kind="internal")  # lost its lease
    assert not await runs.finish_run(conn, ok, "w1", runs.SUCCEEDED)  # already ended
    assert finished("c-fin", "succeeded", "finding") == 1
    assert finished("c-fin", "failed", "chat", "model") == 1
    assert finished("c-fin", "failed", "file", "internal") == 0


async def test_a_retry_is_not_an_end(conn):
    defn = await store_definition(conn, definition("c-retry", limits={"max_attempts": 3}))
    run_id = await make(conn, defn)
    await hold(conn, run_id)
    await runs.requeue_for_retry(conn, run_id, "w1", 1.0, error="blip")
    assert not any(
        s.labels["agent"] == "c-retry"
        for f in REGISTRY.collect()
        if f.name == "nemesis_agent_runs_finished"
        for s in f.samples
    )


async def test_cancel_counts_a_queued_and_a_running_run_but_not_one_that_ended(conn):
    defn = await store_definition(conn, definition("c-cancel"))
    queued, running, done = await make(conn, defn), await make(conn, defn, "batch"), await make(conn, defn)
    await hold(conn, running)
    await hold(conn, done)
    await runs.finish_run(conn, done, "w1", runs.SUCCEEDED)
    assert await runs.cancel_run(conn, queued) == "queued"
    assert await runs.cancel_run(conn, running) == "running"
    assert await runs.cancel_run(conn, done) is None
    assert finished("c-cancel", "cancelled", "manual") == 1
    assert finished("c-cancel", "cancelled", "batch") == 1


async def test_a_run_whose_worker_went_away_is_counted_failed_internal_once(conn):
    defn = await store_definition(conn, definition("c-lost", limits={"max_attempts": 1}))
    run_id = await make(conn, defn, "finding")
    await hold(conn, run_id)
    await conn.execute("UPDATE agent_runs SET locked_until = CURRENT_TIMESTAMP - interval '1 minute'")
    w = Worker(connect, None, settings(), tick_seconds=3600)  # ty: ignore[invalid-argument-type]  # never executes
    async with connect() as c:
        await w.recover(c)
        await w.recover(c)
    assert finished("c-lost", "failed", "finding", "internal") == 1
