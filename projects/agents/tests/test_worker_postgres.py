"""The run queue against a real Postgres (pg_support.py says how to run them): the claim's limits and order under
concurrent workers, attempts across crashes, leases, retries, shutdown, the breaker, the pauses and budgets."""

import asyncio
from uuid import uuid4

import psycopg
import pytest
import pytest_asyncio
from agents import limits, runs
from agents.worker import RunOutcome, Worker
from pg_support import (
    PROJECT_A,
    PROJECT_B,
    PROJECT_NAMES,
    close_project,
    connect,
    definition,
    needs_postgres,
    owner,
    reset,
    settings,
    store_definition,
)
from pydantic_ai.exceptions import ModelAPIError, ModelHTTPError, UnexpectedModelBehavior, UsageLimitExceeded

pytestmark = [needs_postgres, pytest.mark.asyncio]


@pytest_asyncio.fixture
async def conn():
    async with connect() as c:
        await reset(c)
        yield c


async def succeed(run):
    return RunOutcome(runs.SUCCEEDED, output={"run": str(run.id)}, usage={"cost": 0.01})


def worker(execute=succeed, **cfg) -> Worker:
    enforce_budget = cfg.pop("enforce_budget", False)
    slots = cfg.pop("slots", None)
    return Worker(connect, execute, settings(**cfg), enforce_budget=enforce_budget, slots=slots, tick_seconds=3600)


async def queue(conn, defn, n=1, **fields):
    ids = []
    for _ in range(n):
        values = {
            "started_by": "trigger",
            "principal_user_id": uuid4(),
            "token_project_ids": None,
            "project_id": PROJECT_A,
            "input": {},
            **fields,
        }
        ids.append((await runs.create_run(conn, defn, settings(), **values)).run_id)
    return ids


async def status(conn, run_id):
    cur = await conn.execute(
        "SELECT status, attempt, error_kind, error, locked_by FROM agent_runs WHERE id = %s", (run_id,)
    )
    return await cur.fetchone()


async def lapse(conn, run_id=None):
    """The holding worker crashed: its leases lapse."""
    await conn.execute(
        "UPDATE agent_runs SET locked_until = CURRENT_TIMESTAMP - interval '1 second' "
        "WHERE status = 'running' AND (%s::uuid IS NULL OR id = %s)",
        (run_id, run_id),
    )


async def claim(w: Worker, free=100):
    async with connect() as c:
        return await w.claim(c, free)


async def drain(w: Worker):
    if w.tasks:
        await asyncio.gather(*list(w.tasks.values()), return_exceptions=True)


# --- the claim ---


async def test_claim_takes_the_run_and_spends_an_attempt(conn):
    defn = await store_definition(conn, definition("alpha"))
    [run_id] = await queue(conn, defn)
    w = worker()
    [claimed] = await claim(w)
    assert (claimed.id, claimed.attempt, claimed.max_attempts, claimed.worker_id) == (run_id, 1, 2, w.id)
    assert claimed.definition.name == "alpha"
    # its project, by ID and (for the prompt) by name; no token limit
    assert (claimed.project_id, claimed.project_name, claimed.token_project_ids) == (
        PROJECT_A,
        PROJECT_NAMES[PROJECT_A],
        None,
    )
    st, attempt, _, _, locked_by = await status(conn, run_id)
    assert (st, attempt, locked_by) == ("running", 1, w.id)
    cur = await conn.execute(
        "SELECT started_at IS NOT NULL, locked_until > CURRENT_TIMESTAMP + interval '100 seconds' FROM agent_runs"
    )
    assert await cur.fetchone() == (True, True)  # the lease: 120 s by default
    assert await claim(w) == []  # nothing else queued


async def test_a_claimed_run_carries_its_token_limit_and_a_recovered_one_its_project(conn):
    defn = await store_definition(conn, definition("alpha"))
    [run_id] = await queue(conn, defn, project_id=PROJECT_B, token_project_ids=[PROJECT_A, PROJECT_B])
    w = worker()
    [claimed] = await claim(w)
    assert (claimed.id, claimed.project_id, claimed.project_name) == (run_id, PROJECT_B, PROJECT_NAMES[PROJECT_B])
    assert claimed.token_project_ids == (PROJECT_A, PROJECT_B)


async def test_a_closed_project_takes_no_new_run_and_its_queued_ones_can_still_end(conn):
    defn = await store_definition(conn, definition("alpha"))
    [run_id] = await queue(conn, defn)
    await close_project(conn, PROJECT_A)
    with pytest.raises(psycopg.Error) as refused:
        await queue(conn, defn)
    assert refused.value.sqlstate == "NM001"
    # The row it has is not fenced: it is claimed (the runner's access check then refuses it) and can be cancelled
    [claimed] = await claim(worker())
    assert claimed.id == run_id
    assert await runs.cancel_run(conn, run_id) == "running"
    assert (await status(conn, run_id))[0] == "cancelled"


async def test_priority_then_age(conn):
    defn = await store_definition(conn, definition("alpha", limits={"max_concurrent_runs": 10}))
    batch = await queue(conn, defn, trigger_type="batch", trigger_key="batch:1:1")
    old_trigger = await queue(conn, defn, trigger_type="finding", trigger_key="finding:1")
    new_trigger = await queue(conn, defn, trigger_type="finding", trigger_key="finding:2")
    manual = await queue(conn, defn)
    claimed = await claim(worker(), free=4)
    assert [c.id for c in claimed] == manual + old_trigger + new_trigger + batch
    # With one slot, the person waiting goes first
    await reset(conn)
    defn = await store_definition(conn, definition("alpha"))
    await queue(conn, defn, trigger_type="batch", trigger_key="batch:1:1")
    manual = await queue(conn, defn)
    assert [c.id for c in await claim(worker(), free=1)] == manual


async def test_per_agent_and_global_limits_hold_across_two_workers_claiming_at_once(conn):
    a = await store_definition(conn, definition("alpha", limits={"max_concurrent_runs": 3}))
    b = await store_definition(conn, definition("beta", limits={"max_concurrent_runs": 2}))
    c = await store_definition(conn, definition("gamma", limits={"max_concurrent_runs": 4}))
    for defn in (a, b, c):
        await queue(conn, defn, 10)
    workers = [worker(agents_max_concurrent_runs=8) for _ in range(2)]
    for _ in range(3):  # several rounds of both workers claiming at the same moment
        results = await asyncio.gather(*(claim(w) for w in workers for _ in range(3)))
        ids = [r.id for result in results for r in result]
        assert len(ids) == len(set(ids)), "a row was claimed twice"
    cur = await conn.execute("SELECT agent_name, count(*) FROM agent_runs WHERE status = 'running' GROUP BY 1")
    running = dict(await cur.fetchall())
    assert running["alpha"] <= 3 and running["beta"] <= 2 and running["gamma"] <= 4
    assert sum(running.values()) == 8  # the global cap, filled
    cur = await conn.execute("SELECT count(DISTINCT locked_by) FROM agent_runs WHERE status = 'running'")
    assert (await cur.fetchone())[0] in (1, 2)


async def test_two_workers_never_take_the_same_row(conn):
    defn = await store_definition(conn, definition("alpha", limits={"max_concurrent_runs": 50}))
    await queue(conn, defn, 40)
    workers = [worker(agents_max_concurrent_runs=50) for _ in range(4)]
    results = await asyncio.gather(*(claim(w, free=7) for w in workers for _ in range(2)))
    ids = [r.id for result in results for r in result]
    assert len(ids) == len(set(ids)) == 40


async def test_local_slots_bound_one_worker(conn):
    defn = await store_definition(conn, definition("alpha", limits={"max_concurrent_runs": 10}))
    await queue(conn, defn, 5)
    assert len(await claim(worker(), free=2)) == 2
    assert await claim(worker(), free=0) == []


async def test_a_disabled_or_paused_agent_or_the_global_pause_claims_nothing(conn):
    defn = await store_definition(conn, definition("alpha"))
    await queue(conn, defn)
    await conn.execute("UPDATE agent_definitions SET enabled = FALSE")
    assert await claim(worker()) == []
    await conn.execute("UPDATE agent_definitions SET enabled = TRUE, paused_reason = 'breaker'")
    assert await claim(worker()) == []
    await conn.execute("UPDATE agent_definitions SET paused_reason = NULL")
    assert await claim(worker(agents_paused=True)) == []
    paused = worker(agents_paused=True)
    assert await paused.run_pass() == []
    assert len(await claim(worker())) == 1


async def test_a_run_whose_agent_is_gone_is_not_claimed(conn):
    defn = await store_definition(conn, definition("alpha"))
    await queue(conn, defn)
    await conn.execute("DELETE FROM agent_definitions")
    assert await claim(worker()) == []


# --- the approval queue (web-api's MCP_MAX_PENDING_ACTIONS) ---


async def add_actions(conn, agent, n, *, status="pending", policy="approve", decided=False, expires="1 hour"):
    """N writes of AGENT as web-api records them (as the owner)."""
    for _ in range(n):
        await owner(conn).execute(
            "INSERT INTO mcp_actions (tool_name, arguments, summary, user_id, username, principal_kind, "
            "credential_kind, project_id, policy, status, agent_name, decided_at, expires_at) "
            "VALUES ('tag_file', '{}', 's', %s, 'u', 'service', 'delegated', %s, %s, %s, %s, "
            "CASE WHEN %s THEN now() END, now() + %s::interval)",
            (uuid4(), PROJECT_A, policy, status, agent, decided, expires),
        )


@pytest_asyncio.fixture
async def no_actions(conn):
    await owner(conn).execute("DELETE FROM mcp_actions WHERE agent_name LIKE 'hold-%'")
    yield
    await owner(conn).execute("DELETE FROM mcp_actions WHERE agent_name LIKE 'hold-%'")


async def test_an_agent_at_the_approval_cap_keeps_its_runs_queued_while_others_dispatch_and_it_is_released_below_it(
    conn, no_actions
):
    full = await store_definition(conn, definition("hold-full"))
    other = await store_definition(conn, definition("hold-other"))
    (full_run,) = await queue(conn, full)
    (other_run,) = await queue(conn, other)
    cap = 3
    await add_actions(conn, "hold-full", cap - 1)
    await add_actions(conn, "hold-other", cap - 1)
    # one below the cap: both dispatch (this run goes back to the queue to be claimed again below)
    below = await claim(worker(mcp_max_pending_actions=cap))
    assert {r.agent_name for r in below} == {"hold-full", "hold-other"}
    await conn.execute("UPDATE agent_runs SET status = 'queued', locked_by = NULL, locked_until = NULL, attempt = 0")
    # at the cap, counting an upload waiting too: the agent's run stays queued (not failed, not skipped)
    await add_actions(conn, "hold-full", 1, status="awaiting_upload", policy="auto")
    claimed = await claim(worker(mcp_max_pending_actions=cap))
    assert [r.agent_name for r in claimed] == ["hold-other"]
    assert (await status(conn, full_run))[:2] == ("queued", 0)
    assert (await status(conn, other_run))[0] == "running"
    held = await limits.approval_queue_holds(conn, settings(mcp_max_pending_actions=cap))
    assert held == {"hold-full": cap}
    # the queue drops (a decision claims one, another expires): released
    await owner(conn).execute(
        "UPDATE mcp_actions SET decided_at = now() WHERE id = (SELECT min(id) FROM mcp_actions WHERE agent_name = 'hold-full')"
    )
    await owner(conn).execute(
        "UPDATE mcp_actions SET expires_at = now() - interval '1 second' "
        "WHERE id = (SELECT max(id) FROM mcp_actions WHERE agent_name = 'hold-full')"
    )
    assert await limits.approval_queue_holds(conn, settings(mcp_max_pending_actions=cap)) == {}
    released = await claim(worker(mcp_max_pending_actions=cap))
    assert [r.agent_name for r in released] == ["hold-full"]


async def test_decided_executed_and_overdue_actions_do_not_count_toward_the_cap(conn, no_actions):
    defn = await store_definition(conn, definition("hold-count"))
    await queue(conn, defn)
    await add_actions(conn, "hold-count", 1, decided=True)  # approved and running
    await add_actions(conn, "hold-count", 1, status="executed", policy="auto")
    await add_actions(conn, "hold-count", 1, expires="-1 hour")  # overdue
    await add_actions(conn, "hold-count", 1, status="rejected")
    assert await limits.approval_queue_holds(conn, settings(mcp_max_pending_actions=1)) == {}
    assert len(await claim(worker(mcp_max_pending_actions=1))) == 1


async def test_a_test_run_is_not_held_by_the_approval_queue(conn, no_actions):
    defn = await store_definition(conn, definition("hold-test"))
    await queue(conn, defn, trigger_type="test")
    await add_actions(conn, "hold-test", 2)
    assert len(await claim(worker(mcp_max_pending_actions=2))) == 1


# --- attempts, crashes and leases ---


async def test_a_run_never_exceeds_max_attempts_across_crashes(conn):
    defn = await store_definition(conn, definition("alpha", limits={"max_attempts": 2}))
    [run_id] = await queue(conn, defn)
    for expected_attempt in (1, 2):
        [claimed] = await claim(worker())
        assert claimed.attempt == expected_attempt
        await lapse(conn)  # the worker dies mid-run
        async with connect() as c:
            await worker().recover(c)
    st, attempt, error_kind, error, locked_by = await status(conn, run_id)
    assert (st, attempt, error_kind, error, locked_by) == ("failed", 2, "internal", "worker lost", None)
    assert await claim(worker()) == []
    # And a row somehow at its limit is never matched either
    await conn.execute("UPDATE agent_runs SET status = 'queued', finished_at = NULL")
    assert await claim(worker()) == []


async def test_a_lapsed_lease_is_recovered_once(conn):
    defn = await store_definition(conn, definition("alpha", limits={"max_attempts": 3}))
    [run_id] = await queue(conn, defn)
    await claim(worker())
    await lapse(conn)

    async def recover():
        async with connect() as c:
            return await worker().recover(c)

    results = await asyncio.gather(*(recover() for _ in range(5)))
    assert sum(len(r) for r in results) == 1
    st, attempt, *_ = await status(conn, run_id)
    assert (st, attempt) == ("queued", 1)  # recovered once: back in the queue, no attempt spent by recovery
    [claimed] = await claim(worker())
    assert claimed.attempt == 2


async def test_recovery_leaves_live_leases_and_cancelled_runs_alone(conn):
    defn = await store_definition(conn, definition("alpha", limits={"max_concurrent_runs": 5}))
    live, cancelled = await queue(conn, defn, 2)
    await claim(worker())
    await runs.cancel_run(conn, cancelled)
    await lapse(conn, cancelled)
    async with connect() as c:
        assert await worker().recover(c) == []
    assert (await status(conn, live))[0] == "running" and (await status(conn, cancelled))[0] == "cancelled"
    assert await claim(worker()) == []  # a cancelled run is never started again


async def test_a_runner_that_lost_its_lease_cannot_write_its_result(conn):
    defn = await store_definition(conn, definition("alpha", limits={"max_attempts": 3}))
    [run_id] = await queue(conn, defn)
    first = worker()
    [claimed] = await claim(first)
    await lapse(conn)
    second = worker()
    async with connect() as c:
        await second.recover(c)
    [again] = await claim(second)
    async with connect() as c:
        assert not await runs.still_mine(c, run_id, first.id)
    assert not await first.settle(claimed, RunOutcome(runs.SUCCEEDED, output={"stale": True}))
    assert await second.settle(again, RunOutcome(runs.SUCCEEDED, output={"fresh": True}))
    cur = await conn.execute("SELECT status, output FROM agent_runs WHERE id = %s", (run_id,))
    assert await cur.fetchone() == ("succeeded", {"fresh": True})


async def test_lease_renewal_extends_held_runs_and_drops_lost_ones(conn):
    defn = await store_definition(conn, definition("alpha", limits={"max_concurrent_runs": 5}))
    kept, cancelled = await queue(conn, defn, 2)
    w = worker()
    for c in await claim(w):
        w.held.add(c.id)
    await conn.execute("UPDATE agent_runs SET locked_until = CURRENT_TIMESTAMP + interval '5 seconds'")
    await runs.cancel_run(conn, cancelled)
    assert await w.renew_leases() == {kept}
    assert w.held == {kept}
    cur = await conn.execute(
        "SELECT locked_until > CURRENT_TIMESTAMP + interval '100 seconds' FROM agent_runs WHERE id = %s", (kept,)
    )
    assert (await cur.fetchone())[0]


# --- outcomes: retries, error classes, the breaker, budgets ---


@pytest.mark.parametrize(
    ("error", "final_status", "kind"),
    [
        (ModelAPIError("default", "Connection error."), "queued", "transient"),
        (ModelHTTPError(503, "default"), "queued", "transient"),
        (UsageLimitExceeded("request_limit"), "failed", "limit"),
        (UnexpectedModelBehavior("Exceeded maximum output retries"), "failed", "model"),
        (limits.ToolFailed("upload expired"), "failed", "tool"),
        (RuntimeError("bug"), "failed", "internal"),
    ],
)
async def test_transient_errors_retry_and_other_classes_do_not(conn, error, final_status, kind):
    defn = await store_definition(conn, definition("alpha"))
    [run_id] = await queue(conn, defn)

    async def fail(run):
        raise error

    w = worker(fail)
    await w.run_pass()
    await drain(w)
    st, attempt, error_kind, message, _ = await status(conn, run_id)
    assert (st, attempt, error_kind) == (final_status, 1, kind)
    assert type(error).__name__ in message


async def test_a_retry_is_not_claimed_before_its_time_and_the_last_attempt_fails(conn):
    defn = await store_definition(conn, definition("alpha", limits={"max_attempts": 2}))
    [run_id] = await queue(conn, defn)

    async def flaky(run):
        raise ModelHTTPError(502, "default")

    w = worker(flaky)
    await w.run_pass()
    await drain(w)
    cur = await conn.execute("SELECT next_attempt_at - CURRENT_TIMESTAMP FROM agent_runs WHERE id = %s", (run_id,))
    delay = (await cur.fetchone())[0].total_seconds()
    assert 20 < delay <= 30  # the first backoff
    assert await w.run_pass() == []  # not before next_attempt_at
    await conn.execute("UPDATE agent_runs SET next_attempt_at = CURRENT_TIMESTAMP")
    [second] = await w.run_pass()
    assert second.attempt == 2
    await drain(w)
    assert (await status(conn, run_id))[:3] == ("failed", 2, "transient")  # no attempts left: final


async def test_a_budget_refusal_ends_the_run_and_pauses_the_agent(conn):
    defn = await store_definition(conn, definition("alpha"))
    [run_id, waiting] = await queue(conn, defn, 2)

    async def refused(run):
        raise ModelHTTPError(
            400, "default", {"error": {"type": "budget_exceeded", "message": "Budget has been exceeded!"}}
        )

    w = worker(refused, slots=1)
    await w.run_pass()
    await drain(w)
    assert (await status(conn, run_id))[0] == "budget_exceeded"
    cur = await conn.execute("SELECT paused_reason FROM agent_definitions WHERE name = 'alpha'")
    assert "Budget" in (await cur.fetchone())[0]
    assert await w.run_pass() == []
    assert (await status(conn, waiting))[0] == "queued"


async def test_the_breaker_trips_at_its_threshold_and_resume_clears_it(conn):
    defn = await store_definition(conn, definition("alpha", limits={"max_attempts": 1, "max_concurrent_runs": 1}))
    other = await store_definition(conn, definition("beta"))
    ids = await queue(conn, defn, 5)
    [other_run] = await queue(conn, other)

    async def fail(run):
        if run.agent_name == "alpha":
            raise RuntimeError("broken")
        return RunOutcome(runs.SUCCEEDED)

    w = worker(fail, agent_breaker_threshold=3)
    for _ in range(3):
        await w.run_pass()
        await drain(w)
    cur = await conn.execute("SELECT paused_reason FROM agent_definitions WHERE name = 'alpha'")
    assert (await cur.fetchone())[0] == "Paused after 3 failed runs in a row"
    assert [s[0] for s in [await status(conn, i) for i in ids]] == ["failed"] * 3 + ["queued"] * 2
    assert (await status(conn, other_run))[0] == "succeeded"  # other agents are unaffected
    assert await w.run_pass() == []  # the paused agent is skipped

    assert await limits.resume(conn, "alpha") is True
    assert await limits.resume(conn, "alpha") is False
    await w.run_pass()
    await drain(w)
    # Resumed: its count starts again, so one more failure doesn't pause it at once
    cur = await conn.execute("SELECT paused_reason FROM agent_definitions WHERE name = 'alpha'")
    assert (await cur.fetchone())[0] is None


async def test_a_success_breaks_the_streak(conn):
    defn = await store_definition(conn, definition("alpha", limits={"max_attempts": 1, "max_concurrent_runs": 1}))
    await queue(conn, defn, 4)
    outcomes = iter([RuntimeError("1"), RuntimeError("2"), None, RuntimeError("3")])

    async def mixed(run):
        error = next(outcomes)
        if error:
            raise error
        return RunOutcome(runs.SUCCEEDED)

    w = worker(mixed, agent_breaker_threshold=3)
    for _ in range(4):
        await w.run_pass()
        await drain(w)
    cur = await conn.execute("SELECT paused_reason FROM agent_definitions WHERE name = 'alpha'")
    assert (await cur.fetchone())[0] is None


async def test_single_key_mode_holds_each_agent_to_its_budget_from_the_ledger(conn):
    spent = await store_definition(conn, definition("alpha", budget={"max_budget": 1, "budget_duration": "1d"}))
    fresh = await store_definition(conn, definition("beta", budget={"max_budget": 1, "budget_duration": "1d"}))
    old = await store_definition(conn, definition("gamma", budget={"max_budget": 1, "budget_duration": "1h"}))
    for name, cost, age in (
        ("alpha", 0.6, "1 hour"),
        ("alpha", 0.5, "2 hours"),
        ("beta", 0.5, "1 hour"),
        ("gamma", 5, "2 hours"),
    ):
        await conn.execute(
            "INSERT INTO agent_spend (agent_name, cost, created_at) VALUES (%s, %s, CURRENT_TIMESTAMP - %s::interval)",
            (name, cost, age),
        )
    for defn in (spent, fresh, old):
        await queue(conn, defn)

    # Per-agent mode: LiteLLM enforces budgets, the claim doesn't
    assert {c.agent_name for c in await claim(worker())} == {"alpha", "beta", "gamma"}
    await reset(conn)
    for defn in (spent, fresh, old):
        await store_definition(conn, defn)
        await queue(conn, defn)
    await conn.execute("INSERT INTO agent_spend (agent_name, cost) VALUES ('alpha', 1.1), ('beta', 0.5)")
    await conn.execute(
        "INSERT INTO agent_spend (agent_name, cost, created_at) VALUES ('gamma', 5, CURRENT_TIMESTAMP - interval '2 hours')"
    )

    w = worker(enforce_budget=True)
    claimed = await w.run_pass()
    assert {c.agent_name for c in claimed} == {"beta", "gamma"}  # gamma's spend is outside its 1h period
    await drain(w)
    cur = await conn.execute("SELECT name, paused_reason FROM agent_definitions ORDER BY name")
    reasons = dict(await cur.fetchall())
    assert reasons["alpha"] == "Budget spent: $1.10 of $1.00 per 1d"
    assert reasons["beta"] is None and reasons["gamma"] is None


async def test_the_default_budget_applies_in_single_key_mode(conn):
    defn = await store_definition(conn, definition("alpha"))
    await queue(conn, defn)
    await conn.execute("INSERT INTO agent_spend (agent_name, cost) VALUES ('alpha', 2)")
    assert await claim(worker(enforce_budget=True, agent_max_budget=2)) == []
    assert len(await claim(worker(enforce_budget=True, agent_max_budget=3))) == 1


async def test_hourly_allowance_caps_trigger_runs_only(conn):
    defn = await store_definition(conn, definition("alpha", limits={"max_runs_per_hour": 3}))
    cfg = settings()
    await queue(conn, defn, trigger_type="finding", trigger_key="finding:1")
    await queue(conn, defn, trigger_type="file", trigger_key="file:1")
    await queue(conn, defn)  # manual: not counted
    await queue(conn, defn, trigger_type="batch", trigger_key="batch:1:1")  # batch: not counted
    await conn.execute(
        "INSERT INTO agent_runs (agent_name, definition_snapshot, trigger_type, trigger_key, started_by, "
        "principal_user_id, project_id, created_at) VALUES ('alpha', '{}', 'finding', 'finding:old', 'trigger', "
        "gen_random_uuid(), %s, CURRENT_TIMESTAMP - interval '2 hours')",
        (PROJECT_A,),
    )
    assert await limits.hourly_allowance(conn, defn, cfg, "finding") == 1
    await queue(conn, defn, trigger_type="finding", trigger_key="finding:2")
    assert await limits.hourly_allowance(conn, defn, cfg, "finding") == 0
    await queue(conn, defn, trigger_type="finding", trigger_key="finding:3")
    assert await limits.hourly_allowance(conn, defn, cfg, "file") == 0  # never negative
    assert await limits.hourly_allowance(conn, defn, cfg, "batch") is None
    assert await limits.hourly_allowance(conn, defn, cfg, "manual") is None


# --- the loop ---


async def test_the_loop_runs_a_new_run_at_once_and_wakes_on_demand(conn):
    defn = await store_definition(conn, definition("alpha"))
    done = asyncio.Event()

    async def execute(run):
        done.set()
        return RunOutcome(runs.SUCCEEDED, output={"ok": True})

    w = worker(execute)
    await w.start()
    try:
        assert w.running
        [run_id] = await queue(conn, defn)  # create_run wakes it
        await asyncio.wait_for(done.wait(), 5)
        for _ in range(50):
            if (await status(conn, run_id))[0] == "succeeded":
                break
            await asyncio.sleep(0.05)
        assert (await status(conn, run_id))[0] == "succeeded"
        # A run created elsewhere (another replica): wake() picks it up
        done.clear()
        await conn.execute(
            "INSERT INTO agent_runs (agent_name, definition_snapshot, trigger_type, started_by, principal_user_id, "
            "project_id) SELECT agent_name, definition_snapshot, 'manual', 'x', gen_random_uuid(), project_id "
            "FROM agent_runs"
        )
        w.wake()
        await asyncio.wait_for(done.wait(), 5)
    finally:
        await w.stop(grace_seconds=1)
    assert not w.running


async def test_shutdown_leaves_nothing_running_past_its_lease(conn):
    defn = await store_definition(conn, definition("alpha", limits={"max_concurrent_runs": 3}))
    ids = await queue(conn, defn, 3)
    started = asyncio.Event()
    finished = []

    async def hang(run):
        started.set()
        try:
            await asyncio.sleep(3600)
        finally:
            finished.append(run.id)
        return RunOutcome(runs.SUCCEEDED)

    w = worker(hang)
    await w.start()
    await asyncio.wait_for(started.wait(), 5)
    for _ in range(50):
        if len(w.tasks) == 3:
            break
        await asyncio.sleep(0.05)
    await w.stop(grace_seconds=0.1)
    assert sorted(finished) == sorted(ids) and w.tasks == {}
    cur = await conn.execute(
        "SELECT count(*) FROM agent_runs WHERE status = 'running' AND locked_until > CURRENT_TIMESTAMP"
    )
    assert (await cur.fetchone())[0] == 0  # left with lapsed leases, not held
    # The next start recovers them: queued again, with the attempt spent
    nxt = worker()
    async with connect() as c:
        await nxt.recover(c)
    assert [(await status(conn, i))[:2] for i in ids] == [("queued", 1)] * 3


async def test_shutdown_lets_runs_finish_within_the_grace_period(conn):
    defn = await store_definition(conn, definition("alpha"))
    [run_id] = await queue(conn, defn)
    started = asyncio.Event()

    async def quick(run):
        started.set()
        await asyncio.sleep(0.2)
        return RunOutcome(runs.SUCCEEDED)

    w = worker(quick)
    await w.start()
    await asyncio.wait_for(started.wait(), 5)
    await w.stop(grace_seconds=5)
    assert (await status(conn, run_id))[0] == "succeeded"


# --- test runs: an editor's draft, under its name ---


async def queue_test_run(conn, defn, **fields):
    """A test run of DEFN (the draft, unsaved unless the test stores it) as the test-runs route queues one."""
    from agents.definitions import for_test_run  # noqa: PLC0415

    [run_id] = await queue(
        conn, for_test_run(defn), trigger_type=runs.TEST, max_attempts=1, priority=runs.PRIORITY_PERSON, **fields
    )
    return run_id


async def test_a_test_run_is_claimed_without_a_stored_definition_and_its_snapshot_holds_every_write(conn):
    draft = definition(
        "draft-only",
        toolsets=[{"server": "nemesis", "tools": ["tag_file"]}],
        write_policy={"tag_file": "auto"},
    )
    run_id = await queue_test_run(conn, draft)
    [claimed] = await claim(worker())
    assert (claimed.id, claimed.max_attempts, claimed.trigger_type) == (run_id, 1, runs.TEST)
    assert {t: p.value for t, p in claimed.definition.write_policy.items()} == {"tag_file": "approve"}


async def test_a_test_run_is_not_held_by_the_stored_definitions_enabled_pause_or_concurrency(conn):
    stored = await store_definition(conn, definition("alpha", limits={"max_concurrent_runs": 1}))
    await queue(conn, stored)
    [busy] = await claim(worker())  # the stored agent's one slot is taken
    test_run = await queue_test_run(conn, stored)
    await conn.execute("UPDATE agent_definitions SET enabled = FALSE, paused_reason = 'breaker'")
    assert [c.id for c in await claim(worker())] == [test_run]
    assert busy.trigger_type == "manual"


async def test_a_test_run_is_held_by_the_global_pause_the_global_cap_and_its_drafts_budget(conn):
    draft = definition("draft-only", budget={"max_budget": 1, "budget_duration": "1d"})
    await queue_test_run(conn, draft)
    assert await claim(worker(agents_paused=True)) == []
    await conn.execute("INSERT INTO agent_global_pause (id, paused, reason) VALUES (1, TRUE, 'outage')")
    assert await claim(worker()) == []
    await conn.execute("DELETE FROM agent_global_pause")
    # the global cap: another agent's run holds the only slot
    other = await store_definition(conn, definition("beta"))
    [busy] = await queue(conn, other)
    await conn.execute("UPDATE agent_runs SET status = 'running' WHERE id = %s", (busy,))
    assert await claim(worker(agents_max_concurrent_runs=1)) == []
    await conn.execute(
        "UPDATE agent_runs SET status = 'succeeded', finished_at = CURRENT_TIMESTAMP WHERE id = %s", (busy,)
    )
    # single-key mode: the spend under its name, against the draft's budget
    await conn.execute("INSERT INTO agent_spend (agent_name, cost) VALUES ('draft-only', 1.5)")
    assert await claim(worker(enforce_budget=True)) == []
    assert len(await claim(worker())) == 1


async def test_a_failing_test_run_trips_no_breaker_and_counts_toward_none(conn):
    stored = await store_definition(conn, definition("alpha", limits={"max_attempts": 1}))

    async def fail(run):
        raise RuntimeError("broken draft")

    w = worker(fail, agent_breaker_threshold=1)
    ids = [await queue_test_run(conn, stored) for _ in range(2)]
    for _ in ids:
        await w.run_pass()
        await drain(w)
    assert [(await status(conn, i))[:2] for i in ids] == [("failed", 1)] * 2  # one attempt each
    cur = await conn.execute("SELECT paused_reason FROM agent_definitions WHERE name = 'alpha'")
    assert (await cur.fetchone())[0] is None
    # and a stored agent's own failures still count without them
    [real] = await queue(conn, stored)
    await w.run_pass()
    await drain(w)
    assert (await status(conn, real))[0] == "failed"
    cur = await conn.execute("SELECT paused_reason FROM agent_definitions WHERE name = 'alpha'")
    assert (await cur.fetchone())[0] == "Paused after 1 failed runs in a row"


async def test_test_runs_take_no_hourly_allowance(conn):
    defn = await store_definition(conn, definition("alpha", limits={"max_runs_per_hour": 1}))
    for _ in range(3):
        await queue_test_run(conn, defn)
    assert await limits.hourly_allowance(conn, defn, settings(), runs.TEST) is None
    assert await limits.hourly_allowance(conn, defn, settings(), "file") == 1
