"""Run records against a real Postgres (pg_support.py says how to run them): creating (and deduplicating), finishing
only while held, the spend ledger, cancel, re-run, and who sees which runs (those who could start them, in the run's project)."""

from uuid import uuid4

import psycopg
import pytest
import pytest_asyncio
from agents import runs, wakeup
from agents.definitions import DefinitionNotFound
from pg_support import (
    PROJECT_A,
    PROJECT_B,
    add_user,
    close_project,
    connect,
    definition,
    needs_postgres,
    principal,
    reset,
    settings,
    store_definition,
)

pytestmark = [needs_postgres, pytest.mark.asyncio]


@pytest_asyncio.fixture
async def conn():
    async with connect() as c:
        await reset(c)
        yield c


async def new_run(conn, defn, cfg=None, **fields):
    user = fields.pop("user", None) or uuid4()
    values = {
        "started_by": "agents-test-someone",
        "principal_user_id": user,
        "token_project_ids": None,
        "project_id": PROJECT_A,
        "input": {"text": "hello"},
        **fields,
    }
    return await runs.create_run(conn, defn, cfg or settings(), **values)


async def row(conn, run_id):
    cur = await conn.execute(
        "SELECT status, attempt, max_attempts, locked_by, error_kind, error, output, usage, priority, "
        "definition_snapshot, trigger_type, next_attempt_at > CURRENT_TIMESTAMP FROM agent_runs WHERE id = %s",
        (run_id,),
    )
    return await cur.fetchone()


async def take(conn, run_id, worker="w1"):
    """Mark RUN_ID as held by WORKER, as the claim would."""
    await conn.execute(
        "UPDATE agent_runs SET status = 'running', attempt = attempt + 1, locked_by = %s, "
        "locked_until = CURRENT_TIMESTAMP + interval '2 minutes' WHERE id = %s",
        (worker, run_id),
    )


async def test_create_stores_the_snapshot_limits_and_priority_and_wakes_the_worker(conn):
    defn = await store_definition(conn, definition("alpha", limits={"max_attempts": 3}))
    woken = []

    def listener():
        woken.append(1)

    wakeup.subscribe(listener)
    try:
        created = await new_run(conn, defn)
    finally:
        wakeup.unsubscribe(listener)
    status, attempt, max_attempts, _, _, _, _, _, priority, snapshot, trigger_type, _ = await row(conn, created.run_id)
    assert created.created and (status, attempt, max_attempts, priority, trigger_type) == ("queued", 0, 3, 0, "manual")
    assert snapshot["name"] == "alpha" and snapshot["limits"]["max_attempts"] == 3
    assert woken == [1]


async def test_priorities_by_trigger_type(conn):
    defn = await store_definition(conn, definition("alpha"))
    trigger = await new_run(conn, defn, trigger_type="finding", trigger_key="finding:1")
    batch = await new_run(conn, defn, trigger_type="batch", trigger_key="batch:x:1")
    assert (await row(conn, trigger.run_id))[8] == 1 and (await row(conn, batch.run_id))[8] == 2


async def test_the_same_trigger_key_makes_one_run(conn):
    defn = await store_definition(conn, definition("alpha"))
    first = await new_run(conn, defn, trigger_type="finding", trigger_key="finding:42")
    second = await new_run(conn, defn, trigger_type="finding", trigger_key="finding:42")
    assert first.created and not second.created and second.run_id == first.run_id
    # ...whatever the first one's outcome: a failed run is not created again
    await conn.execute("UPDATE agent_runs SET status = 'failed' WHERE id = %s", (first.run_id,))
    third = await new_run(conn, defn, trigger_type="finding", trigger_key="finding:42")
    assert third.run_id == first.run_id and not third.created
    cur = await conn.execute("SELECT count(*) FROM agent_runs")
    assert (await cur.fetchone())[0] == 1
    # Other agents and manual runs (no key) are not deduplicated
    other = await store_definition(conn, definition("beta"))
    assert (await new_run(conn, other, trigger_type="finding", trigger_key="finding:42")).created
    assert (await new_run(conn, defn)).created and (await new_run(conn, defn)).created


async def test_depth_beyond_the_limit_is_refused(conn):
    defn = await store_definition(conn, definition("alpha"))
    assert (await new_run(conn, defn, settings(agent_max_depth=2), depth=2)).created
    with pytest.raises(runs.DepthExceeded):
        await new_run(conn, defn, settings(agent_max_depth=2), depth=3)


async def test_finish_writes_only_while_held_and_records_spend(conn):
    defn = await store_definition(conn, definition("alpha"))
    run = (await new_run(conn, defn)).run_id
    # Not running yet: nothing is written
    assert not await runs.finish_run(conn, run, "w1", runs.SUCCEEDED, output={"a": 1})
    await take(conn, run, "w1")
    # A worker that doesn't hold it (lost its lease) can't write its result, but its spend is recorded
    assert not await runs.finish_run(conn, run, "w2", runs.SUCCEEDED, output={"stale": True}, usage={"cost": 0.25})
    assert (await row(conn, run))[0] == "running"
    assert await runs.finish_run(
        conn, run, "w1", runs.SUCCEEDED, output={"a": 1}, usage={"requests": 1, "cost": 0.5}, tool_calls=[{"tool": "x"}]
    )
    status, _, _, locked_by, _, _, output, usage, *_ = await row(conn, run)
    assert (status, locked_by, output, usage["cost"]) == ("succeeded", None, {"a": 1}, 0.5)
    cur = await conn.execute("SELECT agent_name, run_id, cost FROM agent_spend ORDER BY cost")
    assert [(a, r, float(c)) for a, r, c in await cur.fetchall()] == [("alpha", run, 0.25), ("alpha", run, 0.5)]
    # Ended: a second finish writes nothing
    assert not await runs.finish_run(conn, run, "w1", runs.FAILED, error_kind="internal")


@pytest.mark.parametrize("usage", [{}, {"cost": 0}, {"cost": None}, {"cost": "lots"}, {"cost": -1}, {"cost": True}])
async def test_no_spend_row_without_a_known_cost(conn, usage):
    defn = await store_definition(conn, definition("alpha"))
    run = (await new_run(conn, defn)).run_id
    await take(conn, run)
    assert await runs.finish_run(conn, run, "w1", runs.SUCCEEDED, usage=usage)
    cur = await conn.execute("SELECT count(*) FROM agent_spend")
    assert (await cur.fetchone())[0] == 0


async def test_finish_refuses_a_status_or_error_kind_it_does_not_know(conn):
    with pytest.raises(ValueError, match="final status"):
        await runs.finish_run(conn, uuid4(), "w1", runs.RUNNING)
    with pytest.raises(ValueError, match="error kind"):
        await runs.finish_run(conn, uuid4(), "w1", runs.FAILED, error_kind="oops")


async def test_requeue_for_retry_only_with_attempts_left(conn):
    defn = await store_definition(conn, definition("alpha", limits={"max_attempts": 2}))
    run = (await new_run(conn, defn)).run_id
    await take(conn, run)
    assert await runs.requeue_for_retry(conn, run, "w1", 60, error="503", usage={"cost": 0.1})
    status, attempt, _, locked_by, error_kind, error, *_, later = await row(conn, run)
    assert (status, attempt, locked_by, error_kind, error, later) == ("queued", 1, None, "transient", "503", True)
    await take(conn, run)  # attempt 2 of 2
    assert not await runs.requeue_for_retry(conn, run, "w1", 60)
    assert (await row(conn, run))[0] == "running"


async def test_each_attempts_tool_calls_are_kept_in_order_with_its_number(conn):
    defn = await store_definition(conn, definition("alpha", limits={"max_attempts": 3}))
    run = (await new_run(conn, defn)).run_id
    await take(conn, run)
    calls_1 = [{"tool": "get_file", "result_size": 3}, {"tool": "read_file", "error": "x"}]
    assert await runs.requeue_for_retry(conn, run, "w1", 0, tool_calls=calls_1)
    await take(conn, run)
    assert await runs.requeue_for_retry(conn, run, "w1", 0, tool_calls=[])  # an attempt with no calls adds none
    await take(conn, run)
    calls_3 = [{"tool": "tag_file", "action_id": 4}, {"handler": "transform"}]
    assert await runs.finish_run(conn, run, "w1", runs.SUCCEEDED, tool_calls=calls_3)
    cur = await conn.execute("SELECT tool_calls FROM agent_runs WHERE id = %s", (run,))
    assert (await cur.fetchone())[0] == [
        {"tool": "get_file", "result_size": 3, "attempt": 1},
        {"tool": "read_file", "error": "x", "attempt": 1},
        {"tool": "tag_file", "action_id": 4, "attempt": 3},
        {"handler": "transform", "attempt": 3},
    ]


async def test_a_finish_that_is_not_ours_adds_no_tool_calls(conn):
    defn = await store_definition(conn, definition("alpha"))
    run = (await new_run(conn, defn)).run_id
    await take(conn, run)
    assert not await runs.finish_run(conn, run, "w2", runs.SUCCEEDED, tool_calls=[{"tool": "x"}])
    cur = await conn.execute("SELECT tool_calls FROM agent_runs WHERE id = %s", (run,))
    assert (await cur.fetchone())[0] == []


async def test_cancel_a_queued_and_a_running_run(conn):
    defn = await store_definition(conn, definition("alpha"))
    queued = (await new_run(conn, defn)).run_id
    running = (await new_run(conn, defn)).run_id
    await take(conn, running)
    assert await runs.cancel_run(conn, queued) == "queued"
    assert await runs.cancel_run(conn, running) == "running"
    assert (await row(conn, queued))[0] == "cancelled" and (await row(conn, running))[0] == "cancelled"
    # Its runner learns at its next step, and can't write its result
    assert not await runs.still_mine(conn, running, "w1")
    assert not await runs.finish_run(conn, running, "w1", runs.SUCCEEDED)
    # Already ended, or unknown
    assert await runs.cancel_run(conn, queued) is None
    assert await runs.cancel_run(conn, uuid4()) is None


async def test_still_mine(conn):
    defn = await store_definition(conn, definition("alpha"))
    run = (await new_run(conn, defn)).run_id
    assert not await runs.still_mine(conn, run, "w1")
    await take(conn, run, "w1")
    assert await runs.still_mine(conn, run, "w1") and not await runs.still_mine(conn, run, "w2")
    await conn.execute(
        "UPDATE agent_runs SET locked_until = CURRENT_TIMESTAMP - interval '1 second' WHERE id = %s", (run,)
    )
    assert not await runs.still_mine(conn, run, "w1")  # a lapsed lease


async def test_rerun_acts_as_the_person_rerunning(conn):
    ann = await add_user(conn, "ann", projects=(PROJECT_A,))
    bob = await add_user(conn, "bob", projects=(PROJECT_A,))
    defn = await store_definition(conn, definition("alpha"))
    original = (
        await new_run(conn, defn, user=ann, started_by="agents-test-ann", trigger_type="finding", trigger_key="k")
    ).run_id
    await conn.execute("UPDATE agent_runs SET status = 'failed' WHERE id = %s", (original,))
    bob_p = principal(bob, "bob", projects=(PROJECT_A, PROJECT_B), token_project_ids=(PROJECT_A,))
    again = await runs.rerun(conn, original, bob_p, settings())
    assert again is not None and again.created and again.run_id != original
    detail = await runs.get_run(conn, bob_p, again.run_id)
    assert (detail["started_by"], detail["principal_user_id"], detail["token_project_ids"]) == (
        "agents-test-bob",
        bob,
        [PROJECT_A],
    )
    assert (detail["trigger_type"], detail["trigger_key"], detail["priority"], detail["input"]) == (
        "manual",
        None,
        0,
        {"text": "hello"},
    )
    assert detail["project_id"] == PROJECT_A


async def test_rerun_needs_sight_of_the_run_and_its_agent(conn):
    ann = await add_user(conn, "ann", projects=(PROJECT_A,))
    eve = await add_user(conn, "eve", projects=(PROJECT_B,))
    defn = await store_definition(conn, definition("alpha"))
    original = (await new_run(conn, defn, user=ann)).run_id
    assert await runs.rerun(conn, original, principal(eve, "eve", projects=(PROJECT_B,)), settings()) is None
    await conn.execute("DELETE FROM agent_definitions")
    with pytest.raises(DefinitionNotFound):
        await runs.rerun(conn, original, principal(ann, "ann"), settings())


# --- who sees which runs: those who could start them (the run's run_permission, in the run's project) ---

ANALYSIS, TRIAGE = "assistants:RunAnalysis", "assistants:RunTriage"


@pytest_asyncio.fixture
async def world(conn):
    """Runs: an analysis run in each project, and a triage run (run_permission assistants:RunTriage) in project A.
    Ann holds every tool permission in A, Bea in B, Max in both; Tia holds only assistants:RunTriage in A, and Ana
    only assistants:RunAnalysis in A."""
    ann = await add_user(conn, "ann", projects=(PROJECT_A,))
    bea = await add_user(conn, "bea", projects=(PROJECT_B,))
    max_ = await add_user(conn, "max", everywhere=True)
    defn = await store_definition(conn, definition("alpha"))
    other = await store_definition(conn, definition("beta"))
    triage = await store_definition(conn, definition("gamma", run_permission=TRIAGE))
    ids = {
        "a": (await new_run(conn, defn, user=ann, project_id=PROJECT_A)).run_id,
        "b": (await new_run(conn, other, user=bea, project_id=PROJECT_B)).run_id,
        "a-triage": (await new_run(conn, triage, user=ann, project_id=PROJECT_A)).run_id,
    }
    callers = {
        "ann": principal(ann, "ann"),
        "bea": principal(bea, "bea", projects=(PROJECT_B,)),
        "max": principal(max_, "max", projects=(PROJECT_A, PROJECT_B)),
        "tia": principal(uuid4(), "tia", permissions={TRIAGE}),
        "ana": principal(uuid4(), "ana", permissions={ANALYSIS, "files:View"}),
        # The permission in another project than the run's doesn't count
        "mix": principal(
            uuid4(),
            "mix",
            project_permissions={PROJECT_A: frozenset({"files:View"}), PROJECT_B: frozenset({ANALYSIS, TRIAGE})},
        ),
        "nobody": principal(uuid4(), "nobody", projects=()),
    }
    return conn, ids, callers


def names(ids, rows):
    by_id = {v: k for k, v in ids.items()}
    return sorted(by_id[r["id"]] for r in rows)


@pytest.mark.parametrize(
    ("caller", "expected"),
    [
        ("ann", ["a", "a-triage"]),
        ("bea", ["b"]),
        ("max", ["a", "a-triage", "b"]),
        ("tia", ["a-triage"]),  # only the runs of the agents she may run
        ("ana", ["a"]),
        ("mix", ["b"]),
        ("nobody", []),
    ],
)
async def test_each_caller_sees_the_runs_it_could_start(world, caller, expected):
    conn, ids, callers = world
    assert names(ids, await runs.list_runs(conn, callers[caller])) == expected
    for name, run_id in ids.items():
        assert (await runs.get_run(conn, callers[caller], run_id) is not None) is (name in expected)


async def test_the_run_permission_is_the_one_the_run_recorded(world):
    """An agent whose run_permission changed later: its earlier runs keep the one in their snapshot."""
    conn, ids, callers = world
    await conn.execute("UPDATE agent_definitions SET run_permission = %s WHERE name = 'alpha'", (TRIAGE,))
    assert names(ids, await runs.list_runs(conn, callers["ana"])) == ["a"]
    assert names(ids, await runs.list_runs(conn, callers["tia"])) == ["a-triage"]


async def test_a_token_limited_to_projects_sees_only_those(world):
    conn, ids, callers = world
    both = (PROJECT_A, PROJECT_B)
    max_limited = principal(callers["max"].user_id, "max", projects=both, token_project_ids=(PROJECT_B,))
    assert names(ids, await runs.list_runs(conn, max_limited)) == ["b"]
    assert await runs.get_run(conn, max_limited, ids["a"]) is None
    # A limit naming a project the caller holds nothing in gives nothing
    ann_limited = principal(callers["ann"].user_id, "ann", token_project_ids=(PROJECT_B,))
    assert await runs.list_runs(conn, ann_limited) == []


async def test_the_active_project_narrows_the_runs(world):
    conn, ids, callers = world
    both = (PROJECT_A, PROJECT_B)
    max_in_a = principal(callers["max"].user_id, "max", projects=both, active_project_id=PROJECT_A)
    assert names(ids, await runs.list_runs(conn, max_in_a)) == ["a", "a-triage"]
    max_in_b = principal(
        callers["max"].user_id, "max", projects=both, token_project_ids=both, active_project_id=PROJECT_B
    )
    assert names(ids, await runs.list_runs(conn, max_in_b)) == ["b"]


async def test_filters(world):
    conn, ids, callers = world
    max_ = callers["max"]
    assert names(ids, await runs.list_runs(conn, max_, agent="beta")) == ["b"]
    await conn.execute("UPDATE agent_runs SET status = 'failed' WHERE id = %s", (ids["a"],))
    assert names(ids, await runs.list_runs(conn, max_, status="failed")) == ["a"]
    assert await runs.list_runs(conn, max_, object_id=uuid4()) == []
    assert await runs.list_runs(conn, max_, finding_id=12345) == []
    assert await runs.list_runs(conn, max_, batch_id=uuid4()) == []
    assert len(await runs.list_runs(conn, max_, limit=2)) == 2
    assert len(await runs.list_runs(conn, max_, limit=2, offset=2)) == 1


async def test_cancel_as_a_caller_needs_sight_of_the_run(world):
    conn, ids, callers = world
    assert await runs.cancel_run(conn, ids["b"], callers["ann"]) is None
    assert (await row(conn, ids["b"]))[0] == "queued"
    assert await runs.cancel_run(conn, ids["b"], callers["bea"]) == "queued"
    # The triage run: not with assistants:RunAnalysis alone, nor through a token limited to another project
    assert await runs.cancel_run(conn, ids["a-triage"], callers["ana"]) is None
    limited = principal(callers["max"].user_id, "max", projects=(PROJECT_A, PROJECT_B), token_project_ids=(PROJECT_B,))
    assert await runs.cancel_run(conn, ids["a-triage"], limited) is None
    assert (await row(conn, ids["a-triage"]))[0] == "queued"
    assert await runs.cancel_run(conn, ids["a-triage"], callers["tia"]) == "queued"


async def test_every_run_works_in_a_project_and_a_closed_one_takes_no_more(conn):
    defn = await store_definition(conn, definition("alpha"))
    with pytest.raises(psycopg.errors.NotNullViolation):
        await new_run(conn, defn, project_id=None)
    with pytest.raises(psycopg.errors.ForeignKeyViolation):
        await new_run(conn, defn, project_id=uuid4())
    existing = (await new_run(conn, defn)).run_id
    await close_project(conn, PROJECT_A)
    with pytest.raises(psycopg.Error) as refused:
        await new_run(conn, defn)
    assert refused.value.sqlstate == "NM001"
    # The runs it has may still end (they are deleted with the project)
    assert await runs.cancel_run(conn, existing) == "queued"
    assert (await new_run(conn, defn, project_id=PROJECT_B)).created
