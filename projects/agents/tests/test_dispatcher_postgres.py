"""The dispatcher against a real Postgres with two projects (pg_support.py says how to run them): what a finding trigger
selects, dedupe, the concurrency and hourly caps, catching up, the service account's projects and the checks on the
account, and the wake-ups."""

import asyncio

import pytest
import pytest_asyncio
from agents import dispatcher as dispatcher_module
from agents.dispatcher import Dispatcher
from pg_support import (
    PROJECT_A,
    PROJECT_B,
    add_account,
    add_file,
    add_finding,
    connect,
    definition,
    needs_postgres,
    reset,
    settings,
    store_definition,
)

pytestmark = [needs_postgres, pytest.mark.asyncio]

ACCOUNT = "agents-test-agent-svc"


@pytest_asyncio.fixture
async def conn():
    async with connect() as c:
        await reset(c)
        yield c


def validator(name="validator", trigger=None, **fields):
    return definition(
        name,
        service_account=ACCOUNT,
        input_kind="finding_id",
        input_builder="finding_summary",
        prompt_template="{summary}",
        triggers=[{"type": "finding", **(trigger or {})}],
        **fields,
    )


def dispatcher(**cfg) -> Dispatcher:
    return Dispatcher(connect, settings(**cfg), tick_seconds=3600)


async def account(conn, **kw):
    kw.setdefault("access_all", True)
    return await add_account(conn, "agent-svc", **kw)


async def run_rows(conn, agent="validator"):
    cur = await conn.execute(
        "SELECT finding_id, project, status, trigger_type, trigger_key, priority, started_by, principal_user_id, "
        "object_id, input FROM agent_runs WHERE agent_name = %s ORDER BY finding_id",
        (agent,),
    )
    return await cur.fetchall()


async def setup(conn, **fields):
    svc = await account(conn)
    defn = await store_definition(conn, validator(**fields))
    file_a = await add_file(conn, PROJECT_A)
    return svc, defn, file_a


# --- what a pass creates ---


async def test_a_matching_finding_gets_a_queued_run_acting_as_the_service_account(conn):
    svc, _, file_a = await setup(conn)
    finding = await add_finding(conn, file_a)
    assert await dispatcher().dispatch_once() == {"validator": 1}
    [row] = await run_rows(conn)
    assert row == (
        finding,
        PROJECT_A,
        "queued",
        "finding",
        f"finding:{finding}",
        1,
        "trigger",
        svc,
        None,
        {"finding_id": finding},
    )


async def test_a_pass_wakes_the_worker(conn):
    await setup(conn)
    await add_finding(conn, await add_file(conn, PROJECT_A))
    woken = []
    from agents import wakeup  # noqa: PLC0415

    wakeup.subscribe(lambda: woken.append(1))
    try:
        await dispatcher().dispatch_once()
    finally:
        wakeup._listeners.clear()
    assert woken


async def test_two_passes_over_the_same_finding_create_one_run(conn):
    _, _, file_a = await setup(conn)
    await add_finding(conn, file_a)
    d = dispatcher()
    assert await d.dispatch_once() == {"validator": 1}
    assert await d.dispatch_once() == {}
    assert len(await run_rows(conn)) == 1


async def test_two_dispatchers_at_once_create_one_run(conn):
    _, _, file_a = await setup(conn)
    await add_finding(conn, file_a)
    await asyncio.gather(dispatcher().dispatch_once(), dispatcher().dispatch_once())
    assert len(await run_rows(conn)) == 1  # the unique (agent, trigger key) holds when two replicas pass together


async def test_a_failed_run_is_not_created_again(conn):
    _, _, file_a = await setup(conn)
    await add_finding(conn, file_a)
    d = dispatcher()
    await d.dispatch_once()
    await conn.execute("UPDATE agent_runs SET status = 'failed', error_kind = 'model', finished_at = now()")
    assert await d.dispatch_once() == {}
    assert [r[2] for r in await run_rows(conn)] == ["failed"]  # it stays failed until a person re-runs it


async def add_run(conn, agent, finding_id, project=PROJECT_A, *, status, trigger_type, trigger_key=None):
    """A run of AGENT on the finding, as a person's manual run, a rerun or a batch makes it (no `finding:<id>` key)."""
    await conn.execute(
        "INSERT INTO agent_runs (agent_name, definition_snapshot, trigger_type, trigger_key, started_by, "
        "principal_user_id, project, finding_id, status) VALUES (%s, '{}', %s, %s, 'someone', gen_random_uuid(), %s, "
        "%s, %s)",
        (agent, trigger_type, trigger_key, project, finding_id, status),
    )


@pytest.mark.parametrize(
    ("status", "trigger_type"),
    [("cancelled", "manual"), ("failed", "manual"), ("succeeded", "batch"), ("queued", "manual")],
)
async def test_a_finding_the_agent_has_run_on_by_hand_or_in_a_batch_is_not_triggered(conn, status, trigger_type):
    _, _, file_a = await setup(conn)
    finding = await add_finding(conn, file_a)
    await add_run(conn, "validator", finding, status=status, trigger_type=trigger_type)
    assert await dispatcher().dispatch_once() == {}
    assert len(await run_rows(conn)) == 1  # only the manual or batch run


async def test_a_run_of_another_agent_does_not_keep_a_finding_from_this_one(conn):
    _, _, file_a = await setup(conn)
    other = await store_definition(conn, definition("other-agent"))
    finding = await add_finding(conn, file_a)
    await add_run(conn, other.name, finding, status="succeeded", trigger_type="manual")
    assert await dispatcher().dispatch_once() == {"validator": 1}
    assert [r[0] for r in await run_rows(conn)] == [finding]


async def test_a_finding_with_a_manual_run_is_skipped_and_the_next_one_gets_its_run(conn):
    _, _, file_a = await setup(conn)
    handled = await add_finding(conn, file_a)
    fresh = await add_finding(conn, file_a)
    await add_run(conn, "validator", handled, status="cancelled", trigger_type="manual")
    assert await dispatcher().dispatch_once() == {"validator": 1}
    assert [(r[0], r[3]) for r in await run_rows(conn)] == [(handled, "manual"), (fresh, "finding")]


async def test_findings_that_arrived_while_the_runtime_was_down_are_picked_up_on_the_next_pass(conn):
    _, _, file_a = await setup(conn, limits={"max_concurrent_runs": 50})
    before = await add_finding(conn, file_a)
    await dispatcher().dispatch_once()  # the runtime is up and handles the first
    # ...it goes down, findings arrive (no event reaches anyone), a new process starts
    during = [await add_finding(conn, file_a) for _ in range(2)]
    restarted = dispatcher()
    assert await restarted.dispatch_once() == {"validator": 2}
    assert [r[0] for r in await run_rows(conn)] == [before, *during]


async def test_a_finding_the_agent_created_does_not_start_its_own_run_but_another_agents_does(conn):
    _, _, file_a = await setup(conn)
    await add_finding(conn, file_a, origin_name="agent:validator")
    other = await add_finding(conn, file_a, origin_name="agent:credential-analyzer")
    assert await dispatcher().dispatch_once() == {"validator": 1}
    assert [r[0] for r in await run_rows(conn)] == [other]


async def test_the_trigger_filters_categories_severity_and_triage_state(conn):
    _, _, file_a = await setup(conn, trigger={"categories": ["credential", "pii"], "min_severity": 5})
    wanted = await add_finding(conn, file_a, category="credential", severity=5)
    await add_finding(conn, file_a, category="yara_match", severity=9)  # another category
    await add_finding(conn, file_a, category="pii", severity=4)  # below the minimum
    await add_finding(conn, file_a, category="credential", severity=9, triaged=True)  # already triaged
    assert await dispatcher().dispatch_once() == {"validator": 1}
    assert [r[0] for r in await run_rows(conn)] == [wanted]


async def test_untriaged_only_off_includes_triaged_findings(conn):
    _, _, file_a = await setup(conn, trigger={"untriaged_only": False})
    triaged = await add_finding(conn, file_a, triaged=True)
    assert await dispatcher().dispatch_once() == {"validator": 1}
    assert [r[0] for r in await run_rows(conn)] == [triaged]


async def test_no_category_filter_means_any_category(conn):
    _, _, file_a = await setup(conn)
    await add_finding(conn, file_a, category="yara_match")
    await add_finding(conn, file_a, category="credential")
    assert await dispatcher().dispatch_once() == {"validator": 2}


async def test_an_agent_with_only_a_manual_trigger_is_not_dispatched(conn):
    await account(conn)
    await store_definition(conn, definition("manual-only", triggers=[{"type": "manual"}]))
    await add_finding(conn, await add_file(conn, PROJECT_A))
    assert await dispatcher().dispatch_once() == {}
    assert dispatcher().dispatch_status("manual-only") is None


# --- the caps ---


async def test_max_concurrent_runs_bounds_the_queued_and_running_runs(conn):
    _, _, file_a = await setup(conn, limits={"max_concurrent_runs": 2, "max_runs_per_hour": 100})
    for _ in range(5):
        await add_finding(conn, file_a)
    d = dispatcher()
    assert await d.dispatch_once() == {"validator": 2}
    assert await d.dispatch_once() == {}  # both slots are taken by queued runs
    await conn.execute("UPDATE agent_runs SET status = 'running' WHERE id IN (SELECT id FROM agent_runs LIMIT 1)")
    assert await d.dispatch_once() == {}  # a running one counts too
    await conn.execute("UPDATE agent_runs SET status = 'succeeded', finished_at = now()")
    assert await d.dispatch_once() == {"validator": 2}  # slots free: the next two, oldest first
    assert len(await run_rows(conn)) == 4


async def test_max_runs_per_hour_caps_what_triggers_create(conn):
    _, _, file_a = await setup(conn, limits={"max_concurrent_runs": 50, "max_runs_per_hour": 3})
    for _ in range(5):
        await add_finding(conn, file_a)
    d = dispatcher()
    assert await d.dispatch_once() == {"validator": 3}
    assert await d.dispatch_once() == {}  # the hour's allowance is used up, whatever became of the runs
    await conn.execute("UPDATE agent_runs SET created_at = now() - interval '2 hours'")
    assert await d.dispatch_once() == {"validator": 2}  # an hour later: the other two findings


async def test_the_oldest_findings_come_first(conn):
    _, _, file_a = await setup(conn, limits={"max_concurrent_runs": 2})
    ids = [await add_finding(conn, file_a) for _ in range(4)]
    await dispatcher().dispatch_once()
    assert [r[0] for r in await run_rows(conn)] == ids[:2]


# --- the service account and its projects ---


async def test_nothing_starts_in_a_project_the_account_cannot_reach_until_it_is_added(conn):
    svc = await account(conn, access_all=False, projects=(PROJECT_A,))
    await store_definition(conn, validator())
    in_a = await add_finding(conn, await add_file(conn, PROJECT_A))
    in_b = await add_finding(conn, await add_file(conn, PROJECT_B))
    d = dispatcher()
    assert await d.dispatch_once() == {"validator": 1}
    assert [(r[0], r[1]) for r in await run_rows(conn)] == [(in_a, PROJECT_A)]
    await conn.execute("INSERT INTO auth.project_members (project, user_id) VALUES (%s, %s)", (PROJECT_B, svc))
    assert await d.dispatch_once() == {"validator": 1}  # picked up once the account can reach project B
    assert [(r[0], r[1]) for r in await run_rows(conn)] == [(in_a, PROJECT_A), (in_b, PROJECT_B)]


async def test_an_account_with_every_project_reaches_both(conn):
    await account(conn, access_all=True)
    await store_definition(conn, validator())
    await add_finding(conn, await add_file(conn, PROJECT_A))
    await add_finding(conn, await add_file(conn, PROJECT_B))
    assert await dispatcher().dispatch_once() == {"validator": 2}
    assert sorted(r[1] for r in await run_rows(conn)) == [PROJECT_A, PROJECT_B]


async def test_removing_the_account_from_a_project_stops_new_runs_there(conn):
    svc = await account(conn, access_all=False, projects=(PROJECT_A, PROJECT_B))
    await store_definition(conn, validator())
    d = dispatcher()
    await add_finding(conn, await add_file(conn, PROJECT_B))
    assert await d.dispatch_once() == {"validator": 1}
    await conn.execute("DELETE FROM auth.project_members WHERE user_id = %s AND project = %s", (svc, PROJECT_B))
    await add_finding(conn, await add_file(conn, PROJECT_B))
    assert await d.dispatch_once() == {}


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        (None, "does not exist"),
        ({"disabled": True}, "is disabled"),
        ({"role": False}, "has no role"),
        ({"kind": "user"}, "is not a service account"),
    ],
)
async def test_a_missing_disabled_or_roleless_account_starts_nothing_and_says_why(conn, kwargs, reason):
    if kwargs is not None:
        await account(conn, **kwargs)
    await store_definition(conn, validator())
    await add_finding(conn, await add_file(conn, PROJECT_A))
    d = dispatcher()
    assert await d.dispatch_once() == {}
    assert (await run_rows(conn)) == []
    status = d.dispatch_status("validator")
    assert status is not None and not status.can_dispatch and reason in status.reason and ACCOUNT in status.reason


async def test_the_account_is_checked_again_each_pass(conn):
    svc = await account(conn, disabled=True)
    await store_definition(conn, validator())
    await add_finding(conn, await add_file(conn, PROJECT_A))
    d = dispatcher()
    assert await d.dispatch_once() == {}
    await conn.execute("UPDATE auth.users SET disabled = FALSE WHERE id = %s", (svc,))
    assert await d.dispatch_once() == {"validator": 1}
    assert d.dispatch_status("validator").can_dispatch


async def test_an_account_that_became_disabled_stops_dispatching(conn):
    svc = await account(conn)
    await store_definition(conn, validator())
    d = dispatcher()
    await add_finding(conn, await add_file(conn, PROJECT_A))
    assert await d.dispatch_once() == {"validator": 1}
    await conn.execute("UPDATE auth.users SET disabled = TRUE WHERE id = %s", (svc,))
    await add_finding(conn, await add_file(conn, PROJECT_A))
    assert await d.dispatch_once() == {}
    assert "disabled" in d.dispatch_status("validator").reason


# --- agents that are off ---


async def test_a_disabled_or_paused_agent_or_the_global_pause_starts_nothing(conn):
    await account(conn)
    await store_definition(conn, validator("off", enabled=False))
    await store_definition(conn, validator("held"))
    await conn.execute("UPDATE agent_definitions SET paused_reason = 'Budget spent' WHERE name = 'held'")
    await add_finding(conn, await add_file(conn, PROJECT_A))
    d = dispatcher()
    assert await d.dispatch_once() == {}
    assert "disabled" in d.dispatch_status("off").reason
    assert "paused: Budget spent" in d.dispatch_status("held").reason
    await conn.execute("UPDATE agent_definitions SET paused_reason = NULL WHERE name = 'held'")
    assert await d.dispatch_once() == {"held": 1}
    paused = dispatcher(agents_paused=True)
    await paused.dispatch_once()
    assert "AGENTS_PAUSED" in paused.dispatch_status("held").reason


async def test_an_invalid_definition_is_skipped_and_the_others_still_dispatch(conn):
    await account(conn)
    await store_definition(conn, validator("broken"))
    await store_definition(conn, validator("fine"))
    await conn.execute(
        'UPDATE agent_definitions SET toolsets = \'[{"server": "nemesis", "tools": ["no_such_tool"]}]\' '
        "WHERE name = 'broken'"
    )
    await add_finding(conn, await add_file(conn, PROJECT_A))
    d = dispatcher()
    assert await d.dispatch_once() == {"fine": 1}
    assert "not valid" in d.dispatch_status("broken").reason


async def test_the_agents_page_status_is_none_until_a_pass_has_seen_the_agent(conn):
    await setup(conn)
    d = dispatcher()
    assert d.dispatch_status("validator") is None
    await d.dispatch_once()
    status = d.dispatch_status("validator")
    assert status.can_dispatch and status.reason is None


# --- wake-ups ---


async def wait_for_runs(conn, n, seconds=5.0):
    deadline = asyncio.get_running_loop().time() + seconds
    while asyncio.get_running_loop().time() < deadline:
        if len(await run_rows(conn)) >= n:
            return True
        await asyncio.sleep(0.05)
    return False


async def test_a_wake_up_runs_a_pass_at_once_and_the_handlers_only_wake(conn):
    _, _, file_a = await setup(conn, limits={"max_concurrent_runs": 50})
    d = dispatcher()  # a one hour timer: only wake-ups can make it pass
    await d.start()
    try:
        await wait_for_runs(conn, 0)
        for handler in (d.on_finding_alert, d.on_workflow_completed, d.on_mcp_action_decided, d.on_run_request):
            await add_finding(conn, file_a)
            before = len(await run_rows(conn))
            await handler({"ignored": "event"})
            assert await wait_for_runs(conn, before + 1), handler.__name__
    finally:
        await d.stop()


async def test_the_timer_finds_findings_nothing_announced(conn):
    _, _, file_a = await setup(conn)
    d = Dispatcher(connect, settings(), tick_seconds=0.1)
    await d.start()
    try:
        await add_finding(conn, file_a)  # created by an agent or create_finding: no event is published
        assert await wait_for_runs(conn, 1)
    finally:
        await d.stop()
    assert not d.running


async def test_wake_is_safe_from_another_thread(conn):
    _, _, file_a = await setup(conn)
    d = dispatcher()
    await d.start()
    try:
        await asyncio.sleep(0.2)
        await add_finding(conn, file_a)
        await asyncio.to_thread(d.wake)
        assert await wait_for_runs(conn, 1)
    finally:
        await d.stop()


async def test_wake_before_start_does_nothing(conn):
    dispatcher().wake()  # no loop yet: no error


async def test_a_run_that_ends_wakes_the_dispatcher_so_the_next_one_follows(conn):
    """create_run's and the worker's wake-ups reach the dispatcher: after a slot frees, the next pass is not a timer
    away."""
    _, _, file_a = await setup(conn, limits={"max_concurrent_runs": 1})
    for _ in range(2):
        await add_finding(conn, file_a)
    d = dispatcher()
    await d.start()
    try:
        d.wake()
        assert await wait_for_runs(conn, 1)
        await asyncio.sleep(0.3)
        assert len(await run_rows(conn)) == 1  # one slot
        await conn.execute("UPDATE agent_runs SET status = 'succeeded', finished_at = now()")
        dispatcher_module.wakeup.notify()  # what the worker does when a run ends
        assert await wait_for_runs(conn, 2)
    finally:
        await d.stop()
