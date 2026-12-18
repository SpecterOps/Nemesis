"""A cancelled triage run hands its finding back to alerting (plan D19), against a real Postgres (pg_support.py says how
to run them): cancelling a `triage` run, queued or running, by itself or with its batch, writes no triage row and
publishes FindingTriageCancelled for its finding; other agents' cancels and runs that already ended publish nothing.
Dapr is mocked."""

from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID

import agents.builtin.hooks as builtin_hooks
import agents.main as agents_main
import pytest
import pytest_asyncio
from agents import definitions, hooks, runs
from agents.dispatcher import Dispatcher
from common.auth.principal import Principal
from common.models import FindingTriageCancelled
from common.queues import ALERTING_PUBSUB, ALERTING_TRIAGE_CANCELLED_TOPIC
from fastapi import Request
from fastapi.testclient import TestClient
from pg_support import (
    PROJECT_A,
    PROJECT_B,
    SERVICE_DSN,
    add_file,
    add_finding,
    add_user,
    connect,
    needs_postgres,
    principal,
    reset,
    settings,
)
from psycopg.types.json import Jsonb

pytestmark = [needs_postgres, pytest.mark.asyncio]

TRIAGE_AGENT = "finding-validator"
TRIAGE = "assistants:RunTriage"


@pytest_asyncio.fixture
async def world(monkeypatch):
    """The built-in definitions; carol, who reaches every project; a file with two findings in project A; the routes
    reading this database; and the publish to alerting mocked."""
    async with connect() as conn:
        await reset(conn)
        seeds = definitions.load_seed_files()
        await definitions.seed_builtins(conn, seeds)
        carol = await add_user(conn, "carol", everywhere=True)
        file_a = await add_file(conn, PROJECT_A)
        findings = [await add_finding(conn, file_a), await add_finding(conn, file_a)]
        cfg = settings()
        monkeypatch.setattr(agents_main, "_connect", connect)
        monkeypatch.setattr(agents_main, "get_postgres_connection_str", lambda: SERVICE_DSN)
        monkeypatch.setattr(
            agents_main, "runtime", SimpleNamespace(settings=cfg, seeds=seeds, dispatcher=Dispatcher(connect, cfg))
        )
        publish = AsyncMock()
        monkeypatch.setattr(builtin_hooks, "publish_triage_cancelled", publish)
        yield SimpleNamespace(conn=conn, cfg=cfg, carol=carol, file_a=file_a, findings=findings, publish=publish)


def carol(world) -> Principal:
    return principal(world.carol, "carol", projects=(PROJECT_A, PROJECT_B))


@contextmanager
def as_carol(world, caller: Principal | None = None):
    app = agents_main.app

    def fake_authenticator(request: Request) -> None:
        request.state.principal = caller or carol(world)

    app.dependency_overrides[agents_main.authenticator] = fake_authenticator
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.clear()


async def queue(world, agent: str = TRIAGE_AGENT, *, finding_id: int | None = None, batch_id: UUID | None = None):
    defn = await definitions.load(world.conn, agent)
    created = await runs.create_run(
        world.conn,
        defn,
        world.cfg,
        started_by="agents-test-carol",
        principal_user_id=world.carol,
        token_project_ids=None,
        project_id=PROJECT_A,
        input={"finding_id": finding_id} if finding_id is not None else {"object_id": str(world.file_a)},
        object_id=None if finding_id is not None else world.file_a,
        finding_id=finding_id,
        trigger_type="batch" if batch_id else "manual",
        batch_id=batch_id,
    )
    return created.run_id


async def set_status(world, run_id: UUID, status: str) -> None:
    await world.conn.execute("UPDATE agent_runs SET status = %s WHERE id = %s", (status, run_id))


async def triage_rows(world, finding_id: int) -> int:
    cur = await world.conn.execute("SELECT count(*) FROM findings_triage_history WHERE finding_id = %s", (finding_id,))
    return (await cur.fetchone())[0]


@pytest.mark.parametrize("status", ["queued", "running"])
async def test_a_cancelled_triage_run_hands_its_finding_back(world, status):
    finding = world.findings[0]
    run_id = await queue(world, finding_id=finding)
    await set_status(world, run_id, status)
    with as_carol(world) as client:
        response = client.post(f"/agent-runs/{run_id}/cancel")
    assert response.status_code == 200 and response.json()["was"] == status
    world.publish.assert_awaited_once_with(finding, PROJECT_A)
    assert await triage_rows(world, finding) == 0  # the finding stays untriaged


async def test_the_message_names_the_runs_own_project(world):
    finding = await add_finding(world.conn, await add_file(world.conn, PROJECT_B))
    defn = await definitions.load(world.conn, TRIAGE_AGENT)
    created = await runs.create_run(
        world.conn,
        defn,
        world.cfg,
        started_by="agents-test-carol",
        principal_user_id=world.carol,
        token_project_ids=None,
        project_id=PROJECT_B,
        input={"finding_id": finding},
        finding_id=finding,
    )
    with as_carol(world) as client:
        assert client.post(f"/agent-runs/{created.run_id}/cancel").status_code == 200
    world.publish.assert_awaited_once_with(finding, PROJECT_B)


async def test_a_caller_without_the_runs_permission_in_its_project_cancels_and_publishes_nothing(world):
    finding = world.findings[0]
    run_id = await queue(world, finding_id=finding)
    for held in ({PROJECT_B: frozenset({TRIAGE})}, {PROJECT_A: frozenset({"assistants:RunAnalysis"})}):
        with as_carol(world, principal(world.carol, "carol", project_permissions=held)) as client:
            assert client.post(f"/agent-runs/{run_id}/cancel").status_code == 404
    world.publish.assert_not_awaited()
    cur = await world.conn.execute("SELECT status FROM agent_runs WHERE id = %s", (run_id,))
    assert (await cur.fetchone())[0] == "queued"
    # With it there (and findings:View, without which the finding's run can't be seen), the hand-off happens
    with as_carol(
        world, principal(world.carol, "carol", project_permissions={PROJECT_A: frozenset({TRIAGE, "findings:View"})})
    ) as client:
        assert client.post(f"/agent-runs/{run_id}/cancel").status_code == 200
    world.publish.assert_awaited_once_with(finding, PROJECT_A)


async def test_a_run_that_already_ended_publishes_nothing(world):
    run_id = await queue(world, finding_id=world.findings[0])
    await set_status(world, run_id, "succeeded")
    with as_carol(world) as client:
        assert client.post(f"/agent-runs/{run_id}/cancel").status_code == 409
    world.publish.assert_not_awaited()


async def test_another_agents_cancel_publishes_nothing(world):
    run_id = await queue(world, "text-summarizer")
    with as_carol(world) as client:
        assert client.post(f"/agent-runs/{run_id}/cancel").status_code == 200
    world.publish.assert_not_awaited()


async def test_not_while_another_triage_run_of_the_finding_is_pending(world):
    finding = world.findings[0]
    first, second = await queue(world, finding_id=finding), await queue(world, finding_id=finding)
    with as_carol(world) as client:
        assert client.post(f"/agent-runs/{first}/cancel").status_code == 200
        world.publish.assert_not_awaited()  # the second run still triages it
        assert client.post(f"/agent-runs/{second}/cancel").status_code == 200
    world.publish.assert_awaited_once_with(finding, PROJECT_A)


async def test_a_batch_cancel_hands_back_each_queued_triage_runs_finding(world):
    cur = await world.conn.execute(
        "INSERT INTO agent_batches (agent_name, started_by, principal_user_id, project_id, selection, total) "
        "VALUES (%s, 'agents-test-carol', %s, %s, %s, 3) RETURNING id",
        (TRIAGE_AGENT, world.carol, PROJECT_A, Jsonb({})),
    )
    batch_id = (await cur.fetchone())[0]
    first, second = world.findings
    third = await add_finding(world.conn, world.file_a)
    await queue(world, finding_id=first, batch_id=batch_id)
    await queue(world, finding_id=second, batch_id=batch_id)
    running = await queue(world, finding_id=third, batch_id=batch_id)
    await set_status(world, running, "running")  # a batch cancel lets it finish: it will write its row
    with as_carol(world) as client:
        response = client.post(f"/agent-batches/{batch_id}/cancel")
    assert response.status_code == 200, response.text
    assert response.json() == {
        "batch_id": str(batch_id),
        "status": "cancelled",
        "cancelled_runs": 2,
        "still_running": 1,
    }
    assert sorted(call.args for call in world.publish.await_args_list) == sorted(
        [(first, PROJECT_A), (second, PROJECT_A)]
    )


async def test_a_batch_of_another_agent_publishes_nothing(world):
    cur = await world.conn.execute(
        "INSERT INTO agent_batches (agent_name, started_by, principal_user_id, project_id, selection, total) "
        "VALUES ('text-summarizer', 'agents-test-carol', %s, %s, %s, 1) RETURNING id",
        (world.carol, PROJECT_A, Jsonb({})),
    )
    batch_id = (await cur.fetchone())[0]
    await queue(world, "text-summarizer", batch_id=batch_id)
    with as_carol(world) as client:
        assert client.post(f"/agent-batches/{batch_id}/cancel").status_code == 200
    world.publish.assert_not_awaited()


# --- the handler itself ---


async def test_the_message_goes_to_alerting_with_the_finding_and_its_project_only(monkeypatch):
    client = MagicMock(publish_event=AsyncMock())
    client.__aenter__ = AsyncMock(return_value=client)
    client.__aexit__ = AsyncMock(return_value=False)
    monkeypatch.setattr(builtin_hooks, "DaprClient", MagicMock(return_value=client))
    await builtin_hooks.publish_triage_cancelled(17, PROJECT_A)
    kwargs = client.publish_event.await_args.kwargs
    assert (kwargs["pubsub_name"], kwargs["topic_name"]) == (ALERTING_PUBSUB, ALERTING_TRIAGE_CANCELLED_TOPIC)
    sent = FindingTriageCancelled.model_validate_json(kwargs["data"])
    assert sent == FindingTriageCancelled(finding_id=17, project_id=PROJECT_A)
    assert set(sent.model_dump()) == {"finding_id", "project_id"}


async def test_a_failed_publish_is_retried_then_logged_and_the_cancel_stands(world, monkeypatch):
    world.publish.side_effect = [RuntimeError("sidecar down"), None]
    monkeypatch.setattr(builtin_hooks.asyncio, "sleep", AsyncMock())
    run_id = await queue(world, finding_id=world.findings[0])
    with as_carol(world) as client:
        assert client.post(f"/agent-runs/{run_id}/cancel").status_code == 200
    assert world.publish.await_count == 2

    world.publish.reset_mock()
    world.publish.side_effect = RuntimeError("sidecar down")
    logger = MagicMock()
    monkeypatch.setattr(builtin_hooks, "logger", logger)
    run_id = await queue(world, finding_id=world.findings[1])
    with as_carol(world) as client:
        assert client.post(f"/agent-runs/{run_id}/cancel").status_code == 200
    assert world.publish.await_count == builtin_hooks.RELEASE_ATTEMPTS
    assert logger.exception.call_args.kwargs["finding_id"] == world.findings[1]
    cur = await world.conn.execute("SELECT status FROM agent_runs WHERE id = %s", (run_id,))
    assert (await cur.fetchone())[0] == "cancelled"


async def test_only_the_triage_handler_has_a_cancel_handler():
    assert set(hooks.CANCEL_HANDLERS) == {"triage"}


async def test_a_failing_cancel_handler_is_logged(monkeypatch):
    failing = AsyncMock(side_effect=RuntimeError("boom"))
    monkeypatch.setitem(hooks.CANCEL_HANDLERS, "triage", failing)
    logger = MagicMock()
    monkeypatch.setattr(hooks, "logger", logger)
    run = hooks.CancelledRun(
        id=UUID(int=1), agent_name=TRIAGE_AGENT, output_handler="triage", project_id=PROJECT_A, finding_id=3
    )
    other = hooks.CancelledRun(id=UUID(int=2), agent_name="x", output_handler="none", project_id=PROJECT_A)
    await hooks.on_cancelled([run, other], connect)
    failing.assert_awaited_once()
    logger.exception.assert_called_once()
