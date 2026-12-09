"""The worker running claimed runs through the runner against a real Postgres (pg_support.py says how to run them):
the access refusal ends the run with no retry, handler failures, retries, a budget refusal, cancellation and a lost
lease in the middle of a run."""

import asyncio
from uuid import UUID

import httpx
import pytest
from agents import hooks, runs, task_io
from agents.definitions import AgentDefinition
from agents.hooks import HookContext
from agents.runner import Runner
from agents.worker import Worker
from pg_support import (
    DSN,
    PROJECT_A,
    PROJECT_B,
    connect,
    definition,
    needs_postgres,
    settings,
    store_definition,
)
from pydantic_ai.exceptions import ModelHTTPError
from runner_support import BUDGET_BODY, FakeKeys, Model, completion, litellm_model
from test_runner_postgres import FILE_AGENT, runner_for

pytestmark = [needs_postgres, pytest.mark.asyncio]


# --- the worker running runs through the runner ---


async def queue_run(conn, defn: AgentDefinition, principal_user_id: UUID, *, project=None, **fields):
    return (
        await runs.create_run(
            conn,
            defn,
            settings(),
            started_by="agents-test-x",
            principal_user_id=principal_user_id,
            token_projects=None,
            project=project,
            input=fields.pop("input", {}),
            **fields,
        )
    ).run_id


def worker_for(runner: Runner) -> Worker:
    return Worker(connect, runner.execute, runner.settings, tick_seconds=3600, renew_seconds=3600)


async def run_to_end(w: Worker):
    await w.run_pass()
    while w.tasks:
        await asyncio.gather(*list(w.tasks.values()), return_exceptions=True)


async def row(conn, run_id):
    cur = await conn.execute(
        "SELECT status, attempt, error_kind, error, output, locked_by, usage FROM agent_runs WHERE id = %s", (run_id,)
    )
    return await cur.fetchone()


async def test_a_refused_run_ends_internal_with_no_retry_and_no_model_call(world, reads):
    defn = await store_definition(world.conn, definition("summ", **FILE_AGENT))
    run_id = await queue_run(
        world.conn, defn, world.alice, project=PROJECT_B, object_id=world.file_b, trigger_type="manual"
    )
    model = Model()
    w = worker_for(runner_for(model))
    await run_to_end(w)
    status, attempt, kind, error, *_ = await row(world.conn, run_id)
    assert (status, attempt, kind) == ("failed", 1, "internal")  # not queued again: one attempt of two
    assert "cannot see its file" in error
    assert (model.calls, reads) == (0, [])


async def test_a_disabled_principal_ends_internal_with_no_retry(world, reads):
    defn = await store_definition(world.conn, definition("summ", **FILE_AGENT))
    run_id = await queue_run(world.conn, defn, world.dave, project=PROJECT_A, object_id=world.file_a)
    model = Model()
    await run_to_end(worker_for(runner_for(model)))
    status, attempt, kind, error, *_ = await row(world.conn, run_id)
    assert (status, attempt, kind, model.calls) == ("failed", 1, "internal", 0)
    assert "disabled" in error


async def test_a_run_succeeds_through_the_worker_and_records_output_and_usage(world, reads, stored):
    defn = await store_definition(world.conn, definition("text-summarizer", output_handler="transform", **FILE_AGENT))
    run_id = await queue_run(world.conn, defn, world.alice, project=PROJECT_A, object_id=world.file_a)
    await run_to_end(worker_for(runner_for(Model(lambda n, info: "done"))))
    status, attempt, _, _, output, locked_by, usage = await row(world.conn, run_id)
    assert (status, attempt, output, locked_by) == ("succeeded", 1, "done", None)
    assert usage["requests"] == 1 and len(stored) == 1
    cur = await world.conn.execute("SELECT tool_calls FROM agent_runs WHERE id = %s", (run_id,))
    assert (await cur.fetchone())[0][0]["handler"] == "transform"


async def test_a_handler_failure_through_the_worker_is_tool_and_not_retried(world, reads, monkeypatch):
    async def broken(*_args, **_kwargs):
        raise OSError("storage is down")

    monkeypatch.setattr(task_io, "store_markdown_transform", broken)
    defn = await store_definition(world.conn, definition("text-summarizer", output_handler="transform", **FILE_AGENT))
    run_id = await queue_run(world.conn, defn, world.alice, project=PROJECT_A, object_id=world.file_a)
    model = Model(lambda n, info: "done")
    await run_to_end(worker_for(runner_for(model)))
    status, attempt, kind, error, output, *_ = await row(world.conn, run_id)
    assert (status, attempt, kind, output) == ("failed", 1, "tool", "done")
    assert "storage is down" in error and model.calls == 1


async def test_a_model_that_is_unavailable_is_retried_after_a_backoff(world, reads):
    defn = await store_definition(world.conn, definition("summ", **FILE_AGENT))
    run_id = await queue_run(world.conn, defn, world.alice, project=PROJECT_A, object_id=world.file_a)

    def down(n, info):
        raise ModelHTTPError(503, "default", {"error": "overloaded"})

    model = Model(down)
    w = worker_for(runner_for(model))
    await run_to_end(w)
    status, attempt, kind, *_ = await row(world.conn, run_id)
    assert (status, attempt, kind) == ("queued", 1, "transient")
    cur = await world.conn.execute(
        "SELECT next_attempt_at > CURRENT_TIMESTAMP FROM agent_runs WHERE id = %s", (run_id,)
    )
    assert (await cur.fetchone())[0] is True
    await run_to_end(w)  # the backoff has not passed: not claimed again
    assert model.calls == 1


async def test_a_budget_refusal_ends_the_run_budget_exceeded_and_pauses_the_agent(world, reads):
    defn = await store_definition(world.conn, definition("summ", **FILE_AGENT))
    run_id = await queue_run(world.conn, defn, world.alice, project=PROJECT_A, object_id=world.file_a)
    llm, seen = litellm_model(lambda n: httpx.Response(429, json=BUDGET_BODY))
    cfg_settings = settings()
    ctx = HookContext(connect=connect, conninfo=DSN or "", storage=object(), settings=cfg_settings)
    runner = Runner(connect, cfg_settings, FakeKeys(), ctx, model_factory=lambda k, n, m: llm)
    await run_to_end(worker_for(runner))
    status, attempt, kind, *_ = await row(world.conn, run_id)
    assert (status, attempt, kind, len(seen)) == ("budget_exceeded", 1, "limit", 1)  # LiteLLM was asked once
    cur = await world.conn.execute("SELECT paused_reason FROM agent_definitions WHERE name = 'summ'")
    assert "Budget spent" in (await cur.fetchone())[0]


async def test_cost_reported_by_litellm_reaches_the_spend_ledger(world, reads):
    defn = await store_definition(world.conn, definition("summ", **FILE_AGENT))
    run_id = await queue_run(world.conn, defn, world.alice, project=PROJECT_A, object_id=world.file_a)
    cfg_settings = settings()
    ctx = HookContext(connect=connect, conninfo=DSN or "", storage=object(), settings=cfg_settings)

    def factory(key, name, meter):
        llm, _ = litellm_model(lambda n: completion("ok", cost=0.125), meter=meter)
        return llm

    await run_to_end(worker_for(Runner(connect, cfg_settings, FakeKeys(), ctx, model_factory=factory)))
    status, *_, usage = await row(world.conn, run_id)
    assert (status, usage["cost"]) == ("succeeded", 0.125)
    cur = await world.conn.execute("SELECT sum(cost) FROM agent_spend WHERE agent_name = 'summ'")
    assert float((await cur.fetchone())[0]) == 0.125


def three_pieces() -> str:
    return "\n\n".join(c * 900 for c in "123")


CHUNKED_AGENT = {
    "input_kind": "text",
    "prompt_template": "{text}",
    "chunking": {"mode": "map", "chunk_chars": 1000},
}


async def test_a_run_cancelled_mid_run_stops_at_the_next_step_and_writes_no_result(world, reads, monkeypatch):
    written = []

    async def handler(_run, output, _ctx):
        written.append(output)

    monkeypatch.setitem(hooks.OUTPUT_HANDLERS, "transform", handler)
    defn = await store_definition(world.conn, definition("docs", **CHUNKED_AGENT))
    run_id = await queue_run(world.conn, defn, world.alice, input={"text": three_pieces()})

    async def cancel_during_first_call(n, info):
        async with connect() as c:
            await runs.cancel_run(c, run_id)  # a person cancels while the model works
        return "partial"

    model = Model(cancel_during_first_call)
    await run_to_end(worker_for(runner_for(model, agent_single_shot_max_requests=10)))
    status, _, _, _, output, _, _ = await row(world.conn, run_id)
    assert (status, output) == ("cancelled", None)  # nothing was written over the cancellation
    assert model.calls == 1  # the call in flight finished, the next piece was not sent
    assert written == []


async def test_a_run_that_lost_its_lease_stops_and_the_new_holder_is_not_overwritten(world, reads):
    defn = await store_definition(world.conn, definition("docs", **CHUNKED_AGENT))
    run_id = await queue_run(world.conn, defn, world.alice, input={"text": three_pieces()})

    async def lose_lease(n, info):
        async with connect() as c:
            await c.execute("UPDATE agent_runs SET locked_by = 'another-worker' WHERE id = %s", (run_id,))
        return "partial"

    model = Model(lose_lease)
    await run_to_end(worker_for(runner_for(model, agent_single_shot_max_requests=10)))
    status, _, _, _, output, locked_by, _ = await row(world.conn, run_id)
    assert (status, output, locked_by) == ("running", None, "another-worker")
    assert model.calls == 1
