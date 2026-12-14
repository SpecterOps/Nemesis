"""The tool loop through the worker against a real Postgres (pg_support.py says how to run it), with the stand-in MCP
server of test_runner_tools.py: the token is really minted for the attempt and names the run, the calls are stored in
agent_runs.tool_calls when the run ends, a refused token ends the run as `tool` with its calls kept, and a run
cancelled mid-run is left as cancelled with nothing written. An attempt that made a write is not retried, and a
retried run keeps every attempt's calls."""

from typing import Any

import psycopg
import pytest
from agents.hooks import HookContext
from agents.runner import Runner
from common.auth.tokens import token_hash
from mcp_support import Script, tool_agent
from pg_support import DSN, connect, needs_postgres, settings, store_definition
from pydantic_ai.exceptions import ModelHTTPError
from pydantic_ai.models.function import FunctionModel
from runner_support import FakeKeys
from test_runner_worker_postgres import queue_run, run_to_end, worker_for

pytestmark = [needs_postgres, pytest.mark.asyncio]


def provider_down() -> ModelHTTPError:
    return ModelHTTPError(503, "default", {"error": "the model provider is down"})


def tools_runner(script: Script, url: str) -> Runner:
    cfg = settings(nemesis_mcp_url=url)
    ctx = HookContext(connect=connect, conninfo=DSN or "", storage=object(), settings=cfg)
    return Runner(connect, cfg, FakeKeys(), ctx, model_factory=script.factory)


async def ended(conn, run_id) -> tuple[Any, ...]:
    cur = await conn.execute(
        "SELECT status, attempt, error_kind, error, output, tool_calls, usage FROM agent_runs WHERE id = %s", (run_id,)
    )
    row = await cur.fetchone()
    assert row is not None
    return row


def token_row(authorization: str) -> tuple[Any, ...] | None:
    """The delegated token a request's bearer is (in the server's thread: a blocking connection)."""
    assert DSN and authorization.startswith("Bearer ")
    with psycopg.connect(DSN, autocommit=True) as conn:
        return conn.execute(
            "SELECT agent_run_id, audience, project_ids FROM auth.delegated_tokens WHERE token_sha256 = %s",
            (token_hash(authorization.removeprefix("Bearer ")),),
        ).fetchone()


async def test_the_attempts_token_names_the_run_and_the_calls_are_stored(world, server):
    tokens: list[tuple[Any, ...] | None] = []
    server.observe = lambda authorization: tokens.append(token_row(authorization))
    defn = await store_definition(world.conn, tool_agent(["get_file", "tag_file"]))
    run_id = await queue_run(world.conn, defn, world.alice, input={"text": "the file"})
    script = Script(
        [("get_file", {"object_id": "OID-1"})], [("tag_file", {"object_id": "OID-1", "add": ["seen"]})], "done"
    )
    await run_to_end(worker_for(tools_runner(script, server.url)))

    status, attempt, kind, _, output, tool_calls, usage = await ended(world.conn, run_id)
    assert (status, attempt, kind, output) == ("succeeded", 1, None, "done")
    # Every request carried the one token minted for the attempt, a token of web-api's naming the run in its project
    assert tokens and len(set(server.authorizations)) == 1
    agent_run_id, audience, project_ids = tokens[0]
    assert (agent_run_id, audience) == (run_id, "web-api")
    assert len(project_ids) == 1
    assert [c["tool"] for c in tool_calls] == ["get_file", "tag_file"]
    assert (tool_calls[1]["status"], tool_calls[1]["action_id"]) == ("pending_approval", 41)
    assert usage["tool_calls"] == 2


async def test_a_refused_token_ends_the_run_as_tool_with_its_calls_kept_and_no_retry(world, server):
    defn = await store_definition(world.conn, tool_agent(["get_file"]))
    run_id = await queue_run(world.conn, defn, world.alice, input={"text": "the file"})
    script = Script([("get_file", {"object_id": "OID-1"})], [("get_file", {"object_id": "OID-2"})], "done")
    respond = script._respond

    def refuse_after_the_first_call(messages, info):
        response = respond(messages, info)
        if script.calls == 2:
            server.refuse = (403, "assistants_switched_off")
        return response

    script.model = FunctionModel(refuse_after_the_first_call)
    await run_to_end(worker_for(tools_runner(script, server.url)))
    status, attempt, kind, error, output, tool_calls, _ = await ended(world.conn, run_id)
    assert (status, attempt, kind, output) == ("failed", 1, "tool", None)  # one attempt of two: not retried
    assert "403 assistants_switched_off" in error
    assert [c.get("error") for c in tool_calls] == [
        None,
        "web-api's MCP server refused the run's token (403 assistants_switched_off)",
    ]


async def test_a_run_cancelled_mid_run_stays_cancelled_and_nothing_is_written(world, server):
    defn = await store_definition(world.conn, tool_agent(["get_file"]))
    run_id = await queue_run(world.conn, defn, world.alice, input={"text": "the file"})

    def cancel() -> None:
        assert DSN
        with psycopg.connect(DSN, autocommit=True) as conn:
            conn.execute("UPDATE agent_runs SET status = 'cancelled', finished_at = now() WHERE id = %s", (run_id,))

    script = Script([("get_file", {"object_id": "OID-1"})], [("get_file", {"object_id": "OID-2"})], "done")
    respond = script._respond

    def cancelled_during_the_second_turn(messages, info):
        response = respond(messages, info)
        if script.calls == 2:
            # web-api refuses the token of a run that is no longer running
            server.refuse, server.on_refuse = (403, "agent_run_not_running"), cancel
        return response

    script.model = FunctionModel(cancelled_during_the_second_turn)
    await run_to_end(worker_for(tools_runner(script, server.url)))
    status, _, kind, error, output, tool_calls, _ = await ended(world.conn, run_id)
    assert (status, kind, error, output, tool_calls) == ("cancelled", None, None, None, [])


async def test_a_transient_failure_after_a_write_ends_the_run_as_tool_with_no_retry(world, server):
    defn = await store_definition(world.conn, tool_agent(["get_file", "tag_file"]))
    run_id = await queue_run(world.conn, defn, world.alice, input={"text": "the file"})
    script = Script([("tag_file", {"object_id": "OID-1", "add": ["x"]})], provider_down())
    await run_to_end(worker_for(tools_runner(script, server.url)))
    status, attempt, kind, error, _, tool_calls, _ = await ended(world.conn, run_id)
    assert (status, attempt, kind) == ("failed", 1, "tool")  # one attempt of two
    assert "a retry would repeat" in error
    assert [(c["tool"], c["attempt"], c["status"]) for c in tool_calls] == [("tag_file", 1, "pending_approval")]


async def test_a_retried_run_keeps_every_attempts_calls_in_order(world, server):
    defn = await store_definition(world.conn, tool_agent(["get_file"]))
    run_id = await queue_run(world.conn, defn, world.alice, input={"text": "the file"})
    script = Script(
        [("get_file", {"object_id": "OID-1"})],
        provider_down(),  # attempt 1 ends here: reads only, so it is retried
        [("get_file", {"object_id": "OID-2"})],
        "done",
    )
    w = worker_for(tools_runner(script, server.url))
    await run_to_end(w)
    status, attempt, kind, *_, tool_calls, _ = await ended(world.conn, run_id)
    assert (status, attempt, kind) == ("queued", 1, "transient")
    assert [(c["arguments"]["object_id"], c["attempt"]) for c in tool_calls] == [("OID-1", 1)]

    await world.conn.execute("UPDATE agent_runs SET next_attempt_at = now() WHERE id = %s", (run_id,))  # no backoff
    await run_to_end(w)
    status, attempt, kind, _, output, tool_calls, _ = await ended(world.conn, run_id)
    assert (status, attempt, kind, output) == ("succeeded", 2, None, "done")
    assert [(c["arguments"]["object_id"], c["attempt"]) for c in tool_calls] == [("OID-1", 1), ("OID-2", 2)]
