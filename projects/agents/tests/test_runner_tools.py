"""The runner's tool loop (toolsets.RunTools) against a stand-in for web-api's MCP server (mcp_support.py: a real
streamable-HTTP MCP server on a local port that checks the bearer token and can refuse it as web-api does). The model
is a Pydantic AI function model that calls tools: nothing here calls a real model or the real web-api (the token is
not minted here: the Postgres side is test_runner_tools_postgres.py and test_toolsets_postgres.py)."""

import json
from dataclasses import dataclass, field
from typing import Any

import httpx
import pytest
from agents import limits, runs
from agents.hooks import HookContext
from agents.runner import Runner
from mcp_support import Script, Server, tool_agent
from pg_support import definition, settings
from pydantic_ai.exceptions import ModelHTTPError
from pydantic_ai.models.function import FunctionModel
from runner_support import FakeKeys, claimed, no_database

pytestmark = pytest.mark.asyncio


@dataclass
class Queue:
    """The run's row as the runner sees it: whether it is still this worker's, and the tokens minted."""

    mine: bool = True
    tokens: list[str] = field(default_factory=list)


@pytest.fixture
def queue(monkeypatch):
    q = Queue()

    async def allowed(_conn, _run):
        return None

    async def mine(_conn, _run_id, _worker_id):
        return q.mine

    async def mint(_conn, run, timeout_seconds):
        q.tokens.append(f"run-token-{len(q.tokens) + 1}-{timeout_seconds}")
        return q.tokens[-1]

    monkeypatch.setattr("agents.runner.check_run_access", allowed)
    monkeypatch.setattr(runs, "still_mine", mine)
    monkeypatch.setattr("agents.runner.mint_run_token", mint)
    return q


def runner(script: Script, server: Server, **cfg: Any) -> Runner:
    cfg_settings = settings(nemesis_mcp_url=server.url, **cfg)
    ctx = HookContext(connect=no_database, conninfo="", storage=None, settings=cfg_settings)
    return Runner(no_database, cfg_settings, FakeKeys(), ctx, model_factory=script.factory)


def run_of(defn):
    return claimed(defn, input={"text": "the file"})


# --- the connection ---


async def test_a_token_is_minted_per_attempt_and_sent_as_the_bearer(server, queue):
    script = Script([("get_file", {"object_id": "OID-1"})], "done")
    defn = tool_agent(["get_file"])
    r = runner(script, server)
    first = await r.execute(run_of(defn))
    second = await r.execute(run_of(defn))
    assert (first.status, second.status) == (runs.SUCCEEDED, runs.SUCCEEDED)
    assert queue.tokens == ["run-token-1-600", "run-token-2-600"]  # the tool loop's default timeout
    assert server.authorizations  # every request the server got carried an attempt's token
    assert set(server.authorizations) == {"Bearer run-token-1-600", "Bearer run-token-2-600"}


async def test_the_token_lives_as_long_as_the_definitions_own_timeout(server, queue):
    script = Script("done")
    await runner(script, server).execute(run_of(tool_agent(["get_file"], limits={"timeout_seconds": 90})))
    assert queue.tokens == ["run-token-1-90"]


async def test_an_allowlisted_call_is_made_and_recorded(server, queue):
    script = Script([("get_file", {"object_id": "OID-1"})], "done")
    outcome = await runner(script, server).execute(run_of(tool_agent(["get_file", "read_file"])))
    assert (outcome.status, outcome.output) == (runs.SUCCEEDED, "done")
    assert script.offered[0] == ["get_file", "read_file"]  # search_files is on the server, not in the allowlist
    assert server.tool_calls == ["get_file"]
    assert ("tool-return", "object_id: OID-1\nfile_name: a.txt") in script.returned
    assert outcome.tool_calls == [
        {
            "server": "nemesis",
            "tool": "get_file",
            "arguments": {"object_id": "OID-1"},
            "object_ids": ["OID-1"],
            "result_size": len("object_id: OID-1\nfile_name: a.txt"),
        }
    ]
    assert outcome.usage["tool_calls"] == 1
    assert "notes" not in outcome.usage


async def test_calls_are_recorded_in_order_with_their_arguments_masked(server, queue):
    secret = "Sup3rS3cret!"
    script = Script(
        [("read_file", {"object_id": "OID-1"})],
        [("submit_dpapi_credential", {"type": "password", "value": secret, "project_id": "P"})],
        "done",
    )
    outcome = await runner(script, server).execute(run_of(tool_agent(["read_file", "submit_dpapi_credential"])))
    assert outcome.status == runs.SUCCEEDED
    assert [c["tool"] for c in outcome.tool_calls] == ["read_file", "submit_dpapi_credential"]
    dpapi = outcome.tool_calls[1]
    assert dpapi["arguments"] == {"type": "password", "value": "***", "project_id": "P"}
    assert (dpapi["status"], dpapi["action_id"]) == ("pending_approval", 44)
    assert secret not in json.dumps(outcome.tool_calls)


async def test_an_allowlisted_tool_the_server_does_not_offer_is_noted_and_the_run_goes_on(server, queue):
    script = Script([("get_file", {"object_id": "OID-1"})], "done")
    outcome = await runner(script, server).execute(run_of(tool_agent(["get_file", "get_enrichment"])))
    assert outcome.status == runs.SUCCEEDED
    assert script.offered[0] == ["get_file"]
    assert outcome.usage["unavailable_tools"] == ["get_enrichment"]
    assert any("get_enrichment" in note for note in outcome.usage["notes"])
    assert [c["tool"] for c in outcome.tool_calls] == ["get_file"]


async def test_a_tool_outside_the_allowlist_is_never_called(server, queue):
    """The server lists search_files, but the agent's allowlist doesn't have it: the model is told the tool is
    unknown, and nothing reaches the server."""
    script = Script([("search_files", {"file_name": "x"})], "done")
    outcome = await runner(script, server).execute(run_of(tool_agent(["get_file"])))
    assert outcome.status == runs.SUCCEEDED
    assert server.tool_calls == []
    assert script.returned and script.returned[0][0] == "retry-prompt"
    assert outcome.tool_calls == []


async def test_a_tool_error_goes_back_to_the_model_and_is_recorded(server, queue):
    script = Script([("read_file", {"object_id": "missing"})], [("read_file", {"object_id": "OID-2"})], "done")
    outcome = await runner(script, server).execute(run_of(tool_agent(["read_file"])))
    assert (outcome.status, outcome.output) == (runs.SUCCEEDED, "done")
    kind, content = script.returned[0]
    assert kind == "retry-prompt" and "File not found" in content
    failed, ok = outcome.tool_calls
    assert "File not found" in failed["error"] and "result_size" not in failed
    assert "error" not in ok and ok["result_size"] > 0
    assert outcome.usage["tool_calls"] == 2  # the failed call counts too


async def test_a_denied_write_is_a_tool_error_with_its_action_recorded(server, queue):
    args = {"object_id": "OID-1", "finding_name": "x", "category": "misc", "severity": 3, "summary": "s"}
    script = Script([("create_finding", args)], "done")
    outcome = await runner(script, server).execute(run_of(tool_agent(["create_finding"])))
    assert outcome.status == runs.SUCCEEDED
    [call] = outcome.tool_calls
    assert call["action_id"] == 43 and "write policy" in call["error"]


async def test_a_queued_write_is_a_success_with_its_action_recorded(server, queue):
    script = Script([("tag_file", {"object_id": "OID-1", "add": ["interesting"]})], "done")
    outcome = await runner(script, server).execute(run_of(tool_agent(["tag_file"])))
    assert outcome.status == runs.SUCCEEDED
    [call] = outcome.tool_calls
    assert (call["status"], call["action_id"]) == ("pending_approval", 41)
    assert "error" not in call
    assert call["object_ids"] == ["OID-1"]


async def test_an_executed_write_records_the_action_id_from_web_apis_lines_not_from_the_data(server, queue):
    args = {"finding_ids": [7, 8], "value": "true_positive", "explanation": "a live key"}
    script = Script([("triage_finding", args)], "done")
    outcome = await runner(script, server).execute(run_of(tool_agent(["triage_finding"])))
    [call] = outcome.tool_calls
    assert (call["status"], call["action_id"], call["finding_ids"]) == ("executed", 42, [7, 8])


# --- limits ---


async def test_max_tool_calls_ends_the_run_as_a_limit(server, queue):
    script = Script([("get_file", {"object_id": "OID-1"})])  # calls a tool at every turn
    outcome = await runner(script, server).execute(run_of(tool_agent(["get_file"], limits={"max_tool_calls": 2})))
    assert (outcome.status, outcome.error_kind) == (runs.FAILED, limits.LIMIT)
    assert server.tool_calls == ["get_file", "get_file"]
    assert len(outcome.tool_calls) == 2  # the calls that were made are kept with the failure


async def test_failed_calls_count_toward_max_tool_calls(server, queue):
    script = Script([("read_file", {"object_id": "missing"})], [("read_file", {"object_id": "missing"})], "done")
    defn = tool_agent(["read_file"], limits={"max_tool_calls": 1, "max_requests": 5})
    outcome = await runner(script, server).execute(run_of(defn))
    assert (outcome.status, outcome.error_kind) == (runs.FAILED, limits.LIMIT)
    assert server.tool_calls == ["read_file"]


async def test_a_full_approval_queue_ends_the_run_as_a_limit(server, queue):
    server.queue_full = True
    args = {"object_id": "OID-1", "finding_name": "x", "category": "misc", "severity": 3, "summary": "s"}
    script = Script([("create_finding", args)], "done")
    outcome = await runner(script, server).execute(run_of(tool_agent(["create_finding"])))
    assert (outcome.status, outcome.error_kind) == (runs.FAILED, limits.LIMIT)
    assert "The approval queue is full" in outcome.tool_calls[0]["error"]


# --- the token refused, the server unreachable ---


class DropsAfter(httpx.AsyncBaseTransport):
    """The network to the server, failing from the first tool call on (or the first call of TOOL)."""

    def __init__(self, tool: str | None = None):
        self.real = httpx.AsyncHTTPTransport()
        self.tool = tool

    async def handle_async_request(self, request):
        body = request.content
        if b"tools/call" in body and (self.tool is None or f'"{self.tool}"'.encode() in body):
            raise httpx.ConnectError("connection refused", request=request)
        return await self.real.handle_async_request(request)


@pytest.mark.parametrize(
    ("status", "reason"),
    [(403, "assistants_switched_off"), (403, "agent_paused"), (403, "agent_disabled"), (401, "unauthorized")],
)
async def test_a_refused_token_mid_run_ends_it_as_tool_without_a_retry(server, queue, status, reason):
    def refuse_from_now_on(info_calls: int) -> None:
        if info_calls == 2:
            server.refuse = (status, reason)

    script = Script([("get_file", {"object_id": "OID-1"})], [("get_file", {"object_id": "OID-2"})], "done")
    original = script._respond

    def respond(messages, info):
        response = original(messages, info)
        refuse_from_now_on(script.calls)
        return response

    script.model = FunctionModel(respond)
    outcome = await runner(script, server).execute(run_of(tool_agent(["get_file"])))
    assert (outcome.status, outcome.error_kind) == (runs.FAILED, limits.TOOL)
    assert not limits.classify(limits.ToolFailed(outcome.error or "")).retryable
    assert f"{status} {reason}" in (outcome.error or "")
    first, second = outcome.tool_calls
    assert "error" not in first
    assert second["error"] == f"web-api's MCP server refused the run's token ({status} {reason})"
    assert script.calls == 2  # the model was not asked again


async def test_a_token_refused_from_the_start_ends_the_run_as_tool(server, queue):
    server.refuse = (403, "agents_paused")
    script = Script("done")
    outcome = await runner(script, server).execute(run_of(tool_agent(["get_file"])))
    assert (outcome.status, outcome.error_kind) == (runs.FAILED, limits.TOOL)
    assert "agents_paused" in (outcome.error or "")
    assert script.calls == 0


async def test_a_reason_that_is_not_a_code_is_not_repeated(server, queue):
    server.refuse = (403, "<b>something the server should not have said</b>")
    outcome = await runner(Script("done"), server).execute(run_of(tool_agent(["get_file"])))
    assert outcome.error_kind == limits.TOOL
    assert "403 forbidden" in (outcome.error or "") and "<b>" not in (outcome.error or "")


async def test_a_run_cancelled_mid_run_stops_as_lost_and_writes_nothing(server, queue):
    """web-api refuses the token because the run was cancelled: the runner finds the run is no longer its own and
    stops as LostRun (the worker's write is refused by the row: nothing is written)."""

    def cancel() -> None:
        queue.mine = False

    script = Script([("get_file", {"object_id": "OID-1"})], [("get_file", {"object_id": "OID-2"})], "done")
    original = script._respond

    def respond(messages, info):
        response = original(messages, info)
        if script.calls == 2:
            server.refuse = (403, "agent_run_not_running")
            server.on_refuse = cancel
        return response

    script.model = FunctionModel(respond)
    outcome = await runner(script, server).execute(run_of(tool_agent(["get_file"])))
    assert (outcome.status, outcome.error_kind) == (runs.FAILED, limits.INTERNAL)
    assert outcome.error == "The run was cancelled or its lease was lost"


async def test_an_unreachable_server_is_transient(queue):
    script = Script("done")
    cfg = settings(nemesis_mcp_url="http://127.0.0.1:9/mcp")
    ctx = HookContext(connect=no_database, conninfo="", storage=None, settings=cfg)
    outcome = await Runner(no_database, cfg, FakeKeys(), ctx, model_factory=script.factory).execute(
        run_of(tool_agent(["get_file"]))
    )
    assert (outcome.status, outcome.error_kind) == (runs.FAILED, limits.TRANSIENT)
    assert queue.tokens and script.calls == 0


async def test_a_connection_lost_mid_run_is_transient(server, queue):
    script = Script([("get_file", {"object_id": "OID-1"})], "done")
    cfg = settings(nemesis_mcp_url=server.url)
    ctx = HookContext(connect=no_database, conninfo="", storage=None, settings=cfg)
    r = Runner(no_database, cfg, FakeKeys(), ctx, model_factory=script.factory, mcp_transport=DropsAfter())
    outcome = await r.execute(run_of(tool_agent(["get_file"])))
    assert (outcome.status, outcome.error_kind) == (runs.FAILED, limits.TRANSIENT)
    assert outcome.tool_calls[0]["error"] == "ConnectError: the call did not complete"


# --- no write is made twice: an attempt that made one is not retried ---


def provider_down() -> ModelHTTPError:
    return ModelHTTPError(503, "default", {"error": "the model provider is down"})


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("triage_finding", {"finding_ids": [7], "value": "true_positive", "explanation": "x"}),  # executed (auto)
        ("tag_file", {"object_id": "OID-1", "add": ["x"]}),  # queued for approval
    ],
)
async def test_a_transient_failure_after_a_write_is_not_retried(server, queue, tool, args):
    script = Script([("get_file", {"object_id": "OID-1"})], [(tool, args)], provider_down())
    outcome = await runner(script, server).execute(run_of(tool_agent(["get_file", tool])))
    assert (outcome.status, outcome.error_kind) == (runs.FAILED, limits.TOOL)
    assert not limits.classify(limits.ToolFailed(outcome.error or "")).retryable
    assert "ModelHTTPError" in (outcome.error or "")
    assert f"had already made a write ({tool}), which a retry would repeat" in (outcome.error or "")
    assert [c["tool"] for c in outcome.tool_calls] == ["get_file", tool]


async def test_a_transient_failure_after_reads_only_is_retried(server, queue):
    script = Script([("get_file", {"object_id": "OID-1"})], provider_down())
    outcome = await runner(script, server).execute(run_of(tool_agent(["get_file", "tag_file"])))
    assert (outcome.status, outcome.error_kind) == (runs.FAILED, limits.TRANSIENT)


async def test_a_write_that_was_denied_does_not_stop_a_retry(server, queue):
    args = {"object_id": "OID-1", "finding_name": "x", "category": "misc", "severity": 3, "summary": "s"}
    script = Script([("create_finding", args)], provider_down())
    outcome = await runner(script, server).execute(run_of(tool_agent(["create_finding"])))
    assert (outcome.status, outcome.error_kind) == (runs.FAILED, limits.TRANSIENT)


async def test_a_connection_lost_during_a_write_is_not_retried(server, queue):
    """The write was sent and no answer came: it may have been made, so it must not be made again."""
    script = Script([("get_file", {"object_id": "OID-1"})], [("tag_file", {"object_id": "OID-1", "add": ["x"]})])
    cfg = settings(nemesis_mcp_url=server.url)
    ctx = HookContext(connect=no_database, conninfo="", storage=None, settings=cfg)
    r = Runner(no_database, cfg, FakeKeys(), ctx, model_factory=script.factory, mcp_transport=DropsAfter("tag_file"))
    outcome = await r.execute(run_of(tool_agent(["get_file", "tag_file"])))
    assert (outcome.status, outcome.error_kind) == (runs.FAILED, limits.TOOL)
    assert "ConnectError" in (outcome.error or "") and "(tag_file)" in (outcome.error or "")
    assert [c.get("error") for c in outcome.tool_calls] == [None, "ConnectError: the call did not complete"]


# --- single-shot agents are unchanged ---


async def test_a_single_shot_agent_gets_no_token_and_no_tools(server, queue):
    script = Script("done")
    defn = definition("echo", prompt_template="Say: {text}")
    outcome = await runner(script, server).execute(run_of(defn))
    assert (outcome.status, outcome.output) == (runs.SUCCEEDED, "done")
    assert queue.tokens == [] and server.authorizations == []
    assert script.offered == [[]]
    assert outcome.tool_calls == [] and "notes" not in outcome.usage
