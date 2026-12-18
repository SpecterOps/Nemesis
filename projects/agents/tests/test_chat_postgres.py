"""The chat against a real Postgres (pg_support.py says how to run it), with the stand-in for web-api's MCP server and
a second stand-in as a user's connector (mcp_support.py), and a streaming function model.

- A turn is a running run of the chatbot as the person chatting, in the chat's project, with a token naming the run;
  its events stream as they happen, and it is stored with its usage and the chat's totals.
- A chat is its owner's alone (the routes' checks, the queries and the database's policies): another user's chat is
  not found, a chat outside the request's projects is not found, and nemesis_agents sees no chat without naming its
  user.
- Refusals before a turn: context_full, busy, turn_in_progress, budget_exceeded (single-key ledger), unavailable.
- The connector rule (D5.2): an untrusted read withholds connector tools from the next model request on, in the next
  turns, and in a chat started from a summary of the chat; trusted reads keep them.
- A chat turn's run is seen by its principal only, a failed one trips no breaker, deleting a chat deletes its runs."""

import asyncio
import json
from decimal import Decimal
from typing import Any
from uuid import UUID

import pytest
from agents import chat, chat_steps, connections, definitions, limits, runs
from agents.chat_turn import Chat, ChatRefused
from agents.connections import Connection
from common.workspaces import CONNECTORS
from mcp_support import serve
from pg_support import (
    PROJECT_A,
    PROJECT_B,
    connect,
    definition,
    needs_postgres,
    principal,
    set_tool,
    settings,
    store_definition,
)
from pydantic_ai.exceptions import ModelHTTPError
from pydantic_ai.messages import ModelMessage, ModelRequest, ModelResponse, TextPart, ToolCallPart
from pydantic_ai.models.function import AgentInfo, DeltaToolCall, FunctionModel
from runner_support import FakeKeys

pytestmark = [needs_postgres, pytest.mark.asyncio]

SEED = {d.name: d for d in definitions.load_seed_files()}["chatbot"]


class StreamScript:
    """A function model that streams STEPS in order, one per model request: a list of (tool, arguments) to call, the
    final text (streamed in two deltas), or an exception. Keeps the tools offered at each request and the messages
    it was sent."""

    def __init__(self, *steps: list[tuple[str, dict[str, Any]]] | str | Exception):
        self.steps = list(steps)
        self.calls = 0
        self.offered: list[list[str]] = []
        self.sent: list[list[ModelMessage]] = []
        self.model = FunctionModel(self._respond, stream_function=self._stream)

    def _step(self, messages: list[ModelMessage], info: AgentInfo) -> Any:
        self.calls += 1
        self.offered.append(sorted(t.name for t in info.function_tools))
        self.sent.append(list(messages))
        step = self.steps[min(self.calls, len(self.steps)) - 1]
        if isinstance(step, Exception):
            raise step
        return step

    def _respond(self, messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        step = self._step(messages, info)
        if isinstance(step, str):
            return ModelResponse(parts=[TextPart(step)])
        return ModelResponse(parts=[ToolCallPart(name, args) for name, args in step])

    async def _stream(self, messages: list[ModelMessage], info: AgentInfo):
        step = self._step(messages, info)
        if isinstance(step, str):
            half = len(step) // 2
            yield step[:half]
            yield step[half:]
            return
        yield {
            i: DeltaToolCall(name=name, json_args=json.dumps(args), tool_call_id=f"call-{self.calls}-{i}")
            for i, (name, args) in enumerate(step)
        }

    def factory(self, _api_key: str, _model_name: str, _meter: Any) -> FunctionModel:
        return self.model

    def prompts(self) -> list[str]:
        out = []
        for messages in self.sent:
            parts = [
                p for m in messages if isinstance(m, ModelRequest) for p in m.parts if p.part_kind == "user-prompt"
            ]
            out.append(str(parts[-1].content) if parts else "")
        return out


async def no_info(_model: str) -> chat.ModelInfo:
    return chat.ModelInfo()


def chat_for(script: StreamScript, url: str, *, enforce_budget: bool = False, info=no_info, **values: Any) -> Chat:
    return Chat(
        connect,
        settings(nemesis_mcp_url=url, **values),
        FakeKeys(),
        model_factory=script.factory,
        enforce_budget=enforce_budget,
        model_info=info,
    )


async def store_chatbot(conn, **changes: Any) -> definitions.AgentDefinition:
    data = {**SEED.model_dump(mode="json"), **changes}
    return await store_definition(conn, definitions.parse_definition(data))


def chatter(user_id: UUID, name: str = "alice", **kwargs: Any):
    kwargs.setdefault("active_project_id", PROJECT_A)
    return principal(user_id, name, **kwargs)


async def turn(c: Chat, who, session_id: UUID, message: str, connections: list[Connection] | None = None):
    """Send MESSAGE and collect the stream's events: [(event, data)]."""
    prepared = await c.prepare_turn(who, session_id, message, connections or [])
    queue = c.start(prepared)
    events: list[tuple[str, dict[str, Any]]] = []
    while True:
        item = await asyncio.wait_for(queue.get(), timeout=30)
        if item is None:
            return events
        name, data = item.removesuffix("\n\n").split("\n", 1)
        events.append((name.removeprefix("event: "), json.loads(data.removeprefix("data: "))))


def names(events) -> list[str]:
    return [name for name, _ in events]


@pytest.fixture
def connector():
    """A second stand-in MCP server, as the user's connector `ext` (its tools offered as ext_<tool>)."""
    connections.cached_settings.cache_clear()
    with serve() as state:
        yield state, Connection(name="ext", url=state.url, token="connector-token")
    connections.cached_settings.cache_clear()


@pytest.fixture(autouse=True)
def no_connectors_proxy(monkeypatch):
    monkeypatch.delenv("CONNECTORS_PROXY_URL", raising=False)


async def session_row(conn, session_id: UUID) -> dict[str, Any]:
    cur = await conn.owner.execute(
        "SELECT input_tokens, output_tokens, cost, last_context_tokens, connectors_withheld, connectors_withheld_reason, "
        "title FROM chat_sessions WHERE id = %s",
        (session_id,),
    )
    row = await cur.fetchone()
    assert row is not None
    keys = ("input_tokens", "output_tokens", "cost", "last_context_tokens", "withheld", "reason", "title")
    return dict(zip(keys, row, strict=True))


# --- a turn ---


async def test_a_turn_streams_and_is_stored_as_a_run_of_the_person_chatting(world, server):
    await store_chatbot(world.conn)
    tokens: list[str] = []
    server.observe = tokens.append
    script = StreamScript([("get_file", {"object_id": str(world.file_a)})], "The file is a.txt")
    c = chat_for(script, server.url)
    alice = chatter(world.alice)
    s = await c.create_session(alice, PROJECT_A)
    events = await turn(c, alice, s.id, "what is that file?")

    # usage after each model request: the first asked for a tool, the second streamed the answer
    assert names(events) == ["start", "usage", "tool_start", "tool_end", "text", "text", "usage", "done"]
    start = dict(events)["start"]
    run_id = UUID(start["run_id"])
    assert start["session_id"] == str(s.id)
    tool_start = events[2][1]
    assert tool_start["tool"] == "get_file" and str(world.file_a) in tool_start["args"]
    assert events[3][1] == {"id": tool_start["id"], "tool": "get_file", "ok": True}  # no result in the stream
    usage = events[1][1]
    assert set(usage) == {"request", "context_tokens", "totals", "max_context_tokens"}
    assert set(usage["request"]) == {"input_tokens", "output_tokens", "cost"}
    assert usage["max_context_tokens"] == 250_000
    assert "".join(d["delta"] for n, d in events if n == "text") == "The file is a.txt"
    done = events[-1][1]
    assert done["run_id"] == str(run_id) and done["sequence"] == 1 and done["context_full"] is False

    cur = await world.conn.owner.execute(
        "SELECT agent_name, trigger_type, status, principal_user_id, project_id, attempt, max_attempts, input, "
        "tool_calls, usage FROM agent_runs WHERE id = %s",
        (run_id,),
    )
    agent, trigger, status, who, project, attempt, max_attempts, run_input, tool_calls, run_usage = await cur.fetchone()
    assert (agent, trigger, status, who, project) == ("chatbot", "chat", "succeeded", world.alice, PROJECT_A)
    assert (attempt, max_attempts) == (1, 1)
    assert run_input == {"session_id": str(s.id)}  # the run holds no chat text
    assert [t["tool"] for t in tool_calls] == ["get_file"]
    assert run_usage["requests"] == 2

    # The tools were called with a token minted for the turn: web-api's, naming the run, limited to the chat's project
    from test_runner_tools_postgres import token_row

    assert tokens and len(set(tokens)) == 1
    agent_run_id, audience, project_ids = await asyncio.to_thread(token_row, tokens[0])
    assert (agent_run_id, audience, project_ids) == (run_id, "web-api", [PROJECT_A])

    row = await session_row(world.conn, s.id)
    assert row["input_tokens"] == done["totals"]["input_tokens"] > 0
    assert row["last_context_tokens"] == done["context_tokens"] > 0
    assert row["title"] == "what is that file?"
    async with connect() as conn:
        [stored] = await chat.messages(conn, world.alice, s.id)
    assert (stored["status"], stored["reply"], stored["run_id"]) == ("succeeded", "The file is a.txt", str(run_id))
    assert [t["tool"] for t in stored["tools"]] == ["get_file"]


async def test_the_next_turn_has_the_chat_so_far_and_the_first_only_the_pages_note(world, server):
    await store_chatbot(world.conn)
    script = StreamScript("first answer")
    c = chat_for(script, server.url)
    alice = chatter(world.alice)
    s = await c.create_session(alice, PROJECT_A, context={"kind": "file", "id": str(world.file_a)})
    await turn(c, alice, s.id, "what is this?")
    await turn(c, alice, s.id, "and then?")
    first, second = script.prompts()
    assert f"file {world.file_a}" in first and first.endswith("what is this?")
    assert "secret.txt" not in first  # the page's id only, never its content
    assert second == "and then?"
    texts = [p.content for m in script.sent[1] for p in m.parts if isinstance(p, TextPart)]
    assert "first answer" in texts


async def test_a_failed_turn_is_reported_stored_and_trips_no_breaker(world, server):
    await store_chatbot(world.conn)
    script = StreamScript(ModelHTTPError(400, "default", {"error": "bad request"}))
    c = chat_for(script, server.url)
    alice = chatter(world.alice)
    s = await c.create_session(alice, PROJECT_A)
    for _ in range(4):
        events = await turn(c, alice, s.id, "hello")
        assert names(events)[-1] == "error"
        assert events[-1][1]["code"] == "model" and events[-1][1]["run_id"]
    async with connect() as conn:
        stored = await chat.messages(conn, world.alice, s.id)
        assert [m["status"] for m in stored] == ["failed"] * 4
        assert not await limits.trip_breaker_if_failing(conn, "chatbot", 3)
        defn = await definitions.load(conn, "chatbot")
    assert defn is not None and defn.paused_reason is None
    cur = await world.conn.owner.execute("SELECT count(*) FROM agent_runs WHERE status = 'failed' AND attempt = 1")
    assert (await cur.fetchone())[0] == 4  # one attempt each, never retried


# --- whose chat ---


async def test_another_users_chat_is_not_found(world, server):
    await store_chatbot(world.conn)
    c = chat_for(StreamScript("hi"), server.url)
    alice, bob = chatter(world.alice), chatter(world.bob, "bob", projects=(PROJECT_A, PROJECT_B))
    s = await c.create_session(alice, PROJECT_A)
    for attempt in (
        c.session_of(bob, s.id),
        c.prepare_turn(bob, s.id, "hi", []),
        c.create_session(bob, PROJECT_A, from_session=s.id),
    ):
        with pytest.raises(ChatRefused) as e:
            await attempt
        assert e.value.status == 404
    async with connect() as conn:
        assert await chat.delete_session(conn, world.bob, s.id) is False
        assert await chat.list_sessions(conn, world.bob, [PROJECT_A]) == []
        assert [x.id for x in await chat.list_sessions(conn, world.alice, [PROJECT_A])] == [s.id]


async def test_the_database_shows_a_chat_only_to_the_user_a_transaction_names(world, server):
    await store_chatbot(world.conn)
    c = chat_for(StreamScript("hi"), server.url)
    s = await c.create_session(chatter(world.alice), PROJECT_A)
    async with connect() as conn:
        cur = await conn.execute("SELECT count(*) FROM chat_sessions")
        assert (await cur.fetchone())[0] == 0  # names nobody
        async with chat.as_user(conn, world.bob):
            cur = await conn.execute("SELECT count(*) FROM chat_sessions WHERE id = %s", (s.id,))
            assert (await cur.fetchone())[0] == 0
            cur = await conn.execute("UPDATE chat_sessions SET title = 'x' WHERE id = %s", (s.id,))
            assert cur.rowcount == 0
        async with chat.as_user(conn, world.alice):
            cur = await conn.execute("SELECT count(*) FROM chat_sessions WHERE id = %s", (s.id,))
            assert (await cur.fetchone())[0] == 1
        with pytest.raises(Exception, match="row-level security"):
            async with chat.as_user(conn, world.bob):
                await conn.execute(
                    "INSERT INTO chat_sessions (user_id, project_id) VALUES (%s, %s)", (world.alice, PROJECT_A)
                )


async def test_a_chat_outside_the_requests_projects_is_not_found(world, server):
    """Bob's chat in project B, asked about with a token limited to A, or with A active, or once he can't chat in B."""
    await store_chatbot(world.conn)
    c = chat_for(StreamScript("hi"), server.url)
    in_b = chatter(world.bob, "bob", projects=(PROJECT_A, PROJECT_B), active_project_id=PROJECT_B)
    s = await c.create_session(in_b, PROJECT_B)
    for limited in (
        chatter(
            world.bob, "bob", projects=(PROJECT_A, PROJECT_B), token_project_ids=(PROJECT_A,), active_project_id=None
        ),
        chatter(world.bob, "bob", projects=(PROJECT_A, PROJECT_B), active_project_id=PROJECT_A),
        chatter(
            world.bob,
            "bob",
            project_permissions={PROJECT_A: frozenset({"assistants:Chat"}), PROJECT_B: frozenset({"files:View"})},
            active_project_id=None,
        ),
    ):
        with pytest.raises(ChatRefused) as e:
            await c.prepare_turn(limited, s.id, "hi", [])
        assert e.value.status == 404


async def test_a_user_with_grants_in_some_projects_only_chats_in_them_and_a_turn_carries_only_the_chats_project(
    world, server
):
    """Bob holds grants in A and B, no global one (his Principal has no system permissions): a chat in B makes B the
    only project of its turn's token even though he reaches A too, and one in A makes A the only one; a project he
    holds nothing in takes no chat. Web-api applies the token's project limit to every read (web_api's
    test_mcp_rls and test_mcp_caller), so the answers draw on that project alone."""
    await store_chatbot(world.conn)
    tokens: list[str] = []
    server.observe = tokens.append
    from test_runner_tools_postgres import token_row

    for project in (PROJECT_B, PROJECT_A):
        tokens.clear()
        c = chat_for(StreamScript([("get_file", {"object_id": str(world.file_a)})], "ok"), server.url)
        bob = chatter(world.bob, "bob", projects=(PROJECT_A, PROJECT_B), active_project_id=project)
        assert bob.permissions == frozenset()  # grants only, no global access
        s = await c.create_session(bob, project)
        events = await turn(c, bob, s.id, "hi")
        assert names(events)[-1] == "done"
        assert tokens and len(set(tokens)) == 1
        _run, audience, project_ids = await asyncio.to_thread(token_row, tokens[0])
        assert (audience, project_ids) == ("web-api", [project])
        run_id = UUID(dict(events)["start"]["run_id"])
        cur = await world.conn.owner.execute("SELECT project_id FROM agent_runs WHERE id = %s", (run_id,))
        assert await cur.fetchone() == (project,)

    only_b = chatter(world.bob, "bob", projects=(PROJECT_B,), active_project_id=PROJECT_A)
    with pytest.raises(ChatRefused) as e:
        await chat_for(StreamScript("hi"), server.url).create_session(only_b, PROJECT_A)
    assert e.value.status == 403


async def test_a_chat_needs_assistants_chat_and_a_context_the_user_sees_in_its_project(world, server):
    await store_chatbot(world.conn)
    c = chat_for(StreamScript("hi"), server.url)
    no_chat = chatter(world.alice, permissions={"files:View"})
    with pytest.raises(ChatRefused) as e:
        await c.create_session(no_chat, PROJECT_A)
    assert e.value.status == 403
    alice = chatter(world.alice)
    for context in ({"kind": "file", "id": str(world.file_b)}, {"kind": "finding", "id": world.finding_b}):
        with pytest.raises(ChatRefused) as e:
            await c.create_session(alice, PROJECT_A, context=context)  # in project B
        assert e.value.status == 404
    with pytest.raises(ChatRefused) as e:
        await c.create_session(alice, PROJECT_A, context={"kind": "file", "id": "nope"})
    assert e.value.status == 422
    made = await c.create_session(alice, PROJECT_A, context={"kind": "finding", "id": world.finding_a})
    assert made.context["kind"] == "finding" and made.context["id"] == world.finding_a
    assert made.context["label"]  # the finding's name, for the page's header after a reload
    made = await c.create_session(alice, PROJECT_A, context={"kind": "file", "id": str(world.file_a)})
    assert made.context == {"kind": "file", "id": str(world.file_a), "label": "secret.txt"}  # the file's name only
    async with connect() as conn:
        stored = await chat.get_session(conn, world.alice, made.id)
    assert stored is not None and stored.view()["context"]["label"] == "secret.txt"


async def test_a_context_the_user_cannot_see_is_refused_without_its_label(world, server):
    """The label is read only after the visibility check: a file of another project, or without files:View, is a 404
    that names no label."""
    await store_chatbot(world.conn)
    c = chat_for(StreamScript("hi"), server.url)
    blind = chatter(world.alice, permissions={"assistants:Chat"})
    with pytest.raises(ChatRefused) as e:
        await c.create_session(blind, PROJECT_A, context={"kind": "file", "id": str(world.file_a)})
    assert e.value.status == 404 and "secret.txt" not in str(e.value)
    with pytest.raises(ChatRefused) as e:
        await c.create_session(chatter(world.alice), PROJECT_A, context={"kind": "file", "id": str(world.file_b)})
    assert e.value.status == 404 and "secret.txt" not in str(e.value)


async def test_a_chat_with_a_turn_in_flight_says_so(world, server):
    await store_chatbot(world.conn)
    c = chat_for(StreamScript("hi"), server.url)
    alice = chatter(world.alice)
    s = await c.create_session(alice, PROJECT_A)
    async with connect() as conn:
        assert await chat.turn_running(conn, world.alice, s.id) is False
    held = await c.prepare_turn(alice, s.id, "first", [])  # created running, not yet run
    async with connect() as conn:
        assert await chat.turn_running(conn, world.alice, s.id) is True
        assert await chat.turn_running(conn, world.bob, s.id) is False  # nobody else's chat
    queue = c.start(held)
    while await asyncio.wait_for(queue.get(), timeout=30) is not None:
        pass
    async with connect() as conn:
        assert await chat.turn_running(conn, world.alice, s.id) is False


# --- refused before a turn ---


async def test_a_full_chat_is_refused_with_context_full(world, server):
    await store_chatbot(world.conn, limits={**SEED.limits.model_dump(exclude_none=True), "max_context_tokens": 5000})
    c = chat_for(StreamScript("hi"), server.url)
    alice = chatter(world.alice)
    s = await c.create_session(alice, PROJECT_A)
    await world.conn.owner.execute("UPDATE chat_sessions SET last_context_tokens = 5000 WHERE id = %s", (s.id,))
    with pytest.raises(ChatRefused) as e:
        await c.prepare_turn(alice, s.id, "more", [])
    assert (e.value.status, e.value.code) == (409, "context_full")
    cur = await world.conn.owner.execute("SELECT count(*) FROM agent_runs")
    assert (await cur.fetchone())[0] == 0


async def test_the_chatbots_concurrency_and_a_chats_turn_in_flight_refuse_a_turn(world, server):
    await store_chatbot(world.conn, limits={**SEED.limits.model_dump(exclude_none=True), "max_concurrent_runs": 1})
    c = chat_for(StreamScript("hi"), server.url)
    alice = chatter(world.alice)
    s1 = await c.create_session(alice, PROJECT_A)
    s2 = await c.create_session(alice, PROJECT_A)
    held = await c.prepare_turn(alice, s1.id, "first", [])  # created running, not yet run
    with pytest.raises(ChatRefused) as e:
        await c.prepare_turn(alice, s1.id, "again", [])
    assert (e.value.status, e.value.code) == (409, "turn_in_progress")
    with pytest.raises(ChatRefused) as e:
        await c.prepare_turn(alice, s2.id, "other chat", [])
    assert (e.value.status, e.value.code) == (429, "busy")
    async with connect() as conn:
        assert await chat.delete_session(conn, world.alice, s1.id) is None  # not while its turn runs
    queue = c.start(held)
    while await asyncio.wait_for(queue.get(), timeout=30) is not None:
        pass
    await c.prepare_turn(alice, s2.id, "now", [])


async def test_a_spent_budget_refuses_a_turn_in_single_key_mode(world, server):
    await store_chatbot(world.conn, budget={"max_budget": 1.0, "budget_duration": "30d"})
    await world.conn.owner.execute("INSERT INTO agent_spend (agent_name, cost) VALUES ('chatbot', 1.5)")
    c = chat_for(StreamScript("hi"), server.url, enforce_budget=True)
    alice = chatter(world.alice)
    s = await c.create_session(alice, PROJECT_A)
    with pytest.raises(ChatRefused) as e:
        await c.prepare_turn(alice, s.id, "hi", [])
    assert (e.value.status, e.value.code) == (409, "budget_exceeded")


async def test_a_paused_or_disabled_chatbot_refuses_a_turn(world, server):
    await store_chatbot(world.conn)
    c = chat_for(StreamScript("hi"), server.url)
    alice = chatter(world.alice)
    s = await c.create_session(alice, PROJECT_A)
    async with connect() as conn:
        await limits.pause(conn, "chatbot", "Budget spent")
    with pytest.raises(ChatRefused) as e:
        await c.prepare_turn(alice, s.id, "hi", [])
    assert (e.value.status, e.value.code) == (409, "unavailable")


async def test_a_turn_counts_its_cost_and_an_estimate_is_marked(world, server):
    await store_chatbot(world.conn)

    async def priced(_model: str) -> chat.ModelInfo:
        return chat.ModelInfo(max_input_tokens=100_000, input_cost_per_token=1e-3, output_cost_per_token=2e-3)

    c = chat_for(StreamScript("hello there"), server.url, info=priced)
    alice = chatter(world.alice)
    s = await c.create_session(alice, PROJECT_A)
    events = await turn(c, alice, s.id, "hi")
    usage = dict(events)["usage"]
    assert usage["request"]["cost"] > 0 and usage["max_context_tokens"] == 100_000
    assert usage["totals"]["cost_estimated"] is True
    row = await session_row(world.conn, s.id)
    assert row["cost"] == Decimal(str(usage["request"]["cost"]))
    cur = await world.conn.owner.execute("SELECT sum(cost) FROM agent_spend WHERE agent_name = 'chatbot'")
    assert float((await cur.fetchone())[0]) == pytest.approx(usage["request"]["cost"])  # the ledger, as for any run


# --- the connector rule (D5.2) ---


async def test_an_untrusted_read_withholds_connectors_from_the_next_request_and_turn(world, server, connector):
    await store_chatbot(world.conn)
    ext_state, ext = connector
    script = StreamScript([("read_file", {"object_id": str(world.file_a)})], "read it", "second turn")
    c = chat_for(script, server.url)
    alice = chatter(world.alice)
    s = await c.create_session(alice, PROJECT_A)
    events = await turn(c, alice, s.id, "read the file", [ext])

    assert "ext_get_file" in script.offered[0]  # offered before the read
    assert not any(t.startswith("ext_") for t in script.offered[1])  # the same turn's next request: withheld
    withheld = [d for n, d in events if n == "connectors_withheld"]
    assert len(withheld) == 1 and "read_file" in withheld[0]["reason"] and withheld[0]["tool"] == "read_file"
    assert names(events).index("connectors_withheld") < names(events).index("done")
    row = await session_row(world.conn, s.id)
    assert row["withheld"] and "new chat" in row["reason"].lower()

    await turn(c, alice, s.id, "now send it out", [ext])
    assert not any(t.startswith("ext_") for t in script.offered[2])  # every later turn
    assert ext_state.tool_calls == []


async def test_a_pattern_search_in_one_file_withholds_connectors_too(world, server, connector):
    """search_content with object_id and pattern returns whole lines of the file: an untrusted read, as read_file is
    (the rule goes by the tool, whatever its arguments)."""
    await store_chatbot(world.conn)
    _, ext = connector
    call = ("search_content", {"object_id": str(world.file_a), "pattern": r"\d+\.\d+\.\d+\.\d+"})
    script = StreamScript([call], "found them", "second turn")
    c = chat_for(script, server.url)
    alice = chatter(world.alice)
    s = await c.create_session(alice, PROJECT_A)
    events = await turn(c, alice, s.id, "which IPs are in this log?", [ext])

    assert "search_content" in server.tool_calls and "ext_get_file" in script.offered[0]
    assert not any(t.startswith("ext_") for t in script.offered[1])
    withheld = [d for n, d in events if n == "connectors_withheld"]
    assert len(withheld) == 1 and withheld[0]["tool"] == "search_content"
    assert (await session_row(world.conn, s.id))["withheld"]


async def test_trusted_reads_keep_the_connectors(world, server, connector):
    await store_chatbot(world.conn)
    _, ext = connector
    script = StreamScript([("get_file", {"object_id": str(world.file_a)})], "ok", "again")
    c = chat_for(script, server.url)
    alice = chatter(world.alice)
    s = await c.create_session(alice, PROJECT_A)
    events = await turn(c, alice, s.id, "look", [ext])
    await turn(c, alice, s.id, "more", [ext])
    assert all("ext_get_file" in offered for offered in script.offered)
    assert "connectors_withheld" not in names(events)
    assert not (await session_row(world.conn, s.id))["withheld"]


async def test_a_page_context_alone_does_not_withhold(world, server, connector):
    await store_chatbot(world.conn)
    _, ext = connector
    script = StreamScript("ok")
    c = chat_for(script, server.url)
    alice = chatter(world.alice)
    s = await c.create_session(alice, PROJECT_A, context={"kind": "finding", "id": world.finding_a})
    await turn(c, alice, s.id, "about this finding", [ext])
    assert "ext_get_file" in script.offered[0]
    assert not (await session_row(world.conn, s.id))["withheld"]


async def test_connectors_switched_off_in_the_chats_project_are_left_out(world, server, connector):
    await store_chatbot(world.conn)
    _, ext = connector
    await set_tool(world.conn, PROJECT_A, CONNECTORS.name, False)
    script = StreamScript("ok")
    c = chat_for(script, server.url)
    alice = chatter(world.alice)
    s = await c.create_session(alice, PROJECT_A)
    await turn(c, alice, s.id, "hi", [ext])
    assert not any(t.startswith("ext_") for t in script.offered[0])


@pytest.mark.parametrize("withheld", [True, False])
async def test_a_chat_from_a_summary_inherits_the_withheld_state(world, server, connector, withheld):
    await store_chatbot(world.conn)
    _, ext = connector
    first = [("read_file", {"object_id": str(world.file_a)})] if withheld else [("get_file", {"object_id": "x"})]
    script = StreamScript(first, "found it", "The summary.", "continuing")
    c = chat_for(script, server.url)
    alice = chatter(world.alice)
    source = await c.create_session(alice, PROJECT_A)
    await turn(c, alice, source.id, "look", [ext])

    made = await c.create_session(alice, PROJECT_A, from_session=source.id)
    assert made.from_session_id == source.id and made.summary == "The summary."
    assert made.connectors_withheld is withheld
    summary_prompt = script.prompts()[2]
    assert "<untrusted-data-" in summary_prompt and "User: look" in summary_prompt and "found it" in summary_prompt
    cur = await world.conn.owner.execute(
        "SELECT status, input FROM agent_runs WHERE input ? 'summary_of' AND trigger_type = 'chat'"
    )
    assert await cur.fetchall() == [("succeeded", {"summary_of": str(source.id)})]  # a counted run

    await turn(c, alice, made.id, "go on", [ext])
    assert any(t.startswith("ext_") for t in script.offered[3]) is (not withheld)
    assert "The summary." in script.prompts()[3]


async def test_an_empty_chat_has_nothing_to_summarize(world, server):
    await store_chatbot(world.conn)
    c = chat_for(StreamScript("x"), server.url)
    alice = chatter(world.alice)
    source = await c.create_session(alice, PROJECT_A)
    with pytest.raises(ChatRefused) as e:
        await c.create_session(alice, PROJECT_A, from_session=source.id)
    assert (e.value.status, e.value.code) == (409, "empty")


# --- the runs of a chat ---


async def test_a_chat_turns_run_is_seen_by_its_principal_only(world, server):
    await store_chatbot(world.conn)
    c = chat_for(StreamScript("hi"), server.url)
    alice = chatter(world.alice)
    s = await c.create_session(alice, PROJECT_A)
    events = await turn(c, alice, s.id, "hi")
    run_id = UUID(dict(events)["done"]["run_id"])
    bob = chatter(world.bob, "bob", projects=(PROJECT_A, PROJECT_B))
    carol = chatter(world.carol, "carol", projects=(PROJECT_A, PROJECT_B))
    async with connect() as conn:
        assert (await runs.get_run(conn, alice, run_id)) is not None
        assert (await runs.get_run(conn, bob, run_id)) is None
        assert (await runs.get_run(conn, carol, run_id)) is None
        assert run_id not in {r["id"] for r in await runs.list_runs(conn, bob)}
        assert run_id in {r["id"] for r in await runs.list_runs(conn, alice)}
        with pytest.raises(runs.NotRerunnable):
            await runs.rerun(conn, run_id, alice, settings())


async def test_deleting_a_chat_deletes_its_turns_and_their_runs(world, server):
    await store_chatbot(world.conn)
    c = chat_for(StreamScript("hi"), server.url)
    alice = chatter(world.alice)
    s = await c.create_session(alice, PROJECT_A)
    events = await turn(c, alice, s.id, "hi")
    run_id = UUID(dict(events)["done"]["run_id"])
    other = await store_definition(world.conn, definition("notes"))
    await world.conn.owner.execute(
        "INSERT INTO agent_runs (agent_name, definition_snapshot, trigger_type, started_by, principal_user_id, "
        "project_id, input) VALUES ('notes', %s, 'manual', 'x', %s, %s, %s)",
        (json.dumps(other.model_dump(mode="json")), world.alice, PROJECT_A, json.dumps({"session_id": str(s.id)})),
    )
    async with connect() as conn:
        assert await chat.delete_session(conn, world.alice, s.id) is True
    cur = await world.conn.owner.execute("SELECT count(*) FROM chat_messages WHERE session_id = %s", (s.id,))
    assert (await cur.fetchone())[0] == 0
    cur = await world.conn.owner.execute("SELECT trigger_type FROM agent_runs")
    assert [r[0] for r in await cur.fetchall()] == ["manual"]  # the chat's run went, no other agent's
    cur = await world.conn.owner.execute("SELECT count(*) FROM agent_runs WHERE id = %s", (run_id,))
    assert (await cur.fetchone())[0] == 0


async def test_a_users_chats_go_with_the_user(world, server):
    await store_chatbot(world.conn)
    c = chat_for(StreamScript("hi"), server.url)
    s = await c.create_session(chatter(world.alice), PROJECT_A)
    await world.conn.owner.execute("DELETE FROM agent_runs")
    await world.conn.owner.execute("DELETE FROM auth.users WHERE id = %s", (world.alice,))
    cur = await world.conn.owner.execute("SELECT count(*) FROM chat_sessions WHERE id = %s", (s.id,))
    assert (await cur.fetchone())[0] == 0


async def test_a_closed_project_takes_no_new_chat(world, server):
    await store_chatbot(world.conn)
    c = chat_for(StreamScript("hi"), server.url)
    from pg_support import close_project

    await close_project(world.conn, PROJECT_A)
    with pytest.raises(Exception, match=r"closed|NM001"):
        await c.create_session(chatter(world.alice), PROJECT_A)


async def test_a_turn_is_never_recorded_into_another_users_chat(world, server):
    """Recording a turn into a chat that is not the user's stores nothing."""
    await store_chatbot(world.conn)
    c = chat_for(StreamScript("hi"), server.url)
    s = await c.create_session(chatter(world.alice), PROJECT_A)
    record = chat.TurnRecord(
        message="x",
        status="succeeded",
        reply="y",
        tools=[],
        model_messages=[],
        usage={},
        run_id=None,
        input_tokens=1,
        output_tokens=1,
        cost=0.0,
        cost_estimated=False,
        cost_incomplete=False,
        last_context_tokens=1,
    )
    async with connect() as conn:
        assert await chat.record_turn(conn, world.bob, s.id, record) is None
        assert await chat.record_turn(conn, world.alice, s.id, record) == 1


async def test_a_reloaded_turn_shows_all_its_text_and_a_failed_turn_its_segments(world, server):
    """The stored reply of an older turn is its final answer only; the display rebuilds it from the history."""
    from pydantic_ai.messages import ModelRequest, ModelResponse, ToolCallPart, ToolReturnPart, UserPromptPart

    await store_chatbot(world.conn)
    c = chat_for(StreamScript("hi"), server.url)
    s = await c.create_session(chatter(world.alice), PROJECT_A)
    history = chat.dump_messages(
        [
            ModelRequest(parts=[UserPromptPart(content="PROMPT")]),
            ModelResponse(parts=[TextPart(content="Searching."), ToolCallPart(tool_name="get_file", args={})]),
            ModelRequest(parts=[ToolReturnPart(tool_name="get_file", content="RESULT", tool_call_id="1")]),
            ModelResponse(parts=[TextPart(content="Done.")]),
        ]
    )

    def record(status: str, reply: str, model_messages: list) -> chat.TurnRecord:
        return chat.TurnRecord(
            message="q", status=status, reply=reply, tools=[], model_messages=model_messages, usage={}, run_id=None,
            input_tokens=1, output_tokens=1, cost=0.0, cost_estimated=False, cost_incomplete=False,
            last_context_tokens=1,
        )  # fmt: skip

    async with connect() as conn:
        await chat.record_turn(conn, world.alice, s.id, record("succeeded", "Done.", history))
        await chat.record_turn(conn, world.alice, s.id, record("failed", "one\n\ntwo", []))
        await chat.record_turn(conn, world.alice, s.id, record("succeeded", "plain", []))
        shown = await chat.messages(conn, world.alice, s.id)
    assert [m["reply"] for m in shown] == ["Searching.\n\nDone.", "one\n\ntwo", "plain"]
    assert all("model_messages" not in m for m in shown)
    async with connect() as conn:
        with_steps = await chat.messages(conn, world.alice, s.id, steps=chat_steps.turn_steps)
    assert [m["answer"] for m in with_steps] == ["Done.", "", "plain"]
    assert [[x["kind"] for x in m["steps"]] for m in with_steps] == [["note", "tool"], ["note"], []]
    assert [m["reply"] for m in with_steps] == ["Searching.\n\nDone.", "one\n\ntwo", "plain"]
