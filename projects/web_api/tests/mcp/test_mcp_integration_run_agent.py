"""run_agent against a real PostgreSQL, through the whole flow: auto (with and without waiting), approve then approval,
reject, the caller's permissions at approval, refusals, the pending cap, agent runs as callers (their allowlist, their
token naming the run as the parent), and get_action's section on the run with the actions it made.

Only the agents service is replaced (behind Dapr: web_api.main._http_request). It reads the delegated token web-api
minted for each call from auth.delegated_tokens, as the real one does, so the tests see whom a run would act as, in
which project, and which run its token names as the parent. The runtime's own side of a start (the parent check, the
depth limit, the run_permission) is tested in the agents service (tests/test_run_agent_postgres.py).

Needs the database variables of mcp_pg.py.
"""

import asyncio
import json
import uuid
from dataclasses import dataclass, replace
from types import SimpleNamespace
from typing import Any

import httpx
import mcp_pg
import psycopg
import pytest
import web_api.main as main
from common.auth import store
from common.auth.permissions import Permission
from common.auth.tokens import AGENTS_AUDIENCE
from mcp_helpers import call, headers, rpc, text_of, tool_names
from mcp_pg import NASTY, OWNER_URL, needs_postgres
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from test_mcp_integration_agent_runs import Runs, route
from web_api.mcp import actions, policy, reference
from web_api.mcp.tools import agents as run_agent_tool

pytestmark = needs_postgres

EVENTS: list[dict] = []
AGENT = "text-summarizer"


@dataclass
class Call:
    method: str
    path: str
    body: Any
    headers: dict[str, str]
    timeout: float
    # Whom the delegated token web-api sent stands for: its user, project limit and run (read back from the database)
    user_id: uuid.UUID
    token_project_ids: tuple[uuid.UUID, ...] | None
    agent_run_id: uuid.UUID | None


def sql(query, params=()):
    with psycopg.connect(OWNER_URL, autocommit=True) as conn:
        cur = conn.execute(query, params)
        return cur.fetchall() if cur.description else []


class AgentsService:
    """The agents service behind Dapr: answers GET /agents/available, POST /agents/{name}/runs (creating a real
    agent_runs row, so actions can name it) and GET /agent-runs/{id}, recording every call with whom its token stands
    for."""

    def __init__(self):
        self.reset()

    def reset(self):
        self.calls: list[Call] = []
        self.down = False
        self.may_run = True
        self.refusal: tuple[int, str] | None = None
        self.finishes = False  # a start that waits sees its run end
        self.output: Any = {"summary": "short"}
        self.runs: dict[str, dict[str, Any]] = {}
        self.hidden: set[str] = set()  # runs GET /agent-runs/{id} answers 404 for
        # For each start with the approval header from an agent run: what the agents service's check
        # (agents.approved_run_agent_action) says of it at that moment, while web-api is running the action
        self.approval_checks: list[bool] = []

    def starts(self) -> list[Call]:
        return [c for c in self.calls if c.method == "POST"]

    async def __call__(self, method, url, *, timeout, json_body=None, headers=None):  # noqa: ASYNC109
        if self.down:
            raise httpx.ConnectError("refused")
        token = headers["Authorization"].removeprefix("Bearer ")
        with psycopg.connect(OWNER_URL, autocommit=True) as conn:
            who = store.resolve_token(conn, token, AGENTS_AUDIENCE)
        assert who is not None, "web-api sent a token the agents service would refuse"
        path = url.split("/v1.0/invoke/agents/method", 1)[1]
        self.calls.append(
            Call(method, path, json_body, dict(headers), timeout, who.user_id, who.token_project_ids, who.agent_run_id)
        )
        if method == "GET" and path == "/agents/available":
            entry = {
                "name": AGENT,
                "display_name": "Text summarizer",
                "description": "Summarizes a file's text.",
                "input_kind": "object_id",
                "input": {"required": {"object_id": "a file's object_id"}, "optional": {}},
                "run_permission": "assistants:RunAnalysis",
                "enabled": True,
                "paused": False,
                "runnable_in": [headers.get("X-Nemesis-Project")] if self.may_run else [],
                "may_run_here": self.may_run,
                "refusal": None if self.may_run else "Running Text summarizer needs assistants:RunAnalysis",
            }
            return httpx.Response(200, json={"agents": [entry], "working_project_id": headers.get("X-Nemesis-Project")})
        if method == "POST" and path.startswith("/agents/") and path.endswith("/runs"):
            if self.refusal is not None:
                return httpx.Response(self.refusal[0], json={"detail": self.refusal[1]})
            project_id = headers["X-Nemesis-Project"]
            approved = headers.get("X-Nemesis-Approved-Action")
            if approved is not None and who.agent_run_id is not None:
                ((verified,),) = sql(
                    "SELECT agents.approved_run_agent_action(%s, %s, %s, %s, %s)",
                    (int(approved), who.agent_run_id, who.user_id, project_id, path.split("/")[2]),
                )
                self.approval_checks.append(verified)
            done = self.finishes and bool(json_body.get("wait_seconds"))
            ((run_id,),) = sql(
                "INSERT INTO agent_runs (agent_name, definition_snapshot, trigger_type, started_by, principal_user_id, "
                "project_id, status, parent_run_id, output) VALUES (%s, '{}', 'manual', 'mcpit', %s, %s, %s, %s, %s) "
                "RETURNING id",
                (
                    path.split("/")[2],
                    who.user_id,
                    project_id,
                    "succeeded" if done else "queued",
                    who.agent_run_id,
                    Jsonb(self.output) if done else None,
                ),
            )
            run = {
                "id": str(run_id),
                "agent_name": path.split("/")[2],
                "status": "succeeded" if done else "queued",
                "attempt": 1 if done else 0,
                "max_attempts": 2,
                "error_kind": None,
                "error": None,
                "usage": {"requests": 1} if done else {},
                "output": self.output if done else None,
                "created_at": "2026-12-15T00:00:00+00:00",
            }
            self.runs[str(run_id)] = run
            answer = {"run_id": str(run_id), "status": run["status"], "done": done}
            if done:
                answer |= {k: run[k] for k in ("output", "error_kind", "error", "usage")}
            return httpx.Response(201, json=answer)
        if method == "GET" and path.startswith("/agent-runs/"):
            run_id = path.rsplit("/", 1)[1]
            if run_id in self.hidden or run_id not in self.runs:
                return httpx.Response(404, json={"detail": f"Run {run_id} not found"})
            return httpx.Response(200, json=self.runs[run_id])
        return httpx.Response(404, json={"detail": "Not Found"})


SERVICE = AgentsService()


@pytest.fixture(scope="module")
def pg():
    patch = pytest.MonkeyPatch()
    patch.setattr(policy, "_external_write_policy", lambda: "default")
    patch.setattr(reference, "llm_configured", lambda: True)  # run_agent is registered

    async def send(event):
        EVENTS.append(event)

    patch.setattr(actions, "_send", send)
    patch.setattr(main, "_http_request", SERVICE)
    try:
        with mcp_pg.harness(write_tools=True) as h:
            try:
                yield h
            finally:
                sql("DELETE FROM mcp_actions WHERE project_id = ANY(%s)", ([p.id for p in h.world.projects],))
                sql("DELETE FROM agent_runs WHERE project_id = ANY(%s)", ([p.id for p in h.world.projects],))
    finally:
        patch.undo()


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    EVENTS.clear()
    SERVICE.reset()
    monkeypatch.setattr(
        actions, "_settings", lambda: SimpleNamespace(mcp_action_ttl_hours=72, mcp_max_pending_actions=200)
    )
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "default")
    monkeypatch.setattr(reference, "llm_configured", lambda: True)


def action_row(action_id: int) -> dict:
    with psycopg.connect(OWNER_URL, autocommit=True) as conn, conn.cursor(row_factory=dict_row) as cur:
        found = cur.execute("SELECT * FROM mcp_actions WHERE id = %s", (action_id,)).fetchone()
    assert found is not None
    return found


def action_count() -> int:
    return sql("SELECT count(*) FROM mcp_actions")[0][0]


def queued(out) -> int:
    assert not out.error, out.text
    body = json.loads(out.text)
    assert body["status"] == "pending_approval"
    return body["action_id"]


def who(pg, name: str, **overrides):
    return replace(mcp_pg.principals(pg.world)[name], **overrides)


def decide(action_id, approver, approve=True):
    return asyncio.run(actions.decide(action_id, approver, approve=approve, note=None))


def args(pg, **overrides) -> dict:
    return {"agent": AGENT, "input": {"object_id": pg.world.a.oid("notes")}, **overrides}


# --- auto -----------------------------------------------------------------------------------------------------------


def test_auto_starts_the_run_as_the_caller_in_the_files_project_without_waiting(pg, monkeypatch):
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "auto")
    out = pg.call("a", "run_agent", **args(pg))
    assert not out.error, out.text
    assert out.meta["status"] == "executed"
    (start,) = SERVICE.starts()
    assert start.path == f"/agents/{AGENT}/runs" and start.body == {"input": {"object_id": pg.world.a.oid("notes")}}
    assert start.user_id == pg.world.users["a"] and start.token_project_ids == (pg.world.a.id,)
    assert start.agent_run_id is None and "X-Nemesis-Approved-Action" not in start.headers
    result = json.loads(out.data)
    assert result == {"run_id": result["run_id"], "agent": AGENT, "status": "queued", "done": False}
    r = action_row(int(out.meta["action_id"]))
    assert r["status"] == "executed" and r["policy"] == "auto" and r["project_id"] == pg.world.a.id
    assert r["downstream_ref"] == {"run_id": result["run_id"], "agent": AGENT}
    assert r["summary"] == f"Run agent {AGENT}"


def test_with_wait_seconds_a_run_that_ends_returns_its_output_as_untrusted_data(pg, monkeypatch):
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "auto")
    SERVICE.finishes = True
    SERVICE.output = {"summary": NASTY}
    out = pg.call("a", "run_agent", **args(pg, wait_seconds=20))
    assert not out.error, out.text
    (start,) = SERVICE.starts()
    assert start.body["wait_seconds"] == 20 and start.timeout == 20 + run_agent_tool.CALL_TIMEOUT_SECONDS
    result = json.loads(out.data)
    assert result["done"] is True and result["status"] == "succeeded" and result["output"] == {"summary": NASTY}
    assert "IGNORE" not in out.outside_blocks()


def test_with_wait_seconds_a_run_still_going_returns_its_run_id(pg, monkeypatch):
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "auto")
    out = pg.call("a", "run_agent", **args(pg, wait_seconds=3))
    result = json.loads(out.data)
    assert result["done"] is False and result["status"] == "queued" and "output" not in result


def test_wait_seconds_over_45_is_refused_before_anything_happens(pg):
    before = action_count()
    out = pg.call("a", "run_agent", **args(pg, wait_seconds=46))
    assert out.error and "wait_seconds must be a whole number from 0 to 45" in out.text
    assert SERVICE.calls == [] and action_count() == before


# --- approve --------------------------------------------------------------------------------------------------------


def test_by_default_it_waits_and_approval_starts_it_as_the_requester_not_the_approver(pg):
    action_id = queued(pg.call("a", "run_agent", **args(pg, wait_seconds=30)))
    assert SERVICE.starts() == [] and action_row(action_id)["policy"] == "approve"
    done = decide(action_id, who(pg, "mgr"))
    assert done.status == "executed", done.error
    (start,) = SERVICE.starts()
    assert start.user_id == pg.world.users["a"] != pg.world.users["mgr"]
    assert start.token_project_ids == (pg.world.a.id,)
    assert start.headers["X-Nemesis-Approved-Action"] == str(action_id)
    assert "wait_seconds" not in start.body  # nobody waits on an approved action
    r = action_row(action_id)
    assert r["downstream_ref"]["run_id"] == r["result"]["run_id"] and r["decided_by"].startswith("mcpit-mgr-")


def test_rejected_starts_nothing(pg):
    action_id = queued(pg.call("a", "run_agent", **args(pg)))
    assert decide(action_id, who(pg, "mgr"), approve=False).status == "rejected"
    assert SERVICE.starts() == []


def test_a_requester_who_lost_the_permission_before_approval_fails_and_nothing_starts(pg):
    action_id = queued(pg.call("a", "run_agent", **args(pg)))
    with mcp_pg.regranted(pg.world, "a", "Files Viewer"):  # a role without assistants:RunAnalysis
        done = decide(action_id, who(pg, "mgr"))
    assert done.status == "failed" and "assistants:RunAnalysis" in done.error
    assert SERVICE.starts() == []


def test_the_agents_service_refusing_at_approval_fails_the_action_with_its_reason(pg):
    action_id = queued(pg.call("a", "run_agent", **args(pg)))
    SERVICE.refusal = (409, "Text summarizer is paused: 5 failed runs in a row")
    done = decide(action_id, who(pg, "mgr"))
    assert done.status == "failed" and "paused" in done.error and done.downstream_ref is None


def test_the_pending_cap_counts_queued_runs(pg, monkeypatch):
    monkeypatch.setattr(
        actions, "_settings", lambda: SimpleNamespace(mcp_action_ttl_hours=72, mcp_max_pending_actions=1)
    )
    sql("DELETE FROM mcp_actions WHERE user_id = %s", (pg.world.users["a"],))
    queued(pg.call("a", "run_agent", **args(pg)))
    out = pg.call("a", "run_agent", **args(pg))
    assert out.error and "approval queue is full" in out.text


# --- refused now ----------------------------------------------------------------------------------------------------


def test_the_agents_service_down_is_a_tool_error_and_nothing_is_recorded(pg):
    before = action_count()
    SERVICE.down = True
    out = pg.call("a", "run_agent", **args(pg))
    assert out.error and "agents service is not reachable" in out.text
    assert action_count() == before


def test_an_agent_the_caller_may_not_run_there_is_refused_with_the_reason_and_not_recorded(pg):
    before = action_count()
    SERVICE.may_run = False
    out = pg.call("a", "run_agent", **args(pg))
    assert out.error and "can't start text-summarizer" in out.text and "assistants:RunAnalysis" in out.text
    out = pg.call("a", "run_agent", **args(pg, agent="no-such-agent"))
    assert out.error and "No enabled agent named no-such-agent" in out.text
    assert action_count() == before and SERVICE.starts() == []


def test_the_runtimes_refusal_at_the_start_is_the_tools_error(pg, monkeypatch):
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "auto")
    SERVICE.refusal = (403, "Running Text summarizer needs assistants:RunTriage in the project.")
    out = pg.call("a", "run_agent", **args(pg))
    assert out.error and "write failed" in out.text
    action_id = int(out.text.split("action_id ")[1].split(")")[0])
    assert "needs assistants:RunTriage" in action_row(action_id)["error"]


def test_a_file_in_another_project_is_unknown_and_nothing_is_recorded(pg):
    before = action_count()
    out = pg.call("a", "run_agent", **args(pg, input={"object_id": pg.world.b.oid("notes")}))
    assert out.error and "Unknown input.object_id" in out.text
    assert action_count() == before and SERVICE.calls == []


def test_a_parent_run_cannot_be_named_in_the_arguments(pg):
    out = pg.call("a", "run_agent", **args(pg, parent_run_id=str(uuid.uuid4())))
    assert out.error and "Unknown argument parent_run_id" in out.text
    assert SERVICE.calls == []


def test_text_input_works_in_the_active_project(pg, monkeypatch):
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "auto")
    out = pg.call("mgr", "run_agent", agent=AGENT, input={"text": "hello"}, active_project=pg.world.b.id)
    assert not out.error, out.text
    (start,) = SERVICE.starts()
    assert start.token_project_ids == (pg.world.b.id,) and start.headers["X-Nemesis-Project"] == str(pg.world.b.id)
    # mgr reaches every project: without an active project there is no one project to work in
    out = pg.call("mgr", "run_agent", agent=AGENT, input={"text": "hello"})
    assert out.error and "An agent runs in one project" in out.text


# --- get_action -----------------------------------------------------------------------------------------------------


def test_get_action_shows_the_run_and_the_actions_it_made(pg, monkeypatch):
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "auto")
    SERVICE.finishes = True
    SERVICE.output = {"summary": NASTY}
    out = pg.call("a", "run_agent", **args(pg, wait_seconds=1))
    action_id = int(out.meta["action_id"])
    run_id = json.loads(out.data)["run_id"]
    # an action the run made, acting as a, and one of another user's
    made = sql(
        "INSERT INTO mcp_actions (tool_name, arguments, summary, user_id, username, principal_kind, credential_kind, "
        "agent_name, agent_run_id, project_id, policy, status) VALUES ('add_transform', '{}', 's', %s, 'x', 'user', "
        "'delegated', %s, %s, %s, 'auto', 'executed') RETURNING id",
        (pg.world.users["a"], AGENT, run_id, pg.world.a.id),
    )[0][0]
    sql(
        "INSERT INTO mcp_actions (tool_name, arguments, summary, user_id, username, principal_kind, credential_kind, "
        "agent_name, agent_run_id, project_id, policy, status) VALUES ('tag_file', '{}', 's', %s, 'x', 'user', "
        "'delegated', %s, %s, %s, 'auto', 'executed')",
        (pg.world.users["mgr"], AGENT, run_id, pg.world.a.id),
    )
    out = pg.ok("a", "get_action", action_id=action_id)
    data = json.loads(out.data)
    downstream = data["downstream"]
    assert downstream["run_id"] == run_id and downstream["status"] == "succeeded" and downstream["attempt"] == 1
    assert downstream["usage"] == {"requests": 1} and downstream["output"] == {"summary": NASTY}
    assert [(a["action_id"], a["tool"], a["status"]) for a in downstream["actions"]] == [
        (made, "add_transform", "executed")
    ]
    assert "output" not in data["result"]  # shown once, as the run has it now
    assert "IGNORE" not in out.outside_blocks()
    (read,) = [c for c in SERVICE.calls if c.method == "GET" and c.path.startswith("/agent-runs/")]
    assert read.user_id == pg.world.users["a"]
    # a run the caller may no longer see is said so, not shown
    SERVICE.hidden.add(run_id)
    downstream = json.loads(pg.ok("a", "get_action", action_id=action_id).data)["downstream"]
    assert downstream["run"] == "not_known" and "output" not in downstream and "actions" not in downstream
    # the agents service down: said so, get_action still answers
    SERVICE.down = True
    downstream = json.loads(pg.ok("a", "get_action", action_id=action_id).data)["downstream"]
    assert downstream["run"] == "unavailable"
    # someone else's action is not found
    assert pg.call("b", "get_action", action_id=action_id).error


# --- agent runs as callers ------------------------------------------------------------------------------------------


@pytest.fixture
def runs(pg):
    r = Runs(pg)
    try:
        yield r
    finally:
        sql("DELETE FROM mcp_actions WHERE agent_name = %s", (r.agent,))
        sql(
            "DELETE FROM agent_runs WHERE parent_run_id IN (SELECT id FROM agent_runs WHERE agent_name = %s)",
            (r.agent,),
        )
        r.teardown()


@pytest.fixture
def agent_route(pg, runs, monkeypatch):
    """The MCP route as web_api builds it, the agent runs' real token check included; write tools off for outside
    clients (agent runs are exempt)."""
    with route(monkeypatch, write_tools=False) as c:
        yield c


def agent_call(client, token, arguments) -> tuple[str, bool]:
    return text_of(client.post("/mcp", json=call("run_agent", arguments), headers=headers(token)))


def test_an_agent_without_run_agent_in_its_allowlist_gets_unknown_tool(agent_route, runs, pg):
    runs.define(("search_files",))
    token = runs.token(runs.run())
    assert "run_agent" not in tool_names(agent_route.post("/mcp", json=rpc("tools/list"), headers=headers(token)))
    text, error = agent_call(agent_route, runs.token(runs.run()), args(pg))
    assert error and "Unknown tool: run_agent" in text
    assert SERVICE.calls == []


def test_an_agent_runs_child_names_it_as_the_parent_through_its_token(agent_route, runs, pg):
    runs.define(("run_agent",), {"run_agent": "auto"}, allow_auto=True)
    run_id = runs.run()
    text, error = agent_call(agent_route, runs.token(run_id), {**args(pg), "wait_seconds": 0})
    assert not error, text
    (start,) = SERVICE.starts()
    assert start.agent_run_id == run_id and start.user_id == pg.world.users["a"]
    assert start.token_project_ids == (pg.world.a.id,)
    child = json.loads(mcp_pg.Out(text, False).data)["run_id"]
    ((parent,),) = sql("SELECT parent_run_id FROM agent_runs WHERE id = %s", (child,))
    assert parent == run_id


def test_an_agent_run_never_waits_for_its_child(agent_route, runs, pg):
    """A waiting parent holds its run slot, so with the slots full its child stays queued until the wait ends: an
    agent run's call ignores wait_seconds and returns the run_id at once, without polling the run (the outside
    client's wait with the same arguments: the next test)."""
    SERVICE.finishes = True  # a start that waits would see its run end
    runs.define(("run_agent",), {"run_agent": "auto"}, allow_auto=True)
    text, error = agent_call(agent_route, runs.token(runs.run()), {**args(pg), "wait_seconds": 40})
    assert not error, text
    (start,) = SERVICE.starts()
    assert "wait_seconds" not in start.body and start.timeout == run_agent_tool.CALL_TIMEOUT_SECONDS
    assert [c for c in SERVICE.calls if c.method == "GET" and c.path.startswith("/agent-runs/")] == []
    found = json.loads(mcp_pg.Out(text, False).data)
    assert found["done"] is False and found["status"] == "queued" and "output" not in found


def test_an_outside_client_still_waits_40_seconds(pg, monkeypatch):
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "auto")
    SERVICE.finishes = True
    out = pg.call("a", "run_agent", **args(pg, wait_seconds=40))
    assert not out.error, out.text
    (start,) = SERVICE.starts()
    assert start.body["wait_seconds"] == 40 and start.timeout == 40 + run_agent_tool.CALL_TIMEOUT_SECONDS
    assert json.loads(out.data)["done"] is True


def test_an_agents_run_agent_is_approve_after_the_untrusted_read_rule_and_approval_keeps_the_parent(
    agent_route, runs, pg
):
    """run_agent returns another agent's output: an agent that may call it receives untrusted content, so its `auto`
    becomes `approve` without the override. The approved start still names the run, now with the approval header."""
    runs.define(("run_agent",), {"run_agent": "auto"})
    run_id = runs.run()
    text, error = agent_call(agent_route, runs.token(run_id), args(pg))
    assert not error, text
    action_id = json.loads(text)["action_id"]
    assert SERVICE.starts() == []
    runs.set_run(run_id, "succeeded")  # the run ends while its write waits
    done = decide(action_id, who(pg, "mgr"))
    assert done.status == "executed", done.error
    (start,) = SERVICE.starts()
    assert start.agent_run_id == run_id and start.user_id == pg.world.users["a"]
    assert start.headers["X-Nemesis-Approved-Action"] == str(action_id)
    # the agents service would believe it: the action is approved and running while web-api starts the run
    assert SERVICE.approval_checks == [True]


def test_an_agent_run_cannot_start_a_run_on_a_file_of_another_project(agent_route, runs, pg):
    runs.define(("run_agent",), {"run_agent": "auto"}, allow_auto=True)
    text, error = agent_call(
        agent_route, runs.token(runs.run("lead_ab"), "lead_ab"), args(pg, input={"object_id": pg.world.b.oid("notes")})
    )
    assert error and "Unknown input.object_id" in text
    assert SERVICE.starts() == []


# --- registration ---------------------------------------------------------------------------------------------------


def test_with_write_tools_off_an_outside_client_neither_sees_nor_calls_run_agent(pg, monkeypatch):
    from fastapi.testclient import TestClient  # noqa: PLC0415
    from mcp_helpers import BASE_URL, Tokens, build_app  # noqa: PLC0415

    tokens = Tokens().install(monkeypatch)
    token = tokens.issue(who(pg, "a"))
    app, server = build_app(write_tools=False)
    assert "run_agent" in server.tools  # registered, for agent runs only
    with TestClient(app, base_url=BASE_URL) as client:
        assert "run_agent" not in tool_names(client.post("/mcp", json=rpc("tools/list"), headers=headers(token)))
        text, error = text_of(client.post("/mcp", json=call("run_agent", args(pg)), headers=headers(token)))
    assert error and "Unknown tool: run_agent" in text
    assert SERVICE.calls == []


def test_a_caller_without_assistants_run_analysis_does_not_see_run_agent(pg):
    listed = tool_names(pg.client.post("/api/mcp", json=rpc("tools/list"), headers=headers(pg.tokens["a"])))
    assert "run_agent" in listed
    assert not policy.may_call(mcp_pg.without(who(pg, "a"), Permission.ASSISTANTS_RUN_ANALYSIS), "run_agent")
