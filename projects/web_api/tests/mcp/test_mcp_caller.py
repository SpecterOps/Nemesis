"""McpAuth, the ASGI wrapper that authenticates every MCP request, called directly (no MCP SDK behind it)."""

import asyncio
import json
from contextlib import contextmanager
from dataclasses import replace
from uuid import UUID

import pytest
from auth_helpers import make_principal
from common.agent_policy import NO_TOOLS, AgentPolicy, WritePolicy
from common.auth.deps import caller
from common.auth.permissions import Permission
from common.auth.tokens import TokenKind
from fastapi import HTTPException
from starlette.requests import Request
from web_api.mcp import caller as mcp_caller
from web_api.mcp.caller import (
    CLIENT_LABEL_HEADER,
    AgentRun,
    AgentRunRefused,
    Caller,
    McpAuth,
    check_agent_run,
    client_label,
    current_caller,
)

ALICE = make_principal(Permission.FILES_LIST, Permission.FILES_VIEW, username="alice")


def scope(headers: dict[str, str] | None = None, kind: str = "http") -> dict:
    return {
        "type": kind,
        "method": "POST",
        "path": "/mcp",
        "root_path": "/api",
        "headers": [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()],
        "query_string": b"",
    }


async def receive():
    return {"type": "http.request", "body": b"", "more_body": False}


class Sent:
    def __init__(self):
        self.messages: list[dict] = []

    async def __call__(self, message):
        self.messages.append(message)

    @property
    def status(self) -> int:
        return self.messages[0]["status"]

    @property
    def headers(self) -> dict[str, str]:
        return {k.decode(): v.decode() for k, v in self.messages[0]["headers"]}


def accept(request: Request):
    if request.headers.get("authorization") != "Bearer good":
        raise HTTPException(status_code=401, detail="Authentication required", headers={"WWW-Authenticate": "Bearer"})
    return ALICE


class Inner:
    """The app behind the wrapper: records what it saw, answers 200 (or raises)."""

    def __init__(self, fail: bool = False):
        self.seen: list[dict] = []
        self.fail = fail

    async def __call__(self, scope, receive, send):
        request = Request(scope)
        self.seen.append(
            {
                "caller": caller(),
                "thread": await asyncio.to_thread(caller),
                "state": request.state.principal,
                "mcp": current_caller(),
            }
        )
        if self.fail:
            raise RuntimeError("inner failed")
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})


def run(app, request_scope) -> Sent:
    sent = Sent()
    asyncio.run(app(request_scope, receive, sent))
    return sent


def test_an_unauthenticated_request_gets_401_and_never_reaches_the_app():
    inner = Inner()
    sent = run(McpAuth(inner, accept), scope())
    assert sent.status == 401
    assert sent.headers["www-authenticate"] == "Bearer"
    assert inner.seen == []


def test_a_bad_token_gets_401():
    inner = Inner()
    sent = run(McpAuth(inner, accept), scope({"Authorization": "Bearer bad"}))
    assert sent.status == 401
    assert inner.seen == []


def test_the_caller_is_bound_for_the_app_its_threads_and_the_request_state():
    inner = Inner()
    sent = run(McpAuth(inner, accept), scope({"Authorization": "Bearer good", CLIENT_LABEL_HEADER: "my-agent_1.0"}))
    assert sent.status == 200
    (seen,) = inner.seen
    assert seen["caller"] is ALICE and seen["thread"] is ALICE and seen["state"] is ALICE
    assert seen["mcp"] == Caller(principal=ALICE, client_label="my-agent_1.0")
    assert not seen["mcp"].is_agent_run


def test_the_binding_ends_with_the_request():
    async def scenario():
        await McpAuth(Inner(), accept)(scope({"Authorization": "Bearer good"}), receive, Sent())
        # Same task, after the request: nothing left behind
        with pytest.raises(LookupError):
            caller()
        with pytest.raises(LookupError):
            current_caller()

    asyncio.run(scenario())


def test_the_binding_ends_when_the_app_raises():
    async def scenario():
        with pytest.raises(RuntimeError):
            await McpAuth(Inner(fail=True), accept)(scope({"Authorization": "Bearer good"}), receive, Sent())
        with pytest.raises(LookupError):
            caller()
        with pytest.raises(LookupError):
            current_caller()

    asyncio.run(scenario())


def test_a_non_http_scope_is_not_passed_on():
    inner = Inner()
    sent = run(McpAuth(inner, accept), scope({"Authorization": "Bearer good"}, kind="websocket"))
    assert inner.seen == [] and sent.messages == []


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, None),
        ("", None),
        ("claude-code", "claude-code"),
        ("A.b_c-9", "A.b_c-9"),
        ("x" * 64, "x" * 64),
        ("x" * 65, None),
        ("has space", None),
        ("ünïcode", None),
        ("bad\nnewline", None),
    ],
)
def test_client_label_accepts_only_plain_labels(value, expected):
    assert client_label(value) == expected


# --- agent runs: a delegated token naming its run ---------------------------------------------------------------

RUN_ID = UUID("0000000a-0000-4000-8000-00000000000a")
PROJECT = UUID("a0000000-0000-4000-8000-000000000001")
RUN_TOKEN = make_principal(
    Permission.FILES_LIST,
    Permission.FILES_VIEW,
    projects=(PROJECT,),
    username="alice",
    credential=TokenKind.DELEGATED,
    token_project_ids=(PROJECT,),
    agent_run_id=RUN_ID,
)


SUMMARIZER = AgentPolicy(tools=frozenset({"search_files"}))


@pytest.mark.parametrize(
    ("overrides", "tools", "write_policy"),
    [
        # a malformed or empty definition gives no tools
        ({"toolsets": []}, set(), {}),
        ({"toolsets": None, "write_policy": None}, set(), {}),
        ({"toolsets": [{"server": "other", "tools": ["tag_file"]}]}, set(), {}),
        # the override keeps auto
        ({"allow_auto_after_untrusted_read": True}, {"search_files", "read_file", "tag_file", "triage_finding"},
         {"tag_file": "auto", "triage_finding": "auto"}),
        # an input builder counts as file-derived content on its own
        ({"input_builder": "file_text", "toolsets": [{"server": "nemesis", "tools": ["triage_finding"]}]},
         {"triage_finding"}, {"triage_finding": "approve"}),
        # a write tool without a policy is deny
        ({"write_policy": {}}, {"search_files", "read_file", "tag_file", "triage_finding"},
         {"tag_file": "deny", "triage_finding": "deny"}),
        # the tools its output handler writes with are allowed, with the definition's policy (the built-in
        # finding-validator: no toolsets, a finding as untrusted input, the override)
        ({"toolsets": [], "write_policy": {"triage_finding": "auto"}, "input_builder": "finding_summary",
          "allow_auto_after_untrusted_read": True, "output_handler": "triage"},
         {"triage_finding"}, {"triage_finding": "auto"}),
        # the built-in text-summarizer: add_transform stays auto after untrusted reads
        ({"toolsets": [], "write_policy": {"add_transform": "auto"}, "input_builder": "file_text",
          "output_handler": "transform"}, {"add_transform"}, {"add_transform": "auto"}),
        # a handler's tool without a policy is allowed and deny (a definition saved before validation required one)
        ({"toolsets": [], "write_policy": {}, "output_handler": "credential_analysis"},
         {"add_transform", "create_finding"}, {"add_transform": "deny", "create_finding": "deny"}),
    ],
)  # fmt: skip
def test_check_agent_run_builds_the_policy_from_the_definition(overrides, tools, write_policy):
    found = check_agent_run(Conn(run_row(**overrides)), RUN_TOKEN)
    assert found.policy.tools == tools and dict(found.policy.write_policy) == write_policy


def test_agent_policy_now_reads_the_definition_as_it_stands(monkeypatch):
    class Pool:
        def __init__(self, row):
            self.cur = Cursor([row])

        @contextmanager
        def connection(self):
            yield self

        def cursor(self):
            return self.cur

    pool = Pool(
        ([{"server": "nemesis", "tools": ["add_transform"]}], {"add_transform": "auto"}, "file_text", False, None)
    )
    monkeypatch.setattr(mcp_caller, "_owner_pool", lambda: pool)
    assert mcp_caller.agent_policy_now("translator").write_policy_for("add_transform") is WritePolicy.AUTO
    ((sql, params),) = pool.cur.executed
    assert "output_handler" in sql
    # the built-in translator: add_transform only by its output handler
    pool = Pool(([], {"add_transform": "auto"}, "file_text", False, "translation"))
    monkeypatch.setattr(mcp_caller, "_owner_pool", lambda: pool)
    assert mcp_caller.agent_policy_now("translator").write_policy_for("add_transform") is WritePolicy.AUTO
    assert "enabled AND paused_reason IS NULL" in sql and params == ("translator",)
    # gone, disabled or paused: nothing
    monkeypatch.setattr(mcp_caller, "_owner_pool", lambda: Pool(None))
    assert mcp_caller.agent_policy_now("translator") is NO_TOOLS


def as_principal(principal):
    def resolve(_request):
        return principal

    return resolve


def test_an_agent_runs_token_gets_the_agent_and_run_from_the_run_check():
    inner = Inner()
    asked = []

    def agent_run(principal):
        asked.append(principal)
        return AgentRun(id=RUN_ID, agent_name="summarizer", policy=SUMMARIZER)

    # a client label claiming to be an agent changes nothing: the agent comes from the run
    sent = run(McpAuth(inner, as_principal(RUN_TOKEN), agent_run), scope({CLIENT_LABEL_HEADER: "other-agent"}))
    assert sent.status == 200 and asked == [RUN_TOKEN]
    (seen,) = inner.seen
    assert seen["mcp"] == Caller(
        principal=RUN_TOKEN,
        client_label="other-agent",
        agent_name="summarizer",
        agent_run_id=RUN_ID,
        agent_policy=SUMMARIZER,
    )
    assert seen["mcp"].is_agent_run


def test_a_refused_run_gets_403_with_the_reason_and_never_reaches_the_app():
    inner = Inner()

    def agent_run(_principal):
        raise AgentRunRefused(mcp_caller.AGENT_RUN_NOT_RUNNING)

    sent = run(McpAuth(inner, as_principal(RUN_TOKEN), agent_run), scope())
    assert sent.status == 403 and inner.seen == []
    assert json.loads(sent.messages[1]["body"]) == {"detail": "agent_run_not_running"}


def test_other_credentials_never_ask_for_a_run():
    def agent_run(_principal):
        raise AssertionError("not a delegated token")

    inner = Inner()
    sent = run(McpAuth(inner, accept, agent_run), scope({"Authorization": "Bearer good"}))
    assert sent.status == 200
    assert inner.seen[0]["mcp"].agent_name is None and inner.seen[0]["mcp"].agent_run_id is None


class Cursor:
    def __init__(self, rows):
        self.rows = list(rows)
        self.executed = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        self.executed.append((sql, params))

    def fetchone(self):
        return self.rows.pop(0) if self.rows else None


class Conn:
    """Answers the run lookup with RUN (None: no run) and the assistants switch with ASSISTANTS."""

    def __init__(self, run_row, assistants=True):
        self.cur = Cursor([run_row, (assistants,)])

    def cursor(self):
        return self.cur


def run_row(**overrides):
    row = {
        "agent_name": "summarizer",
        "status": "running",
        "principal_user_id": RUN_TOKEN.user_id,
        "project_id": PROJECT,
        "defined": True,
        "enabled": True,
        "paused_reason": None,
        "globally_paused": False,
        "toolsets": [{"server": "nemesis", "tools": ["search_files", "read_file", "tag_file", "triage_finding"]}],
        "write_policy": {"tag_file": "auto", "triage_finding": "auto"},
        "input_builder": "none",
        "allow_auto_after_untrusted_read": False,
        "output_handler": "none",
        "trigger_type": "manual",
        "test_snapshot": None,  # the run's snapshot, read only for a test run
    }
    return tuple({**row, **overrides}.values())


# A test run's draft: a stored definition of the same name may say anything (here: everything auto, or none at all)
DRAFT = {
    "toolsets": [{"server": "nemesis", "tools": ["search_files", "tag_file", "create_finding", "triage_finding"]}],
    "write_policy": {"tag_file": "auto", "create_finding": "deny", "triage_finding": "approve"},
    "input_builder": "none",
    "allow_auto_after_untrusted_read": True,
    "output_handler": "transform",
}


def draft_run_row(**overrides):
    return run_row(trigger_type="test", test_snapshot=DRAFT, **overrides)


@pytest.mark.parametrize(
    "stored",
    [
        {},  # the stored definition says other tools, all auto
        {"write_policy": {"tag_file": "auto", "create_finding": "auto", "triage_finding": "auto"}},
        {"defined": False, "enabled": False, "toolsets": None, "write_policy": None},  # no stored definition
        {"enabled": False},  # stored, disabled
        {"paused_reason": "circuit breaker"},  # stored, paused
    ],
)
def test_a_test_run_is_checked_against_its_snapshot_with_no_write_auto(stored):
    found = check_agent_run(Conn(draft_run_row(**stored)), RUN_TOKEN)
    # the draft's allowlist and its handler's tools (transform: add_transform), never the stored definition's
    assert found.policy.tools == {"search_files", "tag_file", "create_finding", "triage_finding", "add_transform"}
    # auto becomes approve, approve stays, deny and no policy stay deny
    assert dict(found.policy.write_policy) == {
        "tag_file": WritePolicy.APPROVE,
        "create_finding": WritePolicy.DENY,
        "triage_finding": WritePolicy.APPROVE,
        "add_transform": WritePolicy.DENY,
    }
    assert not found.policy.allows("read_file")


def test_a_test_runs_snapshot_never_widens_to_the_stored_definitions_tools():
    stored = {"toolsets": [{"server": "nemesis", "tools": ["read_file", "start_decompile"]}]}
    found = check_agent_run(Conn(draft_run_row(**stored)), RUN_TOKEN)
    assert not found.policy.allows("start_decompile") and not found.policy.allows("read_file")


@pytest.mark.parametrize(
    ("row", "assistants", "reason"),
    [
        (draft_run_row(globally_paused=True), True, "agents_paused"),
        (draft_run_row(status="queued"), True, "agent_run_not_running"),
        (draft_run_row(principal_user_id=UUID(int=5)), True, "agent_run_principal_mismatch"),
        (draft_run_row(project_id=UUID(int=6)), True, "agent_run_project_mismatch"),
        (draft_run_row(), False, "assistants_switched_off"),
    ],
)
def test_a_test_run_is_still_refused_by_the_global_pause_and_the_runs_own_checks(row, assistants, reason):
    with pytest.raises(AgentRunRefused) as refused:
        check_agent_run(Conn(row, assistants), RUN_TOKEN)
    assert refused.value.reason == reason


def test_a_test_runs_snapshot_that_is_not_a_definition_gives_no_tools():
    found = check_agent_run(Conn(run_row(trigger_type="test", test_snapshot=None)), RUN_TOKEN)
    assert found.policy.tools == frozenset()


def test_check_agent_run_accepts_a_running_run_of_the_tokens_user_and_project():
    conn = Conn(run_row())
    found = check_agent_run(conn, RUN_TOKEN)
    assert (found.id, found.agent_name) == (RUN_ID, "summarizer")
    # the agent's policy, from the same row: read_file is a content tool, so triage_finding's auto is approve
    assert found.policy == AgentPolicy(
        tools=frozenset({"search_files", "read_file", "tag_file", "triage_finding"}),
        write_policy={"tag_file": WritePolicy.AUTO, "triage_finding": WritePolicy.APPROVE},
        receives_untrusted_content=True,
    )
    (lookup, lookup_params), (switch, switch_params) = conn.cur.executed
    assert "FROM agent_runs r" in lookup and "agent_definitions" in lookup and "agent_global_pause" in lookup
    assert "d.toolsets, d.write_policy, d.input_builder, d.allow_auto_after_untrusted_read, d.output_handler" in lookup
    assert lookup_params == (RUN_ID,)
    assert "auth.project_tools" in switch and switch_params == {"tool": "assistants", "project_id": PROJECT}


@pytest.mark.parametrize(
    ("row", "assistants", "reason"),
    [
        (None, True, "agent_run_not_found"),
        (run_row(status="queued"), True, "agent_run_not_running"),
        (run_row(status="succeeded"), True, "agent_run_not_running"),
        (run_row(status="cancelled"), True, "agent_run_not_running"),
        (run_row(defined=False, enabled=False), True, "agent_not_found"),
        (run_row(enabled=False), True, "agent_disabled"),
        (run_row(paused_reason="circuit breaker"), True, "agent_paused"),
        (run_row(globally_paused=True), True, "agents_paused"),
        (run_row(principal_user_id=UUID(int=5)), True, "agent_run_principal_mismatch"),
        (run_row(project_id=UUID(int=6)), True, "agent_run_project_mismatch"),
        (run_row(), False, "assistants_switched_off"),
    ],
)
def test_check_agent_run_refuses(row, assistants, reason):
    with pytest.raises(AgentRunRefused) as refused:
        check_agent_run(Conn(row, assistants), RUN_TOKEN)
    assert refused.value.reason == reason


def test_a_delegated_token_naming_no_run_is_refused_without_a_lookup():
    conn = Conn(run_row())
    with pytest.raises(AgentRunRefused) as refused:
        check_agent_run(conn, replace(RUN_TOKEN, agent_run_id=None))
    assert refused.value.reason == "delegated_token_without_agent_run"
    assert conn.cur.executed == []


def test_a_token_reaching_more_than_the_runs_project_is_refused():
    wider = replace(RUN_TOKEN, token_project_ids=(PROJECT, UUID(int=6)))
    with pytest.raises(AgentRunRefused) as refused:
        check_agent_run(Conn(run_row()), wider)
    assert refused.value.reason == "agent_run_project_mismatch"
    with pytest.raises(AgentRunRefused):
        check_agent_run(Conn(run_row()), replace(RUN_TOKEN, token_project_ids=None))
