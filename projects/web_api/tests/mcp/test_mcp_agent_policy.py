"""What an agent run may see and do on the MCP server: its definition's allowlist and write policy (common.agent_policy,
the code the agents service checks definitions with), applied by policy.py and server.py on top of the run's
principal's permissions. Without a database: the run check is a stand-in returning the run's policy, the action table
and the tools' connections are faked (fake_actions.py, test_mcp_annotate.FakeDb). The same against Postgres, with
the definition read from agent_definitions: test_mcp_integration_agent_runs.py."""

import asyncio
import json
import re
from dataclasses import replace
from uuid import UUID

import pytest
from auth_helpers import ALPHA_PROJECT_ID, make_principal
from common import agent_policy
from common.agent_policy import AgentPolicy
from common.auth.permissions import Permission
from common.auth.tokens import TokenKind
from fake_actions import FakeActions
from fastapi.testclient import TestClient
from mcp_helpers import BASE_URL, Tokens, build_app, call, headers, rpc, text_of, tool_names
from test_mcp_annotate import OID, FakeDb
from web_api.mcp import actions, policy
from web_api.mcp import caller as mcp_caller
from web_api.mcp.caller import AgentRun, Caller
from web_api.mcp.policy import Policy, ToolKind, may_use, resolve, visible_tools

RUN_ID = UUID("0000000a-0000-4000-8000-0000000000a1")

PERMISSIONS = (
    Permission.FILES_LIST,
    Permission.FILES_VIEW,
    Permission.FILES_TAG,
    Permission.FINDINGS_LIST,
    Permission.FINDINGS_VIEW,
    Permission.FINDINGS_TRIAGE,
    Permission.FINDINGS_CREATE,
)
# What the run acts as: a delegated token limited to the run's project, naming the run
RUN_PRINCIPAL = make_principal(
    *PERMISSIONS,
    username="operator",
    credential=TokenKind.DELEGATED,
    token_project_ids=(ALPHA_PROJECT_ID,),
    agent_run_id=RUN_ID,
)
# The same person with their own token
OUTSIDE = make_principal(*PERMISSIONS, username="operator")


def defined(tools, write_policy=None, input_builder="none", allow_auto=False) -> AgentPolicy:
    """The policy web-api builds from a definition with these columns (caller.check_agent_run)."""
    return agent_policy.agent_policy(
        toolsets=[{"server": "nemesis", "tools": list(tools)}],
        write_policy=write_policy or {},
        input_builder=input_builder,
        allow_auto_after_untrusted_read=allow_auto,
    )


def run_caller(policy_: AgentPolicy | None, principal=RUN_PRINCIPAL) -> Caller:
    return Caller(principal=principal, agent_name="tester", agent_run_id=RUN_ID, agent_policy=policy_)


# --- the catalog both sides share is web-api's ---------------------------------------------------------------------


def test_the_shared_catalog_is_web_apis_tools_table():
    """common.agent_policy's copy of this server's tools (what the agents service validates definitions against) is
    TOOLS here, each with the same kind."""
    assert agent_policy.NEMESIS_TOOLS == {
        name: "W" if entry.kind is ToolKind.WRITE else "R" for name, entry in policy.TOOLS.items()
    }
    assert agent_policy.MCP_SERVERS == {"nemesis": agent_policy.NEMESIS_TOOLS}


def test_the_additive_writes_are_the_ones_outside_clients_get_auto_for():
    assert agent_policy.UNTRUSTED_AUTO_TOOLS == {t for t, p in policy.EXTERNAL_DEFAULTS.items() if p is Policy.AUTO}


# --- policy.py ----------------------------------------------------------------------------------------------------


def test_an_agent_run_may_use_only_its_allowlist_within_its_permissions():
    who = run_caller(
        defined(("search_files", "tag_file", "run_enrichment"), {"tag_file": "auto", "run_enrichment": "auto"})
    )
    assert may_use(who, "search_files") and may_use(who, "tag_file")
    assert not may_use(who, "browse")  # permitted, not allowlisted
    assert not may_use(who, "run_enrichment")  # allowlisted, not permitted
    # the same principal as an outside client: its permissions alone
    assert may_use(Caller(principal=OUTSIDE), "browse")


def test_an_agent_without_a_run_or_a_policy_may_use_nothing():
    allow_all = defined(agent_policy.NEMESIS_TOOLS, dict.fromkeys(agent_policy.NEMESIS_TOOLS, "auto"))
    for who in (
        run_caller(None),
        Caller(principal=OUTSIDE, agent_name="tester"),
        Caller(principal=OUTSIDE, agent_policy=allow_all),  # a policy without a run
    ):
        assert not may_use(who, "search_files")
        assert visible_tools(who, policy.TOOLS) == set()
        assert resolve(who, "tag_file") is Policy.DENY
    assert not may_use(None, "search_files")


def test_visible_tools_are_the_allowlist_within_permissions_without_denied_writes():
    who = run_caller(
        defined(
            (
                "search_files",
                "read_file",
                "get_action",
                "tag_file",
                "triage_finding",
                "create_finding",
                "run_enrichment",
            ),
            {"tag_file": "auto", "triage_finding": "approve", "create_finding": "deny", "run_enrichment": "auto"},
        )
    )
    assert visible_tools(who, policy.TOOLS) == {"search_files", "read_file", "get_action", "tag_file", "triage_finding"}
    # an outside client with the same permissions is unchanged
    assert visible_tools(OUTSIDE, policy.TOOLS) >= {"browse", "search_findings", "create_finding", "triage_finding"}


def test_resolve_takes_the_definitions_effective_policy(monkeypatch):
    # the external setting doesn't apply to agents
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "auto")
    who = run_caller(
        defined(
            ("tag_file", "triage_finding", "create_finding"),
            {"tag_file": "auto", "triage_finding": "approve", "create_finding": "deny"},
        )
    )
    assert resolve(who, "tag_file") is Policy.AUTO
    assert resolve(who, "triage_finding") is Policy.APPROVE
    assert resolve(who, "create_finding") is Policy.DENY
    assert resolve(who, "add_transform") is Policy.DENY  # not in the allowlist
    assert resolve(who, "search_files") is Policy.DENY  # not a write tool


def test_permission_comes_first_for_an_agent_too():
    reader = make_principal(
        Permission.FILES_LIST,
        credential=TokenKind.DELEGATED,
        token_project_ids=(ALPHA_PROJECT_ID,),
        agent_run_id=RUN_ID,
    )
    who = run_caller(defined(("tag_file",), {"tag_file": "auto"}), principal=reader)
    assert resolve(who, "tag_file") is Policy.DENY and not may_use(who, "tag_file")


@pytest.mark.parametrize("floor", [None, Policy.AUTO, Policy.APPROVE, Policy.DENY])
def test_a_calls_floor_makes_an_agents_policy_stricter(floor):
    who = run_caller(defined(("tag_file", "triage_finding"), {"tag_file": "auto", "triage_finding": "approve"}))
    assert resolve(who, "tag_file", floor=floor) is policy.stricter(Policy.AUTO, floor)
    assert resolve(who, "triage_finding", floor=floor) is policy.stricter(Policy.APPROVE, floor)


@pytest.mark.parametrize(
    ("tools", "builder", "allow_auto", "triage", "tag", "transform"),
    [
        (("search_files",), "none", False, Policy.AUTO, Policy.AUTO, Policy.AUTO),
        (("read_file",), "none", False, Policy.APPROVE, Policy.AUTO, Policy.AUTO),
        (("search_extracted_data",), "none", False, Policy.APPROVE, Policy.AUTO, Policy.AUTO),
        (("search_files",), "file_text", False, Policy.APPROVE, Policy.AUTO, Policy.AUTO),
        (("read_file",), "file_text", True, Policy.AUTO, Policy.AUTO, Policy.AUTO),
    ],
)
def test_the_untrusted_read_rule(tools, builder, allow_auto, triage, tag, transform):
    writes = ("triage_finding", "tag_file", "add_transform")
    principal = make_principal(
        *PERMISSIONS,
        Permission.FILES_ADD_TRANSFORM,
        credential=TokenKind.DELEGATED,
        token_project_ids=(ALPHA_PROJECT_ID,),
        agent_run_id=RUN_ID,
    )
    who = run_caller(defined((*tools, *writes), dict.fromkeys(writes, "auto"), builder, allow_auto), principal)
    assert (resolve(who, "triage_finding"), resolve(who, "tag_file"), resolve(who, "add_transform")) == (
        triage,
        tag,
        transform,
    )


# --- through the server ---------------------------------------------------------------------------------------------


@pytest.fixture
def env(monkeypatch):
    """A server with write tools on, whose run check answers with RUN's policy (set by each test)."""
    run = {"policy": defined(())}
    monkeypatch.setattr(mcp_caller, "agent_run_of", lambda principal: AgentRun(RUN_ID, "tester", run["policy"]))
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "default")
    store = FakeActions().install(monkeypatch)
    db = FakeDb().install(monkeypatch)
    tokens = Tokens().install(monkeypatch)
    app, _server = build_app(write_tools=True)
    with TestClient(app, base_url=BASE_URL) as client:

        class Env:
            def __init__(self):
                self.store, self.db = store, db

            def define(self, *args, **kwargs):
                run["policy"] = defined(*args, **kwargs)

            def post(self, body, principal=RUN_PRINCIPAL):
                return client.post("/mcp", json=body, headers=headers(tokens.issue(principal)))

            def listed(self, principal=RUN_PRINCIPAL):
                return tool_names(self.post(rpc("tools/list"), principal))

            def do(self, tool, principal=RUN_PRINCIPAL, **arguments):
                text, error = text_of(self.post(call(tool, arguments), principal))
                return re.sub(r"^Error executing tool \w+: ", "", text), error

        yield Env()


def test_the_list_is_the_allowlist_within_permissions_without_denied_writes(env):
    env.define(
        ("search_files", "read_file", "get_action", "tag_file", "triage_finding", "create_finding", "run_enrichment"),
        {"tag_file": "auto", "triage_finding": "auto", "create_finding": "deny", "run_enrichment": "auto"},
    )
    assert env.listed() == {"search_files", "read_file", "get_action", "tag_file", "triage_finding"}
    # the same person's own token: unchanged
    assert env.listed(OUTSIDE) >= {"browse", "search_findings", "get_finding", "create_finding", "triage_finding"}


def test_a_tool_outside_the_allowlist_is_refused_as_unknown(env):
    env.define(("search_files", "tag_file"), {"tag_file": "auto"})
    text, error = env.do("browse")
    assert error and text == "Unknown tool: browse"
    text, error = env.do("triage_finding", finding_ids=[1], value="needs_review", explanation="x")
    assert error and text == "Unknown tool: triage_finding"
    assert env.store.rows == {} and env.db.executed == []


def test_an_allowlisted_tool_the_principal_may_not_call_is_refused_as_unknown(env):
    env.define(("run_enrichment", "start_decompile"), {"run_enrichment": "auto", "start_decompile": "auto"})
    assert env.listed() == set()
    text, error = env.do("run_enrichment", object_id=OID, module_name="yara")
    assert error and text == "Unknown tool: run_enrichment"
    assert env.store.rows == {}


def test_auto_runs_at_once_and_the_action_names_the_agent_and_run(env):
    env.define(("tag_file",), {"tag_file": "auto"})
    text, error = env.do("tag_file", object_id=OID, add=["agent-tag"])
    assert not error, text
    assert "agent-tag" in env.db.files[OID][1]
    (row,) = env.store.rows.values()
    assert (row.status, row.policy, row.agent_name, row.agent_run_id) == ("executed", "auto", "tester", RUN_ID)


def test_removing_tags_waits_even_with_tag_file_auto(env):
    env.define(("tag_file",), {"tag_file": "auto"})
    text, error = env.do("tag_file", object_id=OID, remove=["old"])
    assert not error and json.loads(text)["status"] == "pending_approval"
    assert env.db.files[OID][1] == ["keep", "old"]


def test_approve_queues_the_write_with_the_agent_and_run(env):
    env.define(("triage_finding",), {"triage_finding": "approve"})
    text, error = env.do("triage_finding", finding_ids=[1], value="false_positive", explanation="x")
    assert not error and json.loads(text)["status"] == "pending_approval"
    (row,) = env.store.rows.values()
    assert (row.status, row.policy, row.agent_name, row.agent_run_id) == ("pending", "approve", "tester", RUN_ID)
    assert env.db.triage == []


def test_deny_is_not_listed_and_is_refused(env):
    env.define(("search_files", "triage_finding"), {"triage_finding": "deny"})
    assert env.listed() == {"search_files"}
    text, error = env.do("triage_finding", finding_ids=[1], value="false_positive", explanation="x")
    assert error and "does not allow triage_finding" in text
    assert [r.status for r in env.store.rows.values()] == ["denied"] and env.db.triage == []


def test_the_untrusted_read_rule_through_the_server(env):
    env.define(("read_file", "triage_finding", "tag_file"), {"triage_finding": "auto", "tag_file": "auto"})
    text, _error = env.do("triage_finding", finding_ids=[1], value="needs_review", explanation="x")
    assert json.loads(text)["status"] == "pending_approval"
    text, error = env.do("tag_file", object_id=OID, add=["still-auto"])
    assert not error and "still-auto" in env.db.files[OID][1]
    # with the override, triage runs at once
    env.define(("read_file", "triage_finding"), {"triage_finding": "auto"}, allow_auto=True)
    text, error = env.do("triage_finding", finding_ids=[2], value="needs_review", explanation="x")
    assert not error and [t["finding_id"] for t in env.db.triage] == [2]
    assert [(r.tool_name, r.policy) for r in env.store.rows.values()] == [
        ("triage_finding", "approve"),
        ("tag_file", "auto"),
        ("triage_finding", "auto"),
    ]


def test_with_write_tools_off_an_agent_sees_no_write_tool(monkeypatch):
    allow = defined(
        ("search_files", "tag_file", "triage_finding", "get_action"), {"tag_file": "auto", "triage_finding": "auto"}
    )
    monkeypatch.setattr(mcp_caller, "agent_run_of", lambda principal: AgentRun(RUN_ID, "tester", allow))
    tokens = Tokens().install(monkeypatch)
    app, _server = build_app(write_tools=False)
    with TestClient(app, base_url=BASE_URL) as client:
        response = client.post("/mcp", json=rpc("tools/list"), headers=headers(tokens.issue(RUN_PRINCIPAL)))
        assert tool_names(response) == {"search_files"}
        response = client.post(
            "/mcp",
            json=call("tag_file", {"object_id": OID, "add": ["x"]}),
            headers=headers(tokens.issue(RUN_PRINCIPAL)),
        )
        text, error = text_of(response)
        assert error and "Unknown tool" in text


def test_resources_and_prompts_follow_the_allowlist(env):
    env.define(("search_files",))
    assert env.post(rpc("resources/list")).json()["result"]["resources"] == []
    assert env.post(rpc("prompts/list")).json()["result"]["prompts"] == []
    env.define(("get_reference", "search_content", "read_file"))
    assert env.post(rpc("resources/list")).json()["result"]["resources"]
    assert [p["name"] for p in env.post(rpc("prompts/list")).json()["result"]["prompts"]] == ["find_credentials"]
    # an outside client with the same permissions sees all three
    assert len(env.post(rpc("prompts/list"), OUTSIDE).json()["result"]["prompts"]) == 3


def test_a_delegated_principal_without_the_runs_caller_may_use_nothing(monkeypatch):
    """Only McpAuth binds a Caller; a tool reached with a delegated principal bound and no Caller (no such path today)
    is refused rather than treated as an outside client."""
    from common.auth.deps import bound_caller  # noqa: PLC0415
    from web_api.mcp import server  # noqa: PLC0415

    with bound_caller(RUN_PRINCIPAL):
        assert server._calling() is None
    with bound_caller(OUTSIDE):
        assert server._calling() == Caller(principal=OUTSIDE)


# --- namespaces and the pending cap ----------------------------------------------------------------------------------


def test_an_agents_namespace():
    assert actions.namespace("operator", "translator") == "agent:translator"
    assert actions.namespace("operator") == "mcp:operator"
    assert actions.namespace("operator", "a:b") == "agent:a%3Ab"


class CapCursor:
    def __init__(self, waiting: int):
        self.waiting = waiting
        self.executed: list[tuple[str, tuple]] = []

    def execute(self, sql, params):
        self.executed.append((sql, params))

    def fetchone(self):
        return (self.waiting,)


def test_an_agents_queued_writes_are_counted_per_agent():
    cur = CapCursor(3)
    actions._check_cap(cur, run_caller(defined(())), cap=5)
    (_lock, lock_params), (count, count_params) = cur.executed
    assert lock_params[1] == "agent:tester" and count_params == ("tester",)
    assert "agent_name = %s" in count and "user_id" not in count
    with pytest.raises(actions.QueueFull):
        actions._check_cap(CapCursor(5), run_caller(defined(())), cap=5)


def test_an_outside_callers_queued_writes_are_counted_per_user():
    cur = CapCursor(0)
    actions._check_cap(cur, Caller(principal=OUTSIDE), cap=5)
    (_lock, lock_params), (count, count_params) = cur.executed
    assert lock_params[1] == str(OUTSIDE.user_id) and count_params == (OUTSIDE.user_id,)
    assert "agent_name IS NULL" in count


@pytest.mark.parametrize(("now", "ran"), [("auto", True), ("approve", False), (None, False)])
def test_an_agents_upload_goes_by_its_definitions_policy_when_the_bytes_arrive(monkeypatch, now, ran):
    """receive_upload rebuilds the caller from the action: an agent's upload runs only while its definition, as it is
    now, still gives add_transform `auto` (None: the definition is gone, disabled or paused)."""
    store = FakeActions().install(monkeypatch)
    _app, _server = build_app(write_tools=True)  # registers add_transform
    prepared = actions.Prepared(arguments={"object_id": OID}, project_id=ALPHA_PROJECT_ID, summary="s")
    action_id = store._record(run_caller(None), "add_transform", prepared, Policy.AUTO, 1, 10)
    store.rows[action_id] = replace(store.rows[action_id], status="pending")
    monkeypatch.setattr(actions, "_claim_upload", lambda token_hash: store.rows[action_id])
    asked: list[str] = []

    def policy_now(agent_name):
        asked.append(agent_name)
        if now is None:
            return agent_policy.NO_TOOLS
        return defined(("add_transform",), {"add_transform": now})

    monkeypatch.setattr(actions, "agent_policy_now", policy_now)
    performed: list[dict] = []

    async def perform(execution, arguments):
        performed.append(arguments)
        assert execution.agent_name == "tester" and execution.agent_run_id == RUN_ID
        return actions.Performed({"ok": True})

    principal = make_principal(Permission.FILES_ADD_TRANSFORM)
    monkeypatch.setattr(actions, "_original_caller", lambda action: (principal, None))
    final = asyncio.run(actions.receive_upload("t" * 32, perform))
    assert asked == ["tester"]
    assert (final.status == "executed") is ran and bool(performed) is ran
    if not ran:
        assert final.status == "failed" and "no longer auto" in final.error
