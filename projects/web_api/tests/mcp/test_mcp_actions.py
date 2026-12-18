"""The write policy (policy.resolve and what a caller sees) and the action flow without a database (the table is
faked: fake_actions.py). Everything that is SQL or a permission rule in the database is in
test_mcp_integration_actions.py."""

import asyncio
import json
import uuid
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from auth_helpers import ALPHA_PROJECT_ID, make_principal
from common.auth.permissions import Permission
from common.auth.tokens import TokenKind
from fake_actions import FakeActions
from fastapi.testclient import TestClient
from mcp.server.mcpserver.exceptions import ToolError
from mcp_helpers import BASE_URL, NEMESIS_URL, Tokens, call, headers, resolver, rpc, text_of, tool_names
from web_api.mcp import actions, policy
from web_api.mcp.actions import Performed, Prepared, WriteTool
from web_api.mcp.caller import Caller
from web_api.mcp.policy import EXTERNAL_DEFAULTS, Policy, ToolKind, ToolPolicy, resolve, visible_tools
from web_api.mcp.server import NemesisMcp, write_annotations

BETA_PROJECT_ID = UUID("00000000-0000-0000-0000-00000000be7a")

WRITER = make_principal(
    Permission.FILES_LIST, Permission.FILES_VIEW, Permission.FILES_TAG, Permission.FINDINGS_TRIAGE, username="w"
)
READER = make_principal(Permission.FILES_LIST, Permission.FILES_VIEW, username="r")


@pytest.fixture
def write_entries(monkeypatch):
    monkeypatch.setitem(policy.TOOLS, "tag_file", ToolPolicy(ToolKind.WRITE, frozenset({Permission.FILES_TAG})))
    monkeypatch.setitem(
        policy.TOOLS, "triage_finding", ToolPolicy(ToolKind.WRITE, frozenset({Permission.FINDINGS_TRIAGE}))
    )
    monkeypatch.setitem(policy.TOOLS, "unlisted", ToolPolicy(ToolKind.WRITE, frozenset({Permission.FILES_TAG})))


def setting(monkeypatch, value: str) -> None:
    monkeypatch.setattr(policy, "_external_write_policy", lambda: value)


# --- policy.resolve ------------------------------------------------------------------------------------------------


def test_the_external_defaults_follow_the_rule():
    assert EXTERNAL_DEFAULTS == {
        "tag_file": Policy.AUTO,
        "add_transform": Policy.AUTO,
        "triage_finding": Policy.APPROVE,
        "create_finding": Policy.APPROVE,
        "run_enrichment": Policy.APPROVE,
        "start_decompile": Policy.APPROVE,
        "submit_dpapi_credential": Policy.APPROVE,
        "run_agent": Policy.APPROVE,
    }


@pytest.mark.parametrize(
    ("value", "tag_file", "triage_finding"),
    [
        ("default", Policy.AUTO, Policy.APPROVE),
        ("approve", Policy.APPROVE, Policy.APPROVE),
        ("auto", Policy.AUTO, Policy.AUTO),
    ],
)
def test_the_setting_decides_for_outside_clients(monkeypatch, write_entries, value, tag_file, triage_finding):
    setting(monkeypatch, value)
    caller = Caller(principal=WRITER)
    assert resolve(caller, "tag_file") is tag_file
    assert resolve(caller, "triage_finding") is triage_finding


@pytest.mark.parametrize("value", ["default", "approve", "auto"])
def test_resolve_fails_closed(monkeypatch, write_entries, value):
    setting(monkeypatch, value)
    caller = Caller(principal=WRITER)
    assert resolve(None, "tag_file") is Policy.DENY
    assert resolve(caller, "no_such_tool") is Policy.DENY
    assert resolve(caller, "get_file") is Policy.DENY  # not a write tool
    assert resolve(caller, "unlisted") is Policy.DENY  # a write tool without an external default: never auto
    # permission first: a policy never allows a write the caller may not make
    assert resolve(Caller(principal=READER), "tag_file") is Policy.DENY
    # an agent without a run or without its definition's policy: nothing (test_mcp_agent_policy.py has the rest)
    assert resolve(Caller(principal=WRITER, agent_name="triage", agent_run_id=None), "tag_file") is Policy.DENY
    assert resolve(Caller(principal=WRITER, agent_name="t", agent_run_id=uuid.uuid4()), "tag_file") is Policy.DENY


_ORDER = [Policy.AUTO, Policy.APPROVE, Policy.DENY]


@pytest.mark.parametrize("floor", [None, *_ORDER])
@pytest.mark.parametrize("tool_policy", _ORDER)
def test_stricter_takes_the_stricter_of_every_pair(tool_policy, floor):
    combined = policy.stricter(tool_policy, floor)
    expected = tool_policy if floor is None else _ORDER[max(_ORDER.index(tool_policy), _ORDER.index(floor))]
    assert combined is expected
    assert _ORDER.index(combined) >= _ORDER.index(tool_policy)  # never looser than the tool's policy


@pytest.mark.parametrize(
    ("value", "floor", "tag_file", "triage_finding"),
    [
        # default: the floor joins the tool's default, the stricter wins
        ("default", None, Policy.AUTO, Policy.APPROVE),
        ("default", Policy.AUTO, Policy.AUTO, Policy.APPROVE),
        ("default", Policy.APPROVE, Policy.APPROVE, Policy.APPROVE),
        ("default", Policy.DENY, Policy.DENY, Policy.DENY),
        # approve and auto: the setting decides every write, the floor is not consulted
        ("approve", Policy.APPROVE, Policy.APPROVE, Policy.APPROVE),
        ("approve", Policy.DENY, Policy.APPROVE, Policy.APPROVE),
        ("auto", Policy.APPROVE, Policy.AUTO, Policy.AUTO),
        ("auto", Policy.DENY, Policy.AUTO, Policy.AUTO),
    ],
)
def test_a_floor_applies_under_the_default_setting_only(
    monkeypatch, write_entries, value, floor, tag_file, triage_finding
):
    setting(monkeypatch, value)
    caller = Caller(principal=WRITER)
    assert resolve(caller, "tag_file", floor=floor) is tag_file
    assert resolve(caller, "triage_finding", floor=floor) is triage_finding


@pytest.mark.parametrize("floor", [None, *_ORDER])
def test_a_floor_never_opens_what_resolve_closes(monkeypatch, write_entries, floor):
    setting(monkeypatch, "default")
    assert resolve(None, "tag_file", floor=floor) is Policy.DENY
    assert resolve(Caller(principal=READER), "tag_file", floor=floor) is Policy.DENY
    assert resolve(Caller(principal=WRITER), "unlisted", floor=floor) is Policy.DENY
    assert resolve(Caller(principal=WRITER, agent_name="t", agent_run_id=None), "tag_file", floor=floor) is Policy.DENY


def test_an_unknown_setting_denies(monkeypatch, write_entries):
    setting(monkeypatch, "sometimes")
    assert resolve(Caller(principal=WRITER), "tag_file") is Policy.DENY


def test_the_setting_is_validated_at_startup(monkeypatch):
    from pydantic import ValidationError  # noqa: PLC0415
    from web_api.settings import McpSettings  # noqa: PLC0415

    for name, bad in (
        ("MCP_EXTERNAL_WRITE_POLICY", "sometimes"),
        ("MCP_ACTION_TTL_HOURS", "0"),
        ("MCP_ACTION_TTL_HOURS", "8761"),
        ("MCP_MAX_PENDING_ACTIONS", "0"),
        ("MCP_MAX_PENDING_ACTIONS", "x"),
    ):
        monkeypatch.setenv(name, bad)
        with pytest.raises(ValidationError):
            McpSettings()
        monkeypatch.delenv(name)
    defaults = McpSettings()
    assert (defaults.mcp_external_write_policy, defaults.mcp_action_ttl_hours, defaults.mcp_max_pending_actions) == (
        "default",
        72,
        200,
    )
    assert defaults.mcp_enable_write_tools is False


def test_a_caller_sees_a_write_tool_only_with_its_permission_and_a_policy_other_than_deny(monkeypatch, write_entries):
    setting(monkeypatch, "default")
    registered = ["get_file", "tag_file", "triage_finding", "unlisted"]
    assert visible_tools(Caller(principal=WRITER), registered) == {"get_file", "tag_file", "triage_finding"}
    assert visible_tools(Caller(principal=READER), registered) == {"get_file"}
    assert visible_tools(WRITER, registered) == {"get_file", "tag_file", "triage_finding"}  # a bare principal
    assert visible_tools(None, registered) == set()


# --- the flow, with the table faked --------------------------------------------------------------------------------


@pytest.fixture
def flow(monkeypatch, write_entries):
    setting(monkeypatch, "default")
    store = FakeActions().install(monkeypatch)
    ran: list = []

    async def tag_prepare(object_id: str, tag: str) -> Prepared:
        if object_id == "unknown":
            raise ToolError("Unknown object_id")
        floor = {"floor-approve": Policy.APPROVE, "floor-deny": Policy.DENY, "floor-auto": Policy.AUTO}.get(tag)
        return Prepared(
            {"object_id": object_id, "tag": tag}, ALPHA_PROJECT_ID, f"Tag\nwith {tag}  " + "x" * 400, floor=floor
        )

    async def tag_perform(execution, arguments) -> Performed:
        ran.append((execution, arguments))
        if arguments["tag"] == "fail":
            raise ToolError("cannot tag")
        if arguments["tag"] == "crash":
            raise RuntimeError("secret internal detail")
        return Performed({"ok": True})

    async def triage_prepare(finding_id: int, api_key: str | None = None) -> Prepared:
        return Prepared({"finding_id": finding_id, "api_key": api_key}, ALPHA_PROJECT_ID, "Triage")

    async def triage_perform(execution, arguments) -> Performed:
        ran.append((execution, arguments))
        return Performed({"ok": True})

    server = NemesisMcp(nemesis_url=NEMESIS_URL, resolve=resolver(), enable_write_tools=True)
    annotations = write_annotations(destructive=False, idempotent=True)
    server.add_write_tool(WriteTool("tag_file", tag_prepare, tag_perform), description="Tag.", annotations=annotations)
    server.add_write_tool(
        WriteTool("triage_finding", triage_prepare, triage_perform, secret_arguments=frozenset({"api_key"})),
        description="Triage.",
        annotations=write_annotations(destructive=True, idempotent=False),
    )
    tokens = Tokens().install(monkeypatch)
    from fastapi import FastAPI  # noqa: PLC0415

    app = FastAPI(root_path="/api", lifespan=lambda _app: server.run())
    app.router.routes.append(server.route())
    with TestClient(app, base_url=BASE_URL) as client:

        def do(tool, principal=WRITER, **arguments):
            response = client.post("/mcp", json=call(tool, arguments), headers=headers(tokens.issue(principal)))
            return text_of(response)

        def listed(principal=WRITER):
            return tool_names(client.post("/mcp", json=rpc("tools/list"), headers=headers(tokens.issue(principal))))

        yield do, listed, store, ran
    for name in ("tag_file", "triage_finding"):
        actions._TOOLS.pop(name, None)
        actions._ENABLED.discard(name)


def test_auto_runs_and_returns_the_result_with_the_action_id(flow):
    do, _listed, store, ran = flow
    text, error = do("tag_file", object_id="o1", tag="t")
    assert not error and "status: executed" in text and "action_id: 1" in text and '{"ok":true}' in text
    action = store.rows[1]
    assert action.status == "executed" and action.policy == "auto" and action.username == "w"
    assert action.summary.startswith("Tag with t ") and len(action.summary) == actions.SUMMARY_MAX_CHARS  # one line
    assert ran[0][0].principal.active_project_id == ALPHA_PROJECT_ID and ran[0][0].action_id == 1
    assert store.published == [
        {"action_id": 1, "project_id": str(ALPHA_PROJECT_ID), "status": "executed", "agent_run_id": None}
    ]


def test_approve_returns_a_normal_pending_result(flow):
    do, _listed, store, ran = flow
    text, error = do("triage_finding", finding_id=5, api_key="sk-secret")
    assert not error
    assert json.loads(text) == {"status": "pending_approval", "action_id": 1, "message": actions.QUEUED_MESSAGE}
    assert store.rows[1].status == "pending" and store.rows[1].expires_at is not None
    assert ran == [] and store.published == []


@pytest.mark.parametrize(
    ("value", "tag", "expected"),
    [
        ("default", "floor-auto", "auto"),
        ("default", "floor-approve", "approve"),
        ("default", "floor-deny", "deny"),
        ("approve", "floor-approve", "approve"),
        ("approve", "floor-deny", "approve"),
        ("auto", "floor-approve", "auto"),
        ("auto", "floor-deny", "auto"),
    ],
)
def test_submit_records_and_follows_the_combined_policy(flow, monkeypatch, value, tag, expected):
    do, _listed, store, ran = flow
    setting(monkeypatch, value)
    text, error = do("tag_file", object_id="o1", tag=tag)
    action = store.rows[1]
    assert action.policy == expected
    if expected == "auto":
        assert not error and action.status == "executed" and len(ran) == 1
    elif expected == "approve":
        assert not error and json.loads(text)["status"] == "pending_approval" and action.waiting and ran == []
    else:
        assert error and "does not allow tag_file" in text and action.status == "denied" and ran == []


def test_a_call_made_stricter_counts_against_the_pending_cap(flow, monkeypatch):
    do, _listed, store, ran = flow
    monkeypatch.setattr(
        actions, "_settings", lambda: type("S", (), {"mcp_action_ttl_hours": 72, "mcp_max_pending_actions": 1})()
    )
    do("tag_file", object_id="o1", tag="floor-approve")
    text, error = do("tag_file", object_id="o1", tag="floor-approve")
    assert error and "queue is full" in text and len(store.rows) == 1 and ran == []
    _text, error = do("tag_file", object_id="o1", tag="t")  # the tool's own policy, auto: not capped
    assert not error and store.rows[2].status == "executed"


def test_a_validation_error_records_nothing(flow):
    do, _listed, store, ran = flow
    text, error = do("tag_file", object_id="unknown", tag="t")
    assert error and "Unknown object_id" in text and store.rows == {} and ran == []
    text, error = do("triage_finding", finding_id="not a number")
    assert error and store.rows == {}


def test_deny_is_recorded_and_is_a_tool_error(flow, monkeypatch):
    do, _listed, store, ran = flow
    monkeypatch.setattr(actions, "resolve", lambda caller, tool, floor=None: Policy.DENY)
    text, error = do("tag_file", object_id="o1", tag="t")
    assert error and "does not allow tag_file" in text and "action_id 1" in text
    assert store.rows[1].status == "denied" and ran == [] and store.published == []


def test_a_denied_tool_is_not_listed(flow, monkeypatch):
    _do, listed, _store, _ran = flow
    assert {"tag_file", "triage_finding"} <= listed()
    monkeypatch.setattr(policy, "resolve", lambda caller, tool: Policy.DENY)
    assert not {"tag_file", "triage_finding"} & listed()
    assert not {"tag_file", "triage_finding"} & listed(READER)


def test_failures_are_recorded_and_the_unexpected_ones_say_nothing_of_the_cause(flow):
    do, _listed, store, _ran = flow
    text, error = do("tag_file", object_id="o1", tag="fail")
    assert error and "The write failed (action_id 1)" in text
    assert store.rows[1].status == "failed" and store.rows[1].error == "cannot tag"
    text, error = do("tag_file", object_id="o1", tag="crash")
    assert error and "secret internal detail" not in text
    assert store.rows[2].error == actions.UNEXPECTED
    assert [e["status"] for e in store.published] == ["failed", "failed"]


def test_the_queue_full_error_queues_nothing(flow, monkeypatch):
    do, _listed, store, _ran = flow
    monkeypatch.setattr(
        actions, "_settings", lambda: type("S", (), {"mcp_action_ttl_hours": 72, "mcp_max_pending_actions": 1})()
    )
    do("triage_finding", finding_id=1)
    text, error = do("triage_finding", finding_id=2)
    assert error and "queue is full" in text and "Nothing was queued" in text and len(store.rows) == 1


def test_a_failed_publish_changes_nothing(flow):
    do, _listed, store, _ran = flow
    store.fail_publish = True
    _text, error = do("tag_file", object_id="o1", tag="t")
    assert not error and store.rows[1].status == "executed" and store.published == []


def test_secrets_are_masked_in_every_output_and_cleared_when_over():
    actions.register(WriteTool("probe_secret", _noop_prepare, _noop_perform, frozenset({"key"})), enabled=False)
    try:
        assert actions.shown_arguments("probe_secret", {"key": "s", "a": 1}) == {"key": actions.SECRET_MASK, "a": 1}
        assert actions._cleared_arguments("probe_secret", {"key": "s", "a": 1}) == {"a": 1}
        # A tool this server doesn't know (removed since): every value hidden, every argument cleared
        assert actions.shown_arguments("gone", {"a": 1}) == {"a": actions.SECRET_MASK}
        assert actions._cleared_arguments("gone", {"a": 1}) == {}
    finally:
        actions._TOOLS.pop("probe_secret", None)


async def _noop_prepare() -> Prepared:
    return Prepared({}, "p", "s")


async def _noop_perform(execution, arguments) -> Performed:
    return Performed({})


@pytest.mark.parametrize(
    "prepared",
    [
        None,
        Prepared({}, "", "s"),
        Prepared({}, "  ", "s"),
        Prepared({"x": float("nan")}, "p", "s"),
        Prepared({"x": object()}, "p", "s"),
        Prepared({}, "p", "s", floor="approve"),  # ty: ignore[invalid-argument-type]
        Prepared({}, "p", "s", upload=actions.Upload("u", 1, 1), floor=Policy.APPROVE),  # an upload can't wait
        Prepared({}, "p", "s", upload=actions.Upload("u", 1, 1), floor=Policy.DENY),
    ],
)
def test_a_tool_that_prepares_wrongly_fails_closed(prepared):
    with pytest.raises((TypeError, ValueError)):
        actions._check_prepared("t", prepared)


def test_may_decide():
    store = FakeActions()
    owner = make_principal(Permission.FINDINGS_TRIAGE, username="o")
    caller = Caller(principal=owner)
    with pytest.MonkeyPatch.context() as mp:
        mp.setitem(policy.TOOLS, "triage_finding", ToolPolicy(ToolKind.WRITE, frozenset({Permission.FINDINGS_TRIAGE})))
        store._record(caller, "triage_finding", Prepared({}, ALPHA_PROJECT_ID, "s"), Policy.APPROVE, 1, 10)
        action = store.rows[1]
        approver = make_principal(
            Permission.FINDINGS_TRIAGE, Permission.MCP_APPROVE_ACTIONS, username="m", user_id=uuid.uuid4()
        )
        assert actions.may_decide(owner, action)  # self-approval
        assert actions.may_decide(approver, action)
        assert not actions.may_decide(replace(owner, credential=TokenKind.API), action)
        assert not actions.may_decide(make_principal(Permission.MCP_APPROVE_ACTIONS, user_id=approver.user_id), action)
        assert not actions.may_decide(make_principal(Permission.FINDINGS_TRIAGE, user_id=approver.user_id), action)
        assert not actions.may_decide(owner, replace(action, status="executed"))
        assert not actions.may_decide(owner, replace(action, decided_at=datetime.now(UTC)))  # running
        assert not actions.may_decide(owner, replace(action, policy="auto"))
        assert not actions.may_decide(owner, replace(action, expires_at=datetime.now(UTC) - timedelta(seconds=1)))
        # Both permissions count in the action's project only
        elsewhere = make_principal(
            Permission.FINDINGS_TRIAGE,
            Permission.MCP_APPROVE_ACTIONS,
            user_id=approver.user_id,
            projects=(BETA_PROJECT_ID,),
        )
        assert not actions.may_decide(elsewhere, action)
        assert not actions.may_decide(
            replace(owner, project_permissions={BETA_PROJECT_ID: frozenset({"findings:Triage"})}), action
        )


def test_approval_is_refused_while_the_tool_is_not_running_here(monkeypatch, write_entries):
    """Write tools off (or the tool gone): a queued action can be rejected, never approved."""
    store = FakeActions().install(monkeypatch)
    store._record(Caller(principal=WRITER), "tag_file", Prepared({}, ALPHA_PROJECT_ID, "s"), Policy.APPROVE, 1, 10)
    monkeypatch.setattr(actions, "visible_action", lambda principal, action_id: store.rows.get(action_id))
    actions.register(WriteTool("tag_file", _noop_prepare, _noop_perform), enabled=False)
    try:
        with pytest.raises(actions.DecisionError) as e:
            asyncio.run(actions.decide(1, WRITER, approve=True, note=None))
        assert e.value.status_code == 409
    finally:
        actions._TOOLS.pop("tag_file", None)


def test_a_decision_from_a_token_or_with_a_long_note_is_refused_before_anything_is_read(monkeypatch):
    monkeypatch.setattr(actions, "visible_action", lambda *a: pytest.fail("read"))
    for credential in (TokenKind.API, TokenKind.DELEGATED, TokenKind.CLI, TokenKind.EXTERNAL):
        principal = make_principal(*Permission, credential=credential)
        with pytest.raises(actions.DecisionError) as e:
            asyncio.run(actions.decide(1, principal, approve=True, note=None))
        assert e.value.status_code == 403
    with pytest.raises(actions.DecisionError) as e:
        asyncio.run(actions.decide(1, make_principal(*Permission), approve=False, note="x" * 2001))
    assert e.value.status_code == 422


def test_an_agents_action_runs_whatever_the_outside_switch_says(monkeypatch):
    """MCP_ENABLE_WRITE_TOOLS governs outside clients: an agent run's action of a registered tool can be approved and
    uploaded to with it off; an outside client's only with it on; a tool this server doesn't know, never."""
    monkeypatch.setattr(actions, "_TOOLS", {"tag_file": object()})
    monkeypatch.setattr(actions, "_ENABLED", set())
    assert actions.runs_here("tag_file", "summarizer")
    assert not actions.runs_here("tag_file", None)
    assert not actions.runs_here("no_such_tool", "summarizer")
    monkeypatch.setattr(actions, "_ENABLED", {"tag_file"})
    assert actions.runs_here("tag_file", None)
