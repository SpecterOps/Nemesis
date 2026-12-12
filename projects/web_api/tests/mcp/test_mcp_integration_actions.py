"""The approval queue against a real PostgreSQL: the action flow (auto, approve, deny), approving and rejecting,
who sees and decides what, the pending cap, expiry, secrets, attribution, atomic approval, and the original caller
rebuilt at approval. Two test-only write tools exercise the flow itself (the real write tools have their own tests):

- probe_tag (files:Annotate; external default auto): adds a tag name to file_tags as the caller (nemesis_api);
- probe_triage (findings:Triage; external default approve): adds a triage entry carrying its action_id, as the
  caller, with a secret argument.

Both look up what they name as the caller first (read_connection), so an id in another project is unknown.

Needs the database variables of mcp_pg.py.
"""

import asyncio
import json
import threading
import uuid
from contextlib import contextmanager
from dataclasses import replace
from types import SimpleNamespace

import mcp_pg
import psycopg
import pytest
from auth_helpers import signed_in_as
from common.auth.permissions import Permission
from common.auth.tokens import TokenKind
from common.object_keys import ProjectClosedError
from common.project_gate import is_closed_project_error
from mcp.server.mcpserver.exceptions import ToolError
from mcp_pg import API_URL, OWNER_URL, needs_postgres
from narrow_roles import OPERATOR_NO_APPROVALS
from psycopg.rows import dict_row
from web_api.db import user_db
from web_api.mcp import actions, policy
from web_api.mcp.actions import Performed, Prepared, WriteTool
from web_api.mcp.caller import Caller
from web_api.mcp.db import read_connection
from web_api.mcp.policy import Policy, ToolKind, ToolPolicy
from web_api.mcp.server import NemesisMcp, write_annotations

pytestmark = needs_postgres

SECRET = "sk-live-0123456789-SECRET"
RUNS: list[dict] = []  # every perform that ran: its arguments and the principal it ran as
EVENTS: list[dict] = []
HOOK = SimpleNamespace(delay=0.0)


# --- the test write tools ------------------------------------------------------------------------------------------


async def tag_prepare(object_id: str, tag: str) -> Prepared:
    with read_connection() as conn:
        row = conn.execute("SELECT project_id FROM files_enriched WHERE object_id = %s", (object_id,)).fetchone()
    if row is None:
        raise ToolError(f"Unknown object_id: {object_id}")
    return Prepared({"object_id": object_id, "tag": tag}, row[0], f"Tag a file with {tag}")


async def tag_perform(execution: actions.Execution, arguments: dict) -> Performed:
    RUNS.append({"tool": "probe_tag", "arguments": arguments, "principal": execution.principal})
    with user_db().connection() as conn:
        conn.execute("INSERT INTO file_tags (tag_name) VALUES (%s) ON CONFLICT DO NOTHING", (arguments["tag"],))
    return Performed({"tagged": arguments["object_id"], "tag": arguments["tag"]})


async def triage_prepare(finding_id: int, value: str, api_key: str | None = None) -> Prepared:
    if value not in ("true_positive", "false_positive", "needs_review", "boom", "crash", "closed"):
        raise ToolError("value must be true_positive, false_positive or needs_review")
    with read_connection() as conn:
        row = conn.execute(
            "SELECT fe.project_id FROM findings f JOIN files_enriched fe ON fe.object_id = f.object_id "
            "WHERE f.finding_id = %s",
            (finding_id,),
        ).fetchone()
    if row is None:
        raise ToolError(f"Unknown finding_id: {finding_id}")
    return Prepared({"finding_id": finding_id, "value": value, "api_key": api_key}, row[0], f"Mark as {value}")


async def triage_perform(execution: actions.Execution, arguments: dict) -> Performed:
    RUNS.append({"tool": "probe_triage", "arguments": arguments, "principal": execution.principal})
    if HOOK.delay:
        await asyncio.sleep(HOOK.delay)
    if arguments["value"] == "boom":
        raise ToolError("The finding is locked")
    if arguments["value"] == "crash":
        raise RuntimeError("database fell over")
    if arguments["value"] == "closed":  # object storage refusing a closed project's object, after the checks
        raise ProjectClosedError("closed")
    with user_db().connection() as conn:
        row = conn.execute(
            "INSERT INTO findings_triage_history (finding_id, username, value, automated, action_id) "
            "VALUES (%s, %s, %s, false, %s) RETURNING id",
            (arguments["finding_id"], execution.principal.username, arguments["value"], execution.action_id),
        ).fetchone()
    if row is None:  # row-level security: the finding is not the caller's
        raise ToolError("Unknown finding")
    return Performed({"triage_id": row[0]}, downstream_ref={"triage_id": row[0]})


TAG = WriteTool("probe_tag", tag_prepare, tag_perform)
TRIAGE = WriteTool("probe_triage", triage_prepare, triage_perform, secret_arguments=frozenset({"api_key"}))


def register(server: NemesisMcp) -> None:
    server.add_write_tool(
        TAG, description="Tag a file.", annotations=write_annotations(destructive=False, idempotent=True)
    )
    server.add_write_tool(
        TRIAGE, description="Triage a finding.", annotations=write_annotations(destructive=True, idempotent=False)
    )


@pytest.fixture(scope="module")
def pg():
    patch = pytest.MonkeyPatch()
    patch.setitem(policy.TOOLS, "probe_tag", ToolPolicy(ToolKind.WRITE, frozenset({Permission.FILES_TAG})))
    patch.setitem(policy.TOOLS, "probe_triage", ToolPolicy(ToolKind.WRITE, frozenset({Permission.FINDINGS_TRIAGE})))
    patch.setitem(policy.EXTERNAL_DEFAULTS, "probe_tag", Policy.AUTO)
    patch.setitem(policy.EXTERNAL_DEFAULTS, "probe_triage", Policy.APPROVE)
    patch.setattr(policy, "_external_write_policy", lambda: "default")

    async def send(event):
        EVENTS.append(event)

    patch.setattr(actions, "_send", send)
    try:
        with mcp_pg.harness(register, write_tools=True) as h:
            yield h
    finally:
        patch.undo()
        for name in ("probe_tag", "probe_triage"):
            actions._TOOLS.pop(name, None)
            actions._ENABLED.discard(name)


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    RUNS.clear()
    EVENTS.clear()
    HOOK.delay = 0.0
    monkeypatch.setattr(
        actions, "_settings", lambda: SimpleNamespace(mcp_action_ttl_hours=72, mcp_max_pending_actions=200)
    )


@contextmanager
def owner():
    conn = psycopg.connect(OWNER_URL, autocommit=True)
    try:
        yield conn
    finally:
        conn.close()


def row(action_id: int) -> dict:
    with owner() as conn, conn.cursor(row_factory=dict_row) as cur:
        found = cur.execute("SELECT * FROM mcp_actions WHERE id = %s", (action_id,)).fetchone()
    assert found is not None
    return found


def queued(out) -> int:
    assert not out.error, out.text
    body = json.loads(out.text)
    assert body["status"] == "pending_approval" and body["message"] == actions.QUEUED_MESSAGE
    return body["action_id"]


def who(pg, name: str, **overrides):
    return replace(mcp_pg.principals(pg.world)[name], **overrides)


def decide(action_id, approver, approve=True, note=None):
    return asyncio.run(actions.decide(action_id, approver, approve=approve, note=note))


def finding(pg, project="a", key="cred") -> int:
    return getattr(pg.world, project).findings[key]


# --- auto ----------------------------------------------------------------------------------------------------------


def test_an_auto_write_runs_at_once_as_the_caller_and_is_recorded_with_the_whole_caller(pg):
    tag = f"mcpit-tag-{pg.world.tag}"
    out = pg.call("a", "probe_tag", object_id=pg.world.a.oid("notes"), tag=tag)
    assert not out.error, out.text
    assert out.meta["status"] == "executed"
    action_id = int(out.meta["action_id"])
    assert json.loads(out.data) == {"tagged": pg.world.a.oid("notes"), "tag": tag}
    r = row(action_id)
    assert r["status"] == "executed" and r["policy"] == "auto" and r["executed_at"] is not None
    assert r["user_id"] == pg.world.users["a"] and r["username"] == f"mcpit-a-{pg.world.tag}"
    assert (r["principal_kind"], r["credential_kind"], r["token_project_ids"]) == ("user", "session", None)
    assert r["agent_name"] is None and r["agent_run_id"] is None
    assert str(r["project_id"]) == str(pg.world.a.id) and r["decided_by"] is None
    assert r["result"] == {"tagged": pg.world.a.oid("notes"), "tag": tag}
    # The effect, as nemesis_api: file_tags takes the new name
    with owner() as conn:
        assert conn.execute("SELECT 1 FROM file_tags WHERE tag_name = %s", (tag,)).fetchone()
        conn.execute("DELETE FROM file_tags WHERE tag_name = %s", (tag,))
    # It ran as the caller, narrowed to the action's project
    assert RUNS[0]["principal"].user_id == pg.world.users["a"]
    assert RUNS[0]["principal"].active_project_id == pg.world.a.id
    assert EVENTS == [
        {"action_id": action_id, "project_id": str(pg.world.a.id), "status": "executed", "agent_run_id": None}
    ]


def test_the_client_label_and_a_tokens_project_limit_are_recorded(pg):
    principal = who(pg, "mgr", credential=TokenKind.API, token_project_ids=(pg.world.a.id,))
    caller = Caller(principal=principal, client_label="claude-code")
    prepared = Prepared({"object_id": "x", "tag": "t"}, pg.world.a.id, "s")
    action_id = actions._record(caller, "probe_tag", prepared, Policy.APPROVE, 72, 200)
    r = row(action_id)
    assert r["client_label"] == "claude-code" and r["credential_kind"] == "api"
    assert r["token_project_ids"] == [pg.world.a.id] and r["principal_kind"] == "user"


def test_an_object_in_another_project_is_an_unknown_id_and_nothing_is_recorded(pg):
    with owner() as conn:
        before = conn.execute("SELECT count(*) FROM mcp_actions").fetchone()[0]
    out = pg.call("a", "probe_tag", object_id=pg.world.b.oid("notes"), tag="x")
    assert out.error and "Unknown object_id" in out.text
    out = pg.call("a", "probe_triage", finding_id=finding(pg, "b"), value="true_positive")
    assert out.error and "Unknown finding_id" in out.text
    with owner() as conn:
        assert conn.execute("SELECT count(*) FROM mcp_actions").fetchone()[0] == before
    assert RUNS == []


def test_a_project_the_caller_cannot_reach_is_never_recorded_even_if_a_tool_names_it(pg):
    """The insert's own check: a tool that named the wrong project fails closed."""
    caller = Caller(principal=who(pg, "a"))
    with pytest.raises(ToolError, match="not in a project you can reach"):
        actions._record(caller, "probe_tag", Prepared({}, pg.world.b.id, "s"), Policy.AUTO, 72, 200)
    limited = Caller(principal=who(pg, "mgr", credential=TokenKind.API, token_project_ids=(pg.world.b.id,)))
    with pytest.raises(ToolError):
        actions._record(limited, "probe_tag", Prepared({}, pg.world.a.id, "s"), Policy.AUTO, 72, 200)


def test_a_failed_auto_write_is_recorded_failed_with_its_error_and_is_a_tool_error(pg, monkeypatch):
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "auto")
    out = pg.call("a", "probe_triage", finding_id=finding(pg), value="boom", api_key=SECRET)
    assert out.error and "The write failed" in out.text
    action_id = int(out.text.split("action_id ")[1].split(")")[0])
    r = row(action_id)
    assert r["status"] == "failed" and r["error"] == "The finding is locked" and r["policy"] == "auto"
    assert "api_key" not in r["arguments"]  # over: the secret is gone
    out = pg.call("a", "probe_triage", finding_id=finding(pg), value="crash")
    action_id = int(out.text.split("action_id ")[1].split(")")[0])
    assert row(action_id)["error"] == actions.UNEXPECTED  # never the exception's own text
    assert [e["status"] for e in EVENTS] == ["failed", "failed"]


# --- approve -------------------------------------------------------------------------------------------------------


def test_a_queued_write_waits_and_get_action_shows_it_to_its_caller_only(pg):
    action_id = queued(pg.call("a", "probe_triage", finding_id=finding(pg), value="true_positive", api_key=SECRET))
    r = row(action_id)
    assert r["status"] == "pending" and r["policy"] == "approve" and r["decided_at"] is None
    assert r["arguments"]["api_key"] == SECRET  # kept while it waits (the tool needs it to run)
    with owner() as conn:
        hours = conn.execute("SELECT extract(epoch FROM expires_at - created_at) / 3600 FROM mcp_actions WHERE id = %s",
                             (action_id,)).fetchone()[0]  # fmt: skip
    assert round(float(hours)) == 72
    assert RUNS == [] and EVENTS == []

    out = pg.call("a", "get_action", action_id=action_id)
    assert not out.error and out.meta["status"] == "pending" and out.meta["tool"] == "probe_triage"
    data = json.loads(out.data)
    assert data["arguments"]["api_key"] == actions.SECRET_MASK and SECRET not in out.text
    assert data["summary"] == "Mark as true_positive" and any("approve" in n for n in out.notes)
    for other in ("b", "mgr", "out"):
        out = pg.call(other, "get_action", action_id=action_id)
        assert out.error and "No action" in out.text


def test_approval_runs_it_as_the_original_caller_and_records_the_approver(pg):
    action_id = queued(pg.call("a", "probe_triage", finding_id=finding(pg), value="true_positive", api_key=SECRET))
    done = decide(action_id, who(pg, "mgr"), note="looks right")
    assert done.status == "executed" and done.decided_by == f"mcpit-mgr-{pg.world.tag}"
    assert done.decided_by_user_id == pg.world.users["mgr"] and done.decision_note == "looks right"
    assert RUNS[0]["principal"].user_id == pg.world.users["a"]  # the caller, never the approver
    assert RUNS[0]["principal"].active_project_id == pg.world.a.id
    assert RUNS[0]["principal"].credential_id == f"mcp-action:{action_id}"
    assert RUNS[0]["arguments"]["api_key"] == SECRET
    r = row(action_id)
    assert "api_key" not in r["arguments"] and r["executed_at"] is not None
    # The triage entry, written as nemesis_api, points back at the action (a foreign key nemesis_api can't read past)
    with owner() as conn:
        entry = conn.execute(
            "SELECT username, action_id FROM findings_triage_history WHERE id = %s", (r["result"]["triage_id"],)
        ).fetchone()
        assert entry == (f"mcpit-a-{pg.world.tag}", action_id)
        with pytest.raises(psycopg.errors.ForeignKeyViolation):
            conn.execute("DELETE FROM mcp_actions WHERE id = %s", (action_id,))
    assert EVENTS == [
        {"action_id": action_id, "project_id": str(pg.world.a.id), "status": "executed", "agent_run_id": None}
    ]
    out = pg.call("a", "get_action", action_id=action_id)
    assert out.meta["status"] == "executed" and json.loads(out.data)["decided_by"] == f"mcpit-mgr-{pg.world.tag}"
    # Decided: no second time
    with pytest.raises(actions.DecisionError) as e:
        decide(action_id, who(pg, "mgr"))
    assert e.value.status_code == 409


def test_self_approval_is_allowed_from_a_sign_in_never_from_a_token(pg):
    action_id = queued(pg.call("a", "probe_triage", finding_id=finding(pg), value="needs_review"))
    for credential in (TokenKind.API, TokenKind.DELEGATED, TokenKind.CLI, TokenKind.EXTERNAL):
        with pytest.raises(actions.DecisionError) as e:
            decide(action_id, who(pg, "a", credential=credential))
        assert e.value.status_code == 403
    assert RUNS == []
    assert decide(action_id, who(pg, "a")).status == "executed"


def test_who_may_decide(pg):
    action_id = queued(pg.call("a", "probe_triage", finding_id=finding(pg), value="needs_review"))
    cases = {
        "b": 404,  # another project
        "out": 404,  # no project
        "mgr_b": 403,  # a token (and limited to B)
    }
    for name, code in cases.items():
        with pytest.raises(actions.DecisionError) as e:
            decide(action_id, who(pg, name))
        assert e.value.status_code == code, name
    # Without the tool's permission, actions:Approve or not
    mgr = who(pg, "mgr")
    with pytest.raises(actions.DecisionError) as e:
        decide(action_id, mcp_pg.without(mgr, Permission.FINDINGS_TRIAGE))
    assert e.value.status_code == 403 and "findings:Triage" in e.value.detail
    # An Operator of the project without mcp:ApproveActions doesn't see someone else's action
    with mcp_pg.regranted(pg.world, "out", OPERATOR_NO_APPROVALS.name):
        with pytest.raises(actions.DecisionError) as e:
            decide(action_id, mcp_pg.principals(pg.world)["out"])
        assert e.value.status_code == 404
        assert actions.visible_action(mcp_pg.principals(pg.world)["out"], action_id) is None
    # The active project narrows it too
    with pytest.raises(actions.DecisionError) as e:
        decide(action_id, who(pg, "mgr", active_project_id=pg.world.b.id))
    assert e.value.status_code == 404
    assert RUNS == []
    assert decide(action_id, who(pg, "admin")).status == "executed"


def test_rejecting_takes_the_same_and_clears_secrets(pg):
    action_id = queued(pg.call("a", "probe_triage", finding_id=finding(pg), value="false_positive", api_key=SECRET))
    with pytest.raises(actions.DecisionError) as e:
        decide(action_id, who(pg, "b"), approve=False)
    assert e.value.status_code == 404
    with pytest.raises(actions.DecisionError) as e:
        decide(action_id, who(pg, "mgr", credential=TokenKind.API), approve=False)
    assert e.value.status_code == 403
    done = decide(action_id, who(pg, "mgr"), approve=False, note="no")
    assert done.status == "rejected" and done.decision_note == "no" and done.executed_at is None
    r = row(action_id)
    assert r["status"] == "rejected" and "api_key" not in r["arguments"] and r["arguments"]["value"] == "false_positive"
    assert RUNS == [] and EVENTS == [
        {"action_id": action_id, "project_id": str(pg.world.a.id), "status": "rejected", "agent_run_id": None}
    ]
    for approve in (True, False):
        with pytest.raises(actions.DecisionError) as e:
            decide(action_id, who(pg, "mgr"), approve=approve)
        assert e.value.status_code == 409


def test_an_auto_or_denied_action_cannot_be_decided(pg, monkeypatch):
    out = pg.call("a", "probe_tag", object_id=pg.world.a.oid("notes"), tag=f"mcpit-x-{pg.world.tag}")
    auto_id = int(out.meta["action_id"])
    monkeypatch.setattr(actions, "resolve", lambda caller, tool, floor=None: Policy.DENY)
    out = pg.call("a", "probe_triage", finding_id=finding(pg), value="true_positive", api_key=SECRET)
    assert out.error and "does not allow probe_triage" in out.text
    denied_id = int(out.text.split("action_id ")[1].split(")")[0])
    r = row(denied_id)
    assert r["status"] == "denied" and r["policy"] == "deny" and r["expires_at"] is None
    for action_id in (auto_id, denied_id):
        with pytest.raises(actions.DecisionError) as e:
            decide(action_id, who(pg, "mgr"))
        assert e.value.status_code == 409
    with owner() as conn:
        conn.execute("DELETE FROM file_tags WHERE tag_name = %s", (f"mcpit-x-{pg.world.tag}",))
    assert len(RUNS) == 1  # the auto one only


def test_two_concurrent_approvals_run_the_action_exactly_once(pg):
    action_id = queued(pg.call("a", "probe_triage", finding_id=finding(pg), value="needs_review"))
    HOOK.delay = 0.3
    outcomes: list = []
    start = threading.Barrier(2)

    def approve(name):
        start.wait()
        try:
            outcomes.append(decide(action_id, who(pg, name)).status)
        except actions.DecisionError as e:
            outcomes.append(e.status_code)

    threads = [threading.Thread(target=approve, args=(n,)) for n in ("mgr", "admin")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(outcomes, key=str) == [409, "executed"]
    assert len(RUNS) == 1


# --- the original caller, as they are now --------------------------------------------------------------------------


def test_a_since_disabled_user_fails_and_nothing_runs(pg):
    action_id = queued(pg.call("a", "probe_triage", finding_id=finding(pg), value="needs_review", api_key=SECRET))
    with owner() as conn:
        conn.execute("UPDATE auth.users SET disabled = true WHERE id = %s", (pg.world.users["a"],))
    try:
        done = decide(action_id, who(pg, "mgr"))
    finally:
        with owner() as conn:
            conn.execute("UPDATE auth.users SET disabled = false WHERE id = %s", (pg.world.users["a"],))
    assert done.status == "failed" and "disabled" in done.error and done.executed_at is None
    assert RUNS == [] and "api_key" not in row(action_id)["arguments"]
    assert EVENTS == [
        {"action_id": action_id, "project_id": str(pg.world.a.id), "status": "failed", "agent_run_id": None}
    ]


def test_a_user_who_lost_the_permission_fails_and_nothing_runs(pg):
    action_id = queued(pg.call("a", "probe_triage", finding_id=finding(pg), value="needs_review"))
    with mcp_pg.regranted(pg.world, "a", "Files Viewer"):  # a role without the tool's permission
        done = decide(action_id, who(pg, "mgr"))
    assert done.status == "failed" and "findings:Triage" in done.error and RUNS == []


def test_a_user_who_lost_the_project_fails_and_nothing_runs(pg):
    action_id = queued(pg.call("a", "probe_triage", finding_id=finding(pg), value="needs_review"))
    with mcp_pg.regranted(pg.world, "a", None):  # no grant in the project any more
        done = decide(action_id, who(pg, "mgr"))
    assert done.status == "failed" and "project" in done.error and RUNS == []


def test_the_tokens_project_limit_still_applies_at_approval(pg):
    """Asked through a token limited to project B, by a manager who sees every project: the action in A can't
    have been recorded; one in B runs within B."""
    mgr_b = who(pg, "mgr", credential=TokenKind.API, token_project_ids=(pg.world.b.id,))
    prepared = Prepared({"finding_id": finding(pg, "b"), "value": "needs_review", "api_key": None}, pg.world.b.id, "s")
    action_id = actions._record(Caller(principal=mgr_b), "probe_triage", prepared, Policy.APPROVE, 72, 200)
    assert decide(action_id, who(pg, "admin")).status == "executed"
    assert RUNS[0]["principal"].token_project_ids == (pg.world.b.id,)
    assert RUNS[0]["principal"].credential is TokenKind.API


# --- the pending cap -----------------------------------------------------------------------------------------------


def test_past_the_cap_nothing_is_queued(pg, monkeypatch):
    with owner() as conn:  # this user's earlier actions out of the way
        conn.execute("UPDATE mcp_actions SET status = 'rejected' WHERE user_id = %s AND status = 'pending'",
                     (pg.world.users["b"],))  # fmt: skip
    monkeypatch.setattr(
        actions, "_settings", lambda: SimpleNamespace(mcp_action_ttl_hours=72, mcp_max_pending_actions=2)
    )
    for _ in range(2):
        queued(pg.call("b", "probe_triage", finding_id=finding(pg, "b"), value="needs_review"))
    with owner() as conn:
        before = conn.execute("SELECT count(*) FROM mcp_actions").fetchone()[0]
    out = pg.call("b", "probe_triage", finding_id=finding(pg, "b"), value="needs_review")
    assert out.error and "queue is full" in out.text and "2 writes waiting" in out.text
    with owner() as conn:
        assert conn.execute("SELECT count(*) FROM mcp_actions").fetchone()[0] == before
    # auto writes are not counted or capped
    out = pg.call("b", "probe_tag", object_id=pg.world.b.oid("notes"), tag=f"mcpit-cap-{pg.world.tag}")
    assert not out.error, out.text
    # another user has their own cap
    queued(pg.call("a", "probe_triage", finding_id=finding(pg), value="needs_review"))
    with owner() as conn:
        conn.execute("DELETE FROM file_tags WHERE tag_name = %s", (f"mcpit-cap-{pg.world.tag}",))


def test_concurrent_queued_writes_never_pass_the_cap(pg):
    user = uuid.uuid4()
    with owner() as conn:
        conn.execute("WITH u AS (INSERT INTO auth.users (id, username) VALUES (%s, %s) RETURNING id) "
                     "INSERT INTO auth.grants (user_id, role_id, role_kind) SELECT u.id, r.id, 'system' FROM u, auth.roles r "
                     "WHERE r.name = 'Operator' AND r.kind = 'system'", (user, f"mcpit-cap-{pg.world.tag}"))  # fmt: skip
        conn.execute(
            "INSERT INTO auth.grants (project_id, user_id, role_id) VALUES (%s, %s, "
            "(SELECT id FROM auth.roles WHERE name = 'Lead' AND kind = 'project'))",
            (str(pg.world.a.id), user),
        )
    principal = who(pg, "mgr", user_id=user, username=f"mcpit-cap-{pg.world.tag}")
    prepared = Prepared({"finding_id": 1, "value": "needs_review"}, pg.world.a.id, "s")
    results: list = []
    start = threading.Barrier(10)

    def one():
        start.wait()
        try:
            results.append(
                actions._record(Caller(principal=principal), "probe_triage", prepared, Policy.APPROVE, 72, 3)
            )
        except actions.QueueFull:
            results.append("full")

    threads = [threading.Thread(target=one) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count("full") == 7 and len([r for r in results if r != "full"]) == 3
    with owner() as conn:
        assert conn.execute("SELECT count(*) FROM mcp_actions WHERE user_id = %s", (user,)).fetchone()[0] == 3


# --- expiry --------------------------------------------------------------------------------------------------------


def test_expiry_ends_overdue_actions_clears_secrets_and_publishes(pg):
    waiting = queued(pg.call("a", "probe_triage", finding_id=finding(pg), value="needs_review", api_key=SECRET))
    running = queued(pg.call("a", "probe_triage", finding_id=finding(pg), value="needs_review", api_key=SECRET))
    fresh_id = queued(pg.call("a", "probe_triage", finding_id=finding(pg), value="needs_review"))
    with owner() as conn:
        conn.execute("UPDATE mcp_actions SET expires_at = now() - interval '1 second' WHERE id = ANY(%s)",
                     ([waiting, running],))  # fmt: skip
        # approved and claimed, but web-api stopped before it finished
        conn.execute("UPDATE mcp_actions SET decided_at = now(), decided_by = 'x' WHERE id = %s", (running,))
    ended = asyncio.run(actions.expire_and_publish())
    assert {a.id: a.status for a in ended if a.id in (waiting, running)} == {waiting: "expired", running: "failed"}
    assert row(waiting)["status"] == "expired" and "api_key" not in row(waiting)["arguments"]
    assert row(running)["error"] == actions.INTERRUPTED and "api_key" not in row(running)["arguments"]
    assert row(fresh_id)["status"] == "pending"
    assert {(e["action_id"], e["status"]) for e in EVENTS} >= {(waiting, "expired"), (running, "failed")}
    with pytest.raises(actions.DecisionError) as e:
        decide(waiting, who(pg, "mgr"))
    assert e.value.status_code == 409
    assert pg.call("a", "get_action", action_id=waiting).meta["status"] == "expired"


def test_an_overdue_action_is_not_approved_even_before_expiry_runs(pg, monkeypatch):
    action_id = queued(pg.call("a", "probe_triage", finding_id=finding(pg), value="needs_review"))
    with owner() as conn:
        conn.execute("UPDATE mcp_actions SET expires_at = now() - interval '1 second' WHERE id = %s", (action_id,))
    monkeypatch.setattr(actions, "expire_due", list)  # as if expiry hadn't run
    with pytest.raises(actions.DecisionError) as e:
        decide(action_id, who(pg, "mgr"))
    assert e.value.status_code == 409 and RUNS == []


# --- a closed project (its data being deleted) --------------------------------------------------------------------


@contextmanager
def closed(project_id):
    """The project PROJECT_ID as housekeeping leaves it once it claims it for expunging; active again afterwards."""
    with owner() as conn:
        conn.execute("UPDATE projects SET state = 'expunging_raw' WHERE id = %s", (project_id,))
    try:
        yield
    finally:
        with owner() as conn:
            conn.execute("UPDATE projects SET state = 'active' WHERE id = %s", (project_id,))


def test_a_closed_projects_actions_are_neither_decided_nor_expired_nor_recorded(pg):
    a = pg.world.a.id
    waiting = queued(pg.call("a", "probe_triage", finding_id=finding(pg), value="needs_review", api_key=SECRET))
    overdue = queued(pg.call("a", "probe_triage", finding_id=finding(pg), value="needs_review"))
    with owner() as conn:
        conn.execute("UPDATE mcp_actions SET expires_at = now() - interval '1 second' WHERE id = %s", (overdue,))
    approver = who(pg, "mgr")  # as they were before the project closed
    before = actions._get(waiting)
    with closed(a):
        # No grant counts in a closed project: nobody sees its actions, and none is decided
        with pytest.raises(actions.DecisionError) as e:
            decide(waiting, who(pg, "mgr"))
        assert e.value.status_code == 404
        # The claim itself refuses one, whoever asks
        assert actions._claim(before, approver, True, None) is None
        assert actions._claim(before, approver, False, None) is None
        # Expiry leaves them for the project's expunge, which deletes them
        assert [x.id for x in asyncio.run(actions.expire_and_publish()) if x.id in (waiting, overdue)] == []
        # None is recorded: not even for a principal read before it closed (the insert's own project check)...
        caller = Caller(principal=approver)
        prepared = Prepared({"finding_id": finding(pg), "value": "needs_review"}, a, "s")
        with pytest.raises(ToolError, match="not in a project you can reach"):
            actions._record(caller, "probe_triage", prepared, Policy.APPROVE, 72, 200)
        # ...and the fence refuses any other insert, the owner's included
        columns = (
            "tool_name, arguments, summary, user_id, username, principal_kind, credential_kind, project_id, policy"
        )
        with owner() as conn, pytest.raises(psycopg.Error) as refused:
            conn.execute(
                f"INSERT INTO mcp_actions ({columns}, status) SELECT {columns}, 'denied' FROM mcp_actions WHERE id = %s",
                (waiting,),
            )
        assert is_closed_project_error(refused.value)
        # A tool call naming its data finds none (the harness's tokens keep the principal they were issued with;
        # row-level security reads the grants now)
        out = pg.call("a", "probe_triage", finding_id=finding(pg), value="needs_review")
        assert out.error and "Unknown finding_id" in out.text
    assert row(waiting)["status"] == "pending" and row(overdue)["status"] == "pending" and RUNS == []
    assert EVENTS == []


def test_a_write_the_fence_refuses_fails_with_the_closed_message(pg):
    action_id = queued(pg.call("a", "probe_triage", finding_id=finding(pg), value="closed"))
    done = decide(action_id, who(pg, "mgr"))
    assert done.status == "failed" and done.error == actions.CLOSED


def test_a_publish_that_fails_changes_nothing(pg, monkeypatch):
    async def broken(event):
        raise ConnectionError("no sidecar")

    monkeypatch.setattr(actions, "_send", broken)
    action_id = queued(pg.call("a", "probe_triage", finding_id=finding(pg), value="needs_review"))
    assert decide(action_id, who(pg, "mgr"), approve=False).status == "rejected"
    assert row(action_id)["status"] == "rejected"


# --- listing -------------------------------------------------------------------------------------------------------


def test_who_lists_what(pg):
    a_id = queued(pg.call("a", "probe_triage", finding_id=finding(pg), value="needs_review", api_key=SECRET))
    b_id = queued(pg.call("b", "probe_triage", finding_id=finding(pg, "b"), value="needs_review"))

    def ids(principal, **filters):
        found, total, _next = actions.list_actions(principal, actions.ActionFilter(**filters), 200, None)
        return {a.id for a in found}, total

    a_sees, _ = ids(who(pg, "a"))
    assert a_id in a_sees and b_id not in a_sees
    assert all(row(i)["user_id"] == pg.world.users["a"] for i in a_sees)
    b_sees, _ = ids(who(pg, "b"))
    assert b_id in b_sees and a_id not in b_sees
    mgr_sees, _ = ids(who(pg, "mgr"))
    assert {a_id, b_id} <= mgr_sees
    assert a_id not in ids(who(pg, "mgr", active_project_id=pg.world.b.id))[0]
    assert a_id not in ids(who(pg, "mgr", credential=TokenKind.API, token_project_ids=(pg.world.b.id,)))[0]
    assert ids(who(pg, "out"))[0] == set()
    # filters
    assert a_id in ids(who(pg, "mgr"), user=f"MCPIT-A-{pg.world.tag}")[0]
    assert a_id in ids(who(pg, "mgr"), user=str(pg.world.users["a"]))[0]
    assert a_id not in ids(who(pg, "mgr"), user=f"mcpit-b-{pg.world.tag}")[0]
    assert a_id not in ids(who(pg, "mgr"), status="executed")[0]
    assert a_id in ids(who(pg, "mgr"), status="pending", tool="probe_triage")[0]
    assert a_id not in ids(who(pg, "mgr"), tool="probe_tag")[0]
    assert ids(who(pg, "mgr"), agent="nobody")[0] == set()
    # a filter value is a parameter, never SQL
    assert ids(who(pg, "mgr"), user="x' OR '1'='1")[0] == set()


def test_paging_with_before(pg):
    for _ in range(3):
        queued(pg.call("a", "probe_triage", finding_id=finding(pg), value="needs_review"))
    principal = who(pg, "a")
    seen, before, totals = [], None, set()
    for _ in range(100):
        found, total, before = actions.list_actions(principal, actions.ActionFilter(), 2, before)
        seen += [a.id for a in found]
        totals.add(total)
        if before is None:
            break
    assert seen == sorted(seen, reverse=True) and len(seen) == len(set(seen)) and len(totals) == 1
    assert len(seen) == totals.pop()


# --- the REST routes, through the real app -------------------------------------------------------------------------


def test_the_routes(pg, test_client):
    action_id = queued(pg.call("a", "probe_triage", finding_id=finding(pg), value="needs_review", api_key=SECRET))
    with signed_in_as(who(pg, "a", active_project_id=pg.world.a.id)):
        listed = test_client.get("/mcp-actions", params={"status": "pending", "limit": 5})
        assert listed.status_code == 200, listed.text
        body = listed.json()
        assert set(body) == {"actions", "total", "next_before"}
        mine = next(a for a in body["actions"] if a["id"] == action_id)
        assert mine["arguments"]["api_key"] == actions.SECRET_MASK and SECRET not in listed.text
        assert mine["can_decide"] is True and mine["running"] is False and mine["status"] == "pending"
        one = test_client.get(f"/mcp-actions/{action_id}")
        assert one.status_code == 200 and one.json()["summary"] == "Mark as needs_review"
    with signed_in_as(who(pg, "b")):
        assert test_client.get(f"/mcp-actions/{action_id}").status_code == 404
        assert test_client.post(f"/mcp-actions/{action_id}/approve").status_code == 404
    with signed_in_as(who(pg, "a", credential=TokenKind.API)):
        assert test_client.get(f"/mcp-actions/{action_id}").json()["can_decide"] is False
        refused = test_client.post(f"/mcp-actions/{action_id}/approve", json={"note": "mine"})
        assert refused.status_code == 403 and "Sign in" in refused.json()["detail"]
        assert test_client.post("/mcp-actions/reject", json={"ids": [action_id]}).status_code == 403
    with signed_in_as(who(pg, "mgr")):
        assert test_client.post(f"/mcp-actions/{action_id}/approve", json={"note": "x" * 2001}).status_code == 422
        done = test_client.post(f"/mcp-actions/{action_id}/approve", json={"note": "ok"})
        assert done.status_code == 200, done.text
        assert done.json()["status"] == "executed" and done.json()["decision_note"] == "ok"
        assert done.json()["can_decide"] is False
        again = test_client.post(f"/mcp-actions/{action_id}/reject")
        assert again.status_code == 409 and SECRET not in again.text
    assert len(RUNS) == 1


def test_bulk_decisions_report_each_id(pg, test_client):
    first = queued(pg.call("a", "probe_triage", finding_id=finding(pg), value="needs_review"))
    second = queued(pg.call("b", "probe_triage", finding_id=finding(pg, "b"), value="needs_review"))
    with signed_in_as(who(pg, "a")):
        response = test_client.post("/mcp-actions/reject", json={"ids": [first, second, first, 999999999]})
    assert response.status_code == 200
    results = response.json()["results"]
    assert [(r["id"], r["ok"], r["status_code"]) for r in results] == [
        (first, True, 200),
        (second, False, 404),
        (999999999, False, 404),
    ]
    assert results[0]["action"]["status"] == "rejected"
    with signed_in_as(who(pg, "mgr")):
        assert test_client.post("/mcp-actions/approve", json={"ids": []}).status_code == 422
        assert test_client.post("/mcp-actions/approve", json={"ids": list(range(1, 102))}).status_code == 422
        done = test_client.post("/mcp-actions/approve", json={"ids": [second]}).json()["results"]
    assert done[0]["ok"] and done[0]["action"]["status"] == "executed"


# --- the table itself ----------------------------------------------------------------------------------------------


def test_no_role_but_the_owner_can_touch_the_table():
    with psycopg.connect(API_URL, autocommit=True) as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("SELECT count(*) FROM mcp_actions")
        for sql in ("INSERT INTO mcp_actions (tool_name) VALUES ('x')", "SELECT nextval('mcp_actions_id_seq')"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(sql)


def test_nemesis_api_may_add_a_tag_name(pg):
    tag = f"mcpit-api-{pg.world.tag}"
    with psycopg.connect(API_URL, autocommit=True) as conn:
        conn.execute("INSERT INTO file_tags (tag_name) VALUES (%s)", (tag,))
        assert conn.execute("SELECT 1 FROM file_tags WHERE tag_name = %s", (tag,)).fetchone()
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("DELETE FROM file_tags WHERE tag_name = %s", (tag,))
    with owner() as conn:
        conn.execute("DELETE FROM file_tags WHERE tag_name = %s", (tag,))


def test_the_checks_refuse_unknown_values():
    with owner() as conn:
        # The project a new deployment starts with: its id is random
        (project_id,) = conn.execute("SELECT id FROM projects WHERE name = 'default'").fetchone()
        base = (
            "t",
            "{}",
            "s",
            str(uuid.uuid4()),
            "u",
            "user",
            "session",
            str(project_id),
            "approve",
            "pending",
        )
        sql = ("INSERT INTO mcp_actions (tool_name, arguments, summary, user_id, username, principal_kind, "
               "credential_kind, project_id, policy, status) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)")  # fmt: skip
        for index, bad in ((8, "maybe"), (9, "done"), (5, "robot"), (6, "password"), (0, " ")):
            values = list(base)
            values[index] = bad
            with pytest.raises(psycopg.errors.CheckViolation):
                conn.execute(sql, values)
