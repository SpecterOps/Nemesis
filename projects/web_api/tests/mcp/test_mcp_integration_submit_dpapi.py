"""submit_dpapi_credential against a real PostgreSQL, through the whole flow, with the secret followed everywhere: the
action row in every status an action can end in (executed, failed, rejected, expired, denied), the REST routes,
get_action, the mcp_action_decided event and every log record, and the project the credential applies to, decided by
row-level security as the caller when called and again at approval.

Only the call to file-enrichment (Dapr service invocation, web_api.main._dapr_request) is replaced: the route's code
(web_api.main.forward_dpapi_credential) runs as it does for POST /dpapi/credentials.

Needs the database variables of mcp_pg.py.
"""

import asyncio
import json
from contextlib import contextmanager
from dataclasses import replace
from types import SimpleNamespace

import common.auth.deps as auth_deps
import httpx
import mcp_pg
import psycopg
import pytest
import web_api.main as main
from auth_helpers import signed_in_as
from common.auth.permissions import Permission
from common.auth.tokens import TokenKind, new_token
from mcp.server.mcpserver.exceptions import ToolError
from mcp_helpers import headers, rpc, tool_names
from mcp_pg import OWNER_URL, needs_postgres
from psycopg.rows import dict_row
from structlog.testing import capture_logs
from web_api.mcp import actions, policy
from web_api.mcp.actions import Execution
from web_api.mcp.policy import Policy
from web_api.mcp.tools import dpapi

pytestmark = needs_postgres

SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"
PASSWORD = "Pr0ject-Secret-Passw0rd-that-must-never-show"
SYSTEM = "5a" * 40
EVENTS: list[dict] = []
EXTRA_TOKENS: dict[str, object] = {}


class FileEnrichment:
    """file-enrichment behind Dapr: records each credential it is sent and answers as its route does."""

    def __init__(self):
        self.calls: list[dict] = []
        self.status = 200

    async def __call__(self, method, url, *, timeout, json_body=None):  # noqa: ASYNC109  # _dapr_request's
        assert url.endswith("/v1.0/invoke/file-enrichment/method/dpapi/credentials") and timeout == 30
        self.calls.append(json_body)
        if self.status != 200:
            return httpx.Response(self.status, text=f"Invalid credential format: {json_body.get('value')}")
        return httpx.Response(
            200, json={"status": "success", "message": "Processed", "result": {"status": "success", "message": "x"}}
        )


SERVICE = FileEnrichment()


@pytest.fixture(scope="module")
def pg():
    patch = pytest.MonkeyPatch()
    patch.setattr(policy, "_external_write_policy", lambda: "default")

    async def send(event):
        EVENTS.append(event)

    patch.setattr(actions, "_send", send)
    patch.setattr(main, "_dapr_request", SERVICE)
    try:
        with mcp_pg.harness(write_tools=True) as h:
            seeded = auth_deps.resolve_token
            principal = mcp_pg.principals(h.world)["a"]
            token = new_token(TokenKind.API)
            EXTRA_TOKENS[token] = replace(
                principal, permissions=principal.permissions - {Permission.CREDENTIALS_SUBMIT.value}
            )

            def resolve_token(conn, token, audience=None):
                return EXTRA_TOKENS.get(token) or seeded(conn, token, audience)

            inner = pytest.MonkeyPatch()
            inner.setattr(auth_deps, "resolve_token", resolve_token)
            h.tokens = {**h.tokens, "a_nosubmit": token}
            try:
                yield h
            finally:
                inner.undo()
    finally:
        patch.undo()


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    EVENTS.clear()
    SERVICE.calls.clear()
    SERVICE.status = 200
    monkeypatch.setattr(
        actions, "_settings", lambda: SimpleNamespace(mcp_action_ttl_hours=72, mcp_max_pending_actions=200)
    )
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "default")


@pytest.fixture
def logs():
    with capture_logs() as captured:
        yield captured


@contextmanager
def owner():
    conn = psycopg.connect(OWNER_URL, autocommit=True)
    try:
        yield conn
    finally:
        conn.close()


def action_row(action_id: int) -> dict:
    with owner() as conn, conn.cursor(row_factory=dict_row) as cur:
        found = cur.execute("SELECT * FROM mcp_actions WHERE id = %s", (action_id,)).fetchone()
    assert found is not None
    return found


def raw_row(action_id: int) -> str:
    """The whole row as the database holds it, as text."""
    with owner() as conn:
        return conn.execute("SELECT to_jsonb(a)::text FROM mcp_actions a WHERE id = %s", (action_id,)).fetchone()[0]


def queued(out) -> int:
    assert not out.error, out.text
    body = json.loads(out.text)
    assert body["status"] == "pending_approval"
    return body["action_id"]


def who(pg, name: str, **overrides):
    return replace(mcp_pg.principals(pg.world)[name], **overrides)


def decide(action_id, approver, approve=True, note=None):
    return asyncio.run(actions.decide(action_id, approver, approve=approve, note=note))


def password(**overrides) -> dict:
    return {"type": "password", "value": PASSWORD, "user_sid": SID, **overrides}


def assert_over_and_cleared(action_id: int, status: str) -> dict:
    """The action ended in STATUS and its row holds the secret nowhere (arguments, result, error, summary)."""
    row = action_row(action_id)
    assert row["status"] == status
    assert "value" not in row["arguments"] and row["arguments"]["type"] == "password"
    assert PASSWORD not in raw_row(action_id)
    return row


def assert_no_leak(*texts) -> None:
    for text in texts:
        assert PASSWORD not in str(text) and SYSTEM not in str(text)


# --- the secret, in each way an action can end ---------------------------------------------------------------------


def test_auto_hands_it_to_file_enrichment_once_and_keeps_it_nowhere(pg, monkeypatch, logs):
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "auto")
    out = pg.call("a", "submit_dpapi_credential", **password())
    assert not out.error, out.text
    action_id = int(out.meta["action_id"])
    (sent,) = SERVICE.calls
    assert sent == {"type": "password", "project": pg.world.a.name, "value": PASSWORD, "user_sid": SID}
    row = assert_over_and_cleared(action_id, "executed")
    assert row["project"] == pg.world.a.name and row["policy"] == "auto" and row["downstream_ref"] is None
    assert row["result"]["type"] == "password" and row["result"]["decryption"].startswith("started")
    assert EVENTS == [{"action_id": action_id, "status": "executed", "agent_run_id": None}]
    assert_no_leak(out.text, logs, EVENTS)


def test_waiting_it_is_stored_masked_everywhere_then_approved_and_cleared(pg, test_client, logs):
    action_id = queued(pg.call("a", "submit_dpapi_credential", **password()))
    row = action_row(action_id)
    assert row["status"] == "pending" and row["arguments"]["value"] == PASSWORD  # the write needs it
    assert PASSWORD not in row["summary"] and SERVICE.calls == []

    get = pg.call("a", "get_action", action_id=action_id)
    assert not get.error and actions.SECRET_MASK in get.data
    with signed_in_as(who(pg, "mgr")):
        one = test_client.get(f"/mcp-actions/{action_id}")
        listed = test_client.get("/mcp-actions", params={"tool": "submit_dpapi_credential"})
    assert one.status_code == 200 and one.json()["arguments"]["value"] == actions.SECRET_MASK
    assert listed.status_code == 200 and action_id in [a["id"] for a in listed.json()["actions"]]
    with signed_in_as(who(pg, "mgr")):
        done = test_client.post(f"/mcp-actions/{action_id}/approve", json={"note": "ok"})
    assert done.status_code == 200, done.text
    assert done.json()["status"] == "executed"
    (sent,) = SERVICE.calls
    assert sent["value"] == PASSWORD and sent["project"] == pg.world.a.name
    row = assert_over_and_cleared(action_id, "executed")
    assert row["user_id"] == pg.world.users["a"] and row["decided_by"] == f"mcpit-mgr-{pg.world.tag}"
    after = pg.call("a", "get_action", action_id=action_id)
    assert_no_leak(get.text, one.text, listed.text, done.text, after.text, logs, EVENTS)


def test_rejected_never_sends_it_and_clears_it(pg, logs):
    action_id = queued(pg.call("a", "submit_dpapi_credential", **password()))
    assert decide(action_id, who(pg, "mgr"), approve=False).status == "rejected"
    assert SERVICE.calls == []
    assert_over_and_cleared(action_id, "rejected")
    assert_no_leak(logs, EVENTS)


def test_expired_never_sends_it_and_clears_it(pg, logs):
    action_id = queued(pg.call("a", "submit_dpapi_credential", **password()))
    with owner() as conn:
        conn.execute("UPDATE mcp_actions SET expires_at = now() - interval '1 minute' WHERE id = %s", (action_id,))
    ended = asyncio.run(actions.expire_and_publish())
    assert action_id in [a.id for a in ended]
    assert SERVICE.calls == []
    assert_over_and_cleared(action_id, "expired")
    assert_no_leak(logs, EVENTS)


def test_failed_at_approval_never_sends_it_and_clears_it(pg, logs):
    action_id = queued(pg.call("a", "submit_dpapi_credential", **password()))
    with owner() as conn:
        conn.execute("DELETE FROM auth.project_members WHERE project = %s AND user_id = %s",
                     (pg.world.a.name, pg.world.users["a"]))  # fmt: skip
    try:
        done = decide(action_id, who(pg, "mgr"))
    finally:
        with owner() as conn:
            conn.execute("INSERT INTO auth.project_members (project, user_id) VALUES (%s, %s)",
                         (pg.world.a.name, pg.world.users["a"]))  # fmt: skip
    assert done.status == "failed" and "project" in done.error
    assert SERVICE.calls == []
    assert_over_and_cleared(action_id, "failed")
    assert_no_leak(logs, EVENTS)


def test_failed_in_file_enrichment_clears_it_and_never_repeats_what_it_said(pg, logs):
    """file-enrichment's error text can echo its input: it reaches neither the action nor the caller."""
    action_id = queued(pg.call("a", "submit_dpapi_credential", **password()))
    SERVICE.status = 400
    done = decide(action_id, who(pg, "mgr"))
    assert done.status == "failed" and "refused the credential" in done.error
    assert len(SERVICE.calls) == 1
    row = assert_over_and_cleared(action_id, "failed")
    out = pg.call("a", "get_action", action_id=action_id)
    assert_no_leak(row["error"], out.text, logs, EVENTS)


def test_denied_is_recorded_without_it(pg, monkeypatch, logs):
    monkeypatch.setattr(actions, "resolve", lambda caller, tool, **_kw: Policy.DENY)
    out = pg.call("a", "submit_dpapi_credential", **password())
    assert out.error and "does not allow" in out.text
    action_id = int(out.text.rsplit("action_id ", 1)[1].rstrip(").").strip())
    assert_over_and_cleared(action_id, "denied")
    assert SERVICE.calls == []
    assert_no_leak(out.text, logs)


# --- the project ------------------------------------------------------------------------------------------------------


def test_a_credential_applies_to_one_project_the_caller_can_reach(pg, monkeypatch):
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "auto")
    with owner() as conn:
        before = conn.execute("SELECT count(*) FROM mcp_actions").fetchone()[0]
    # Another project's name is unknown, as one that doesn't exist
    out = pg.call("a", "submit_dpapi_credential", **password(project=pg.world.b.name))
    assert out.error and "Unknown project" in out.text
    out = pg.call("a", "submit_dpapi_credential", **password(project="no-such-project"))
    assert out.error and "Unknown project" in out.text
    # A's token limited to B reaches no project at all
    out = pg.call("a_token_b", "submit_dpapi_credential", **password())
    assert out.error and "no project" in out.text
    # The manager reaches every project: one must be named
    out = pg.call("mgr", "submit_dpapi_credential", **password())
    assert out.error and "more than one project" in out.text
    with owner() as conn:
        assert conn.execute("SELECT count(*) FROM mcp_actions").fetchone()[0] == before
    assert SERVICE.calls == []
    # Named, it goes to that project only; the active project names it too
    assert not pg.call("mgr", "submit_dpapi_credential", **password(project=pg.world.b.name)).error
    assert not pg.call("mgr", "submit_dpapi_credential", active_project=pg.world.a.name, **password()).error
    assert [c["project"] for c in SERVICE.calls] == [pg.world.b.name, pg.world.a.name]


def test_an_archived_project_is_refused_now(pg):
    with owner() as conn:
        conn.execute("UPDATE projects SET archived = true WHERE name = %s", (pg.world.a.name,))
    try:
        out = pg.call("a", "submit_dpapi_credential", **password())
    finally:
        with owner() as conn:
            conn.execute("UPDATE projects SET archived = false WHERE name = %s", (pg.world.a.name,))
    assert out.error and "archived" in out.text and SERVICE.calls == []


def test_perform_as_someone_outside_the_project_sends_nothing(pg):
    """perform runs as the action's principal: user b can't submit to A whatever the stored arguments say (the
    route's own project check, as b, refuses it)."""
    execution = Execution(action_id=0, principal=who(pg, "b", active_project=pg.world.b.name), project=pg.world.b.name)
    stored = {"type": "password", "project": pg.world.a.name, "value": PASSWORD, "user_sid": SID}
    with auth_deps.bound_caller(execution.principal), pytest.raises(ToolError) as e:
        asyncio.run(dpapi.perform(execution, stored))
    assert "no longer assigned" in str(e.value) and PASSWORD not in str(e.value)
    assert SERVICE.calls == []


def test_a_bad_value_is_refused_now_without_repeating_it(pg, logs):
    out = pg.call("a", "submit_dpapi_credential", type="dpapi_system", value=SYSTEM[:-2] + "zz")
    assert out.error and "value" in out.text
    assert_no_leak(out.text.replace(SYSTEM[:-2] + "zz", ""), logs)
    assert SYSTEM[:-2] not in out.text and SYSTEM[:-2] not in str(logs)


def test_a_caller_without_credentials_submit_neither_sees_nor_calls_it(pg):
    listed = tool_names(pg.client.post("/api/mcp", json=rpc("tools/list"), headers=headers(pg.tokens["a_nosubmit"])))
    assert "submit_dpapi_credential" not in listed and "get_file" in listed
    assert "submit_dpapi_credential" in tool_names(
        pg.client.post("/api/mcp", json=rpc("tools/list"), headers=headers(pg.tokens["a"]))
    )
