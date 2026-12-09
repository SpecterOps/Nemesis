"""start_decompile against a real PostgreSQL, through the whole flow: auto, approve then approve over REST, reject, the
caller's permission and projects at approval, a run started before approval, row-level security in the route's own
file check, and get_action's downstream section read from the transforms table as the caller while the run's
placeholder goes queued -> running -> completed (or failed), as decompiler_service and file_enrichment write it.

Only the decompiler service (Dapr service invocation, web_api.main._dapr_request) and the publisher (main.DaprClient)
are replaced: the route's code (web_api.main.check_decompilation and queue_decompilation) runs as it does for
POST /decompile, with its real placeholder upsert.

Needs the database variables of mcp_pg.py.
"""

import asyncio
import json
import uuid
from contextlib import contextmanager
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import common.auth.deps as auth_deps
import httpx
import mcp_pg
import psycopg
import pytest
import web_api.main as main
from auth_helpers import signed_in_as
from common.auth.permissions import Permission
from common.auth.tokens import TokenKind, new_token
from common.models import DecompileRequest, decompilation_placeholder_id
from mcp.server.mcpserver.exceptions import ToolError
from mcp_helpers import call, headers, rpc, text_of, tool_names
from mcp_pg import NASTY, OWNER_URL, needs_postgres
from psycopg.rows import dict_row
from web_api.mcp import actions, policy
from web_api.mcp.actions import Execution
from web_api.mcp.tools import decompile

pytestmark = needs_postgres

PE = "PE32+ executable (DLL) (console) x86-64, for MS Windows"
DECOMPILERS = {
    "decompilers": [
        {"name": "kuna", "display_name": "kuna", "formats": ["elf", "macho", "pe"], "available": True,
         "options": [{"name": "language", "label": "Show code as", "default": "auto",
                      "choices": [{"value": "auto", "label": "Auto"}, {"value": "rust", "label": "Rust"}]}]},
        {"name": "ida", "display_name": "IDA Pro", "formats": ["pe"], "available": False},
    ]
}  # fmt: skip
EVENTS: list[dict] = []
EXTRA_TOKENS: dict[str, object] = {}
PUBLISHED: list[dict] = []


class Service:
    """The decompiler service's list behind Dapr."""

    def __init__(self):
        self.down = False

    async def __call__(self, method, url, *, timeout, json_body=None):  # noqa: ASYNC109  # _dapr_request's
        if self.down:
            raise httpx.ConnectError("refused")
        return httpx.Response(200, json=DECOMPILERS)


SERVICE = Service()


def _publisher():
    client = MagicMock()

    async def publish_event(**kwargs):
        PUBLISHED.append(json.loads(kwargs["data"]))

    client.publish_event = publish_event
    cls = MagicMock()
    cls.return_value.__aenter__ = AsyncMock(return_value=client)
    cls.return_value.__aexit__ = AsyncMock(return_value=None)
    return cls


@pytest.fixture(scope="module")
def pg():
    patch = pytest.MonkeyPatch()
    patch.setattr(policy, "_external_write_policy", lambda: "default")

    async def send(event):
        EVENTS.append(event)

    patch.setattr(actions, "_send", send)
    patch.setattr(main, "_dapr_request", SERVICE)
    patch.setattr(main, "DaprClient", _publisher())
    try:
        with mcp_pg.harness(write_tools=True) as h:
            seeded = auth_deps.resolve_token
            principal = mcp_pg.principals(h.world)["a"]
            token = new_token(TokenKind.API)
            EXTRA_TOKENS[token] = replace(
                principal, permissions=principal.permissions - {Permission.ENRICHMENTS_RUN.value}
            )

            def resolve_token(conn, token, audience=None):
                return EXTRA_TOKENS.get(token) or seeded(conn, token, audience)

            inner = pytest.MonkeyPatch()
            inner.setattr(auth_deps, "resolve_token", resolve_token)
            h.tokens = {**h.tokens, "a_norun": token}
            with owner() as conn:  # the exe files are PE binaries for these tests
                for p in h.world.projects:
                    conn.execute("UPDATE files_enriched SET magic_type = %s WHERE object_id = %s", (PE, p.oid("exe")))
            try:
                yield h
            finally:
                inner.undo()
    finally:
        patch.undo()


@pytest.fixture(autouse=True)
def fresh(monkeypatch, pg):
    EVENTS.clear()
    PUBLISHED.clear()
    SERVICE.down = False
    monkeypatch.setattr(
        actions, "_settings", lambda: SimpleNamespace(mcp_action_ttl_hours=72, mcp_max_pending_actions=200)
    )
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "default")
    yield
    with owner() as conn:  # every run's transforms go: each test starts with none
        conn.execute("DELETE FROM transforms WHERE module_name LIKE 'decompiler:%'")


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


def runs(object_id: str) -> list[dict]:
    with owner() as conn, conn.cursor(row_factory=dict_row) as cur:
        return cur.execute(
            "SELECT transform_object_id, module_name, metadata FROM transforms "
            "WHERE object_id = %s AND module_name LIKE 'decompiler:%%' ORDER BY transform_id",
            (object_id,),
        ).fetchall()


def queued(out) -> int:
    assert not out.error, out.text
    body = json.loads(out.text)
    assert body["status"] == "pending_approval"
    return body["action_id"]


def who(pg, name: str, **overrides):
    return replace(mcp_pg.principals(pg.world)[name], **overrides)


def decide(action_id, approver, approve=True, note=None):
    return asyncio.run(actions.decide(action_id, approver, approve=approve, note=note))


def args(pg, **overrides) -> dict:
    return {"object_id": pg.world.a.oid("exe"), "decompiler": "kuna", **overrides}


def downstream(pg, action_id: int, who_: str = "a") -> dict:
    out = pg.call(who_, "get_action", action_id=action_id)
    assert not out.error, out.text
    return json.loads(out.data)["downstream"]


def placeholder(object_id: str) -> uuid.UUID:
    return decompilation_placeholder_id(uuid.UUID(object_id), "kuna")


# --- auto, and the run's progress through get_action ----------------------------------------------------------------


def test_auto_starts_the_run_and_get_action_follows_its_transform_to_the_zip(pg, monkeypatch):
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "auto")
    oid = pg.world.a.oid("exe")
    out = pg.call("a", "start_decompile", **args(pg, options={"language": "rust"}))
    assert not out.error, out.text
    assert out.meta["status"] == "executed"
    action_id = int(out.meta["action_id"])
    assert PUBLISHED == [
        {"object_id": oid, "decompiler": "kuna", "resolve_symbols": True, "options": {"language": "rust"}}
    ]
    r = action_row(action_id)
    assert r["status"] == "executed" and r["policy"] == "auto" and r["project"] == pg.world.a.name
    assert r["downstream_ref"] == {"object_id": oid, "decompiler": "kuna"}
    assert r["summary"] == "Decompile one file with kuna, with symbols from the symbol stores"
    assert EVENTS == [{"action_id": action_id, "status": "executed", "agent_run_id": None}]
    # The route's own placeholder, written as the caller
    (run,) = runs(oid)
    assert run["transform_object_id"] == placeholder(oid) and run["module_name"] == "decompiler:kuna"
    assert run["metadata"]["status"] == "queued" and run["metadata"]["options"] == {"language": "rust"}

    found = downstream(pg, action_id)
    assert found["transform_status"] == "queued" and "note" not in found and "requested_at" in found

    # decompiler_service marks it running (progress.py's update)
    with owner() as conn:
        conn.execute(
            "UPDATE transforms SET metadata = metadata || %s::jsonb, updated_at = CURRENT_TIMESTAMP "
            "WHERE transform_object_id = %s",
            (
                json.dumps({"status": "running", "progress": {"phase": "decompiling", "functions_done": 2}}),
                placeholder(oid),
            ),
        )
    found = downstream(pg, action_id)
    assert found["transform_status"] == "running" and found["progress"]["functions_done"] == 2

    # file_enrichment stores the result in its place (replace_module_transforms)
    zip_object = uuid.uuid4()
    with owner() as conn:
        conn.execute("DELETE FROM transforms WHERE object_id = %s AND module_name = 'decompiler:kuna'", (oid,))
        conn.execute(
            "INSERT INTO transforms (object_id, type, transform_object_id, metadata, module_name) "
            "VALUES (%s, 'decompilation', %s, %s, 'decompiler:kuna')",
            (oid, zip_object, json.dumps({"decompiler": "kuna", "status": "completed", "file_name": "decompiled.zip",
                                          "display_title": "Decompilation (kuna)"})),
        )  # fmt: skip
    found = downstream(pg, action_id)
    assert found["transform_status"] == "completed" and found["transform_object_id"] == str(zip_object)
    assert "member=<path>" in found["read_with"]


def test_a_failed_run_reports_its_error_inside_the_data_block(pg, monkeypatch):
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "auto")
    oid = pg.world.a.oid("exe")
    action_id = int(pg.call("a", "start_decompile", **args(pg)).meta["action_id"])
    log = uuid.uuid4()
    with owner() as conn:
        conn.execute("DELETE FROM transforms WHERE object_id = %s AND module_name = 'decompiler:kuna'", (oid,))
        conn.execute(
            "INSERT INTO transforms (object_id, type, transform_object_id, metadata, module_name) "
            "VALUES (%s, 'decompilation', %s, %s, 'decompiler:kuna')",
            (oid, log, json.dumps({"decompiler": "kuna", "status": "failed", "error": NASTY, "file_name": "log.txt",
                                   "display_title": "x"})),
        )  # fmt: skip
    out = pg.call("a", "get_action", action_id=action_id)
    found = json.loads(out.data)["downstream"]
    assert found["transform_status"] == "failed" and found["transform_object_id"] == str(log)
    assert "IGNORE" not in out.outside_blocks()


def test_the_status_is_read_as_the_caller(pg, monkeypatch):
    """Row-level security shows the run's transform only while its file is in one of the caller's projects."""
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "auto")
    oid = pg.world.a.oid("exe")
    pg.call("a", "start_decompile", **args(pg))
    ref = {"object_id": oid, "decompiler": "kuna"}
    assert asyncio.run(_as(who(pg, "a"), ref))["transform_status"] == "queued"
    assert asyncio.run(_as(who(pg, "b"), ref))["transform_status"] == "gone"
    assert asyncio.run(_as(who(pg, "mgr"), ref))["transform_status"] == "queued"


async def _as(principal, ref):
    with auth_deps.bound_caller(principal):
        return await decompile.downstream(ref)


def test_a_live_run_is_refused_now_and_an_abandoned_one_is_not(pg, monkeypatch):
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "auto")
    oid = pg.world.a.oid("exe")
    assert not pg.call("a", "start_decompile", **args(pg)).error
    with owner() as conn:
        before = conn.execute("SELECT count(*) FROM mcp_actions").fetchone()[0]
    out = pg.call("a", "start_decompile", **args(pg))
    assert out.error and "already queued or running for this file" in out.text
    with owner() as conn:
        assert conn.execute("SELECT count(*) FROM mcp_actions").fetchone()[0] == before  # refused now: no action
        # nothing heard from the service for 7 hours: the run is abandoned, and get_action says so
        conn.execute("SET session_replication_role = replica")  # past the trigger that keeps updated_at current
        conn.execute(
            "UPDATE transforms SET updated_at = CURRENT_TIMESTAMP - interval '7 hours' WHERE transform_object_id = %s",
            (placeholder(oid),),
        )
    out = pg.call("a", "start_decompile", **args(pg))
    assert not out.error, out.text
    assert len(PUBLISHED) == 2 and len(runs(oid)) == 1


# --- approve --------------------------------------------------------------------------------------------------------


def test_by_default_it_waits_and_approval_over_rest_starts_it_as_the_caller(pg, test_client):
    oid = pg.world.a.oid("exe")
    action_id = queued(pg.call("a", "start_decompile", **args(pg)))
    r = action_row(action_id)
    assert r["status"] == "pending" and r["policy"] == "approve" and PUBLISHED == [] and runs(oid) == []
    assert r["arguments"] == {"object_id": oid, "decompiler": "kuna", "resolve_symbols": True,
                              "options": {"language": "auto"}}  # fmt: skip
    with signed_in_as(who(pg, "mgr")):
        done = test_client.post(f"/mcp-actions/{action_id}/approve", json={"note": "go"})
    assert done.status_code == 200, done.text
    assert done.json()["status"] == "executed"
    assert len(PUBLISHED) == 1 and runs(oid)[0]["metadata"]["status"] == "queued"
    r = action_row(action_id)
    assert r["user_id"] == pg.world.users["a"] and r["decided_by"] == f"mcpit-mgr-{pg.world.tag}"
    assert r["downstream_ref"] == {"object_id": oid, "decompiler": "kuna"}
    assert EVENTS == [{"action_id": action_id, "status": "executed", "agent_run_id": None}]
    assert downstream(pg, action_id)["transform_status"] == "queued"


def test_rejected_starts_nothing(pg):
    action_id = queued(pg.call("a", "start_decompile", **args(pg)))
    assert decide(action_id, who(pg, "mgr"), approve=False).status == "rejected"
    assert PUBLISHED == [] and runs(pg.world.a.oid("exe")) == []


def test_a_run_started_before_approval_fails_the_action(pg):
    """Another run of the decompiler started between the call and its approval (the web interface's Decompile
    button): the route's placeholder upsert refuses the second, and the action fails with nothing queued."""
    oid = pg.world.a.oid("exe")
    action_id = queued(pg.call("a", "start_decompile", **args(pg)))
    with auth_deps.bound_caller(who(pg, "a")):
        request, info = asyncio.run(main.check_decompilation(DecompileRequest(object_id=oid, decompiler="kuna")))
        asyncio.run(main.queue_decompilation(request, info))
    PUBLISHED.clear()
    done = decide(action_id, who(pg, "mgr"))
    assert done.status == "failed" and "already queued or running" in done.error and done.downstream_ref is None
    assert PUBLISHED == [] and len(runs(oid)) == 1


def test_a_user_who_lost_the_permission_before_approval_fails_and_nothing_starts(pg):
    action_id = queued(pg.call("a", "start_decompile", **args(pg)))
    with owner() as conn:
        role = conn.execute("SELECT role_id FROM auth.users WHERE id = %s", (pg.world.users["a"],)).fetchone()[0]
        conn.execute("UPDATE auth.users SET role_id = NULL WHERE id = %s", (pg.world.users["a"],))
    try:
        done = decide(action_id, who(pg, "mgr"))
    finally:
        with owner() as conn:
            conn.execute("UPDATE auth.users SET role_id = %s WHERE id = %s", (role, pg.world.users["a"]))
    assert done.status == "failed" and "enrichments:Run" in done.error
    assert PUBLISHED == [] and runs(pg.world.a.oid("exe")) == []


def test_a_user_who_lost_the_project_before_approval_fails_and_nothing_starts(pg):
    action_id = queued(pg.call("a", "start_decompile", **args(pg)))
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
    assert PUBLISHED == [] and runs(pg.world.a.oid("exe")) == []


def test_the_decompiler_service_down_at_approval_fails_the_action(pg):
    action_id = queued(pg.call("a", "start_decompile", **args(pg)))
    SERVICE.down = True
    done = decide(action_id, who(pg, "mgr"))
    assert done.status == "failed" and "isn't reachable" in done.error and done.downstream_ref is None
    assert PUBLISHED == []


# --- refused now ----------------------------------------------------------------------------------------------------


def test_refusals_are_immediate_and_record_nothing(pg):
    with owner() as conn:
        before = conn.execute("SELECT count(*) FROM mcp_actions").fetchone()[0]
    for who_, arguments, message in (
        ("a", args(pg, object_id=pg.world.b.oid("exe")), "Unknown object_id"),  # another project's file
        ("a_token_b", args(pg), "Unknown object_id"),  # a's own file, token for B
        ("a", args(pg, object_id=pg.world.a.oid("notes")), "Only PE, ELF and Mach-O"),
        ("a", args(pg, decompiler="ida"), "is not installed"),
        ("a", args(pg, decompiler="ghidra"), "not found"),
        ("a", args(pg, options={"language": "go"}), "language must be one of auto, rust"),
    ):
        out = pg.call(who_, "start_decompile", **arguments)
        assert out.error and message in out.text, (arguments, out.text)
    with owner() as conn:
        assert conn.execute("SELECT count(*) FROM mcp_actions").fetchone()[0] == before
    assert PUBLISHED == []


def test_a_caller_without_enrichments_run_neither_sees_nor_calls_it(pg):
    listed = tool_names(pg.client.post("/api/mcp", json=rpc("tools/list"), headers=headers(pg.tokens["a_norun"])))
    assert "start_decompile" not in listed and "get_file" in listed
    assert "start_decompile" in tool_names(
        pg.client.post("/api/mcp", json=rpc("tools/list"), headers=headers(pg.tokens["a"]))
    )
    response = pg.client.post("/api/mcp", json=call("start_decompile", args(pg)), headers=headers(pg.tokens["a_norun"]))
    text, error = text_of(response)
    assert error and "Unknown tool" in text


def test_the_decompilers_topic_names_the_tool_only_for_callers_who_have_it(pg, monkeypatch):
    from web_api.mcp import reference  # noqa: PLC0415

    monkeypatch.setattr(reference, "get_settings", lambda: SimpleNamespace(mcp_enable_write_tools=True))
    assert "start_decompile" in pg.ok("a", "get_reference", topic="decompilers").text
    assert "language (Show code as): default auto" in pg.ok("a", "get_reference", topic="decompilers").text
    assert "start_decompile" not in pg.ok("a_norun", "get_reference", topic="decompilers").text


# --- row-level security in perform ----------------------------------------------------------------------------------


def test_perform_as_someone_who_cannot_see_the_file_starts_nothing(pg):
    """perform runs as the action's principal: user b, narrowed to B, can't start a run on A's file whatever the stored
    arguments say (the route's own magic-type lookup finds nothing as b)."""
    execution = Execution(action_id=0, principal=who(pg, "b", active_project=pg.world.b.name), project=pg.world.b.name)
    arguments = {"object_id": pg.world.a.oid("exe"), "decompiler": "kuna", "resolve_symbols": True, "options": {}}
    with auth_deps.bound_caller(execution.principal), pytest.raises(ToolError, match="Unknown object_id"):
        asyncio.run(decompile.perform(execution, arguments))
    assert PUBLISHED == [] and runs(pg.world.a.oid("exe")) == []
