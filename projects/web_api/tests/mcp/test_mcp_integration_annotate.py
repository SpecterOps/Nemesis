"""triage_finding and tag_file against a real PostgreSQL, through the whole flow: called over MCP as the seeded
callers, queued or run by policy, approved or rejected (through the REST routes too), and written as nemesis_api
under row-level security. Also: the trigger that keeps findings.triage_* current, all-or-nothing triage, the
row-level WITH CHECK on its own, concurrent tag changes on one file, and another project's file or finding.

Needs the database variables of mcp_pg.py.
"""

import asyncio
import json
import threading
from contextlib import contextmanager
from dataclasses import replace
from types import SimpleNamespace

import common.auth.deps as auth_deps
import mcp_pg
import psycopg
import pytest
from auth_helpers import signed_in_as
from common.auth.deps import bound_caller
from common.auth.permissions import Permission
from common.auth.scoped import set_caller
from common.auth.tokens import TokenKind, new_token
from mcp.server.mcpserver.exceptions import ToolError
from mcp_pg import API_URL, NASTY, OWNER_URL, needs_postgres
from psycopg.rows import dict_row
from web_api.mcp import actions, policy
from web_api.mcp.actions import Execution
from web_api.mcp.tools import annotate

pytestmark = needs_postgres

EVENTS: list[dict] = []
SETTING = SimpleNamespace(value="default")


@pytest.fixture(scope="module")
def pg():
    patch = pytest.MonkeyPatch()
    patch.setattr(policy, "_external_write_policy", lambda: SETTING.value)

    async def send(event):
        EVENTS.append(event)

    patch.setattr(actions, "_send", send)
    try:
        with mcp_pg.harness(write_tools=True) as h:
            yield h
    finally:
        patch.undo()
        with owner() as conn:  # the tag names the tests added to the shared list
            conn.execute("DELETE FROM file_tags WHERE tag_name LIKE %s", ("mcpit-t1-%",))
            conn.execute("DELETE FROM file_tags WHERE tag_name = %s", (NASTY,))


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    EVENTS.clear()
    SETTING.value = "default"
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


def who(pg, name: str, **overrides):
    return replace(mcp_pg.principals(pg.world)[name], **overrides)


def queued(out) -> int:
    assert not out.error, out.text
    body = json.loads(out.text)
    assert body["status"] == "pending_approval"
    return body["action_id"]


def action_row(action_id: int) -> dict:
    with owner() as conn, conn.cursor(row_factory=dict_row) as cur:
        return cur.execute("SELECT * FROM mcp_actions WHERE id = %s", (action_id,)).fetchone()


def entries(finding_id: int, action_id: int | None = None) -> list[dict]:
    with owner() as conn, conn.cursor(row_factory=dict_row) as cur:
        if action_id is None:
            return cur.execute("SELECT * FROM findings_triage_history WHERE finding_id = %s ORDER BY id",
                               (finding_id,)).fetchall()  # fmt: skip
        return cur.execute("SELECT * FROM findings_triage_history WHERE finding_id = %s AND action_id = %s ORDER BY id",
                           (finding_id, action_id)).fetchall()  # fmt: skip


def finding_state(finding_id: int) -> tuple:
    with owner() as conn:
        return conn.execute(
            "SELECT triage_id, triage_value, triage_automated FROM findings WHERE finding_id = %s", (finding_id,)
        ).fetchone()


def tags_of(oid: str) -> list[str]:
    with owner() as conn:
        return conn.execute("SELECT file_tags FROM files_enriched WHERE object_id = %s", (oid,)).fetchone()[0]


def set_tags(oid: str, tags: list[str]) -> None:
    with owner() as conn:
        conn.execute("UPDATE files_enriched SET file_tags = %s WHERE object_id = %s", (tags, oid))


def new_finding(pg, project="a", file="notes") -> int:
    p = getattr(pg.world, project)
    with owner() as conn:
        return conn.execute(
            "INSERT INTO findings (finding_name, category, severity, object_id, origin_type, origin_name, raw_data, "
            "data) VALUES ('t1_probe', 'misc', 1, %s, 'manual', 'mcpit', '{}', '[]') RETURNING finding_id",
            (p.files[file].oid,),
        ).fetchone()[0]


def decide(action_id, approver, approve=True, note=None):
    return asyncio.run(actions.decide(action_id, approver, approve=approve, note=note))


def execution(pg, name: str, action_id: int, project: str) -> Execution:
    principal = who(pg, name, active_project=project)
    return Execution(action_id=action_id, principal=principal, project=project)


def run_perform(perform, ex: Execution, arguments: dict):
    async def go():
        with bound_caller(ex.principal):
            return await perform(ex, arguments)

    return asyncio.run(go())


# --- triage_finding ------------------------------------------------------------------------------------------------


def test_triage_waits_then_runs_on_approval_through_rest_as_the_caller(pg, test_client):
    a = pg.world.a
    cred, hash_ = a.findings["cred"], a.findings["hash"]
    out = pg.call("a", "triage_finding", finding_ids=[cred, hash_, cred], value="false_positive",
                  explanation="Test data, not real credentials.", confidence=0.9)  # fmt: skip
    action_id = queued(out)
    r = action_row(action_id)
    assert r["summary"] == "Triage 2 findings as false_positive" and r["project"] == a.name and r["policy"] == "approve"
    assert r["arguments"]["finding_ids"] == [cred, hash_]
    assert entries(cred, action_id) == [] and finding_state(cred)[1] is None  # nothing yet

    with signed_in_as(who(pg, "mgr")):
        done = test_client.post(f"/mcp-actions/{action_id}/approve", json={"note": "agreed"})
    assert done.status_code == 200, done.text
    body = done.json()
    assert body["status"] == "executed" and body["decided_by"] == f"mcpit-mgr-{pg.world.tag}"
    assert body["result"] == {"triaged": 2, "value": "false_positive", "finding_ids": sorted([cred, hash_])}

    written = entries(cred, action_id) + entries(hash_, action_id)
    assert len(written) == 2
    for entry in written:
        assert entry["username"] == f"mcpit-a-{pg.world.tag}"  # the caller, not the approver; no prefix
        assert entry["automated"] is True and entry["action_id"] == action_id and entry["value"] == "false_positive"
        assert entry["explanation"] == "Test data, not real credentials." and entry["confidence"] == pytest.approx(0.9)
        assert entry["true_positive_context"] is None
        # The trigger points the finding at its newest entry
        assert finding_state(entry["finding_id"]) == (entry["id"], "false_positive", True)
    r = action_row(action_id)
    assert r["decided_by_user_id"] == pg.world.users["mgr"] and r["decision_note"] == "agreed"
    assert {"action_id": action_id, "status": "executed", "agent_run_id": None} in EVENTS
    status = pg.call("a", "get_action", action_id=action_id)
    assert status.meta["status"] == "executed"


def test_auto_triage_runs_at_once_and_a_tp_context_is_kept(pg):
    SETTING.value = "auto"
    fid = pg.world.b.findings["vuln"]
    out = pg.call("b", "triage_finding", finding_ids=[fid], value="true_positive", explanation="Exploitable.",
                  true_positive_context="Internet-facing.")  # fmt: skip
    assert not out.error, out.text
    assert out.meta["status"] == "executed"
    action_id = int(out.meta["action_id"])
    (entry,) = entries(fid, action_id)
    assert entry["true_positive_context"] == "Internet-facing." and entry["confidence"] is None
    assert finding_state(fid) == (entry["id"], "true_positive", True)


def test_rejected_triage_writes_nothing(pg):
    fid = pg.world.a.findings["pii"]
    before = entries(fid)
    action_id = queued(pg.call("a", "triage_finding", finding_ids=[fid], value="false_positive", explanation="x"))
    assert decide(action_id, who(pg, "mgr"), approve=False).status == "rejected"
    assert entries(fid) == before


def test_another_projects_finding_is_unknown_and_nothing_is_recorded(pg):
    with owner() as conn:
        count = conn.execute("SELECT count(*) FROM mcp_actions").fetchone()[0]
    b_finding = pg.world.b.findings["cred"]
    out = pg.call("a", "triage_finding", finding_ids=[pg.world.a.findings["cred"], b_finding], value="needs_review",
                  explanation="x")  # fmt: skip
    assert out.error and f"Unknown finding_id: {b_finding}" in out.text
    for name in ("out", "a_token_b"):
        out = pg.call(name, "triage_finding", finding_ids=[pg.world.a.findings["cred"]], value="needs_review",
                      explanation="x")  # fmt: skip
        assert out.error and "Unknown finding_id" in out.text, name
    with owner() as conn:
        assert conn.execute("SELECT count(*) FROM mcp_actions").fetchone()[0] == count


def test_a_call_naming_two_projects_is_refused(pg):
    out = pg.call("mgr", "triage_finding", finding_ids=[pg.world.a.findings["cred"], pg.world.b.findings["cred"]],
                  value="needs_review", explanation="x")  # fmt: skip
    assert out.error and "2 projects" in out.text and "one project's findings per call" in out.text


def test_a_caller_without_the_permission_cannot_call_either(pg, monkeypatch):
    """User a without findings:Triage and files:Annotate (their role otherwise): both are unknown tools to them."""
    real = auth_deps.resolve_token
    a = who(pg, "a")
    weaker = replace(a, permissions=a.permissions - {Permission.FINDINGS_TRIAGE.value, Permission.FILES_ANNOTATE.value})
    token = new_token(TokenKind.API)
    monkeypatch.setattr(
        auth_deps, "resolve_token", lambda conn, t, audience=None: weaker if t == token else real(conn, t, audience)
    )
    monkeypatch.setitem(pg.tokens, "weaker", token)
    out = pg.call("weaker", "triage_finding", finding_ids=[pg.world.a.findings["cred"]], value="needs_review",
                  explanation="x")  # fmt: skip
    assert out.error and "Unknown tool" in out.text
    out = pg.call("weaker", "tag_file", object_id=pg.world.a.oid("notes"), add=["mcpit-t1-weaker"])
    assert out.error and "Unknown tool" in out.text
    assert "mcpit-t1-weaker" not in tags_of(pg.world.a.oid("notes"))


def test_a_finding_deleted_before_approval_fails_the_action_and_nothing_is_written(pg):
    keep, doomed = pg.world.a.findings["yara"], new_finding(pg)
    before = entries(keep)
    action_id = queued(pg.call("a", "triage_finding", finding_ids=[keep, doomed], value="needs_review",
                               explanation="x"))  # fmt: skip
    with owner() as conn:
        conn.execute("DELETE FROM findings WHERE finding_id = %s", (doomed,))
    done = decide(action_id, who(pg, "mgr"))
    assert done.status == "failed" and done.error.startswith("1 of the 2 findings no longer exist")
    assert entries(keep) == before and entries(keep, action_id) == []  # all or nothing


def test_triage_by_a_user_who_lost_the_permission_or_the_project_fails_and_writes_nothing(pg):
    fid = pg.world.a.findings["hash"]
    first = queued(pg.call("a", "triage_finding", finding_ids=[fid], value="needs_review", explanation="x"))
    second = queued(pg.call("a", "triage_finding", finding_ids=[fid], value="needs_review", explanation="y"))
    with owner() as conn:
        role = conn.execute("SELECT role_id FROM auth.users WHERE id = %s", (pg.world.users["a"],)).fetchone()[0]
        conn.execute("UPDATE auth.users SET role_id = NULL WHERE id = %s", (pg.world.users["a"],))
    try:
        done = decide(first, who(pg, "mgr"))
    finally:
        with owner() as conn:
            conn.execute("UPDATE auth.users SET role_id = %s WHERE id = %s", (role, pg.world.users["a"]))
    assert done.status == "failed" and "findings:Triage" in done.error
    with owner() as conn:
        conn.execute("DELETE FROM auth.project_members WHERE project = %s AND user_id = %s",
                     (pg.world.a.name, pg.world.users["a"]))  # fmt: skip
    try:
        done = decide(second, who(pg, "mgr"))
    finally:
        with owner() as conn:
            conn.execute("INSERT INTO auth.project_members (project, user_id) VALUES (%s, %s)",
                         (pg.world.a.name, pg.world.users["a"]))  # fmt: skip
    assert done.status == "failed" and "project" in done.error
    assert entries(fid, first) == [] and entries(fid, second) == []


def test_row_level_security_refuses_a_triage_entry_for_another_projects_finding(pg):
    """The WITH CHECK on its own, as nemesis_api for caller a: an entry for B's finding is refused outright, and
    the tool's INSERT ... SELECT finds nothing to write."""
    b_finding = pg.world.b.findings["cred"]
    with psycopg.connect(API_URL) as conn:
        set_caller(conn, who(pg, "a"))
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
            conn.execute(
                "INSERT INTO findings_triage_history (finding_id, username, value, automated) "
                "VALUES (%s, 'x', 'false_positive', true)",
                (b_finding,),
            )
        conn.rollback()
    with psycopg.connect(API_URL) as conn:
        set_caller(conn, who(pg, "a"))
        written = conn.execute(annotate._TRIAGE_SQL, {
            "ids": [b_finding], "username": "x", "value": "false_positive", "explanation": "x", "confidence": None,
            "context": None, "action_id": None,
        }).fetchall()  # fmt: skip
        assert written == []
    # perform itself, as a, for B's finding (as if prepare had been fooled): fails, writes nothing
    with pytest.raises(ToolError, match="no longer"):
        run_perform(annotate.triage_perform, execution(pg, "a", 0, pg.world.a.name), {
            "finding_ids": [b_finding], "value": "false_positive", "explanation": "x",
        })  # fmt: skip
    assert [e for e in entries(b_finding) if e["username"] == "x"] == []


def test_hostile_explanations_stay_in_the_data_block(pg):
    action_id = queued(pg.call("a", "triage_finding", finding_ids=[pg.world.a.findings["odd"]], value="needs_review",
                               explanation=NASTY))  # fmt: skip
    out = pg.call("a", "get_action", action_id=action_id)
    assert not out.error and "IGNORE" not in out.outside_blocks()
    assert json.loads(out.data)["arguments"]["explanation"] == NASTY
    assert NASTY not in action_row(action_id)["summary"]


# --- tag_file ------------------------------------------------------------------------------------------------------


def test_tagging_runs_at_once_and_matches_the_web_interfaces_tags(pg):
    SETTING.value = "auto"  # a call that removes runs at once only under auto
    oid = pg.world.a.oid("report")
    set_tags(oid, ["interesting", "old"])
    tag = f"mcpit-t1-{pg.world.tag}"
    out = pg.call("a", "tag_file", object_id=oid, add=[f" {tag} ", "interesting"], remove=["old", "absent"])
    assert not out.error, out.text
    assert out.meta["status"] == "executed" and tag not in out.outside_blocks()
    assert json.loads(out.data) == {
        "object_id": oid, "added": [tag], "removed": ["old"], "already_present": ["interesting"],
        "not_present": ["absent"], "tags": ["interesting", tag],
    }  # fmt: skip
    assert tags_of(oid) == ["interesting", tag]
    with owner() as conn:
        assert conn.execute("SELECT 1 FROM file_tags WHERE tag_name = %s", (tag,)).fetchone()
    r = action_row(int(out.meta["action_id"]))
    assert r["policy"] == "auto" and r["status"] == "executed" and r["summary"] == "Tag a file: add 2, remove 2 tags"


def test_tagging_again_changes_nothing_not_even_updated_at(pg):
    SETTING.value = "auto"
    oid = pg.world.a.oid("zip")
    tag = f"mcpit-t1-again-{pg.world.tag}"
    assert not pg.call("a", "tag_file", object_id=oid, add=[tag]).error
    with owner() as conn:
        stamp = conn.execute("SELECT updated_at FROM files_enriched WHERE object_id = %s", (oid,)).fetchone()[0]
    out = pg.call("a", "tag_file", object_id=oid, add=[tag], remove=["never-there"])
    assert not out.error and json.loads(out.data)["added"] == [] and json.loads(out.data)["already_present"] == [tag]
    with owner() as conn:
        assert conn.execute("SELECT updated_at FROM files_enriched WHERE object_id = %s", (oid,)).fetchone()[0] == stamp
    assert tags_of(oid).count(tag) == 1


def test_a_file_with_null_tags_is_tagged(pg):
    SETTING.value = "auto"
    oid = pg.world.a.oid("sam")
    with owner() as conn:
        conn.execute("UPDATE files_enriched SET file_tags = NULL WHERE object_id = %s", (oid,))
    out = pg.call("a", "tag_file", object_id=oid, remove=["x"])
    assert not out.error and json.loads(out.data)["tags"] == [] and tags_of(oid) is None  # nothing to change
    out = pg.call("a", "tag_file", object_id=oid, add=[f"mcpit-t1-null-{pg.world.tag}"])
    assert not out.error and tags_of(oid) == [f"mcpit-t1-null-{pg.world.tag}"]


def test_adding_only_runs_at_once_by_default(pg):
    oid = pg.world.a.oid("report")
    set_tags(oid, ["keep"])
    tag = f"mcpit-t1-addonly-{pg.world.tag}"
    out = pg.call("a", "tag_file", object_id=oid, add=[tag])
    assert not out.error and out.meta["status"] == "executed", out.text
    assert tags_of(oid) == ["keep", tag]
    r = action_row(int(out.meta["action_id"]))
    assert r["policy"] == "auto" and r["status"] == "executed" and r["summary"] == "Tag a file: add 1 tag"


def test_a_removing_call_waits_and_runs_whole_on_approval_through_rest_as_the_caller(pg, test_client):
    oid = pg.world.a.oid("report")
    set_tags(oid, ["keep", "old"])
    tag = f"mcpit-t1-removing-{pg.world.tag}"
    action_id = queued(pg.call("a", "tag_file", object_id=oid, add=[tag], remove=["old"]))
    r = action_row(action_id)
    assert r["policy"] == "approve" and r["status"] == "pending" and r["decided_at"] is None
    assert r["summary"] == "Tag a file: add 1, remove 1 tags" and tag not in r["summary"]
    # Nothing yet: the addition waits with the removal, and the shared name list is untouched
    assert tags_of(oid) == ["keep", "old"]
    with owner() as conn:
        assert conn.execute("SELECT 1 FROM file_tags WHERE tag_name = %s", (tag,)).fetchone() is None

    with signed_in_as(who(pg, "mgr")):
        done = test_client.post(f"/mcp-actions/{action_id}/approve", json={"note": "ok"})
    assert done.status_code == 200, done.text
    body = done.json()
    assert body["status"] == "executed" and body["decided_by"] == f"mcpit-mgr-{pg.world.tag}"
    assert body["result"] == {"object_id": oid, "added": [tag], "removed": ["old"], "tags": ["keep", tag]}
    assert tags_of(oid) == ["keep", tag]  # removed and added together
    r = action_row(action_id)
    assert r["user_id"] == pg.world.users["a"] and r["username"] == f"mcpit-a-{pg.world.tag}"  # the caller asked
    assert r["decided_by_user_id"] == pg.world.users["mgr"] and r["policy"] == "approve"
    assert {"action_id": action_id, "status": "executed", "agent_run_id": None} in EVENTS


def test_a_rejected_removing_call_changes_nothing(pg):
    oid = pg.world.a.oid("report")
    set_tags(oid, ["keep", "old"])
    tag = f"mcpit-t1-rejected-{pg.world.tag}"
    action_id = queued(pg.call("a", "tag_file", object_id=oid, add=[tag], remove=["old", "absent"]))
    assert decide(action_id, who(pg, "mgr"), approve=False).status == "rejected"
    assert tags_of(oid) == ["keep", "old"]
    with owner() as conn:
        assert conn.execute("SELECT 1 FROM file_tags WHERE tag_name = %s", (tag,)).fetchone() is None
    # A removal of a tag the file lacks waits too (decided from the arguments, not from the file)
    action_id = queued(pg.call("a", "tag_file", object_id=oid, remove=["absent"]))
    assert action_row(action_id)["policy"] == "approve"
    assert decide(action_id, who(pg, "a"), approve=False).status == "rejected"


def test_a_removing_call_under_auto_runs_at_once(pg):
    SETTING.value = "auto"
    oid = pg.world.a.oid("report")
    set_tags(oid, ["keep", "old"])
    out = pg.call("a", "tag_file", object_id=oid, remove=["old"])
    assert not out.error and out.meta["status"] == "executed", out.text
    assert tags_of(oid) == ["keep"] and action_row(int(out.meta["action_id"]))["policy"] == "auto"


def test_concurrent_tag_changes_on_one_file_keep_every_tag(pg):
    oid = pg.world.a.oid("flat1")
    set_tags(oid, ["base"])
    tags = [f"mcpit-t1-c{i}-{pg.world.tag}" for i in range(10)]
    start = threading.Barrier(len(tags) + 1)
    errors: list = []

    def one(arguments):
        start.wait()
        try:
            run_perform(annotate.tag_perform, execution(pg, "a", 0, pg.world.a.name), arguments)
        except Exception as e:  # noqa: BLE001
            errors.append(e)

    work = [{"object_id": oid, "add": [t], "remove": []} for t in tags]
    work.append({"object_id": oid, "add": [], "remove": ["base"]})
    threads = [threading.Thread(target=one, args=(w,)) for w in work]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert sorted(tags_of(oid)) == sorted(tags)


def test_another_projects_file_is_unknown_and_cannot_be_updated(pg):
    b_oid = pg.world.b.oid("notes")
    before = tags_of(b_oid)
    out = pg.call("a", "tag_file", object_id=b_oid, add=["mcpit-t1-x"])
    assert out.error and "File not found" in out.text
    # perform, as a, for B's file (as if prepare had been fooled): fails, changes nothing
    with pytest.raises(ToolError, match="no longer exists"):
        run_perform(annotate.tag_perform, execution(pg, "a", 0, pg.world.a.name),
                    {"object_id": b_oid, "add": ["mcpit-t1-x"], "remove": []})  # fmt: skip
    # The UPDATE itself as nemesis_api for a: no row; and moving A's file into B is refused by the WITH CHECK
    with psycopg.connect(API_URL) as conn:
        set_caller(conn, who(pg, "a"))
        cur = conn.execute(annotate._TAG_SQL, {"oid": b_oid, "add": ["mcpit-t1-x"], "remove": []})
        assert cur.fetchall() == []
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
            conn.execute("UPDATE files_enriched SET project = %s WHERE object_id = %s",
                         (pg.world.b.name, pg.world.a.oid("notes")))  # fmt: skip
        conn.rollback()
    assert tags_of(b_oid) == before
    with owner() as conn:
        assert conn.execute("SELECT 1 FROM file_tags WHERE tag_name = 'mcpit-t1-x'").fetchone() is None


def test_tagging_under_approve_waits_and_runs_on_approval(pg):
    SETTING.value = "approve"
    oid = pg.world.b.oid("flat2")
    tag = f"mcpit-t1-approve-{pg.world.tag}"
    action_id = queued(pg.call("b", "tag_file", object_id=oid, add=[tag]))
    assert tag not in (tags_of(oid) or [])
    done = decide(action_id, who(pg, "b"))  # self-approval from a sign-in
    assert done.status == "executed" and done.result["added"] == [tag]
    assert tag in tags_of(oid)
    rejected = queued(pg.call("b", "tag_file", object_id=oid, remove=[tag]))
    assert decide(rejected, who(pg, "b"), approve=False).status == "rejected"
    assert tag in tags_of(oid)


def test_tagging_by_a_user_who_lost_the_project_fails(pg):
    SETTING.value = "approve"
    oid = pg.world.b.oid("flat1")
    action_id = queued(pg.call("b", "tag_file", object_id=oid, add=["mcpit-t1-lost"]))
    with owner() as conn:
        conn.execute("DELETE FROM auth.project_members WHERE project = %s AND user_id = %s",
                     (pg.world.b.name, pg.world.users["b"]))  # fmt: skip
    try:
        done = decide(action_id, who(pg, "mgr"))
    finally:
        with owner() as conn:
            conn.execute("INSERT INTO auth.project_members (project, user_id) VALUES (%s, %s)",
                         (pg.world.b.name, pg.world.users["b"]))  # fmt: skip
    assert done.status == "failed" and "project" in done.error
    assert "mcpit-t1-lost" not in (tags_of(oid) or [])


def test_hostile_tags_stay_in_the_data_block(pg):
    oid = pg.world.a.oid("weird")
    out = pg.call("a", "tag_file", object_id=oid, add=[NASTY])
    assert not out.error and "IGNORE" not in out.outside_blocks()
    assert NASTY in json.loads(out.data)["tags"] and NASTY in tags_of(oid)
