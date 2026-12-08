"""add_transform against a real PostgreSQL: inline and upload, through the action flow (auto, approve and approval,
reject, refusals), the row and its metadata, replace on re-run and its namespaces, row-level security, the PUT route
(single use, expiry, size cap, failures leave nothing behind) and get_action. Object storage is faked; the database is
real. Needs the database variables of mcp_pg.py.
"""

import asyncio
import json
import threading
import uuid
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import mcp_pg
import psycopg
import pytest
from auth_helpers import make_principal
from common.auth.deps import bound_caller
from mcp_pg import NASTY, OWNER_URL, needs_postgres
from web_api.mcp import actions, policy, routes
from web_api.mcp import transforms as attach
from web_api.mcp.actions import Execution
from web_api.mcp.caller import Caller
from web_api.mcp.policy import Policy
from web_api.mcp.tools import content
from web_api.mcp.tools import transforms as tool

pytestmark = needs_postgres

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 100
EVENTS: list[dict] = []


class Storage:
    """Object storage: what was stored and deleted."""

    def __init__(self):
        self.objects: dict[uuid.UUID, bytes] = {}
        self.deleted: list[uuid.UUID] = []

    async def upload(self, data: bytes) -> uuid.UUID:
        oid = uuid.uuid4()
        self.objects[oid] = bytes(data)
        return oid

    async def upload_file(self, path: str) -> uuid.UUID:
        return await self.upload(Path(path).read_bytes())

    async def delete_object(self, oid: uuid.UUID) -> bool:
        self.deleted.append(oid)
        self.objects.pop(oid, None)
        return True

    # What read_file uses
    async def check_file_exists(self, oid) -> bool:
        return uuid.UUID(str(oid)) in self.objects

    async def get_object_stats(self, oid):
        return SimpleNamespace(size=len(self.objects[uuid.UUID(str(oid))]))

    async def download_bytes(self, oid, offset, length):
        return self.objects[uuid.UUID(str(oid))][offset : offset + length]


@pytest.fixture(scope="module")
def pg():
    patch = pytest.MonkeyPatch()

    async def send(event):
        EVENTS.append(event)

    patch.setattr(actions, "_send", send)
    try:
        with mcp_pg.harness(write_tools=True) as h:
            yield h
    finally:
        patch.undo()


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    EVENTS.clear()
    store = Storage()
    monkeypatch.setattr(content, "get_storage", lambda: store)
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "default")
    settings = SimpleNamespace(
        mcp_action_ttl_hours=72,
        mcp_max_pending_actions=200,
        mcp_inline_text_chars=16_000,
        mcp_max_transform_bytes=4096,
        mcp_upload_ttl_seconds=900,
        nemesis_url="https://nemesis.example.com:7443/",
    )
    monkeypatch.setattr(actions, "_settings", lambda: settings)
    monkeypatch.setattr(tool, "_settings", lambda: settings)
    monkeypatch.setattr(routes, "get_settings", lambda: settings)
    return store


@contextmanager
def owner():
    conn = psycopg.connect(OWNER_URL, autocommit=True)
    try:
        yield conn
    finally:
        conn.close()


def action_row(action_id: int) -> dict:
    with owner() as conn, conn.cursor(row_factory=psycopg.rows.dict_row) as cur:
        found = cur.execute("SELECT * FROM mcp_actions WHERE id = %s", (action_id,)).fetchone()
    assert found is not None
    return found


def transforms_of(object_id: str, *also: str) -> list[dict]:
    """The file's transforms made through MCP (the seed has others), and those of the modules named in ALSO."""
    with owner() as conn, conn.cursor(row_factory=psycopg.rows.dict_row) as cur:
        return cur.execute(
            "SELECT transform_id, type, transform_object_id, metadata, module_name FROM transforms "
            "WHERE object_id = %s AND (module_name LIKE 'mcp:%%' OR module_name = ANY (%s)) ORDER BY transform_id",
            (object_id, list(also)),
        ).fetchall()


def who(pg, name: str, **overrides):
    return replace(mcp_pg.principals(pg.world)[name], **overrides)


def username(pg, name: str) -> str:
    return f"mcpit-{name}-{pg.world.tag}"


def add(pg, caller="a", key="notes", project="a", **arguments):
    values = {"object_id": getattr(pg.world, project).oid(key), "type": "text_translation", "title": "French"}
    return pg.call(caller, "add_transform", **(values | arguments))


def executed(out) -> dict:
    assert not out.error, out.text
    assert out.meta["status"] == "executed"
    return json.loads(out.data)


def upload_url(out) -> tuple[int, str]:
    assert not out.error, out.text
    body = json.loads(out.text)
    assert body["status"] == "awaiting_upload"
    return body["action_id"], body["upload_url"].rsplit("/", 1)[1]


@pytest.fixture
def cleanup(pg):
    yield
    with owner() as conn:
        for p in pg.world.projects:
            conn.execute(
                "DELETE FROM transforms WHERE module_name LIKE 'mcp:%%' AND object_id IN "
                "(SELECT object_id FROM files_enriched WHERE project = %s)",
                (p.name,),
            )


# --- inline ---------------------------------------------------------------------------------------------------------


def test_inline_auto_stores_one_object_and_one_row_as_the_caller(pg, fresh, cleanup):
    oid = pg.world.a.oid("notes")
    out = add(pg, text="# Bonjour\n\nLe texte.", variant="french")
    result = executed(out)
    action_id = int(out.meta["action_id"])
    (row,) = transforms_of(oid)
    module = f"mcp:{username(pg, 'a')}:text_translation:french"
    assert row["module_name"] == module and row["type"] == "text_translation"
    assert row["metadata"] == {
        "file_name": "text_translation-french.md",
        "display_type_in_dashboard": "markdown",
        "display_title": "French",
        "action_id": action_id,
    }
    assert fresh.objects == {row["transform_object_id"]: b"# Bonjour\n\nLe texte."}
    assert result == {
        "object_id": oid,
        "transform_id": row["transform_id"],
        "transform_object_id": str(row["transform_object_id"]),
        "module_name": module,
        "replaced": 0,
    }
    r = action_row(action_id)
    assert r["status"] == "executed" and r["policy"] == "auto" and r["username"] == username(pg, "a")
    assert r["project"] == pg.world.a.name and r["tool_name"] == "add_transform"
    # Nothing but the action's own event: no file event, so no enrichment starts
    assert EVENTS == [{"action_id": action_id, "status": "executed", "agent_run_id": None}]
    # get_action reports it, with the transform_object_id to read
    out = pg.call("a", "get_action", action_id=action_id)
    assert out.meta["status"] == "executed"
    assert json.loads(out.data)["result"]["transform_object_id"] == str(row["transform_object_id"])
    # read_file finds it as the file's transform
    read = pg.call("a", "read_file", object_id=str(row["transform_object_id"]))
    assert not read.error and "Le texte." in read.text


def test_a_rerun_replaces_the_callers_own_and_deletes_the_old_object(pg, fresh, cleanup):
    oid = pg.world.a.oid("notes")
    executed(add(pg, text="first"))
    (first,) = transforms_of(oid)
    result = executed(add(pg, text="second"))
    (second,) = transforms_of(oid)
    assert result["replaced"] == 1 and second["transform_object_id"] != first["transform_object_id"]
    assert fresh.deleted == [first["transform_object_id"]]
    assert list(fresh.objects.values()) == [b"second"]
    # Idempotent: the same call again leaves one transform
    executed(add(pg, text="second"))
    assert len(transforms_of(oid)) == 1


def test_a_variant_another_caller_and_a_module_are_left_alone(pg, fresh, cleanup):
    oid = pg.world.a.oid("notes")
    module_object = uuid.uuid4()
    with owner() as conn:
        conn.execute(
            "INSERT INTO transforms (object_id, type, transform_object_id, metadata, module_name) "
            "VALUES (%s, 'text_translation', %s, '{}', 'text_translation')",
            (oid, module_object),
        )
    try:
        executed(add(pg, text="english", variant="english"))
        executed(add(pg, text="french", variant="french"))
        executed(add(pg, "mgr", text="manager's"))  # sees every project
        executed(add(pg, text="mine"))
        modules = sorted(r["module_name"] for r in transforms_of(oid, "text_translation"))
        a, mgr = username(pg, "a"), username(pg, "mgr")
        assert modules == sorted(
            [
                "text_translation",
                f"mcp:{a}:text_translation",
                f"mcp:{a}:text_translation:english",
                f"mcp:{a}:text_translation:french",
                f"mcp:{mgr}:text_translation",
            ]
        )
        executed(add(pg, text="mine again"))
        executed(add(pg, "mgr", text="manager's again"))
        assert (
            len(transforms_of(oid, "text_translation")) == 5
            and len(fresh.deleted) == 2
            and module_object not in fresh.deleted
        )
    finally:
        with owner() as conn:
            conn.execute("DELETE FROM transforms WHERE transform_object_id = %s", (module_object,))


def test_a_crafted_username_cannot_replace_another_users_transform(pg, fresh, cleanup):
    """User a's translation with variant x, and a user named '<a>:text_translation' attaching type x: without the
    encoding both would be mcp:<a>:text_translation:x."""
    oid = pg.world.a.oid("notes")
    executed(add(pg, text="a's", variant="x"))
    crafted = f"{username(pg, 'a')}:text_translation"
    with owner() as conn:
        user_id = conn.execute(
            "INSERT INTO auth.users (username, role_id) VALUES (%s, (SELECT id FROM auth.roles WHERE name = 'Operator'))"
            " RETURNING id",
            (crafted,),
        ).fetchone()[0]
        conn.execute("INSERT INTO auth.project_members (project, user_id) VALUES (%s, %s)", (pg.world.a.name, user_id))
    try:
        mallory = make_principal(
            user_id=user_id,
            username=crafted,
            permissions=who(pg, "a").permissions,
            active_project=pg.world.a.name,
        )
        arguments = {
            "object_id": oid,
            "type": "x",
            "title": "Mine now",
            "display": "markdown",
            "file_name": "x.md",
            "variant": None,
            "text": "mallory's",
        }

        async def run():
            with bound_caller(mallory):
                return await tool.perform(Execution(action_id=1, principal=mallory, project=pg.world.a.name), arguments)

        done = asyncio.run(run())
        assert done.result["module_name"] == f"mcp:{username(pg, 'a')}%3Atext_translation:x"
        assert done.result["replaced"] == 0
        modules = {r["module_name"] for r in transforms_of(oid)}
        assert f"mcp:{username(pg, 'a')}:text_translation:x" in modules and fresh.deleted == []
    finally:
        with owner() as conn:
            conn.execute("DELETE FROM transforms WHERE module_name LIKE %s", ("%3A%",))
            conn.execute("DELETE FROM auth.users WHERE id = %s", (user_id,))


def test_another_projects_file_is_unknown_and_nothing_is_recorded(pg, fresh):
    out = add(pg, "a", project="b", text="x")
    assert out.error and "Unknown object_id" in out.text
    out = add(pg, "a_token_b", text="x")  # user a, through a token limited to B: A's file is out of reach
    assert out.error and "Unknown object_id" in out.text
    out = add(pg, "a", text="x", object_id=str(uuid.uuid4()))
    assert out.error and "Unknown object_id" in out.text
    with owner() as conn:
        n = conn.execute(
            "SELECT count(*) FROM mcp_actions WHERE tool_name = 'add_transform' AND user_id = %s AND status <> 'executed'",
            (pg.world.users["a"],),
        ).fetchone()[0]
    assert n == 0 and fresh.objects == {}


def test_validation_errors(pg, fresh):
    for arguments, message in (
        ({"text": "x", "upload": True}, "exactly one"),
        ({}, "exactly one"),
        ({"text": "x" * 16_001}, "upload=true"),
        ({"text": "x", "display": "json"}, "monaco"),
        ({"text": "x", "display": "html"}, "display must be"),
        ({"text": "x", "type": "mcp:b"}, "slug"),
    ):
        out = add(pg, **arguments)
        assert out.error and message in out.text, (arguments, out.text)
    assert fresh.objects == {}


def test_the_insert_runs_as_the_caller_and_row_level_security_refuses_another_project(pg, fresh):
    """perform as user a, for B's file (prepare would have refused it): nothing is attached, and the object stored
    in between is deleted."""
    a = who(pg, "a", active_project=pg.world.a.name)
    arguments = {
        "object_id": pg.world.b.oid("notes"),
        "type": "t",
        "title": "T",
        "display": "markdown",
        "file_name": "t.md",
        "variant": None,
        "text": "x",
    }

    async def run():
        with bound_caller(a):
            return await tool.perform(Execution(action_id=1, principal=a, project=pg.world.a.name), arguments)

    with pytest.raises(Exception, match="no longer in a project"):
        asyncio.run(run())
    assert fresh.objects == {} and transforms_of(pg.world.b.oid("notes")) == []


def test_a_failed_insert_deletes_the_stored_object(pg, fresh, monkeypatch):
    def broken(object_id, transform, module):
        raise psycopg.errors.CheckViolation("no")

    monkeypatch.setattr(attach, "_insert", broken)
    out = add(pg, text="x")
    assert out.error and "write failed" in out.text
    assert fresh.objects == {} and len(fresh.deleted) == 1


def test_hostile_text_stays_inside_the_data_block(pg, fresh, cleanup):
    out = pg.call("a", "add_transform", object_id=pg.world.a.oid("notes"), type="notes", title="Notes", text=NASTY)
    executed(out)
    assert NASTY not in out.text
    action_id = int(out.meta["action_id"])
    got = pg.call("a", "get_action", action_id=action_id)
    assert NASTY in got.text and NASTY not in got.outside_blocks()


# --- approve ----------------------------------------------------------------------------------------------------------


def queued(out) -> int:
    assert not out.error, out.text
    body = json.loads(out.text)
    assert body["status"] == "pending_approval"
    return body["action_id"]


def decide(action_id, approver, approve=True):
    return asyncio.run(actions.decide(action_id, approver, approve=approve, note=None))


def test_under_approve_nothing_is_stored_until_approved_then_it_is_the_callers(pg, fresh, cleanup, monkeypatch):
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "approve")
    oid = pg.world.a.oid("notes")
    action_id = queued(add(pg, text="# Wait for it"))
    assert action_row(action_id)["arguments"]["text"] == "# Wait for it"
    assert fresh.objects == {} and transforms_of(oid) == []
    done = decide(action_id, who(pg, "mgr"))
    assert done.status == "executed" and done.decided_by == username(pg, "mgr")
    (row,) = transforms_of(oid)
    assert row["module_name"] == f"mcp:{username(pg, 'a')}:text_translation"  # the caller's, never the approver's
    assert row["metadata"]["action_id"] == action_id and list(fresh.objects.values()) == [b"# Wait for it"]


def test_rejected_attaches_nothing(pg, fresh, monkeypatch):
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "approve")
    action_id = queued(add(pg, text="no"))
    assert decide(action_id, who(pg, "mgr"), approve=False).status == "rejected"
    assert fresh.objects == {} and transforms_of(pg.world.a.oid("notes")) == []


def test_a_user_who_lost_the_permission_or_project_before_approval_gets_failed(pg, fresh, monkeypatch):
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "approve")
    first = queued(add(pg, text="one"))
    second = queued(add(pg, text="two"))
    with owner() as conn:
        role = conn.execute("SELECT role_id FROM auth.users WHERE id = %s", (pg.world.users["a"],)).fetchone()[0]
        conn.execute("UPDATE auth.users SET role_id = NULL WHERE id = %s", (pg.world.users["a"],))
    try:
        done = decide(first, who(pg, "mgr"))
    finally:
        with owner() as conn:
            conn.execute("UPDATE auth.users SET role_id = %s WHERE id = %s", (role, pg.world.users["a"]))
    assert done.status == "failed" and "transforms:Create" in done.error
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
    assert fresh.objects == {} and transforms_of(pg.world.a.oid("notes")) == []


# --- upload -----------------------------------------------------------------------------------------------------------


def test_an_upload_attaches_once_and_get_action_follows_it(pg, fresh, cleanup, test_client):
    oid = pg.world.a.oid("notes")
    out = add(pg, upload=True, display="image", type="screenshot", title="Screen")
    action_id, token = upload_url(out)
    assert json.loads(out.text)["upload_url"].startswith("https://nemesis.example.com:7443/api/transform-uploads/")
    r = action_row(action_id)
    assert r["status"] == "awaiting_upload" and r["policy"] == "auto" and r["upload_token_hash"] is not None
    assert r["upload_token_hash"] == actions.upload_token_hash(token) and token not in json.dumps(r["arguments"])
    waiting = pg.call("a", "get_action", action_id=action_id)
    assert waiting.meta["status"] == "awaiting_upload" and waiting.meta["expires_at"] != "None"
    assert fresh.objects == {} and EVENTS == []

    response = test_client.put(f"/transform-uploads/{token}", content=PNG)  # no Authorization header
    assert response.status_code == 200, response.text
    body = response.json()
    (row,) = transforms_of(oid)
    assert body["status"] == "executed" and body["result"]["transform_object_id"] == str(row["transform_object_id"])
    assert row["module_name"] == f"mcp:{username(pg, 'a')}:screenshot"
    assert row["metadata"] == {
        "file_name": "screenshot.png",
        "display_type_in_dashboard": "image",
        "display_title": "Screen",
        "action_id": action_id,
    }
    assert fresh.objects == {row["transform_object_id"]: PNG}
    r = action_row(action_id)
    assert r["status"] == "executed" and r["upload_token_hash"] is None and r["executed_at"] is not None
    done = pg.call("a", "get_action", action_id=action_id)
    assert done.meta["status"] == "executed"
    assert json.loads(done.data)["result"]["transform_object_id"] == str(row["transform_object_id"])
    assert EVENTS == [{"action_id": action_id, "status": "executed", "agent_run_id": None}]
    # The token worked once
    again = test_client.put(f"/transform-uploads/{token}", content=PNG)
    assert again.status_code == 404 and again.json()["detail"] == routes.UPLOAD_NOT_FOUND
    assert len(fresh.objects) == 1


def test_unknown_and_expired_tokens_get_the_same_404_and_expiry_ends_the_action(pg, fresh, test_client):
    action_id, token = upload_url(add(pg, upload=True, display="pdf"))
    unknown = test_client.put("/transform-uploads/" + "A" * 43, content=b"%PDF-1.7")
    with owner() as conn:
        conn.execute("UPDATE mcp_actions SET expires_at = now() - interval '1 second' WHERE id = %s", (action_id,))
    expired = test_client.put(f"/transform-uploads/{token}", content=b"%PDF-1.7")
    assert unknown.status_code == expired.status_code == 404 and unknown.json() == expired.json()
    assert action_row(action_id)["status"] == "awaiting_upload"  # the PUT changed nothing
    ended = actions.expire_due()
    assert action_id in {a.id for a in ended}
    r = action_row(action_id)
    assert r["status"] == "expired" and r["upload_token_hash"] is None and fresh.objects == {}


def test_upload_under_approve_is_refused_and_nothing_is_recorded(pg, fresh, monkeypatch):
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "approve")
    with owner() as conn:
        before = conn.execute("SELECT count(*) FROM mcp_actions").fetchone()[0]
    out = add(pg, upload=True)
    assert out.error and "auto" in out.text and "text" in out.text
    with owner() as conn:
        assert conn.execute("SELECT count(*) FROM mcp_actions").fetchone()[0] == before


def test_a_declared_oversize_body_is_refused_and_the_token_still_works(pg, fresh, cleanup, test_client):
    action_id, token = upload_url(add(pg, upload=True, display="monaco", file_name="data.json"))
    too_big = test_client.put(f"/transform-uploads/{token}", content=b"x" * 4097)
    assert too_big.status_code == 413 and action_row(action_id)["status"] == "awaiting_upload"
    ok = test_client.put(f"/transform-uploads/{token}", content=b'{"a": 1}')
    assert ok.status_code == 200, ok.text


def test_a_streamed_body_over_the_cap_is_cut_off_and_nothing_is_kept(pg, fresh, test_client):
    action_id, token = upload_url(add(pg, upload=True, display="monaco"))

    def chunks():
        for _ in range(10):
            yield b"y" * 1000  # no Content-Length: chunked

    response = test_client.put(f"/transform-uploads/{token}", content=chunks())
    assert response.status_code == 413 and "max_bytes" in response.json()["detail"]
    r = action_row(action_id)
    assert r["status"] == "failed" and "max_bytes" in r["error"]
    assert fresh.objects == {} and transforms_of(pg.world.a.oid("notes")) == []
    assert test_client.put(f"/transform-uploads/{token}", content=b"y").status_code == 404


def test_content_that_does_not_fit_its_display_is_refused(pg, fresh, test_client):
    action_id, token = upload_url(add(pg, upload=True, display="image"))
    response = test_client.put(f"/transform-uploads/{token}", content=b"<svg onload='alert(1)'/>")
    assert response.status_code == 422 and action_row(action_id)["status"] == "failed" and fresh.objects == {}


def test_an_upload_whose_caller_lost_the_permission_fails_without_storing(pg, fresh, test_client):
    action_id, token = upload_url(add(pg, upload=True, display="pdf"))
    with owner() as conn:
        role = conn.execute("SELECT role_id FROM auth.users WHERE id = %s", (pg.world.users["a"],)).fetchone()[0]
        conn.execute("UPDATE auth.users SET role_id = NULL WHERE id = %s", (pg.world.users["a"],))
    try:
        response = test_client.put(f"/transform-uploads/{token}", content=b"%PDF-1.7")
    finally:
        with owner() as conn:
            conn.execute("UPDATE auth.users SET role_id = %s WHERE id = %s", (role, pg.world.users["a"]))
    assert response.status_code == 403 and "transforms:Create" in response.json()["detail"]
    r = action_row(action_id)
    assert r["status"] == "failed" and r["executed_at"] is None and fresh.objects == {}


def test_a_failed_insert_on_upload_fails_the_action_and_deletes_the_object(pg, fresh, test_client, monkeypatch):
    action_id, token = upload_url(add(pg, upload=True, display="pdf"))

    def broken(object_id, transform, module):
        raise psycopg.errors.ForeignKeyViolation("gone")

    monkeypatch.setattr(attach, "_insert", broken)
    response = test_client.put(f"/transform-uploads/{token}", content=b"%PDF-1.7 ...")
    assert response.status_code == 500 and "new upload URL" in response.json()["detail"]
    assert action_row(action_id)["status"] == "failed"
    assert fresh.objects == {} and len(fresh.deleted) == 1


def test_uploads_count_against_the_cap_and_concurrent_calls_cannot_pass_it(pg, fresh, cleanup, monkeypatch):
    user = uuid.uuid4()
    name = f"mcpit-upcap-{pg.world.tag}"
    with owner() as conn:
        conn.execute("INSERT INTO auth.users (id, username, role_id) VALUES (%s, %s, "
                     "(SELECT id FROM auth.roles WHERE name = 'Manager'))", (user, name))  # fmt: skip
    principal = who(pg, "mgr", user_id=user, username=name)
    prepared = actions.Prepared({"object_id": pg.world.a.oid("notes")}, pg.world.a.name, "s")
    caller = Caller(principal=principal)
    results: list = []
    start = threading.Barrier(10)

    def one(i: int):
        start.wait()
        try:
            results.append(actions._record_upload(caller, "add_transform", prepared, 900, f"{i:064d}", 3))
        except actions.QueueFull:
            results.append("full")

    threads = [threading.Thread(target=one, args=(i,)) for i in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count("full") == 7
    with owner() as conn:
        count = "SELECT count(*) FROM mcp_actions WHERE user_id = %s AND status = 'awaiting_upload'"
        assert conn.execute(count, (user,)).fetchone()[0] == 3
        # A queued write counts the waiting uploads too, and an upload counts the queued writes
        with pytest.raises(actions.QueueFull):
            actions._record(caller, "probe_triage", prepared, Policy.APPROVE, 72, 3)
        # An upload that is over its deadline no longer counts
        conn.execute("UPDATE mcp_actions SET expires_at = now() - interval '1 second' WHERE id = (SELECT min(id) "
                     "FROM mcp_actions WHERE user_id = %s)", (user,))  # fmt: skip
    actions._record(caller, "probe_triage", prepared, Policy.APPROVE, 72, 3)
    with pytest.raises(actions.QueueFull):
        actions._record_upload(caller, "add_transform", prepared, 900, "f" * 64, 3)


def test_two_live_upload_tokens_cannot_share_a_hash(pg):
    prepared = actions.Prepared({"object_id": pg.world.a.oid("notes")}, pg.world.a.name, "s")
    caller = Caller(principal=who(pg, "a"))
    digest = actions.upload_token_hash("t" * 43)
    actions._record_upload(caller, "add_transform", prepared, 900, digest, 10_000)
    with pytest.raises(psycopg.errors.UniqueViolation):
        actions._record_upload(caller, "add_transform", prepared, 900, digest, 10_000)
    with owner() as conn:
        conn.execute("UPDATE mcp_actions SET upload_token_hash = NULL, status = 'expired' WHERE upload_token_hash = %s",
                     (digest,))  # fmt: skip


def test_the_tool_refuses_an_upload_past_the_cap(pg, fresh, cleanup, monkeypatch):
    with owner() as conn:
        conn.execute("UPDATE mcp_actions SET status = 'expired' WHERE user_id = %s AND status = 'awaiting_upload'",
                     (pg.world.users["a"],))  # fmt: skip
    settings = SimpleNamespace(mcp_action_ttl_hours=72, mcp_max_pending_actions=2, mcp_max_transform_bytes=4096,
                               mcp_upload_ttl_seconds=900, mcp_inline_text_chars=16_000,
                               nemesis_url="https://nemesis.example.com:7443/")  # fmt: skip
    monkeypatch.setattr(actions, "_settings", lambda: settings)
    monkeypatch.setattr(tool, "_settings", lambda: settings)
    with owner() as conn:
        conn.execute("UPDATE mcp_actions SET status = 'rejected' WHERE user_id = %s AND status = 'pending'",
                     (pg.world.users["a"],))  # fmt: skip
    for _ in range(2):
        upload_url(add(pg, upload=True, display="image"))
    out = add(pg, upload=True, display="image")
    assert out.error and "queue is full" in out.text and "waiting for a decision or an upload" in out.text
    with owner() as conn:
        count = "SELECT count(*) FROM mcp_actions WHERE user_id = %s AND status = 'awaiting_upload'"
        assert conn.execute(count, (pg.world.users["a"],)).fetchone()[0] == 2


def test_two_concurrent_puts_claim_the_upload_once(pg, fresh, cleanup):
    """Two claims of one token at the same moment: exactly one wins (the UPDATE … WHERE status = 'awaiting_upload')."""
    _action_id, token = upload_url(add(pg, upload=True, display="pdf"))
    digest = actions.upload_token_hash(token)

    async def both():
        return await asyncio.gather(
            asyncio.to_thread(actions._claim_upload, digest), asyncio.to_thread(actions._claim_upload, digest)
        )

    claims = asyncio.run(both())
    assert sum(c is not None for c in claims) == 1
