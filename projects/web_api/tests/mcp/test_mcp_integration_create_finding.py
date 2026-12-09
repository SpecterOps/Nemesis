"""create_finding against a real PostgreSQL, through the whole flow: auto, approve then approve over REST, reject, the
dedupe index, row-level security, the caller's permission and projects at approval, and what file_enrichment's alert
claim does with the row afterwards.

Needs the database variables of mcp_pg.py.
"""

import asyncio
import json
import uuid
from contextlib import contextmanager
from dataclasses import replace
from types import SimpleNamespace

import common.auth.deps as auth_deps
import mcp_pg
import psycopg
import pytest
from auth_helpers import signed_in_as
from common.auth.permissions import Permission
from common.auth.tokens import TokenKind, new_token
from mcp.server.mcpserver.exceptions import ToolError
from mcp_helpers import call, headers, text_of
from mcp_pg import NASTY, OWNER_URL, needs_postgres
from psycopg.rows import dict_row
from web_api.mcp import actions, policy
from web_api.mcp.actions import Execution
from web_api.mcp.tools import create_finding

pytestmark = needs_postgres

EVENTS: list[dict] = []
EXTRA_TOKENS: dict[str, object] = {}


@pytest.fixture(scope="module")
def pg():
    patch = pytest.MonkeyPatch()
    patch.setattr(policy, "_external_write_policy", lambda: "default")

    async def send(event):
        EVENTS.append(event)

    patch.setattr(actions, "_send", send)
    try:
        with mcp_pg.harness(write_tools=True) as h:
            # One more caller the harness doesn't have: user a without findings:Create (the token lookup answers it,
            # then falls back to the harness's own)
            seeded = auth_deps.resolve_token
            principal = mcp_pg.principals(h.world)["a"]
            token = new_token(TokenKind.API)
            EXTRA_TOKENS[token] = replace(
                principal, permissions=principal.permissions - {Permission.FINDINGS_CREATE.value}
            )

            def resolve_token(conn, token, audience=None):
                return EXTRA_TOKENS.get(token) or seeded(conn, token, audience)

            inner = pytest.MonkeyPatch()
            inner.setattr(auth_deps, "resolve_token", resolve_token)
            h.tokens = {**h.tokens, "a_nocreate": token}
            try:
                yield h
            finally:
                inner.undo()
    finally:
        patch.undo()


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    EVENTS.clear()
    monkeypatch.setattr(
        actions, "_settings", lambda: SimpleNamespace(mcp_action_ttl_hours=72, mcp_max_pending_actions=200)
    )
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "default")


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


def findings_named(name: str) -> list[dict]:
    with owner() as conn, conn.cursor(row_factory=dict_row) as cur:
        return cur.execute("SELECT * FROM findings WHERE finding_name = %s ORDER BY finding_id", (name,)).fetchall()


def findings_count(object_id: str) -> int:
    with owner() as conn:
        return conn.execute("SELECT findings_count FROM files_enriched WHERE object_id = %s", (object_id,)).fetchone()[
            0
        ]


def queued(out) -> int:
    assert not out.error, out.text
    body = json.loads(out.text)
    assert body["status"] == "pending_approval"
    return body["action_id"]


def who(pg, name: str, **overrides):
    return replace(mcp_pg.principals(pg.world)[name], **overrides)


def decide(action_id, approver, approve=True, note=None):
    return asyncio.run(actions.decide(action_id, approver, approve=approve, note=note))


def unique_name(pg, label: str) -> str:
    return f"mcpit_{label}_{pg.world.tag}_{uuid.uuid4().hex[:6]}"


def args(pg, name: str, **overrides) -> dict:
    values = {
        "object_id": pg.world.a.oid("notes"),
        "finding_name": name,
        "category": "credential",
        "severity": 7,
        "summary": f"**svc** has an SPN. {NASTY}",
        "details": {"account": "svc", "note": NASTY},
    }
    return {**values, **overrides}


# --- auto -----------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("user", ["eve:admin", "mcp:other", "100%25", "two words", "ünï cødé", "u" * 300])
def test_a_crafted_username_is_encoded_into_origin_name_and_fits_the_column(pg, user):
    name = unique_name(pg, "ns")
    arguments = {"object_id": pg.world.a.oid("notes"), "finding_name": name, "category": "misc", "severity": 1,
                 "summary": "s", "details": {}}  # fmt: skip
    execution = Execution(
        action_id=0, principal=who(pg, "a", username=user, active_project=pg.world.a.name), project=pg.world.a.name
    )
    with auth_deps.bound_caller(execution.principal):
        create_finding._store(execution, arguments)
    (row,) = findings_named(name)
    assert row["origin_name"] == actions.namespace(user) and row["origin_name"].startswith("mcp:")
    assert ":" not in row["origin_name"][4:] and len(row["origin_name"]) <= actions.NAMESPACE_MAX_CHARS


def test_auto_creates_one_finding_in_the_credential_analyzers_shape_attributed_to_the_caller(pg, monkeypatch):
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "auto")
    name = unique_name(pg, "auto")
    oid = pg.world.a.oid("notes")
    before = findings_count(oid)
    out = pg.call("a", "create_finding", **args(pg, name))
    assert not out.error, out.text
    assert out.meta["status"] == "executed"
    action_id = int(out.meta["action_id"])
    result = json.loads(out.data)
    assert result["created"] is True and result["object_id"] == oid
    assert NASTY not in out.outside_blocks()

    rows = findings_named(name)
    assert len(rows) == 1
    f = rows[0]
    assert f["finding_id"] == result["finding_id"]
    assert (f["category"], f["severity"], f["origin_type"]) == ("credential", 7, "ai_agent")
    assert f["origin_name"] == f"mcp:mcpit-a-{pg.world.tag}"
    assert str(f["object_id"]) == oid and f["file_path"] == pg.world.a.files["notes"].path  # the trigger ran
    assert f["raw_data"] == {"account": "svc", "note": NASTY}
    # Exactly what the credential analyzer writes (FileObject(...).model_dump(mode="json"))
    assert f["data"] == [
        {"type": "finding_summary", "object_id": None, "metadata": {"summary": f"**svc** has an SPN. {NASTY}"}}
    ]
    assert f["alerted_at"] is not None  # no alert: a later re-enrichment must not claim it
    assert f["triage_id"] is None and f["triage_value"] is None
    assert findings_count(oid) == before + 1

    r = action_row(action_id)
    assert r["status"] == "executed" and r["policy"] == "auto" and r["project"] == pg.world.a.name
    assert r["summary"] == f"Raise a credential finding (severity 7) on file {oid}"
    assert r["result"] == result
    assert EVENTS == [{"action_id": action_id, "status": "executed", "agent_run_id": None}]

    # An identical second call creates nothing and returns the same finding_id
    out = pg.call("a", "create_finding", **args(pg, name))
    again = json.loads(out.data)
    assert again == {**result, "created": False}
    assert len(findings_named(name)) == 1 and findings_count(oid) == before + 1
    # Different details are a different finding (the index hashes raw_data)
    out = pg.call("a", "create_finding", **args(pg, name, details={"account": "other"}))
    assert json.loads(out.data)["created"] is True and len(findings_named(name)) == 2
    # No details: stored as {}
    out = pg.call("a", "create_finding", **args(pg, name, details=None))
    assert json.loads(out.data)["created"] is True
    assert findings_named(name)[-1]["raw_data"] == {}


def test_the_same_finding_from_another_caller_is_its_own(pg, monkeypatch):
    """origin_name is the caller's namespace, so a manager raising the same finding on the same file gets their own
    row (the dedupe index includes origin_name)."""
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "auto")
    name = unique_name(pg, "two")
    first = json.loads(pg.call("a", "create_finding", **args(pg, name)).data)
    second = json.loads(pg.call("mgr", "create_finding", **args(pg, name)).data)
    assert first["created"] and second["created"] and first["finding_id"] != second["finding_id"]
    assert {r["origin_name"] for r in findings_named(name)} == {
        f"mcp:mcpit-a-{pg.world.tag}",
        f"mcp:mcpit-mgr-{pg.world.tag}",
    }


# --- approve --------------------------------------------------------------------------------------------------------


def test_by_default_it_waits_and_approval_over_rest_creates_it_as_the_caller(pg, test_client):
    name = unique_name(pg, "approve")
    action_id = queued(pg.call("a", "create_finding", **args(pg, name)))
    r = action_row(action_id)
    assert r["status"] == "pending" and r["policy"] == "approve"
    assert NASTY not in r["summary"] and name not in r["summary"]
    assert findings_named(name) == [] and EVENTS == []
    # get_action shows it to the caller, the model-written text inside the data block only
    out = pg.call("a", "get_action", action_id=action_id)
    assert not out.error and NASTY in out.data and NASTY not in out.outside_blocks()

    with signed_in_as(who(pg, "mgr")):
        listed = test_client.get(f"/mcp-actions/{action_id}")
        assert listed.status_code == 200 and listed.json()["can_decide"] is True
        done = test_client.post(f"/mcp-actions/{action_id}/approve", json={"note": "fine"})
    assert done.status_code == 200, done.text
    assert done.json()["status"] == "executed"
    rows = findings_named(name)
    assert len(rows) == 1 and rows[0]["origin_name"] == f"mcp:mcpit-a-{pg.world.tag}"  # the caller, not mgr
    r = action_row(action_id)
    assert r["decided_by"] == f"mcpit-mgr-{pg.world.tag}" and r["decided_by_user_id"] == pg.world.users["mgr"]
    assert r["result"] == {"finding_id": rows[0]["finding_id"], "created": True, "object_id": pg.world.a.oid("notes")}
    assert EVENTS == [{"action_id": action_id, "status": "executed", "agent_run_id": None}]


def test_rejected_creates_nothing(pg):
    name = unique_name(pg, "reject")
    action_id = queued(pg.call("a", "create_finding", **args(pg, name)))
    assert decide(action_id, who(pg, "mgr"), approve=False).status == "rejected"
    assert findings_named(name) == []


def test_the_same_call_queued_twice_and_both_approved_creates_one_finding(pg):
    name = unique_name(pg, "twice")
    first = queued(pg.call("a", "create_finding", **args(pg, name)))
    second = queued(pg.call("a", "create_finding", **args(pg, name)))
    one = decide(first, who(pg, "a"))
    two = decide(second, who(pg, "mgr"))
    assert one.status == two.status == "executed"
    assert one.result["created"] is True and two.result["created"] is False
    assert one.result["finding_id"] == two.result["finding_id"]
    assert len(findings_named(name)) == 1


def test_a_user_who_lost_the_permission_before_approval_fails_and_nothing_is_written(pg):
    name = unique_name(pg, "lostperm")
    action_id = queued(pg.call("a", "create_finding", **args(pg, name)))
    with owner() as conn:
        role = conn.execute("SELECT role_id FROM auth.users WHERE id = %s", (pg.world.users["a"],)).fetchone()[0]
        conn.execute("UPDATE auth.users SET role_id = NULL WHERE id = %s", (pg.world.users["a"],))
    try:
        done = decide(action_id, who(pg, "mgr"))
    finally:
        with owner() as conn:
            conn.execute("UPDATE auth.users SET role_id = %s WHERE id = %s", (role, pg.world.users["a"]))
    assert done.status == "failed" and "findings:Create" in done.error
    assert findings_named(name) == []


def test_a_user_who_lost_the_project_before_approval_fails_and_nothing_is_written(pg):
    name = unique_name(pg, "lostproj")
    action_id = queued(pg.call("a", "create_finding", **args(pg, name)))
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
    assert findings_named(name) == []


def test_a_file_deleted_before_approval_fails_with_a_clear_error(pg):
    name = unique_name(pg, "gone")
    action_id = queued(pg.call("a", "create_finding", **args(pg, name, object_id=pg.world.a.oid("flat2"))))
    with owner() as conn:
        conn.execute(
            "UPDATE files_enriched SET project = %s WHERE object_id = %s", (pg.world.b.name, pg.world.a.oid("flat2"))
        )  # fmt: skip  (out of the caller's reach)
    try:
        done = decide(action_id, who(pg, "admin"))
    finally:
        with owner() as conn:
            conn.execute("UPDATE files_enriched SET project = %s WHERE object_id = %s",
                         (pg.world.a.name, pg.world.a.oid("flat2")))  # fmt: skip
    assert done.status == "failed" and "gone" in done.error
    assert findings_named(name) == []


# --- refused now ----------------------------------------------------------------------------------------------------


def test_another_projects_file_is_unknown_and_nothing_is_recorded(pg):
    with owner() as conn:
        before = conn.execute("SELECT count(*) FROM mcp_actions").fetchone()[0]
    out = pg.call("a", "create_finding", **args(pg, unique_name(pg, "x"), object_id=pg.world.b.oid("notes")))
    assert out.error and "Unknown object_id" in out.text
    out = pg.call("a_token_b", "create_finding", **args(pg, unique_name(pg, "x")))  # a's own file, token for B
    assert out.error and "Unknown object_id" in out.text
    with owner() as conn:
        assert conn.execute("SELECT count(*) FROM mcp_actions").fetchone()[0] == before


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"category": "secrets"}, "Unknown category"),
        ({"severity": 11}, "severity must be"),
        ({"summary": "x" * 16_001}, "limit of 16000"),
        ({"finding_name": "not a slug"}, "slug"),
        ({"object_id": str(uuid.uuid4())}, "Unknown object_id"),
    ],
)
def test_bad_values_are_refused_now(pg, overrides, message):
    out = pg.call("a", "create_finding", **args(pg, unique_name(pg, "bad"), **overrides))
    assert out.error and message in out.text, out.text


def test_a_caller_without_findings_create_neither_sees_nor_calls_it(pg):
    from mcp_helpers import rpc, tool_names  # noqa: PLC0415

    listed = tool_names(pg.client.post("/api/mcp", json=rpc("tools/list"), headers=headers(pg.tokens["a_nocreate"])))
    assert "create_finding" not in listed and "get_file" in listed
    assert "create_finding" in tool_names(
        pg.client.post("/api/mcp", json=rpc("tools/list"), headers=headers(pg.tokens["a"]))
    )
    response = pg.client.post(
        "/api/mcp",
        json=call("create_finding", args(pg, unique_name(pg, "np"))),
        headers=headers(pg.tokens["a_nocreate"]),
    )
    text, error = text_of(response)
    assert error and "Unknown tool" in text


# --- row-level security in perform ----------------------------------------------------------------------------------


def test_perform_as_someone_who_cannot_see_the_file_writes_nothing(pg):
    """perform runs as the action's principal: user b, narrowed to B, can't raise a finding on A's file whatever the
    stored arguments say (the lookup finds nothing; row-level security's WITH CHECK would refuse the insert)."""
    name = unique_name(pg, "rls")
    arguments = {
        "object_id": pg.world.a.oid("notes"),
        "finding_name": name,
        "category": "misc",
        "severity": 1,
        "summary": "s",
        "details": {},
    }
    execution = Execution(action_id=0, principal=who(pg, "b", active_project=pg.world.b.name), project=pg.world.b.name)
    from common.auth.deps import bound_caller  # noqa: PLC0415

    with bound_caller(execution.principal), pytest.raises(ToolError, match="gone"):
        create_finding._store(execution, arguments)
    assert findings_named(name) == []
    # And the database itself refuses it as nemesis_api for that caller
    with bound_caller(execution.principal):
        from web_api.db import user_db  # noqa: PLC0415

        with pytest.raises(psycopg.errors.InsufficientPrivilege), user_db().connection() as conn:
            conn.execute(
                "INSERT INTO findings (category, finding_name, origin_type, origin_name, object_id, severity, raw_data, "
                "data) VALUES ('misc', %s, 'ai_agent', 'mcp:x', %s, 1, '{}', '[]')",
                (name, pg.world.a.oid("notes")),
            )


# --- what alerting does with it -------------------------------------------------------------------------------------

# file_enrichment's claim (activities/publish_findings.py, publish_alerts_for_findings with the main workflow's
# origin_exclude): the findings of a file it alerts on when that file is enriched again
FILE_ENRICHMENT_CLAIM = """
    UPDATE findings SET alerted_at = now()
    WHERE object_id = %s AND origin_name != ALL(%s) AND alerted_at IS NULL
    RETURNING finding_id
"""


def test_a_later_re_enrichment_of_the_file_does_not_claim_it_for_an_alert(pg, monkeypatch):
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "auto")
    name = unique_name(pg, "alert")
    oid = pg.world.a.oid("bulk_3")
    created = json.loads(pg.call("a", "create_finding", **args(pg, name, object_id=oid)).data)
    with owner() as conn:
        # The same row with alerted_at NULL (as the credential analyzer leaves its own) would be claimed and alerted
        raw = conn.execute(
            "INSERT INTO findings (category, finding_name, origin_type, origin_name, object_id, severity, raw_data, "
            "data) VALUES ('credential', %s, 'ai_agent', 'credential_analyzer', %s, 8, '{}', '[]') "
            "RETURNING finding_id",
            (name + "_ca", oid),
        ).fetchone()[0]
        claimed = {r[0] for r in conn.execute(FILE_ENRICHMENT_CLAIM, (oid, ["dotnet_service", "titus"])).fetchall()}
    assert created["finding_id"] not in claimed
    assert raw in claimed
