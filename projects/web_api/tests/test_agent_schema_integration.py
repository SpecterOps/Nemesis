"""The agents' tables (agent_definitions, agent_runs, agent_batches, agent_spend) and the built-in Agent role, checked
against a real PostgreSQL loaded with infra/postgres/01-schema.sql.

Skipped unless NEMESIS_TEST_POSTGRES_URL (the database owner) and NEMESIS_TEST_POSTGRES_API_URL (nemesis_api) are set;
the SQL tool's role is checked too when NEMESIS_TEST_POSTGRES_MCP_URL is set. Each test works inside one transaction
that is rolled back, so nothing it writes is kept and it can run against a development database.
"""

import os
import uuid

import psycopg
import pytest
from psycopg.errors import CheckViolation, ForeignKeyViolation, InsufficientPrivilege, NotNullViolation, UniqueViolation
from web_api.auth import service

OWNER_URL = os.environ.get("NEMESIS_TEST_POSTGRES_URL")
API_URL = os.environ.get("NEMESIS_TEST_POSTGRES_API_URL")
MCP_URL = os.environ.get("NEMESIS_TEST_POSTGRES_MCP_URL")

pytestmark = pytest.mark.skipif(
    not (OWNER_URL and API_URL), reason="set NEMESIS_TEST_POSTGRES_URL and NEMESIS_TEST_POSTGRES_API_URL to run"
)

AGENT_TABLES = ("agent_definitions", "agent_runs", "agent_batches", "agent_spend", "agent_global_pause")


@pytest.fixture
def db():
    """The owner's connection, inside a transaction that is rolled back afterwards."""
    conn = psycopg.connect(OWNER_URL)
    try:
        yield conn
    finally:
        conn.rollback()
        conn.close()


@pytest.fixture
def world(db):
    """A project with one file and one finding on it."""
    tag = uuid.uuid4().hex[:8]
    project = f"agents-{tag}"
    db.execute("INSERT INTO projects (name) VALUES (%s)", (project,))
    object_id = uuid.uuid4()
    db.execute(
        "INSERT INTO files_enriched (object_id, agent_id, source, project, timestamp, expiration, path, file_name, "
        "size, magic_type, mime_type, is_plaintext, is_container, hashes) VALUES (%s, 'a', 'host://x', %s, now(), "
        "now() + interval '1 day', '/x.txt', 'x.txt', 1, 'text', 'text/plain', true, false, '{}')",
        (object_id, project),
    )
    (finding_id,) = db.execute(
        "INSERT INTO findings (finding_name, category, severity, object_id, origin_type, origin_name, raw_data, data) "
        "VALUES ('f', 'misc', 1, %s, 'manual', 'test', '{}', '[]') RETURNING finding_id",
        (object_id,),
    ).fetchone()
    return {"project": project, "object_id": object_id, "finding_id": finding_id, "tag": tag}


def run(db, project, /, **columns):
    """Insert an agent_runs row (defaults for what isn't given) and return its id."""
    values = {
        "agent_name": "test-agent",
        "definition_snapshot": "{}",
        "trigger_type": "manual",
        "started_by": "tester",
        "principal_user_id": uuid.uuid4(),
        "project": project,
        **columns,
    }
    names = ", ".join(values)
    marks = ", ".join(["%s"] * len(values))
    sql = f"INSERT INTO agent_runs ({names}) VALUES ({marks}) RETURNING id"  # noqa: S608  # test column names
    return db.execute(sql, list(values.values())).fetchone()[0]


def batch(db, project, /, **columns):
    values = {
        "agent_name": "test-agent",
        "started_by": "tester",
        "principal_user_id": uuid.uuid4(),
        "project": project,
        "selection": "{}",
        **columns,
    }
    names = ", ".join(values)
    marks = ", ".join(["%s"] * len(values))
    sql = f"INSERT INTO agent_batches ({names}) VALUES ({marks}) RETURNING id"  # noqa: S608  # test column names
    return db.execute(sql, list(values.values())).fetchone()[0]


def action(db, project, agent_run_id):
    return db.execute(
        "INSERT INTO mcp_actions (tool_name, arguments, summary, user_id, username, principal_kind, credential_kind, "
        "agent_name, agent_run_id, project, policy, status) VALUES ('tag_file', '{}', 's', %s, 'u', 'service', "
        "'delegated', 'test-agent', %s, %s, 'auto', 'executed') RETURNING id",
        (uuid.uuid4(), agent_run_id, project),
    ).fetchone()[0]


def exists(db, table, row_id):
    return db.execute(f"SELECT count(*) FROM {table} WHERE id = %s", (row_id,)).fetchone()[0] == 1  # noqa: S608


def refused(db, error, sql, params=()):
    """SQL fails with ERROR, inside a savepoint (the test's transaction goes on)."""
    with pytest.raises(error), db.transaction():
        db.execute(sql, params)


# --- the tables ------------------------------------------------------------------------------------------------------


def test_the_tables_have_every_planned_column(db):
    columns = {
        table: {
            r[0]
            for r in db.execute(
                "SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = %s",
                (table,),
            )
        }
        for table in (*AGENT_TABLES, "mcp_actions")
    }
    assert columns["agent_definitions"] == {
        "name", "display_name", "description", "service_account", "run_permission", "builtin", "enabled",
        "paused_reason", "system_prompt", "prompt_template", "model", "temperature", "max_output_tokens", "input_kind",
        "input_builder", "toolsets", "write_policy", "allow_auto_after_untrusted_read", "output_schema",
        "output_handler", "transform_type", "transform_title", "chunking", "triggers", "limits", "budget", "created_at",
        "updated_at", "updated_by",
    }  # fmt: skip
    assert columns["agent_runs"] == {
        "id", "agent_name", "definition_snapshot", "trigger_type", "trigger_key", "parent_run_id", "depth", "batch_id",
        "started_by", "principal_user_id", "token_projects", "project", "object_id", "finding_id", "input", "output",
        "status", "attempt", "max_attempts", "priority", "next_attempt_at", "locked_by", "locked_until", "error_kind",
        "error", "usage", "tool_calls", "created_at", "started_at", "finished_at",
    }  # fmt: skip
    assert columns["agent_batches"] == {
        "id", "agent_name", "started_by", "principal_user_id", "token_projects", "project", "selection", "total",
        "status", "created_at",
    }  # fmt: skip
    assert columns["agent_spend"] == {"id", "agent_name", "run_id", "cost", "created_at"}
    assert columns["agent_global_pause"] == {"id", "paused", "reason", "updated_by", "updated_at"}
    assert "content_expired_at" in columns["mcp_actions"]


def test_a_definition_takes_its_defaults_and_its_updated_at_moves(db):
    db.execute("INSERT INTO agent_definitions (name, display_name, input_kind) VALUES ('t-agent', 'T', 'text')")
    row = db.execute(
        "SELECT run_permission, model, enabled, builtin, toolsets, write_policy, allow_auto_after_untrusted_read, "
        "input_builder, output_handler, chunking, triggers, limits, budget, updated_by, updated_at "
        "FROM agent_definitions WHERE name = 't-agent'"
    ).fetchone()
    assert row[:14] == (
        "agents:Run", "default", True, False, [], {}, False, "none", "none", {"mode": "none"}, [], {}, {}, None,
    )  # fmt: skip
    # The trigger sets updated_at on every change (to the transaction's time, whatever the update says)
    db.execute(
        "UPDATE agent_definitions SET system_prompt = 'p', updated_by = 'admin', updated_at = now() - interval '1 day' "
        "WHERE name = 't-agent'"
    )
    assert db.execute("SELECT updated_at = now() FROM agent_definitions WHERE name = 't-agent'").fetchone() == (True,)


def test_a_run_goes_with_its_file(db, world):
    on_file = run(db, world["project"], object_id=world["object_id"])
    on_finding = run(db, world["project"], finding_id=world["finding_id"])
    elsewhere = run(db, world["project"])
    db.execute("DELETE FROM files_enriched WHERE object_id = %s", (world["object_id"],))
    assert not exists(db, "agent_runs", on_file)
    assert not exists(db, "agent_runs", on_finding)  # the finding went with the file, and its run with it
    assert exists(db, "agent_runs", elsewhere)


def test_a_run_goes_with_its_finding(db, world):
    on_finding = run(db, world["project"], finding_id=world["finding_id"])
    on_file = run(db, world["project"], object_id=world["object_id"])
    db.execute("DELETE FROM findings WHERE finding_id = %s", (world["finding_id"],))
    assert not exists(db, "agent_runs", on_finding)
    assert exists(db, "agent_runs", on_file)


def test_deleting_a_run_keeps_its_actions_and_children_and_unlinks_them(db, world):
    parent = run(db, world["project"])
    child = run(db, world["project"], parent_run_id=parent, depth=1)
    action_id = action(db, world["project"], parent)
    db.execute("DELETE FROM agent_runs WHERE id = %s", (parent,))
    assert db.execute("SELECT parent_run_id FROM agent_runs WHERE id = %s", (child,)).fetchone() == (None,)
    assert db.execute("SELECT agent_run_id FROM mcp_actions WHERE id = %s", (action_id,)).fetchone() == (None,)


def test_an_action_can_only_name_a_run_that_exists(db, world):
    refused(db, ForeignKeyViolation, *_action_sql(world["project"], uuid.uuid4()))
    action(db, world["project"], None)  # no run: allowed, as for an outside client


def _action_sql(project, agent_run_id):
    sql = (
        "INSERT INTO mcp_actions (tool_name, arguments, summary, user_id, username, principal_kind, credential_kind, "
        "agent_run_id, project, policy, status) VALUES ('tag_file', '{}', 's', %s, 'u', 'user', 'session', %s, %s, "
        "'auto', 'executed')"
    )
    return sql, (uuid.uuid4(), agent_run_id, project)


def test_deleting_a_batch_detaches_its_runs_and_keeps_them(db, world):
    batch_id = batch(db, world["project"])
    in_batch = [run(db, world["project"], batch_id=batch_id, priority=2) for _ in range(2)]
    on_file = run(db, world["project"], batch_id=batch_id, priority=2, object_id=world["object_id"])
    db.execute("DELETE FROM agent_batches WHERE id = %s", (batch_id,))
    for run_id in (*in_batch, on_file):
        assert db.execute("SELECT batch_id FROM agent_runs WHERE id = %s", (run_id,)).fetchone() == (None,)


def test_a_trigger_key_makes_one_run_per_agent_and_many_runs_need_no_key(db, world):
    run(db, world["project"], trigger_type="finding", trigger_key="finding:1")
    refused(
        db,
        UniqueViolation,
        "INSERT INTO agent_runs (agent_name, definition_snapshot, trigger_type, trigger_key, started_by, "
        "principal_user_id) VALUES ('test-agent', '{}', 'finding', 'finding:1', 'trigger', %s)",
        (uuid.uuid4(),),
    )
    run(db, world["project"], agent_name="another-agent", trigger_type="finding", trigger_key="finding:1")
    for _ in range(3):
        run(db, world["project"])  # manual runs: no key
    assert db.execute("SELECT count(*) FROM agent_runs WHERE project = %s", (world["project"],)).fetchone()[0] == 5


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("status", "done"),
        ("priority", 3),
        ("priority", -1),
        ("error_kind", "oops"),
        ("attempt", -1),
        ("max_attempts", 0),
        ("depth", -1),
        ("project", " "),
        ("trigger_type", ""),
    ],
)
def test_a_run_refuses_bad_values(db, world, column, value):
    with pytest.raises(CheckViolation), db.transaction():
        run(db, world["project"], **{column: value})


def test_a_run_accepts_every_planned_status_priority_and_error_kind(db, world):
    for status in ("queued", "running", "succeeded", "failed", "cancelled", "budget_exceeded", "skipped"):
        run(db, world["project"], status=status)
    for priority in (0, 1, 2):
        run(db, world["project"], priority=priority)
    for kind in ("transient", "model", "limit", "tool", "internal", None):
        run(db, world["project"], error_kind=kind)


def test_a_run_never_has_more_attempts_than_allowed(db, world):
    run(db, world["project"], attempt=2, max_attempts=2)
    with pytest.raises(CheckViolation), db.transaction():
        run(db, world["project"], attempt=3, max_attempts=2)


def test_a_run_about_a_file_or_finding_has_a_project_and_one_about_neither_may_not(db, world):
    run(db, world["project"], project=None)  # text or report input
    with pytest.raises(CheckViolation), db.transaction():
        run(db, world["project"], project=None, object_id=world["object_id"])
    with pytest.raises(CheckViolation), db.transaction():
        run(db, world["project"], project=None, finding_id=world["finding_id"])


def test_a_run_needs_its_principal_and_starter(db, world):
    with pytest.raises(NotNullViolation), db.transaction():
        run(db, world["project"], principal_user_id=None)
    with pytest.raises(NotNullViolation), db.transaction():
        run(db, world["project"], started_by=None)


def test_a_run_may_name_an_agent_that_has_no_definition(db, world):
    """No foreign key to agent_definitions: a run keeps its snapshot when the definition is deleted."""
    db.execute("INSERT INTO agent_definitions (name, display_name, input_kind) VALUES ('gone-agent', 'G', 'text')")
    kept = run(db, world["project"], agent_name="gone-agent")
    db.execute("DELETE FROM agent_definitions WHERE name = 'gone-agent'")
    assert exists(db, "agent_runs", kept)


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("input_kind", "file"),
        ("name", "Not A Slug"),
        ("name", "-leading-dash"),
        ("display_name", " "),
        ("temperature", -0.5),
        ("max_output_tokens", 0),
        ("toolsets", "{}"),
        ("write_policy", "[]"),
        ("triggers", "{}"),
        ("limits", "[]"),
        ("budget", "[]"),
        ("chunking", "[]"),
    ],
)
def test_a_definition_refuses_bad_values(db, column, value):
    values = {"name": "t-agent", "display_name": "T", "input_kind": "text", column: value}
    names = ", ".join(values)
    marks = ", ".join(["%s"] * len(values))
    refused(db, CheckViolation, f"INSERT INTO agent_definitions ({names}) VALUES ({marks})", list(values.values()))  # noqa: S608


def test_a_definition_accepts_every_planned_input_kind(db):
    for kind in ("object_id", "finding_id", "source", "text", "report_data"):
        db.execute(
            "INSERT INTO agent_definitions (name, display_name, input_kind) VALUES (%s, 'T', %s)", (f"t-{kind}", kind)
        )


@pytest.mark.parametrize(("column", "value"), [("status", "paused"), ("total", -1), ("project", None)])
def test_a_batch_refuses_bad_values(db, world, column, value):
    with pytest.raises((CheckViolation, NotNullViolation)), db.transaction():
        batch(db, world["project"], **{column: value})


def test_spend_refuses_a_negative_cost_and_outlives_its_run(db, world):
    run_id = run(db, world["project"])
    db.execute("INSERT INTO agent_spend (agent_name, run_id, cost) VALUES ('test-agent', %s, 0.25)", (run_id,))
    db.execute("DELETE FROM agent_runs WHERE id = %s", (run_id,))
    assert db.execute("SELECT cost FROM agent_spend WHERE run_id = %s", (run_id,)).fetchone()[0] == pytest.approx(0.25)
    refused(db, CheckViolation, "INSERT INTO agent_spend (agent_name, cost) VALUES ('test-agent', -1)")


# --- access ----------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("table", AGENT_TABLES)
def test_the_api_role_can_neither_read_nor_write_the_agent_tables(table):
    with psycopg.connect(API_URL, autocommit=True) as conn:
        for sql in (f"SELECT count(*) FROM {table}", f"DELETE FROM {table}"):
            with pytest.raises(InsufficientPrivilege):
                conn.execute(sql)
        if table == "agent_spend":
            with pytest.raises(InsufficientPrivilege):
                conn.execute("SELECT nextval('agent_spend_id_seq')")


@pytest.mark.skipif(not MCP_URL, reason="set NEMESIS_TEST_POSTGRES_MCP_URL to run")
@pytest.mark.parametrize("table", AGENT_TABLES)
def test_the_sql_tools_role_cannot_read_the_agent_tables(table):
    with psycopg.connect(MCP_URL, autocommit=True) as conn, pytest.raises(InsufficientPrivilege):
        conn.execute(f"SELECT count(*) FROM {table}")


def test_the_global_pause_switch_is_one_row(db):
    db.execute("INSERT INTO agent_global_pause (paused, reason) VALUES (true, 'outage') ON CONFLICT (id) DO NOTHING")
    refused(db, CheckViolation, "INSERT INTO agent_global_pause (id, paused) VALUES (2, true)")


def test_the_agent_tables_have_row_level_security_and_no_policy(db):
    rows = db.execute(
        "SELECT c.relname, c.relrowsecurity, (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid) "
        "FROM pg_class c WHERE c.relname = ANY(%s) AND c.relnamespace = 'public'::regnamespace",
        (list(AGENT_TABLES),),
    ).fetchall()
    assert sorted(rows) == sorted((t, True, 0) for t in AGENT_TABLES)


# --- the Agent role: given to the agents' account once ---------------------------------------------------------------


def _account_role(db):
    return db.execute(
        "SELECT r.name FROM auth.users u LEFT JOIN auth.roles r ON r.id = u.role_id WHERE u.username = 'triage-agent'"
    ).fetchone()[0]


def _as_before_the_agent_role(db, account_role=None):
    """The database as it was before this release: no Agent role, and the account with ACCOUNT_ROLE (a name)."""
    service.sync_builtin_roles(db)  # the other built-in roles exist
    db.execute(
        "UPDATE auth.users SET role_id = (SELECT id FROM auth.roles WHERE name = %s) WHERE username = 'triage-agent'",
        (account_role,),
    )
    db.execute("DELETE FROM auth.roles WHERE name = 'Agent'")


def test_the_start_that_creates_the_agent_role_gives_it_to_the_agents_account(db):
    _as_before_the_agent_role(db)
    assert _account_role(db) is None

    service.sync_builtin_roles(db)

    assert _account_role(db) == "Agent"
    permissions = {
        r[0]
        for r in db.execute(
            "SELECT permission FROM auth.user_permissions up JOIN auth.users u ON u.id = up.user_id "
            "WHERE u.username = 'triage-agent'"
        )
    }
    assert permissions == {
        "files:Read", "findings:Read", "findings:Triage", "files:Annotate", "findings:Create", "transforms:Create",
        "projects:AccessAll",
    }  # fmt: skip


def test_a_removed_agent_role_stays_removed_across_starts(db):
    _as_before_the_agent_role(db)
    service.sync_builtin_roles(db)
    db.execute("UPDATE auth.users SET role_id = NULL WHERE username = 'triage-agent'")

    service.sync_builtin_roles(db)
    service.sync_builtin_roles(db)

    assert _account_role(db) is None


def test_a_role_an_administrator_chose_stays_across_starts(db):
    _as_before_the_agent_role(db)
    service.sync_builtin_roles(db)
    db.execute(
        "UPDATE auth.users SET role_id = (SELECT id FROM auth.roles WHERE name = 'Operator') "
        "WHERE username = 'triage-agent'"
    )

    service.sync_builtin_roles(db)

    assert _account_role(db) == "Operator"


def test_the_agent_role_does_not_replace_a_role_the_account_already_had(db):
    _as_before_the_agent_role(db, account_role="Operator")

    service.sync_builtin_roles(db)

    assert _account_role(db) == "Operator"
    assert db.execute("SELECT count(*) FROM auth.roles WHERE name = 'Agent' AND builtin").fetchone()[0] == 1


def test_the_agents_account_still_cannot_sign_in(db):
    _as_before_the_agent_role(db)
    service.sync_builtin_roles(db)
    assert service.login(db, "triage-agent", "anything", 1, "127.0.0.1") is None  # a service account: no sign-in
    row = db.execute(
        "SELECT kind, password_hash, oidc_subject, (SELECT count(*) FROM auth.api_tokens t WHERE t.user_id = u.id) "
        "FROM auth.users u WHERE username = 'triage-agent'"
    ).fetchone()
    assert row == ("service", None, None, 0)
