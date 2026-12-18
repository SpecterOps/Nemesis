"""What nemesis_agents, the agents service's database role (infra/postgres/01-schema.sql, "THE AGENTS SERVICE"), may
do, against a real Postgres (pg_support.py says how to run it): the agents' own tables, reads of what the dispatcher
and the builders read, the auth tables authenticating and minting take, and two functions. Nothing else: every other
change to Nemesis data goes through web-api's MCP tools.

The rest of this directory's Postgres tests run the service as this role too (pg_support.connect), which shows it needs
nothing more."""

from uuid import UUID, uuid4

import psycopg
import pytest
from agents import definitions
from agents.builtin import hooks as builtin
from agents.definitions import load_seed_files
from common.auth.agent_accounts import BUILTIN_AGENT_ACCOUNT
from common.auth.store import mint_delegated_token_async
from common.auth.tokens import WEB_API_AUDIENCE, token_hash
from common.models import TRIAGE_TEXT_MAX_LENGTH
from pg_support import (
    AGENTS_ROLE,
    PROJECT_A,
    PROJECT_B,
    add_account,
    close_project,
    connect_owner,
    definition,
    needs_postgres,
    owner,
    principal,
    store_definition,
)
from psycopg.types.json import Jsonb
from runner_support import claimed

pytestmark = [needs_postgres, pytest.mark.asyncio]

VALIDATOR = next(d for d in load_seed_files() if d.name == "finding-validator")


async def denied(conn, statement: str, params: tuple = ()) -> bool:
    """Whether CONN may not run STATEMENT (permission denied), in a transaction rolled back either way."""
    try:
        async with conn.transaction(force_rollback=True):
            await conn.execute(statement, params)
    except psycopg.errors.InsufficientPrivilege:
        return True
    return False


# --- who it is ---


async def test_the_service_connects_as_nemesis_agents_which_bypasses_nothing(world):
    cur = await world.conn.execute(
        "SELECT current_user, r.rolsuper, r.rolbypassrls, r.rolcreaterole, r.rolcreatedb "
        "FROM pg_roles r WHERE r.rolname = current_user"
    )
    assert await cur.fetchone() == (AGENTS_ROLE, False, False, False, False)


# --- what it reads ---

READABLE = [
    "SELECT count(*) FROM projects",
    "SELECT count(*) FROM files_enriched",
    "SELECT count(*) FROM findings",
    "SELECT count(*) FROM findings_triage_history",
    "SELECT count(*) FROM transforms",
    "SELECT id, agent_name FROM mcp_actions",
    # the file trigger: when a file's enrichment finished
    "SELECT object_id, status, start_time, runtime_seconds FROM workflows",
    "SELECT id, username, kind, disabled, password_must_change FROM auth.users",
    "SELECT count(*) FROM auth.roles",
    "SELECT count(*) FROM auth.effective_system_grants",
    "SELECT count(*) FROM auth.user_permissions",
    "SELECT count(*) FROM auth.project_access",
    "SELECT count(*) FROM auth.tool_settings",
    "SELECT count(*) FROM auth.project_tools",
    "SELECT count(*) FROM auth.delegated_tokens",
    "SELECT id, user_id, expires_at, revoked_at FROM auth.api_tokens",
    "SELECT auth.current_projects('findings:View')",
    "SELECT count(*) FROM agent_definitions",
    "SELECT count(*) FROM agent_runs",
    "SELECT count(*) FROM agent_batches",
    "SELECT count(*) FROM agent_spend",
    "SELECT count(*) FROM agent_global_pause",
]


@pytest.mark.parametrize("statement", READABLE)
async def test_it_reads_what_the_service_reads(world, statement):
    assert not await denied(world.conn, statement)


async def test_it_sees_every_projects_rows_where_it_reads(world):
    """Its own policies show it every row (the runner checks the run's principal first): the same rows as the owner."""
    for table in ("projects", "files_enriched", "findings", "findings_triage_history", "transforms"):
        counts = []
        for conn in (world.conn, owner(world.conn)):
            cur = await conn.execute(f"SELECT count(*) FROM {table}")  # noqa: S608  # a fixed table name
            counts.append((await cur.fetchone())[0])
        assert counts[0] == counts[1], table
    cur = await world.conn.execute(
        "SELECT project_id FROM findings WHERE finding_id = ANY(%s) ORDER BY project_id",
        ([world.finding_a, world.finding_b],),
    )
    assert [row[0] for row in await cur.fetchall()] == sorted([PROJECT_A, PROJECT_B])


UNREADABLE = [
    "SELECT arguments FROM mcp_actions",
    "SELECT summary FROM mcp_actions",
    "SELECT enrichments_success FROM workflows",
    "SELECT wf_id FROM workflows",
    "SELECT password_hash FROM auth.users",
    "SELECT email FROM auth.users",
    "SELECT token_sha256 FROM auth.api_tokens",
    "SELECT count(*) FROM auth.sessions",
    "SELECT count(*) FROM auth.cli_access_tokens",
    "SELECT count(*) FROM auth.grants",
    "SELECT count(*) FROM auth.connectors",
    "SELECT count(*) FROM auth.user_connections",
    "SELECT count(*) FROM files",
    "SELECT count(*) FROM plaintext_content",
    "SELECT count(*) FROM enrichments",
    "SELECT count(*) FROM project_keys",
    "SELECT count(*) FROM chromium.logins",
    "SELECT count(*) FROM dpapi.masterkeys",
]


@pytest.mark.parametrize("statement", UNREADABLE)
async def test_it_reads_nothing_else(world, statement):
    assert await denied(world.conn, statement)


# --- what it writes ---

WRITABLE_AGENT_TABLES = [
    "agent_definitions",
    "agent_runs",
    "agent_batches",
    "agent_spend",
    "agent_global_pause",
]


@pytest.mark.parametrize("table", WRITABLE_AGENT_TABLES)
async def test_it_writes_the_agents_tables(world, table):
    key = "name" if table == "agent_definitions" else "id"
    for statement in (
        f"UPDATE {table} SET {key} = {key} WHERE false",  # noqa: S608  # fixed table names
        f"DELETE FROM {table} WHERE false",  # noqa: S608
    ):
        assert not await denied(world.conn, statement), statement
    async with world.conn.transaction(force_rollback=True):
        await world.conn.execute("INSERT INTO agent_spend (agent_name, cost) VALUES ('agents-test', 0.1)")
        await world.conn.execute("INSERT INTO agent_global_pause (paused) VALUES (TRUE)")


NOT_WRITABLE = [
    "findings",
    "findings_triage_history",
    "transforms",
    "files_enriched",
    "files",
    "file_tags",
    "enrichments",
    "plaintext_content",
    "projects",
    "mcp_actions",
    "workflows",
    "project_keys",
    "auth.users",
    "auth.grants",
    "auth.roles",
    "auth.role_permissions",
    "auth.api_tokens",
    "auth.sessions",
    "auth.tool_settings",
    "auth.project_tools",
    "chromium.logins",
    "dpapi.masterkeys",
]


@pytest.mark.parametrize("table", NOT_WRITABLE)
async def test_it_may_not_insert_update_or_delete_anything_else(world, table):
    for statement in (
        f"INSERT INTO {table} DEFAULT VALUES",  # noqa: S608  # fixed table names
        f"UPDATE {table} SET project_id = project_id WHERE false"  # noqa: S608
        if table not in ("files", "file_tags", "projects", "project_keys") and not table.startswith("auth.")
        else f"DELETE FROM {table} WHERE false",  # noqa: S608
        f"DELETE FROM {table} WHERE false",  # noqa: S608
    ):
        assert await denied(world.conn, statement), statement


async def test_it_may_not_revoke_an_api_token_itself(world):
    """D17's revocation goes through agents.revoke_agent_account_tokens(), never a direct UPDATE."""
    assert await denied(world.conn, "UPDATE auth.api_tokens SET revoked_at = now() WHERE false")
    assert await denied(world.conn, "UPDATE auth.api_tokens SET last_used_at = now() WHERE false")
    assert await denied(world.conn, "UPDATE auth.users SET disabled = TRUE WHERE false")


async def test_it_mints_and_deletes_delegated_tokens(world):
    caller = principal(world.alice, "alice")
    token = await mint_delegated_token_async(world.conn, caller, WEB_API_AUDIENCE)
    cur = await world.conn.execute(
        "DELETE FROM auth.delegated_tokens WHERE token_sha256 = %s RETURNING user_id", (token_hash(token),)
    )
    assert await cur.fetchone() == (world.alice,)
    assert await denied(world.conn, "UPDATE auth.delegated_tokens SET expires_at = now() WHERE false")


# --- the failure handler's function: agents.record_triage_failure ---


async def stored_triage_run(
    conn,
    finding_id: int | None,
    *,
    status: str = "failed",
    started_by: str = "trigger",
    service_account: str | None = "agents-test-svc",
    output_handler: str = "triage",
    project_id: UUID = PROJECT_A,
) -> UUID:
    """A run of the finding-validator (its snapshot naming SERVICE_ACCOUNT and OUTPUT_HANDLER), in STATUS."""
    snapshot = {**VALIDATOR.model_dump(), "service_account": service_account, "output_handler": output_handler}
    run_id = uuid4()
    await conn.execute(
        "INSERT INTO agent_runs (id, agent_name, definition_snapshot, trigger_type, started_by, principal_user_id, "
        "project_id, finding_id, status, attempt) VALUES (%s, 'finding-validator', %s, 'finding', %s, %s, %s, %s, %s, 1)",
        (run_id, Jsonb(snapshot), started_by, uuid4(), project_id, finding_id, status),
    )
    return run_id


async def record(conn, run_id: UUID, explanation: str = "Validation error: boom") -> int | None:
    cur = await conn.execute("SELECT agents.record_triage_failure(%s, %s)", (run_id, explanation))
    return (await cur.fetchone())[0]


async def entries(conn, finding_id: int) -> list[dict]:
    cur = await owner(conn).execute(
        "SELECT id, username, value, explanation, confidence, true_positive_context, automated, action_id, alerted_at "
        "FROM findings_triage_history WHERE finding_id = %s ORDER BY id",
        (finding_id,),
    )
    names = [c.name for c in cur.description]
    return [dict(zip(names, row, strict=True)) for row in await cur.fetchall()]


async def test_a_failed_triage_run_gets_one_not_triaged_entry(world):
    run_id = await stored_triage_run(world.conn, world.finding_a)
    entry = await record(world.conn, run_id)
    assert entry is not None
    [row] = await entries(world.conn, world.finding_a)
    assert row == {
        "id": entry,
        "username": "agents-test-svc",
        "value": "not_triaged",
        "explanation": "Validation error: boom",
        "confidence": 0.0,
        "true_positive_context": None,
        "automated": True,  # alerting claims it (alerting.claim_triaged_findings): the held alert goes out
        "action_id": None,
        "alerted_at": None,
    }
    cur = await world.conn.execute("SELECT triage_failure_id FROM agent_runs WHERE id = %s", (run_id,))
    assert await cur.fetchone() == (entry,)
    # the finding now reads as triaged (the trigger's latest-triage columns)
    cur = await owner(world.conn).execute(
        "SELECT triage_id, triage_value, triage_automated FROM findings WHERE finding_id = %s", (world.finding_a,)
    )
    assert await cur.fetchone() == (entry, "not_triaged", True)


async def test_only_once_per_run(world):
    run_id = await stored_triage_run(world.conn, world.finding_a)
    assert await record(world.conn, run_id) is not None
    assert await record(world.conn, run_id) is None
    assert len(await entries(world.conn, world.finding_a)) == 1


async def test_a_run_refused_for_budget_gets_one_too(world):
    run_id = await stored_triage_run(world.conn, world.finding_a, status="budget_exceeded")
    assert await record(world.conn, run_id) is not None


async def test_an_unknown_run_gets_nothing(world):
    assert await record(world.conn, uuid4()) is None
    assert await entries(world.conn, world.finding_a) == []


@pytest.mark.parametrize("status", ["queued", "running", "succeeded", "cancelled", "skipped"])
async def test_a_run_that_did_not_fail_gets_nothing(world, status):
    run_id = await stored_triage_run(world.conn, world.finding_a, status=status)
    assert await record(world.conn, run_id) is None
    assert await entries(world.conn, world.finding_a) == []


@pytest.mark.parametrize("handler", ["transform", "none", "credential_analysis"])
async def test_a_run_of_another_handler_gets_nothing(world, handler):
    run_id = await stored_triage_run(world.conn, world.finding_a, output_handler=handler)
    assert await record(world.conn, run_id) is None
    assert await entries(world.conn, world.finding_a) == []


async def test_a_run_without_a_finding_gets_nothing(world):
    run_id = await stored_triage_run(world.conn, None)
    assert await record(world.conn, run_id) is None
    cur = await owner(world.conn).execute(
        "SELECT count(*) FROM findings_triage_history WHERE project_id = %s", (PROJECT_A,)
    )
    assert await cur.fetchone() == (0,)


async def test_a_run_whose_mcp_action_already_triaged_the_finding_gets_nothing(world):
    """It called triage_finding (the entry carries the action's id) and failed afterwards: the finding is triaged."""
    run_id = await stored_triage_run(world.conn, world.finding_a)
    cur = await owner(world.conn).execute(
        "INSERT INTO mcp_actions (tool_name, arguments, summary, user_id, username, principal_kind, credential_kind, "
        "project_id, policy, status, agent_name, agent_run_id) VALUES ('triage_finding', '{}', 's', %s, "
        "'agents-test-svc', 'service', 'delegated', %s, 'auto', 'executed', 'finding-validator', %s) RETURNING id",
        (uuid4(), PROJECT_A, run_id),
    )
    action_id = (await cur.fetchone())[0]
    await owner(world.conn).execute(
        "INSERT INTO findings_triage_history (finding_id, username, value, explanation, automated, action_id) "
        "VALUES (%s, 'agents-test-svc', 'true_positive', 'e', TRUE, %s)",
        (world.finding_a, action_id),
    )
    assert await record(world.conn, run_id) is None
    assert [row["value"] for row in await entries(world.conn, world.finding_a)] == ["true_positive"]


async def test_another_runs_entry_does_not_count(world):
    """An entry of the finding from another run, or a person's, is not this run's: it still gets its own."""
    await owner(world.conn).execute(
        "INSERT INTO findings_triage_history (finding_id, username, value, explanation, automated) "
        "VALUES (%s, 'agents-test-person', 'needs_review', 'e', FALSE)",
        (world.finding_a,),
    )
    first = await stored_triage_run(world.conn, world.finding_a)
    second = await stored_triage_run(world.conn, world.finding_a)
    assert await record(world.conn, first) is not None
    assert await record(world.conn, second) is not None
    assert len(await entries(world.conn, world.finding_a)) == 3


@pytest.mark.parametrize(
    ("started_by", "service_account", "username"),
    [
        ("trigger", "agents-test-svc", "agents-test-svc"),  # a triggered run: its agent's service account
        ("trigger", None, BUILTIN_AGENT_ACCOUNT),  # none named: triage-agent, as before
        ("trigger", "", BUILTIN_AGENT_ACCOUNT),
        ("agents-test-alice", "agents-test-svc", "agents-test-alice"),  # started by a person: theirs
    ],
)
async def test_the_entry_takes_the_username_the_hooks_name(world, started_by, service_account, username):
    run_id = await stored_triage_run(
        world.conn, world.finding_a, started_by=started_by, service_account=service_account
    )
    await record(world.conn, run_id)
    [row] = await entries(world.conn, world.finding_a)
    assert row["username"] == username
    # the rule of agents/builtin/hooks.py triage_username, which the function applies in SQL
    run = claimed(
        VALIDATOR.model_copy(update={"service_account": service_account or None}),
        started_by=started_by,
        finding_id=world.finding_a,
    )
    assert builtin.triage_username(run) == username


async def test_the_explanation_is_cut_to_the_column(world):
    run_id = await stored_triage_run(world.conn, world.finding_a)
    await record(world.conn, run_id, "x" * (TRIAGE_TEXT_MAX_LENGTH + 10))
    [row] = await entries(world.conn, world.finding_a)
    assert row["explanation"] == "x" * TRIAGE_TEXT_MAX_LENGTH


async def test_a_closed_project_takes_no_entry(world):
    run_id = await stored_triage_run(world.conn, world.finding_a)
    await close_project(world.conn, PROJECT_A)
    with pytest.raises(psycopg.Error) as refused:
        await record(world.conn, run_id)
    assert refused.value.sqlstate == "NM001"  # the schema's fence (reject_closed_project)


@pytest.mark.parametrize("role", ["nemesis_api", "nemesis_alerting"])
async def test_no_other_role_may_call_the_agents_functions(world, role):
    run_id = await stored_triage_run(world.conn, world.finding_a)
    async with connect_owner() as conn:
        for statement, params in (
            ("SELECT agents.record_triage_failure(%s, 'x')", (run_id,)),
            ("SELECT * FROM agents.revoke_agent_account_tokens()", ()),
            ("SELECT agents.approved_run_agent_action(1, %s, %s, %s, 'x')", (run_id, uuid4(), PROJECT_A)),
            ("SELECT * FROM agents.waiting_action_counts()", ()),
        ):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                async with conn.transaction():
                    await conn.execute(f"SET LOCAL ROLE {role}")
                    await conn.execute(statement, params)
        cur = await conn.execute(
            "SELECT has_function_privilege('public', 'agents.record_triage_failure(uuid, text)', 'EXECUTE'), "
            "has_function_privilege('public', 'agents.revoke_agent_account_tokens()', 'EXECUTE'), "
            "has_function_privilege('public', 'agents.approved_run_agent_action(bigint, uuid, uuid, uuid, text)', "
            "'EXECUTE'), has_function_privilege('public', 'agents.waiting_action_counts()', 'EXECUTE')"
        )
        assert await cur.fetchone() == (False, False, False, False)
    assert await entries(world.conn, world.finding_a) == []


# --- D17: agents.revoke_agent_account_tokens ---


async def add_token(conn, user_id: UUID) -> UUID:
    cur = await owner(conn).execute(
        "INSERT INTO auth.api_tokens (token_sha256, user_id, name) VALUES (%s, %s, 'tool') RETURNING id",
        (uuid4().hex + uuid4().hex, user_id),
    )
    return (await cur.fetchone())[0]


async def test_revocation_reaches_the_agents_service_accounts_only(world):
    svc = await add_account(world.conn, "named-svc")
    person = await add_account(world.conn, "named-person", kind="user")
    bystander = await add_account(world.conn, "bystander-svc")
    for name in ("named-svc", "named-person"):
        await store_definition(world.conn, definition(name, service_account=f"agents-test-{name}"))
    tokens = {user: await add_token(world.conn, user) for user in (svc, person, bystander)}
    revoked = await definitions.revoke_agent_account_tokens(world.conn)
    assert ("agents-test-named-svc", tokens[svc]) in revoked
    cur = await owner(world.conn).execute(
        "SELECT user_id FROM auth.api_tokens WHERE id = ANY(%s) AND revoked_at IS NULL", (list(tokens.values()),)
    )
    # a person named as an agent's account keeps their tokens (no run acts as a person: the dispatcher refuses it)
    assert {row[0] for row in await cur.fetchall()} == {person, bystander}


# --- web-api's approval header: agents.approved_run_agent_action ---


async def test_the_service_may_ask_whether_an_action_is_an_approved_run_agent_but_not_read_its_arguments(world):
    """A yes or no, for run_agent's approval header (agents/main.py _parent); the arguments stay unreadable."""
    cur = await world.conn.execute(
        "SELECT agents.approved_run_agent_action(%s, %s, %s, %s, 'x')", (2**62, uuid4(), uuid4(), PROJECT_A)
    )
    assert await cur.fetchone() == (False,)
    assert await denied(world.conn, "SELECT arguments FROM mcp_actions")
    assert await denied(world.conn, "SELECT status, user_id, agent_run_id FROM mcp_actions")
