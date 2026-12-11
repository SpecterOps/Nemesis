"""Triage consensus counts only the built-in triage agent's decisions: automated entries without an action_id.
Triage written through the MCP server (automated, with the action_id of its MCP action) must not count, so a model
steered by file text can't spread a decision to a file's other findings (agents.findings_db).

The SQL tests need a real Postgres: NEMESIS_TEST_POSTGRES_DSN, the database owner's DSN of a throwaway "enrichment"
database with infra/postgres/01-schema.sql loaded (see
libs/file_enrichment_modules/tests/test_chromium_upserts_keep_decrypted_postgres.py for a docker command)."""

import os
import uuid

import psycopg
import pytest
from agents.findings_db import (
    check_triage_consensus,
    consensus,
    finding_details,
    insert_triage,
    pending_finding_ids,
)

OBJECT_ID = "11111111-1111-1111-1111-111111111111"
DSN = os.getenv("NEMESIS_TEST_POSTGRES_DSN")
needs_postgres = pytest.mark.skipif(not DSN, reason="NEMESIS_TEST_POSTGRES_DSN not set")


def test_three_matching_decisions_are_a_consensus():
    assert consensus(["false_positive"] * 3, OBJECT_ID, 3) == {
        "has_consensus": True,
        "decision": "false_positive",
        "count": 3,
    }


@pytest.mark.parametrize(
    "decisions",
    [
        ["true_positive", "true_positive", "false_positive"],
        ["needs_review"] * 3,
        ["not_triaged", "error", "true_positive"],
        [],
    ],
)
def test_no_consensus(decisions):
    assert consensus(decisions, OBJECT_ID, 3) is None


def test_a_failed_query_is_no_consensus():
    assert check_triage_consensus("postgresql://nobody@127.0.0.1:1/none?connect_timeout=1", OBJECT_ID) is None


@pytest.fixture
def file():
    """(owner DSN, a file's object_id); its rows are removed."""
    assert DSN is not None
    project, object_id = uuid.uuid4(), uuid.uuid4()
    with psycopg.connect(DSN, autocommit=True) as conn:
        conn.execute("INSERT INTO projects (id, name) VALUES (%s, %s)", (project, f"consensus-{project}"))
        conn.execute(
            "INSERT INTO files_enriched (object_id, agent_id, source, project_id, timestamp, path, file_name, size,"
            " magic_type, mime_type, is_plaintext, is_container, hashes)"
            " VALUES (%s, 'a', 's', %s, now(), '/share/f.txt', 'f.txt', 1, 'm', 't', true, false, '{}')",
            (object_id, project),
        )
    yield DSN, object_id
    with psycopg.connect(DSN, autocommit=True) as conn:
        conn.execute("SET session_replication_role = replica")  # mcp_actions' guards
        conn.execute("UPDATE findings SET triage_id = NULL WHERE project_id = %s", (project,))
        for table in ("findings_triage_history", "mcp_actions", "findings", "files_enriched"):
            conn.execute(f"DELETE FROM {table} WHERE project_id = %s", (project,))  # noqa: S608
        conn.execute("DELETE FROM projects WHERE id = %s", (project,))


def add_finding(dsn: str, object_id, category: str = "credential") -> int:
    with psycopg.connect(dsn, autocommit=True) as conn:
        row = conn.execute(
            "INSERT INTO findings (finding_name, category, severity, object_id, origin_type, origin_name,"
            " raw_data, data) VALUES (%s, %s, 7, %s, 'enrichment_module', 'm', '{}', '{}')"
            " RETURNING finding_id",
            (f"f-{uuid.uuid4()}", category, object_id),
        ).fetchone()
    assert row is not None
    return row[0]


def mcp_triage(dsn: str, finding_id: int, value: str) -> None:
    """An entry the MCP server's triage_finding wrote for an outside client."""
    with psycopg.connect(dsn, autocommit=True) as conn:
        action = conn.execute(
            "INSERT INTO mcp_actions (tool_name, arguments, summary, user_id, username, principal_kind,"
            " credential_kind, project_id, policy, status)"
            " SELECT 'triage_finding', '{}', 's', gen_random_uuid(), 'someone', 'user', 'api', project_id, 'auto',"
            " 'executed' FROM findings WHERE finding_id = %s RETURNING id",
            (finding_id,),
        ).fetchone()
        assert action is not None
        conn.execute(
            "INSERT INTO findings_triage_history (finding_id, username, automated, value, action_id)"
            " VALUES (%s, 'someone', true, %s, %s)",
            (finding_id, value, action[0]),
        )


def agent_triage(dsn: str, finding_id: int, value: str) -> None:
    insert_triage(dsn, finding_id, "triage-agent", value, "why", 0.9, None)


@needs_postgres
def test_the_built_in_agents_decisions_reach_consensus(file):
    dsn, object_id = file
    for _ in range(3):
        agent_triage(dsn, add_finding(dsn, object_id), "false_positive")
    assert check_triage_consensus(dsn, object_id) == {"has_consensus": True, "decision": "false_positive", "count": 3}


@needs_postgres
def test_mcp_triage_never_counts(file):
    dsn, object_id = file
    findings = [add_finding(dsn, object_id) for _ in range(3)]
    for finding in findings[:2]:
        agent_triage(dsn, finding, "true_positive")
    mcp_triage(dsn, findings[2], "true_positive")
    assert check_triage_consensus(dsn, object_id) is None


@needs_postgres
def test_the_latest_decision_of_the_agent_counts(file):
    """A newer MCP entry does not hide the agent's own decision; a newer agent decision replaces its older one."""
    dsn, object_id = file
    for _ in range(3):
        finding = add_finding(dsn, object_id)
        agent_triage(dsn, finding, "true_positive")
        agent_triage(dsn, finding, "false_positive")
        mcp_triage(dsn, finding, "true_positive")
    assert check_triage_consensus(dsn, object_id)["decision"] == "false_positive"


@needs_postgres
def test_a_persons_triage_never_counts(file):
    dsn, object_id = file
    with psycopg.connect(dsn, autocommit=True) as conn:
        for _ in range(3):
            conn.execute(
                "INSERT INTO findings_triage_history (finding_id, username, automated, value)"
                " VALUES (%s, 'person', false, 'false_positive')",
                (add_finding(dsn, object_id),),
            )
    assert check_triage_consensus(dsn, object_id) is None


@needs_postgres
@pytest.mark.asyncio
async def test_only_untriaged_findings_of_triaged_categories_are_pending(file):
    dsn, object_id = file
    new, older, hashed, triaged = (
        add_finding(dsn, object_id),
        add_finding(dsn, object_id),
        add_finding(dsn, object_id, "extracted_hash"),
        add_finding(dsn, object_id),
    )
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute("UPDATE findings SET created_at = now() - interval '1 hour' WHERE finding_id = %s", (older,))
    agent_triage(dsn, triaged, "true_positive")

    pending = [f for f in await pending_finding_ids(dsn, [], 1000) if f in (new, older, hashed, triaged)]
    assert pending == [new, older]
    assert older not in await pending_finding_ids(dsn, [older], 1000)

    details = await finding_details(dsn, new)
    assert details is not None
    assert (details["object_id"], details["file_path"], details["category"]) == (
        object_id,
        "/share/f.txt",
        "credential",
    )
    assert await finding_details(dsn, -1) is None
