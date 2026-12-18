"""The alerting schema (infra/postgres/01-schema.sql, "THE ALERTING SERVICE"): what nemesis_alerting may do.

The first test reads the file. The others need a real Postgres: NEMESIS_TEST_POSTGRES_DSN, the database owner's DSN
of a throwaway "enrichment" database with infra/postgres/01-schema.sql loaded (see
libs/file_enrichment_modules/tests/test_chromium_upserts_keep_decrypted_postgres.py for a docker command). They set
nemesis_alerting's password and log in as it.
"""

import json
import os
import re
import secrets
import uuid
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import asyncpg
import pytest
import pytest_asyncio
from common.workspaces import ALERTS

SCHEMA = Path(__file__).resolve().parents[3] / "infra/postgres/01-schema.sql"
DSN = os.getenv("NEMESIS_TEST_POSTGRES_DSN")
needs_postgres = pytest.mark.skipif(not DSN, reason="NEMESIS_TEST_POSTGRES_DSN not set")


@pytest.mark.skipif(not SCHEMA.is_file(), reason="not in a Nemesis checkout")
def test_the_switch_is_the_alerts_tool():
    section = SCHEMA.read_text().split("-- THE ALERTING SERVICE", 1)[1].split("-- WHO MAY DO WHAT", 1)[0]
    assert set(re.findall(r"\.tool = '([^']+)'", section)) == {ALERTS.name}


@pytest_asyncio.fixture
async def db():
    """(owner connection, nemesis_alerting connection, the 'on' project, the 'off' project); the rows are removed."""
    assert DSN is not None
    owner = await asyncpg.connect(DSN)
    password = secrets.token_hex(16)
    await owner.execute(f"ALTER ROLE nemesis_alerting WITH PASSWORD '{password}'")
    parts = urlsplit(DSN)
    netloc = f"nemesis_alerting:{password}@{parts.hostname}" + (f":{parts.port}" if parts.port else "")
    role = await asyncpg.connect(urlunsplit(parts._replace(netloc=netloc)))
    on, off = uuid.uuid4(), uuid.uuid4()
    await owner.execute("INSERT INTO projects (id, name) VALUES ($1, $3), ($2, $4)", on, off, f"on-{on}", f"off-{off}")
    await owner.execute(
        "INSERT INTO auth.tool_settings (tool, enabled) VALUES ($1, true) "
        "ON CONFLICT (tool) DO UPDATE SET enabled = true",
        ALERTS.name,
    )
    await owner.execute(
        "INSERT INTO auth.project_tools (project_id, tool, enabled) VALUES ($1, $2, true)", on, ALERTS.name
    )
    for project in (on, off):
        oid = uuid.uuid4()
        await owner.execute(
            "INSERT INTO files_enriched (object_id, agent_id, source, project_id, timestamp, path, file_name, size,"
            " magic_type, mime_type, is_plaintext, is_container, hashes)"
            " VALUES ($1, 'a', 's', $2, now(), '/p/f', 'f', 1, 'm', 't', true, false, '{}')",
            oid,
            project,
        )
        await owner.execute(
            "INSERT INTO files_feedback (object_id, project_id, username, missing_parser) VALUES ($1, $2, 'u', true)",
            oid,
            project,
        )
        finding = await owner.fetchval(
            "INSERT INTO findings (finding_name, category, severity, object_id, project_id, origin_type, origin_name,"
            " raw_data, data) VALUES ('f', 'credential', 7, $1, $2, 'enrichment_module', 'm', '{}', '{}')"
            " RETURNING finding_id",
            oid,
            project,
        )
        await owner.execute(
            "INSERT INTO findings_triage_history (finding_id, project_id, username, automated, value)"
            " VALUES ($1, $2, 'llm', true, 'true_positive'), ($1, $2, 'person', false, 'false_positive')",
            finding,
            project,
        )
    yield owner, role, on, off
    await role.close()
    await owner.execute("SET session_replication_role = replica")  # no fence: a test closes a project
    await owner.execute("UPDATE findings SET triage_id = NULL WHERE project_id = ANY($1::uuid[])", [on, off])
    for table in ("findings_triage_history", "findings", "files_feedback", "files_enriched", "auth.project_tools"):
        await owner.execute(f"DELETE FROM {table} WHERE project_id = ANY($1::uuid[])", [on, off])  # noqa: S608
    await owner.execute("DELETE FROM projects WHERE id = ANY($1::uuid[])", [on, off])
    await owner.close()


@needs_postgres
@pytest.mark.asyncio
async def test_the_role_reads_no_table(db):
    _, role, _, _ = db
    for table in (
        "public.projects",
        "auth.project_alert_settings",
        "public.findings",
        "public.files_feedback",
        "auth.project_alert_destinations",
        "auth.deployment_alert_destinations",
    ):
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            await role.fetch(f"SELECT * FROM {table} LIMIT 1")  # noqa: S608


@needs_postgres
@pytest.mark.asyncio
async def test_a_projects_alert_filters_are_handed_over(db):
    owner, role, on, off = db
    try:
        await owner.execute(
            "INSERT INTO auth.project_alert_settings (project_id, minimum_severity, category_excluded) "
            "VALUES ($1, 7, '{misc}')",
            on,
        )
        row = await role.fetchrow("SELECT * FROM alerting.alert_settings($1)", on)
        assert (row["minimum_severity"], row["category_excluded"], row["llm_triage_values_to_alert"]) == (
            7,
            ["misc"],
            ["true_positive"],
        )
        assert await role.fetchrow("SELECT * FROM alerting.alert_settings($1)", off) is None
        with pytest.raises(asyncpg.CheckViolationError):
            await owner.execute(
                "INSERT INTO auth.project_alert_settings (project_id, llm_triage_values_to_alert) VALUES ($1, '{x}')",
                off,
            )
    finally:
        await owner.execute("DELETE FROM auth.project_alert_settings WHERE project_id = ANY($1::uuid[])", [on, off])


@needs_postgres
@pytest.mark.asyncio
async def test_the_deployment_destination_is_handed_over_by_purpose(db):
    owner, role, _, _ = db
    saved = await owner.fetch("SELECT * FROM auth.deployment_alert_destinations")
    await owner.execute("DELETE FROM auth.deployment_alert_destinations")
    try:
        await owner.execute(
            "INSERT INTO auth.deployment_alert_destinations (purpose, provider, apprise_url)"
            " VALUES ('alerts', 'discord', 'discord://1/x')"
        )
        assert await role.fetchval("SELECT alerting.deployment_destination('alerts')") == "discord://1/x"
        assert await role.fetchval("SELECT alerting.deployment_destination('feedback')") is None
        with pytest.raises(asyncpg.CheckViolationError):
            await owner.execute(
                "INSERT INTO auth.deployment_alert_destinations (purpose, provider, apprise_url)"
                " VALUES ('other', 'discord', 'discord://1/x')"
            )
    finally:
        await owner.execute("DELETE FROM auth.deployment_alert_destinations")
        for row in saved:
            await owner.execute(
                "INSERT INTO auth.deployment_alert_destinations VALUES ($1, $2, $3, $4, $5)", *row.values()
            )


@needs_postgres
@pytest.mark.asyncio
async def test_only_projects_with_alerts_on_are_handed_over(db):
    owner, role, on, off = db
    assert await role.fetchval("SELECT alerting.alerts_on($1)", on) is True
    assert await role.fetchval("SELECT alerting.alerts_on($1)", off) is False
    assert await role.fetchval("SELECT alerting.project_name($1)", on) == f"on-{on}"
    assert await role.fetchval("SELECT alerting.project_name($1)", off) is None

    feedback = [
        r for r in await role.fetch("SELECT * FROM alerting.pending_feedback(100)") if r["project_id"] in (on, off)
    ]
    assert [r["project_id"] for r in feedback] == [on]
    # The other project's feedback is handled: never sent, never handed over
    assert await owner.fetchval("SELECT alert_sent FROM files_feedback WHERE project_id = $1", off) is True
    assert await role.fetchval("SELECT alerting.mark_feedback_sent($1)", feedback[0]["object_id"]) is True
    assert await role.fetchval("SELECT alerting.mark_feedback_sent($1)", feedback[0]["object_id"]) is False

    claimed = [
        r
        for r in await role.fetch("SELECT * FROM alerting.claim_triaged_findings(100)")
        if r["project_id"] in (on, off)
    ]
    assert [r["project_id"] for r in claimed] == [on]
    assert [
        r
        for r in await role.fetch("SELECT * FROM alerting.claim_triaged_findings(100)")
        if r["project_id"] in (on, off)
    ] == []
    # Both projects' LLM entries are claimed (each once); a person's triage is never alerted on
    rows = await owner.fetch(
        "SELECT automated, alerted_at IS NOT NULL AS claimed FROM findings_triage_history WHERE project_id = ANY($1::uuid[])",
        [on, off],
    )
    assert sorted((r["automated"], r["claimed"]) for r in rows) == [
        (False, False),
        (False, False),
        (True, True),
        (True, True),
    ]


@needs_postgres
@pytest.mark.asyncio
async def test_a_closed_projects_rows_are_left_alone(db):
    owner, role, _, off = db
    await owner.execute("UPDATE projects SET state = 'expunging_raw' WHERE id = $1", off)
    await role.fetch("SELECT * FROM alerting.pending_feedback(100)")
    await role.fetch("SELECT * FROM alerting.claim_triaged_findings(100)")
    assert await owner.fetchval("SELECT alert_sent FROM files_feedback WHERE project_id = $1", off) is False
    assert (
        await owner.fetchval(
            "SELECT count(*) FROM findings_triage_history WHERE project_id = $1 AND alerted_at IS NOT NULL", off
        )
        == 0
    )


@needs_postgres
@pytest.mark.asyncio
async def test_an_untriaged_finding_is_handed_over_while_its_alert_is_owed(db):
    """alerting.untriaged_finding: what a cancelled triage run's finding is read through."""
    owner, role, on, off = db
    raw = (
        '{"match": {"rule_name": "AWS", "rule_id": "np.aws.6", "snippet": "secret",'
        ' "validation_result": {"status": "valid", "detail": "x"}}}'
    )
    ids = {}
    for project in (on, off):
        oid = await owner.fetchval("SELECT object_id FROM files_enriched WHERE project_id = $1", project)
        ids[project] = await owner.fetchval(
            "INSERT INTO findings (finding_name, category, severity, object_id, project_id, origin_type, origin_name,"
            " raw_data, data) VALUES ('titus_secret', 'credential', 7, $1, $2, 'enrichment_module', 'titus', $3, '{}')"
            " RETURNING finding_id",
            oid,
            project,
            raw,
        )

    row = await role.fetchrow("SELECT * FROM alerting.untriaged_finding($1)", ids[on])
    assert (row["finding_id"], row["finding_name"], row["category"], row["severity"]) == (
        ids[on],
        "titus_secret",
        "credential",
        7,
    )
    assert (row["project_id"], row["file_path"], row["origin_name"]) == (on, "/p/f", "titus")
    # Only what the alert says of the match: not the secret
    assert json.loads(row["raw_data"]) == {
        "match": {"rule_name": "AWS", "rule_id": "np.aws.6", "validation_result": {"status": "valid"}}
    }
    # A project whose alerts are off, and a finding that isn't there
    assert await role.fetchrow("SELECT * FROM alerting.untriaged_finding($1)", ids[off]) is None
    assert await role.fetchrow("SELECT * FROM alerting.untriaged_finding($1)", -1) is None

    # Queued for triage again: the run alerts when it ends
    run = await owner.fetchval(
        "INSERT INTO agent_runs (agent_name, definition_snapshot, trigger_type, started_by, principal_user_id,"
        " project_id, finding_id) VALUES ('finding-validator', $3, 'manual', 'u', gen_random_uuid(), $1, $2)"
        " RETURNING id",
        on,
        ids[on],
        json.dumps({"output_handler": "triage"}),
    )
    assert await role.fetchrow("SELECT * FROM alerting.untriaged_finding($1)", ids[on]) is None
    await owner.execute(
        "UPDATE agent_runs SET definition_snapshot = $2 WHERE id = $1", run, '{"output_handler":"text"}'
    )
    assert await role.fetchrow("SELECT * FROM alerting.untriaged_finding($1)", ids[on]) is not None
    await owner.execute("UPDATE agent_runs SET status = 'cancelled' WHERE id = $1", run)
    assert await role.fetchrow("SELECT * FROM alerting.untriaged_finding($1)", ids[on]) is not None

    # Triaged since: that triage alerts by itself
    await owner.execute(
        "INSERT INTO findings_triage_history (finding_id, project_id, username, automated, value)"
        " VALUES ($1, $2, 'person', false, 'true_positive')",
        ids[on],
        on,
    )
    assert await role.fetchrow("SELECT * FROM alerting.untriaged_finding($1)", ids[on]) is None
