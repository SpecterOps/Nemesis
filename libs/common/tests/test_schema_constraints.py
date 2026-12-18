"""The schema enforces the same rules as the Python writers, so Hasura/frontend/notebook writes can't bypass them."""

import re
from pathlib import Path

import pytest
from common.models import FindingCategory, FindingOrigin

REPO = Path(__file__).resolve().parents[3]
SCHEMA = (REPO / "infra/postgres/01-schema.sql").read_text()
SCHEMA_DIR = REPO / "infra/postgres"
HELM_SCHEMA = REPO / "k8s/helm/nemesis/files/01-schema.sql"


def table_columns(table: str) -> dict[str, str]:
    """Column name -> full definition (multi-line CHECKs joined) for a CREATE TABLE in the schema."""
    match = re.search(rf"CREATE TABLE (?:IF NOT EXISTS )?{re.escape(table)} \((.*?)\n\);", SCHEMA, re.S)
    assert match, f"table {table} not found"
    columns: dict[str, str] = {}
    current = None
    for line in match.group(1).splitlines():
        if not line.strip() or line.strip().startswith("--"):
            continue
        head = re.match(r"    ([a-z_]+) ", line)
        if head and head.group(1) not in {"unique", "foreign", "primary", "check", "constraint"}:
            current = head.group(1)
            columns[current] = line.strip()
        elif current and (line.startswith("        ") or line.strip().startswith(")")):
            columns[current] += " " + line.strip()
        else:
            current = None
    return columns


def check_values(definition: str) -> set[str]:
    match = re.search(r"CHECK \([a-z_]+ IN \((.*?)\)\)", definition, re.S)
    assert match, definition
    return set(re.findall(r"'([a-z_]+)'", match.group(1)))


TRIAGE_VALUES = {"true_positive", "false_positive", "needs_review", "not_triaged", "error"}


def test_finding_enums_match_python():
    columns = table_columns("findings")
    assert check_values(columns["category"]) == {c.value for c in FindingCategory}
    assert check_values(columns["origin_type"]) == {o.value for o in FindingOrigin}
    assert "CHECK (severity BETWEEN 0 AND 10)" in columns["severity"]


def test_triage_values_checked_on_history_and_denormalized_copy():
    assert check_values(table_columns("findings_triage_history")["value"]) == TRIAGE_VALUES
    triage_value = table_columns("findings")["triage_value"]
    assert check_values(triage_value) == TRIAGE_VALUES
    assert "NOT NULL" not in triage_value  # NULL until first triage


def test_one_extraction_of_a_stored_file_runs_at_a_time():
    """file-enrichment's start_stored_import relies on this index (by name) to turn a second concurrent request into
    the running extraction; it covers exactly the statuses in which the worker still has work."""
    index = re.search(
        r"CREATE UNIQUE INDEX IF NOT EXISTS idx_container_processing_stored_active ON container_processing "
        r"\(source_object_id\)\s+WHERE import_kind = 'stored_object' AND status IN \(([^)]*)\);",
        SCHEMA,
    )
    assert index is not None
    assert index.group(1) == "'submitted', 'processing', 'extracting'"


def test_container_processing_constraints():
    columns = table_columns("container_processing")
    assert check_values(columns["status"]) == {
        "submitted",
        "processing",
        "extracting",
        "extracted",
        "workflows_complete",
        "failed",
    }
    # check_values reads identifiers only; '7z' starts with a digit
    assert check_values(columns["container_type"]) == {"zip", "tar", "dd_image", "unknown"}
    assert "'7z'" in columns["container_type"]
    assert check_values(columns["import_kind"]) == {"upload", "mounted", "stored_object"}
    assert check_values(columns["outcome"]) == {
        "succeeded",
        "partial",
        "empty",
        "unreadable",
        "not_archive",
        "timed_out",
        "failed",
        "refused",
    }
    for column in (
        "agent_id",
        "deadline",
        "batches_committed",
        "members_failed",
        "members_skipped",
        "total_files_extracted",
        "total_bytes_extracted",
        "workflows_completed",
        "workflows_failed",
        "workflows_total",
        "total_bytes_processed",
    ):
        assert "NOT NULL" in columns[column], column


def test_archive_worker_demand_is_a_safe_security_definer():
    match = re.search(
        r"CREATE OR REPLACE FUNCTION public\.archive_worker_demand\(\) RETURNS integer\n(.*?)\n\$\$;", SCHEMA, re.S
    )
    assert match, "archive_worker_demand() not found"
    header = match.group(1).splitlines()[0]
    assert "SECURITY DEFINER" in header and "SET search_path = pg_catalog, public" in header
    assert "REVOKE ALL ON FUNCTION public.archive_worker_demand() FROM PUBLIC;" in SCHEMA


def test_archive_worker_work_is_indexed_by_project():
    # Counted by archive_worker_demand() and looked up per project by web-api's object key route
    assert re.search(
        r"ON container_processing \(project_id, deadline\)\s+WHERE status IN \('submitted', 'processing', 'extracting'\)",
        SCHEMA,
    )
    assert "ON archive_worker_requests (project_id, expires_at)" in SCHEMA
    columns = table_columns("archive_worker_requests")
    assert "NOT NULL REFERENCES projects(id)" in columns["project_id"]
    assert "NOT NULL" in columns["expires_at"]


def test_masterkey_type_required_and_checked():
    column = table_columns("dpapi.masterkeys")["masterkey_type"]
    assert "NOT NULL" in column and "DEFAULT 'unknown'" in column
    assert check_values(column) == {"unknown", "user", "system", "system_user"}


@pytest.mark.parametrize(
    ("table", "required"),
    [
        ("files", ["agent_id", "timestamp", "path"]),
        (
            "files_enriched",
            ["agent_id", "timestamp", "path", "file_name", "size", "hashes", "magic_type"]
            + ["mime_type", "is_plaintext", "is_container"],
        ),
    ],
)
def test_always_written_columns_are_not_null(table, required):
    columns = table_columns(table)
    for column in required:
        assert "NOT NULL" in columns[column], f"{table}.{column}"


@pytest.mark.parametrize(
    ("table", "column"),
    [
        ("chromium.downloads", "total_bytes"),
        ("chromium.history", "visit_count"),
    ],
)
def test_chromium_int64_columns_are_bigint(table, column):
    assert " BIGINT" in table_columns(table)[column]


def test_dead_dataset_table_removed():
    assert "files_enriched_dataset" not in SCHEMA
    assert "get_parent_path" not in SCHEMA


def test_helm_schema_matches():
    assert HELM_SCHEMA.read_text() == SCHEMA


# --- mcp_actions: the owner only ---------------------------------------------------------------------------------


def test_mcp_actions_statuses_policies_and_caller_kinds_are_checked():
    columns = table_columns("mcp_actions")
    assert check_values(columns["status"]) == {
        "pending",
        "awaiting_upload",
        "executed",
        "failed",
        "rejected",
        "expired",
        "denied",
    }
    assert check_values(columns["policy"]) == {"auto", "approve", "deny"}
    assert check_values(columns["principal_kind"]) == {"user", "service"}
    assert check_values(columns["credential_kind"]) == {"session", "api", "delegated", "cli", "external"}
    for column in ("created_at", "tool_name", "arguments", "summary", "user_id", "username", "project_id", "policy"):
        assert "NOT NULL" in columns[column], column
    assert set(columns) >= {
        "id", "agent_name", "agent_run_id", "token_project_ids", "client_label", "decided_by_user_id", "decided_by",
        "decided_at", "decision_note", "executed_at", "result", "error", "downstream_ref", "expires_at",
        "upload_token_hash",
    }  # fmt: skip
    # Project data, deleted with its project; the ids it records (user, file, finding) are no foreign keys
    assert "REFERENCES projects(id)" in columns["project_id"]
    others = " ".join(v for k, v in columns.items() if k != "project_id")
    assert "REFERENCES" not in others
    # the upload route's claim finds its action by the token's hash: a unique partial index
    assert re.search(
        r"CREATE UNIQUE INDEX IF NOT EXISTS \w+ ON mcp_actions \(upload_token_hash\)\s+WHERE upload_token_hash IS NOT NULL;",
        SCHEMA,
    )


def service_policies() -> dict[str, set[str]]:
    """{table: the roles of its service_access policy (every row)}, from WHO MAY DO WHAT."""
    section = SCHEMA.split("-- WHO MAY DO WHAT", 1)[1]
    found: dict[str, set[str]] = {}
    for table, roles in re.findall(r"\('([a-z_.]+)'::regclass, ((?:'[a-z_, ]+'\s*)+)\)", section):
        found[table] = {r.strip() for r in "".join(re.findall(r"'([^']*)'", roles)).split(",")}
    return found


def test_mcp_actions_is_seen_by_the_services_that_use_it_and_never_through_the_api_role():
    """web-api outside a request (its MCP server), housekeeping and the agents service; not nemesis_api."""
    assert service_policies()["mcp_actions"] == {"nemesis_web", "nemesis_housekeeping", "nemesis_agents"}
    assert not re.search(r"CREATE POLICY \w+ ON mcp_actions\b", SCHEMA)  # only the service_access loop
    grants = re.findall(r"GRANT [^;]*\bON [^;]*\bmcp_actions\b[^;]* TO ([^;]*);", SCHEMA)
    assert {r.strip() for g in grants for r in g.split(",")} == {
        "nemesis_web", "nemesis_housekeeping", "nemesis_agents"
    }  # fmt: skip


def test_a_triage_entry_points_at_the_mcp_action_that_wrote_it():
    assert (
        table_columns("findings_triage_history")["action_id"].rstrip(",")
        == "action_id BIGINT REFERENCES mcp_actions(id)"
    )


def test_the_alerting_role_is_granted_only_its_functions():
    """nemesis_alerting (the alerting service) reads and writes through the alerting schema's functions only."""
    grants = re.findall(r"GRANT ([^;]*) TO nemesis_alerting;", SCHEMA)
    assert grants == ["USAGE ON SCHEMA alerting", "EXECUTE ON ALL FUNCTIONS IN SCHEMA alerting"]
    mentioned = re.findall(r"GRANT ([^;]*?) TO ([^;]*\bnemesis_alerting\b[^;]*);", SCHEMA)
    assert [what for what, _ in mentioned] == ["CONNECT ON DATABASE enrichment", *grants]
    assert "REVOKE ALL ON ALL FUNCTIONS IN SCHEMA alerting FROM PUBLIC;" in SCHEMA
    functions = re.findall(
        r"CREATE OR REPLACE FUNCTION alerting\.\w+\([^)]*\)[^$]*?SECURITY DEFINER SET search_path", SCHEMA
    )
    assert len(functions) == len(re.findall(r"CREATE OR REPLACE FUNCTION alerting\.", SCHEMA)) == 9


def test_nemesis_api_may_add_tag_names():
    assert "GRANT SELECT, INSERT ON file_tags TO nemesis_api;" in SCHEMA


def test_no_role_reads_every_project():
    """The chatbot reads as its caller (nemesis_api); no read-all policy or role of its own comes back. The services'
    own roles see every row of what they are granted (service_access), and nemesis_api is not one of them."""
    assert "chatbot_readonly" not in SCHEMA and "chatbot_read_all" not in SCHEMA
    read_all = re.findall(r"CREATE POLICY (\w+) ON [^;]*USING \(true\)", SCHEMA)
    assert read_all == ["service_access"]
    assert all("nemesis_api" not in roles for roles in service_policies().values())


# --- the agents' tables: the owner only ------------------------------------------------------------------------------

AGENT_TABLES = (
    "agent_definitions",
    "agent_runs",
    "agent_batches",
    "agent_spend",
    "agent_global_pause",
    "agent_litellm_keys",
)


def test_agent_runs_statuses_priorities_and_error_kinds_are_checked():
    columns = table_columns("agent_runs")
    assert check_values(columns["status"]) == {
        "queued", "running", "succeeded", "failed", "cancelled", "budget_exceeded", "skipped",
    }  # fmt: skip
    assert check_values(columns["error_kind"]) == {"transient", "model", "limit", "tool", "internal"}
    assert "CHECK (priority IN (0, 1, 2))" in columns["priority"]
    assert "DEFAULT gen_random_uuid()" in columns["id"]
    for column in ("agent_name", "definition_snapshot", "trigger_type", "started_by", "principal_user_id", "status"):
        assert "NOT NULL" in columns[column], column
    # the file and the finding take their runs with them; the parent and the batch as decided
    assert "REFERENCES files_enriched(object_id) ON DELETE CASCADE" in columns["object_id"]
    assert "REFERENCES findings(finding_id) ON DELETE CASCADE" in columns["finding_id"]
    assert "REFERENCES agent_runs(id) ON DELETE SET NULL" in columns["parent_run_id"]
    assert "REFERENCES agent_batches(id) ON DELETE SET NULL" in columns["batch_id"]  # a run outlives its batch
    # a record of who it acted as and which agent: no foreign key (the runtime checks the principal)
    for column in ("agent_name", "principal_user_id"):
        assert "REFERENCES" not in columns[column], column
    # every run works in one project, by its ID, and is deleted with it by housekeeping (no cascade)
    assert columns["project_id"].startswith("project_id UUID NOT NULL REFERENCES projects(id),")
    assert "UUID[]" in columns["token_project_ids"]
    assert "project" not in columns and "token_projects" not in columns
    assert re.search(
        r"CREATE UNIQUE INDEX IF NOT EXISTS \w+ ON agent_runs \(agent_name, trigger_key\)\s+WHERE trigger_key IS NOT NULL;",
        SCHEMA,
    )


def test_agent_definitions_and_batches_are_checked():
    definitions = table_columns("agent_definitions")
    assert check_values(definitions["input_kind"]) == {"object_id", "finding_id", "source", "text", "report_data"}
    assert "DEFAULT 'assistants:RunAnalysis'" in definitions["run_permission"]
    assert "DEFAULT 'default'" in definitions["model"]
    assert "DEFAULT FALSE" in definitions["allow_auto_after_untrusted_read"]
    assert "NOT NULL" not in definitions["updated_by"]  # NULL: never edited
    batches = table_columns("agent_batches")
    assert check_values(batches["status"]) == {"running", "completed", "cancelled", "stopped"}
    assert batches["project_id"].startswith("project_id UUID NOT NULL REFERENCES projects(id)")  # one project
    spend = table_columns("agent_spend")
    assert "REFERENCES" not in " ".join(spend.values())  # outlives runs and files


def test_an_action_points_at_its_run_and_outlives_it():
    assert re.search(
        r"ADD CONSTRAINT fk_mcp_actions_agent_run_id\s+FOREIGN KEY \(agent_run_id\)\s+REFERENCES agent_runs\(id\)\s+"
        r"ON DELETE SET NULL;",
        SCHEMA,
    )
    assert SCHEMA.index("ADD CONSTRAINT fk_mcp_actions_agent_run_id") > SCHEMA.index(
        "CREATE TABLE IF NOT EXISTS agent_runs"
    )
    assert "content_expired_at" in table_columns("mcp_actions")


def test_the_agent_tables_are_the_runtimes_and_housekeepings_only():
    """They hold model input and output of every project: the agents service and housekeeping (web-api reads which
    accounts the definitions name), never nemesis_api."""
    policies = service_policies()
    for table in AGENT_TABLES:
        assert not re.search(rf"CREATE POLICY \w+ ON {table}\b", SCHEMA)
        assert "nemesis_agents" in policies[table], table
        grants = re.findall(rf"GRANT [^;]*\bON [^;]*\b{table}\b[^;]* TO ([^;]*);", SCHEMA)
        roles = {r.strip() for g in grants for r in g.split(",")}
        assert roles == policies[table] and "nemesis_api" not in roles, table


def test_the_global_agent_pause_is_one_row():
    pause = table_columns("agent_global_pause")
    assert "CHECK (id = 1)" in pause["id"]
    assert "NOT NULL DEFAULT FALSE" in pause["paused"]


def test_agent_definitions_keep_their_updated_at():
    assert re.search(
        r"CREATE OR REPLACE TRIGGER update_agent_definitions_updated_at\s+BEFORE UPDATE ON agent_definitions\s+"
        r"FOR EACH ROW\s+EXECUTE FUNCTION update_updated_at_column\(\);",
        SCHEMA,
    )


# --- the agents service's role -----------------------------------------------------------------------------------------


def test_the_agents_role_is_granted_only_its_tables_its_reads_and_its_functions():
    """nemesis_agents (the agents service) writes the agents' tables and the chats, and nothing else but through the
    agents schema's functions (docs/database_roles.md; libs/common/tests/test_database_roles_postgres.py and
    projects/agents/tests/test_agents_role_postgres.py check each against a database)."""
    section = SCHEMA[SCHEMA.index("-- WHO MAY DO WHAT") :]
    grants = [" ".join(g.split()) for g in re.findall(r"GRANT ([^;]*) TO nemesis_agents;", section)]
    assert grants == [
        (
            "SELECT, INSERT, UPDATE, DELETE ON agent_definitions, agent_runs, agent_batches, agent_spend, "
            "agent_global_pause, agent_litellm_keys, chat_sessions, chat_messages"
        ),
        "SELECT ON projects, files_enriched, findings, findings_triage_history, transforms",
        "SELECT (id, agent_name) ON mcp_actions",
        "SELECT (object_id, status, start_time, runtime_seconds) ON workflows",
        "SELECT (id, username, kind, disabled, password_must_change) ON auth.users",
        (
            "SELECT ON auth.roles, auth.effective_system_grants, auth.user_permissions, auth.project_access, "
            "auth.tool_settings, auth.project_tools"
        ),
        "SELECT (id, user_id, expires_at, revoked_at) ON auth.api_tokens",
        "SELECT, INSERT, DELETE ON auth.delegated_tokens",
    ]
    # No role is given BYPASSRLS (the schema only mentions it in comments)
    assert not re.search(r"^[^-\n]*BYPASSRLS", SCHEMA, re.MULTILINE)
    # It writes no project data as itself: findings, triage entries and transforms go through web-api's MCP tools
    for table in ("findings", "findings_triage_history", "transforms", "files", "files_enriched"):
        written = re.findall(
            rf"GRANT [^;]*\b(?:INSERT|UPDATE|DELETE)\b[^;]* ON [^;]*\b{table}\b[^;]* TO ([^;]*);", SCHEMA
        )
        assert not any("nemesis_agents" in roles for roles in written), table


def test_the_schema_file_makes_no_database_and_never_changes_database():
    """common.db_bootstrap runs it in one transaction (on RDS): no CREATE DATABASE, no psql \\connect. The litellm
    and phoenix databases and their functions are 03-bundled.sh's and common.db_bootstrap's."""
    code = re.sub(r"--[^\n]*", "", SCHEMA)
    assert not re.search(r"\bCREATE\s+DATABASE\b", code, re.IGNORECASE)
    assert not re.search(r"^\\\w+", code, re.MULTILINE)


def test_the_agents_schema_holds_four_security_definer_functions_for_the_agents_role_only():
    assert "REVOKE ALL ON SCHEMA agents FROM PUBLIC;" in SCHEMA
    assert "GRANT USAGE ON SCHEMA agents TO nemesis_agents;" in SCHEMA
    functions = re.findall(
        r"CREATE OR REPLACE FUNCTION (agents\.\w+)\([^)]*\)[^$]*?SECURITY DEFINER "
        r"SET search_path = pg_catalog, public, pg_temp AS",
        SCHEMA,
    )
    assert functions == [
        "agents.record_triage_failure",
        "agents.revoke_agent_account_tokens",
        "agents.approved_run_agent_action",
        "agents.waiting_action_counts",
    ]
    assert len(re.findall(r"CREATE OR REPLACE FUNCTION agents\.", SCHEMA)) == 4
    # Revoked and granted after all are defined, so ALL FUNCTIONS reaches them
    last = SCHEMA.index("CREATE OR REPLACE FUNCTION agents.waiting_action_counts")
    assert SCHEMA.index("REVOKE ALL ON ALL FUNCTIONS IN SCHEMA agents FROM PUBLIC;") > last
    assert SCHEMA.index("GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA agents TO nemesis_agents;") > last


def test_phoenixs_and_litellms_databases_give_the_agents_role_one_function_each():
    """The agents service reaches them as nemesis_agents (no owner's login): projects/agents/tests/
    test_owner_free_databases_postgres.py runs both functions. Each runs as its database's own role."""
    for database, function in (("phoenix", "nemesis.set_model_pricing"), ("litellm", "nemesis.spend_totals")):
        part = (SCHEMA_DIR / f"{database}-database.sql.in").read_text(encoding="utf-8")
        assert part.index(f"SET ROLE nemesis_{database};") < part.index(function)
        assert re.findall(r"CREATE OR REPLACE FUNCTION (nemesis\.\w+)\(", part) == [function]
        assert "SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS" in part
        assert re.search(rf"REVOKE ALL ON FUNCTION {re.escape(function)}\([^)]*\) FROM PUBLIC;", part)
        assert re.search(rf"GRANT EXECUTE ON FUNCTION {re.escape(function)}\([^)]*\) TO nemesis_agents;", part)
        assert "REVOKE ALL ON SCHEMA public FROM PUBLIC;" in part
        assert "REVOKE ALL ON SCHEMA nemesis FROM PUBLIC;" in part
        # No table of Phoenix's or LiteLLM's is granted to anyone
        assert not re.search(r"GRANT [^;]* ON (TABLE|ALL TABLES)", part)


def test_the_approval_check_matches_only_an_approved_running_run_agent_action():
    """agents/main.py _parent believes run_agent's approval header only on this function's yes: every field below must
    match, and the status is the one web-api's claim leaves while it runs the action (pending, decided_at set)."""
    body = SCHEMA[SCHEMA.index("CREATE OR REPLACE FUNCTION agents.approved_run_agent_action") :]
    body = body[: body.index("$$;")]
    for condition in (
        "m.tool_name = 'run_agent'",
        "m.policy = 'approve'",
        "m.status = 'pending'",
        "m.decided_at IS NOT NULL",
        "m.agent_run_id = approved_run_agent_action.parent_run",
        "m.user_id = approved_run_agent_action.requester",
        "m.project_id = approved_run_agent_action.project",
        "m.arguments->>'agent' = approved_run_agent_action.agent",
    ):
        assert condition in body, condition
    assert "RETURNS boolean" in body and "STABLE SECURITY DEFINER" in body


def test_the_revocation_names_the_builtin_agent_account():
    from common.auth.agent_accounts import BUILTIN_AGENT_ACCOUNT  # noqa: PLC0415

    body = SCHEMA[SCHEMA.index("CREATE OR REPLACE FUNCTION agents.revoke_agent_account_tokens") :]
    body = body[: body.index("$$;")]
    assert f"SELECT '{BUILTIN_AGENT_ACCOUNT}'" in body and "u.kind = 'service'" in body


def test_a_run_records_its_failure_entry():
    assert table_columns("agent_runs")["triage_failure_id"].rstrip(",") == "triage_failure_id BIGINT"


# --- the chats: one user's at a time ---------------------------------------------------------------------------------


def test_the_chats_are_the_users_own_for_the_agents_role_and_closed_to_every_other():
    """nemesis_agents sees a chat only in a transaction that names its user (nemesis.chat_user_id); its messages only
    with it. Housekeeping deletes them; no other role is granted the tables."""
    policies = service_policies()
    for table in ("chat_sessions", "chat_messages"):
        grants = re.findall(rf"GRANT [^;]*\bON [^;]*\b{table}\b[^;]* TO ([^;]*);", SCHEMA)
        assert {r.strip() for g in grants for r in g.split(",")} == {"nemesis_agents", "nemesis_housekeeping"}, table
        assert policies[table] == {"nemesis_housekeeping"}, table
        assert re.findall(rf"CREATE POLICY (\w+) ON {table} FOR (\w+) TO (\w+)", SCHEMA) == [
            ("chat_owner", "ALL", "nemesis_agents")
        ], table
    owner = "user_id = NULLIF(current_setting('nemesis.chat_user_id', true), '')::uuid"
    sessions = SCHEMA[SCHEMA.index("CREATE POLICY chat_owner ON chat_sessions") :]
    sessions = sessions[: sessions.index(";")]
    assert f"USING ({owner})" in sessions and f"WITH CHECK ({owner})" in sessions
    messages = SCHEMA[SCHEMA.index("CREATE POLICY chat_owner ON chat_messages") :]
    messages = messages[: messages.index(";")]
    assert messages.count("EXISTS (SELECT 1 FROM chat_sessions s WHERE s.id = chat_messages.session_id)") == 2


def test_a_chat_belongs_to_one_user_and_project_and_its_turns_to_it():
    sessions = table_columns("chat_sessions")
    assert "NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE" in sessions["user_id"]
    assert sessions["project_id"].startswith("project_id UUID NOT NULL REFERENCES projects(id),")
    for column in ("connectors_withheld", "last_context_tokens", "input_tokens", "output_tokens", "cost"):
        assert "NOT NULL" in sessions[column], column
    assert "REFERENCES" not in sessions["from_session_id"]
    assert "CHECK (connectors_withheld = (connectors_withheld_at IS NOT NULL))" in SCHEMA
    messages = table_columns("chat_messages")
    assert check_values(messages["status"]) == {"succeeded", "failed"}
    assert "REFERENCES agent_runs(id) ON DELETE SET NULL" in messages["run_id"]
    assert "FOREIGN KEY (session_id, project_id) REFERENCES chat_sessions (id, project_id) ON DELETE CASCADE" in SCHEMA
