"""The schema enforces the same rules as the Python writers, so Hasura/frontend/notebook writes can't bypass them."""

import re
from pathlib import Path

import pytest
from common.models import FindingCategory, FindingOrigin

REPO = Path(__file__).resolve().parents[3]
SCHEMA = (REPO / "infra/postgres/01-schema.sql").read_text()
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
    assert check_values(columns["container_type"]) == {"zip", "dd_image"}
    for column in (
        "agent_id",
        "total_files_extracted",
        "total_bytes_extracted",
        "workflows_completed",
        "workflows_failed",
        "workflows_total",
        "total_bytes_processed",
    ):
        assert "NOT NULL" in columns[column], column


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


def test_mcp_actions_has_row_level_security_and_no_grant_but_the_owners_and_what_the_agents_read():
    assert "ALTER TABLE mcp_actions ENABLE ROW LEVEL SECURITY;" in SCHEMA
    assert not re.search(r"CREATE POLICY \w+ ON mcp_actions\b", SCHEMA)
    # nemesis_agents (its own policies, a loop over table names) reads whether an action was an agent's, nothing more
    assert re.findall(r"GRANT [^;]*\bON (?:TABLE )?mcp_actions\b[^;]*;", SCHEMA) == [
        "GRANT SELECT (id, agent_name) ON mcp_actions TO nemesis_agents;"
    ]
    revoke = "REVOKE ALL ON mcp_actions FROM PUBLIC, nemesis_api, nemesis_alerting;"
    revoke_sequence = "REVOKE ALL ON SEQUENCE mcp_actions_id_seq FROM PUBLIC, nemesis_api, nemesis_alerting;"
    # after every blanket grant (ALL TABLES / ALL SEQUENCES) that could have reached it
    last_grant = max(m.start() for m in re.finditer(r"GRANT [^;]* ON ALL (TABLES|SEQUENCES) IN SCHEMA", SCHEMA))
    assert SCHEMA.index(revoke) > last_grant and SCHEMA.index(revoke_sequence) > last_grant


def test_a_triage_entry_points_at_the_mcp_action_that_wrote_it():
    assert (
        table_columns("findings_triage_history")["action_id"].rstrip(",")
        == "action_id BIGINT REFERENCES mcp_actions(id)"
    )


def test_the_alerting_role_is_granted_only_its_functions():
    """nemesis_alerting (the alerting service) reads and writes through the alerting schema's functions only."""
    grants = re.findall(r"GRANT ([^;]*) TO nemesis_alerting;", SCHEMA)
    assert grants == [
        "CONNECT ON DATABASE enrichment",
        "USAGE ON SCHEMA alerting",
        "EXECUTE ON ALL FUNCTIONS IN SCHEMA alerting",
    ]
    assert "REVOKE ALL ON ALL FUNCTIONS IN SCHEMA alerting FROM PUBLIC;" in SCHEMA
    functions = re.findall(
        r"CREATE OR REPLACE FUNCTION alerting\.\w+\([^)]*\)[^$]*?SECURITY DEFINER SET search_path", SCHEMA
    )
    assert len(functions) == len(re.findall(r"CREATE OR REPLACE FUNCTION alerting\.", SCHEMA)) == 9


def test_nemesis_api_may_add_tag_names():
    assert "GRANT SELECT, INSERT ON file_tags TO nemesis_api;" in SCHEMA


def test_no_role_reads_every_project_but_the_agents_service():
    """The chatbot reads as its caller (nemesis_api); no read-all policy or role of its own comes back. The one role
    shown every row of what it reads is nemesis_agents: the agent runtime checks a run's principal before it reads
    (projects/agents/agents/run_access.py)."""
    assert "chatbot_readonly" not in SCHEMA and "chatbot_read_all" not in SCHEMA
    read_all = re.findall(r"'CREATE POLICY agents_service ON %s FOR (\w+) TO (\w+) USING \(true\)", SCHEMA)
    assert read_all == [("ALL", "nemesis_agents"), ("SELECT", "nemesis_agents")]
    assert len(re.findall(r"USING \(true\)", SCHEMA)) == 2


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


def test_the_agent_tables_have_row_level_security_and_no_grant_but_the_owners_and_the_agents_services():
    last_grant = max(m.start() for m in re.finditer(r"GRANT [^;]* ON ALL (TABLES|SEQUENCES) IN SCHEMA", SCHEMA))
    for table in AGENT_TABLES:
        assert f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;" in SCHEMA
        assert not re.search(rf"CREATE POLICY \w+ ON {table}\b", SCHEMA)
        grants = re.findall(rf"GRANT [^;]*\bON (?:TABLE )?[^;]*\b{table}\b[^;]*;", SCHEMA)
        assert grants and all(g.endswith(" TO nemesis_agents;") for g in grants), table
    revoke = (
        "REVOKE ALL ON agent_definitions, agent_runs, agent_batches, agent_spend, agent_global_pause, agent_litellm_keys\n"
        "    FROM PUBLIC, nemesis_api, nemesis_alerting;"
    )
    revoke_sequence = "REVOKE ALL ON SEQUENCE agent_spend_id_seq FROM PUBLIC, nemesis_api, nemesis_alerting;"
    assert SCHEMA.index(revoke) > last_grant and SCHEMA.index(revoke_sequence) > last_grant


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
    """nemesis_agents (the agents service) writes the agents' tables and nothing else but through the agents schema's
    two functions (projects/agents/tests/test_agents_role_postgres.py checks each against a database)."""
    grants = [" ".join(g.split()) for g in re.findall(r"GRANT ([^;]*) TO nemesis_agents;", SCHEMA)]
    assert grants == [
        "CONNECT ON DATABASE enrichment",
        "USAGE ON SCHEMA auth",
        (
            "SELECT, INSERT, UPDATE, DELETE ON agent_definitions, agent_runs, agent_batches, agent_spend, "
            "agent_global_pause, agent_litellm_keys"
        ),
        "USAGE ON SEQUENCE agent_spend_id_seq",
        "SELECT, INSERT, UPDATE, DELETE ON chat_sessions, chat_messages",
        "USAGE ON SEQUENCE chat_messages_id_seq",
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
        "EXECUTE ON FUNCTION auth.current_projects(text)",
        "USAGE ON SCHEMA agents",
        "EXECUTE ON ALL FUNCTIONS IN SCHEMA agents",
        # Phoenix's and LiteLLM's databases: connecting, and the one function of each (the agents schema there)
        "CONNECT ON DATABASE phoenix, litellm",
        "USAGE ON SCHEMA agents",
        "EXECUTE ON ALL FUNCTIONS IN SCHEMA agents",
        "USAGE ON SCHEMA agents",
        "EXECUTE ON ALL FUNCTIONS IN SCHEMA agents",
    ]
    # No role is given BYPASSRLS (the schema only mentions it in comments)
    assert not re.search(r"^[^-\n]*BYPASSRLS", SCHEMA, re.MULTILINE)
    # Granted after the revokes above, which name the other roles
    assert SCHEMA.index("GRANT CONNECT ON DATABASE enrichment TO nemesis_agents;") > SCHEMA.index(
        "REVOKE ALL ON SEQUENCE agent_spend_id_seq FROM PUBLIC, nemesis_api, nemesis_alerting;"
    )


# The enrichment database's part of the schema file; the rest runs in Phoenix's and LiteLLM's databases (\connect)
ENRICHMENT = SCHEMA[: SCHEMA.index("\\connect phoenix")]


def test_the_agents_schema_holds_four_security_definer_functions_for_the_agents_role_only():
    assert "REVOKE ALL ON SCHEMA agents FROM PUBLIC;" in ENRICHMENT
    assert "REVOKE ALL ON ALL FUNCTIONS IN SCHEMA agents FROM PUBLIC;" in ENRICHMENT
    functions = re.findall(
        r"CREATE OR REPLACE FUNCTION (agents\.\w+)\([^)]*\)[^$]*?SECURITY DEFINER SET search_path = pg_catalog, public",
        ENRICHMENT,
    )
    assert functions == [
        "agents.record_triage_failure",
        "agents.revoke_agent_account_tokens",
        "agents.approved_run_agent_action",
        "agents.waiting_action_counts",
    ]
    assert len(re.findall(r"CREATE OR REPLACE FUNCTION agents\.", ENRICHMENT)) == 4
    # Revoked and granted after all are defined, so ALL FUNCTIONS reaches them
    last = ENRICHMENT.index("CREATE OR REPLACE FUNCTION agents.waiting_action_counts")
    assert ENRICHMENT.index("REVOKE ALL ON ALL FUNCTIONS IN SCHEMA agents FROM PUBLIC;") > last
    assert ENRICHMENT.index("GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA agents TO nemesis_agents;") > last


def test_phoenixs_and_litellms_databases_give_the_agents_role_one_function_each():
    """The agents service reaches them as nemesis_agents (no owner's login): projects/agents/tests/
    test_owner_free_databases_postgres.py runs both functions. Last in the file, since \\connect changes database."""
    tail = SCHEMA[SCHEMA.index("REVOKE CONNECT, TEMPORARY ON DATABASE phoenix, litellm FROM PUBLIC;") :]
    assert "GRANT CONNECT ON DATABASE phoenix, litellm TO nemesis_agents;" in tail
    assert re.findall(r"^\\connect (\w+)$", SCHEMA, re.M) == ["phoenix", "litellm"]
    phoenix = tail[tail.index("\\connect phoenix") : tail.index("\\connect litellm")]
    litellm = tail[tail.index("\\connect litellm") :]
    for part, function in ((phoenix, "agents.set_model_pricing"), (litellm, "agents.spend_totals")):
        assert re.findall(r"CREATE OR REPLACE FUNCTION (agents\.\w+)\(", part) == [function]
        assert "SECURITY DEFINER SET search_path = pg_catalog, public" in part
        assert part.index("REVOKE ALL ON ALL FUNCTIONS IN SCHEMA agents FROM PUBLIC;") > part.index(function)
        assert part.index("GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA agents TO nemesis_agents;") > part.index(function)
        assert "REVOKE ALL ON SCHEMA agents FROM PUBLIC;" in part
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
    with it. No other role is granted the tables, and they are revoked after the blanket grants."""
    last_grant = max(m.start() for m in re.finditer(r"GRANT [^;]* ON ALL (TABLES|SEQUENCES) IN SCHEMA", SCHEMA))
    for table in ("chat_sessions", "chat_messages"):
        assert f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;" in SCHEMA
        grants = re.findall(rf"GRANT [^;]*\bON (?:TABLE )?[^;]*\b{table}\b[^;]*;", SCHEMA)
        assert grants and all(g.endswith(" TO nemesis_agents;") for g in grants), table
        policies = re.findall(rf"CREATE POLICY (\w+) ON {table} FOR (\w+) TO (\w+)", SCHEMA)
        assert policies == [("chat_owner", "ALL", "nemesis_agents")], table
    revoke = "REVOKE ALL ON chat_sessions, chat_messages FROM PUBLIC, nemesis_api, nemesis_alerting;"
    assert SCHEMA.index(revoke) > last_grant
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
