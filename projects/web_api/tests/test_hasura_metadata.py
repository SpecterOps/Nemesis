"""The Hasura permissions (infra/hasura/metadata/tables.yaml) against the table below.

GraphQL requests don't pass through web-api's route checks or the database's row-level security (Hasura connects
as the database owner): what a user reads there is decided by the filters in tables.yaml alone. Each filter is the
same test, so this file states per table which permission applies, and requires the YAML to be exactly that. A
table tracked without an entry here, a hand-edited filter or a second role fails. The database's row-level security
(infra/postgres/01-schema.sql) must name the same permission for each table it filters.
"""

import re
from pathlib import Path

import pytest
import yaml
from common.auth.permissions import SYSTEM_PERMISSIONS, Permission

REPO = Path(__file__).resolve().parents[3]
COMPOSE_METADATA = REPO / "infra/hasura/metadata"
HELM_METADATA = REPO / "k8s/helm/nemesis/files"
SCHEMA = REPO / "infra/postgres/01-schema.sql"

ROLE = "user"
USER_ID = "X-Hasura-User-Id"
USER_NAME = "X-Hasura-User-Name"
PROJECTS = "X-Hasura-Projects"

P = Permission
# table: (whose data it is, the permission each operation needs). An operation not listed is not allowed.
#   project  a project's data: the caller holds the permission in the row's project (the view auth.project_access),
#            and the project is one this request may see (the active project, when the web interface names one)
#   global   shared by every project: the caller holds the permission (a tool permission: in any of their projects)
#   projects the projects themselves: a project's id and name, to those who hold any permission in it and may see it
#            in this request (permission None: what the relationship `project` of the tables of project data reads)
# A tuple of permissions: any one of them admits (global tables only).
TABLES: dict[str, tuple[str, dict[str, Permission | tuple[Permission, ...] | None]]] = {
    "public.files": ("project", {"select": P.FILES_LIST}),
    "public.files_enriched": ("project", {"select": P.FILES_LIST, "update": P.FILES_TAG}),
    "public.container_processing": ("project", {"select": P.FILES_LIST}),
    "public.document_search_results": ("project", {"select": P.FILES_VIEW}),
    "public.file_listings": ("project", {"select": P.FILES_LIST}),
    "public.file_linkings": ("project", {"select": P.FILES_LIST, "delete": P.FILES_LINK}),
    "public.workflows": ("project", {"select": P.FILES_LIST}),
    "public.enrichments": ("project", {"select": P.FILES_VIEW}),
    "public.transforms": ("project", {"select": P.FILES_VIEW}),
    "public.plaintext_content": ("project", {"select": P.FILES_VIEW}),
    "public.files_feedback": ("project", {"select": P.FILES_LIST, "insert": P.FILES_TAG, "update": P.FILES_TAG}),
    "public.files_view_history": ("project", {"select": P.FILES_LIST, "insert": P.FILES_MARK_VIEWED}),
    "public.findings": ("project", {"select": P.FINDINGS_LIST}),
    "public.findings_triage_history": ("project", {"select": P.FINDINGS_LIST, "insert": P.FINDINGS_TRIAGE}),
    "chromium.history": ("project", {"select": P.CREDENTIALS_VIEW_CHROMIUM}),
    "chromium.downloads": ("project", {"select": P.CREDENTIALS_VIEW_CHROMIUM}),
    "chromium.logins": ("project", {"select": P.CREDENTIALS_VIEW_CHROMIUM}),
    "chromium.cookies": ("project", {"select": P.CREDENTIALS_VIEW_CHROMIUM}),
    "chromium.state_keys": ("project", {"select": P.CREDENTIALS_VIEW_CHROMIUM}),
    "chromium.chrome_keys": ("project", {"select": P.CREDENTIALS_VIEW_CHROMIUM}),
    "dpapi.masterkeys": ("project", {"select": P.CREDENTIALS_VIEW_DPAPI}),
    "dpapi.system_credentials": ("project", {"select": P.CREDENTIALS_VIEW_DPAPI}),
    "dpapi.domain_backup_keys": ("project", {"select": P.CREDENTIALS_VIEW_DPAPI}),
    "public.file_tags": ("global", {"select": P.FILES_LIST, "insert": P.FILES_TAG}),
    "public.yara_rules": ("project", {"select": P.YARA_VIEW, "insert": P.YARA_MANAGE, "update": P.YARA_MANAGE}),
    "public.projects": ("projects", {"select": None}),
    "public.symbol_stores": (
        "global",
        {
            "select": P.SETTINGS_MANAGE,
            "insert": P.SETTINGS_MANAGE,
            "update": P.SETTINGS_MANAGE,
            "delete": P.SETTINGS_MANAGE,
        },
    ),
}
# The views the filters read: tracked so that filters can name them, with no permission for anyone
RULE_VIEWS = {"auth.project_access", "auth.user_permissions"}
# Tables with a column saying who did it: Hasura fills it in from the session, the client can't. Their `automated`
# column (the agents did it) is always false through GraphQL: only the services write automated rows.
USERNAME_TABLES = {"public.files_feedback", "public.files_view_history", "public.findings_triage_history"}
USER_PRESETS = {"username": USER_NAME, "automated": False}
# Columns that say which file, finding or project a row belongs to: never changeable through an update
OWNERSHIP_COLUMNS = {"project_id", "object_id", "finding_id", "source"}
OPERATIONS = ("select", "insert", "update", "delete")


def holds(permission: Permission) -> dict:
    """The caller holds PERMISSION: a system permission through their role, a tool one in any of their projects."""
    view = "user_permissions" if permission in SYSTEM_PERMISSIONS else "project_access"
    return {
        "_exists": {
            "_table": {"name": view, "schema": "auth"},
            "_where": {"_and": [{"user_id": {"_eq": USER_ID}}, {"permission": {"_eq": permission.value}}]},
        }
    }


def rule(scope: str, permission: Permission | tuple[Permission, ...] | None) -> dict:
    if scope == "projects":
        return {"project_access": {"user_id": {"_eq": USER_ID}}, "id": {"_in": PROJECTS}}
    assert permission is not None
    if isinstance(permission, tuple):
        assert scope == "global"
        return {"_or": [holds(p) for p in permission]}
    if scope == "global":
        return holds(permission)
    return {
        "project_access": {"user_id": {"_eq": USER_ID}, "permission": {"_eq": permission.value}},
        "project_id": {"_in": PROJECTS},
    }


def load(path: Path) -> dict[str, dict]:
    return {f"{t['table']['schema']}.{t['table']['name']}": t for t in yaml.safe_load(path.read_text())}


METADATA = load(COMPOSE_METADATA / "tables.yaml")
DATA_TABLES = sorted(set(METADATA) - RULE_VIEWS)


def permissions_of(table: dict, operation: str) -> list[dict]:
    return table.get(f"{operation}_permissions", [])


def test_every_tracked_table_is_classified_and_nothing_else_is():
    assert set(METADATA) == set(TABLES) | RULE_VIEWS


def test_the_rule_views_are_not_part_of_the_api():
    for view in RULE_VIEWS:
        assert set(METADATA[view]) == {"table"}, f"{view} must have no permissions or relationships"


@pytest.mark.parametrize("name", DATA_TABLES)
def test_only_the_user_role_exists_and_only_for_the_listed_operations(name):
    table, (_, allowed) = METADATA[name], TABLES[name]
    for operation in OPERATIONS:
        entries = permissions_of(table, operation)
        assert [e["role"] for e in entries] == ([ROLE] if operation in allowed else []), f"{name} {operation}"


@pytest.mark.parametrize("name", DATA_TABLES)
def test_every_permission_is_exactly_the_rule_for_its_table(name):
    table, (scope, allowed) = METADATA[name], TABLES[name]
    for operation, permission in allowed.items():
        (entry,) = permissions_of(table, operation)
        body, expected = entry["permission"], rule(scope, permission)
        if operation == "insert":
            assert body["check"] == expected and "filter" not in body, f"{name} insert"
        elif operation == "update":
            # The row must be the caller's before and after the change
            assert body["filter"] == expected and body["check"] == expected, f"{name} update"
        else:
            assert body["filter"] == expected and "check" not in body, f"{name} {operation}"


@pytest.mark.parametrize("name", DATA_TABLES)
def test_the_relationships_the_rules_follow_are_the_expected_ones(name):
    table, (scope, _) = METADATA[name], TABLES[name]
    relationships = {
        r["name"]: r["using"] for kind in ("object_relationships", "array_relationships") for r in table.get(kind, [])
    }
    if scope == "project":
        assert relationships["project_access"] == {
            "manual_configuration": {
                "remote_table": {"name": "project_access", "schema": "auth"},
                "column_mapping": {"project_id": "project_id"},
            }
        }
        # The project's name, read through the projects table's own permission
        (project,) = [r for r in table["object_relationships"] if r["name"] == "project"]
        assert project["using"] == {
            "manual_configuration": {
                "remote_table": {"name": "projects", "schema": "public"},
                "column_mapping": {"project_id": "id"},
            }
        }
    elif scope == "projects":
        assert relationships == {
            "project_access": {
                "manual_configuration": {
                    "remote_table": {"name": "project_access", "schema": "auth"},
                    "column_mapping": {"id": "project_id"},
                }
            }
        }
    else:
        assert "project_access" not in relationships


@pytest.mark.parametrize("name", DATA_TABLES)
def test_writes_cannot_name_another_user_or_move_a_row(name):
    table = METADATA[name]
    for operation in ("insert", "update"):
        for entry in permissions_of(table, operation):
            body = entry["permission"]
            assert isinstance(body["columns"], list), f"{name} {operation}: list the writable columns"
            assert "username" not in body["columns"], f"{name} {operation}: username comes from the session"
            if name in USERNAME_TABLES:
                assert body.get("set") == USER_PRESETS, f"{name} {operation}"
                assert "automated" not in body["columns"], f"{name} {operation}: a person can't pass as an agent"
            else:
                assert "set" not in body
            if operation == "update":
                assert not OWNERSHIP_COLUMNS & set(body["columns"]), f"{name}: an update can't move the row"


def test_yara_compile_errors_are_read_only():
    """File enrichment writes yara_rules.compile_error after it loads a project's rules; users read it, and can't
    set it."""
    table = METADATA["public.yara_rules"]
    assert "compile_error" in table_columns("yara_rules")
    for entry in permissions_of(table, "select"):
        columns = entry["permission"]["columns"]
        assert columns == "*" or "compile_error" in columns
    for operation in ("insert", "update"):
        for entry in permissions_of(table, operation):
            assert "compile_error" not in entry["permission"]["columns"], operation


def database_rules() -> dict[str, str]:
    """The table -> permission list of the row-level security loop in infra/postgres/01-schema.sql."""
    sql = SCHEMA.read_text()
    rules = dict(re.findall(r"\('([\w.]+)'::regclass, '([\w:]+)', (?:true|false)\)", sql))
    assert len(rules) > 15  # the parsing above found the list
    return {name if "." in name else f"public.{name}": permission for name, permission in rules.items()}


def database_writable() -> dict[str, bool]:
    """The table -> writable flag of the same loop: whether the API's role may write the table at all."""
    rules = re.findall(r"\('([\w.]+)'::regclass, '[\w:]+', (true|false)\)", SCHEMA.read_text())
    return {name if "." in name else f"public.{name}": flag == "true" for name, flag in rules}


def test_the_api_role_reads_container_processing_only():
    """file-enrichment, the archive import's coordinator, alone writes container_processing (as the database owner):
    web-api reads it to wait for an upload's extraction, and writes it nowhere."""
    assert database_writable()["public.container_processing"] is False
    web_api = Path(__file__).resolve().parents[1] / "web_api"
    writes = re.compile(r"(INSERT\s+INTO|UPDATE|DELETE\s+FROM)\s+container_processing\b", re.IGNORECASE)
    assert [str(f) for f in web_api.rglob("*.py") if writes.search(f.read_text())] == []


def test_tables_the_database_filters_by_project_are_filtered_here_too_with_the_same_permission():
    """infra/postgres/01-schema.sql lists the tables that hold a project's data, each with the permission that reads
    it (row-level security, for the REST API). The same tables must be project-scoped here, read with the same
    permission: a table can't be protected one way in one API and another way in the other."""
    rules = database_rules()
    for name, permission in rules.items():
        if name in TABLES:
            scope, allowed = TABLES[name]
            assert scope == "project", name
            select = allowed["select"]
            assert isinstance(select, Permission) and select.value == permission, name
    scoped = {name for name, (scope, _) in TABLES.items() if scope == "project"}
    # ...and nothing is called a project's data here that the database doesn't filter (a view of filtered tables aside)
    assert scoped - set(rules) == {"public.document_search_results"}


def test_every_project_data_table_is_filtered_by_the_database():
    """Every table the data registry calls project data has a row-level security rule, or is the services' only:
    row-level security on, a policy only for the services' own roles, and nothing granted to the API's roles
    (mcp_actions, read by web-api's own role after its own checks; the agents' runs and batches, read by the agents
    service the same way; archive_worker_requests, written by web-api and file-enrichment; the chats, which only the
    agents service reads, each user's own by its policy there, and housekeeping deletes)."""
    from common.data_registry import project_tables

    rules = database_rules()
    sql = SCHEMA.read_text()

    def granted_to_the_api(table: str) -> bool:
        grants = re.findall(rf"GRANT [^;]*\bON [^;]*\b{re.escape(table)}\b[^;]* TO ([^;]*);", sql)
        return any("nemesis_api" in roles or "nemesis_alerting" in roles for roles in grants)

    services_only = {
        t
        for t in project_tables()
        if f"('{t}'::regclass, 'nemesis_" in sql.split("-- WHO MAY DO WHAT", 1)[1]
        and not granted_to_the_api(t)
        and (t if "." in t else f"public.{t}") not in rules
    }
    assert services_only == {
        "mcp_actions",
        "agent_runs",
        "agent_batches",
        "archive_worker_requests",
        "chat_sessions",
        "chat_messages",
    }
    missing = [
        t for t in project_tables() if (t if "." in t else f"public.{t}") not in rules and t not in services_only
    ]
    assert missing == []


def test_search_is_limited_to_the_callers_projects_inside_the_function():
    (function,) = yaml.safe_load((COMPOSE_METADATA / "functions.yaml").read_text())
    assert function["function"] == {"schema": "public", "name": "search_documents"}
    assert function["configuration"]["session_argument"] == "hasura_session"
    sql = SCHEMA.read_text()
    body = sql[sql.index("CREATE OR REPLACE FUNCTION public.search_documents") :]
    body = body[: body.index("$$;")]
    assert "hasura_session json DEFAULT NULL" in body
    assert "FROM auth.project_access pa" in body and "hasura_session ->> 'x-hasura-user-id'" in body
    assert "pa.permission = 'files:View'" in body  # the permission document_search_results is read with
    assert body.index("auth.project_access") < body.index("LIMIT max_results")  # filtered before the limit
    assert "ef.project_id = ANY ((hasura_session ->> 'x-hasura-projects')::uuid[])" in body  # and the active project


def table_columns(table: str) -> list[str]:
    """The columns of TABLE as infra/postgres/01-schema.sql creates it."""
    sql = SCHEMA.read_text()
    body = sql[sql.index(f"CREATE TABLE IF NOT EXISTS {table} (") :]
    body = body[: body.index("\n);")]
    names = re.findall(r"^    (\w+) [A-Z]", body, flags=re.MULTILINE)
    return [n for n in names if n not in {"PRIMARY", "FOREIGN", "UNIQUE", "CHECK", "CONSTRAINT"}]


def test_a_files_number_of_findings_shows_only_to_those_who_may_list_findings():
    """files_enriched is read with files:List, findings with findings:List: the stored count of a file's findings
    would tell a user who may list files but not findings which files have them. GraphQL serves it as a computed
    field that is null unless the caller holds findings:List in the file's project (named by the auth hook)."""
    table = METADATA["public.files_enriched"]
    (entry,) = permissions_of(table, "select")
    columns = table_columns("files_enriched")
    assert "findings_total" in columns and len(columns) > 20  # the parsing above found the table
    # Every column but the stored count, listed: '*' would take in a column added later unseen
    assert entry["permission"]["columns"] == [c for c in columns if c != "findings_total"]
    assert entry["permission"]["computed_fields"] == ["findings_count"]
    (field,) = table["computed_fields"]
    assert field["name"] == "findings_count"
    assert field["definition"] == {
        "function": {"name": "files_enriched_findings_count", "schema": "public"},
        "session_argument": "hasura_session",
    }
    sql = SCHEMA.read_text()
    body = sql[sql.index("CREATE OR REPLACE FUNCTION public.files_enriched_findings_count") :]
    body = body[: body.index("$$;")]
    assert "(file files_enriched, hasura_session json)" in body and "STABLE" in body and "LANGUAGE sql" in body
    assert "file.project_id = ANY ((hasura_session ->> 'x-hasura-findings-projects')::uuid[])" in body
    # The only computed field: any other would need the same review
    for name, other in METADATA.items():
        if name != "public.files_enriched":
            assert "computed_fields" not in other, name


@pytest.mark.parametrize("name", ["tables.yaml", "functions.yaml"])
def test_the_helm_chart_ships_the_same_metadata(name):
    assert (HELM_METADATA / name).read_text() == (COMPOSE_METADATA / name).read_text()


def test_hasura_asks_web_api_who_the_caller_is_and_has_no_anonymous_role():
    compose = yaml.safe_load((REPO / "compose.yaml").read_text())["services"]["hasura"]["environment"]
    assert compose["HASURA_GRAPHQL_AUTH_HOOK"] == "http://web-api:8000/auth/hasura"
    assert compose["HASURA_GRAPHQL_AUTH_HOOK_MODE"] == "GET"
    assert "HASURA_GRAPHQL_UNAUTHORIZED_ROLE" not in compose
    helm = (REPO / "k8s/helm/nemesis/templates/infra/hasura.yaml").read_text()
    assert 'value: "http://web-api:{{ .Values.webApi.port }}/auth/hasura"' in helm
    assert "HASURA_GRAPHQL_UNAUTHORIZED_ROLE" not in helm


def test_a_project_shows_only_its_id_and_name():
    """The rest of a project (dates, retention, state) is read through web-api, which checks project:View."""
    (entry,) = permissions_of(METADATA["public.projects"], "select")
    assert entry["permission"]["columns"] == ["id", "name"]
    assert "allow_aggregations" not in entry["permission"]
    assert "id" in table_columns("projects") and "name" in table_columns("projects")
