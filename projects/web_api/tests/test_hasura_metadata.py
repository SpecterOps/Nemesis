"""The Hasura permissions (infra/hasura/metadata/tables.yaml) against the table below.

GraphQL requests don't pass through web-api's route checks or the database's row-level security (Hasura connects
as the database owner): what a user reads there is decided by the filters in tables.yaml alone. Each filter is the
same two tests, so this file states per table which test and which permission apply, and requires the YAML to be
exactly that. A table tracked without an entry here, a hand-edited filter or a second role fails.
"""

import re
from pathlib import Path

import pytest
import yaml
from common.auth.permissions import Permission

REPO = Path(__file__).resolve().parents[3]
COMPOSE_METADATA = REPO / "infra/hasura/metadata"
HELM_METADATA = REPO / "k8s/helm/nemesis/files"
SCHEMA = REPO / "infra/postgres/01-schema.sql"

ROLE = "user"
USER_ID = "X-Hasura-User-Id"
USER_NAME = "X-Hasura-User-Name"
PROJECTS = "X-Hasura-Projects"

# The row's project is one of the caller's (the view auth.project_access), and one this request may see (the active
# project, when the web interface names one: the auth hook narrows X-Hasura-Projects to it)...
ACCESS = {"project_access": {"user_id": {"_eq": USER_ID}}, "project": {"_in": PROJECTS}}
# ...reached from the row: directly, through its file, its finding's file, or (a workflow) its file: the submitted one
# (files; an upload has no files_enriched row until its workflow starts) or the processed one (files_enriched; a file
# extracted from another has no files row)
SCOPES = {
    "project": ACCESS,
    "file": {"files_enriched": ACCESS},
    "finding": {"finding": {"files_enriched": ACCESS}},
    "workflow": {"_or": [{"file": ACCESS}, {"file_enriched": ACCESS}]},
    "global": None,  # not a project's data: only the permission is tested
}

READ, ANNOTATE = Permission.FILES_READ, Permission.FILES_ANNOTATE
FINDINGS, TRIAGE = Permission.FINDINGS_READ, Permission.FINDINGS_TRIAGE
CREDENTIALS, SETTINGS, YARA = Permission.CREDENTIALS_READ, Permission.SETTINGS_MANAGE, Permission.YARA_MANAGE

# table: (how its project is reached, the permission each operation needs). An operation not listed is not allowed.
TABLES: dict[str, tuple[str, dict[str, Permission]]] = {
    "public.files": ("project", {"select": READ}),
    "public.files_enriched": ("project", {"select": READ, "update": ANNOTATE}),
    "public.container_processing": ("project", {"select": READ}),
    "public.document_search_results": ("project", {"select": READ}),
    "public.file_listings": ("project", {"select": READ}),
    "public.file_linkings": ("project", {"select": READ, "delete": ANNOTATE}),
    "public.workflows": ("workflow", {"select": READ}),
    "public.enrichments": ("file", {"select": READ}),
    "public.transforms": ("file", {"select": READ}),
    "public.plaintext_content": ("file", {"select": READ}),
    "public.files_feedback": ("file", {"select": READ, "insert": ANNOTATE, "update": ANNOTATE}),
    "public.files_view_history": ("file", {"select": READ, "insert": READ}),
    "public.findings": ("file", {"select": FINDINGS}),
    "public.findings_triage_history": ("finding", {"select": FINDINGS, "insert": TRIAGE}),
    "chromium.history": ("project", {"select": READ}),
    "chromium.downloads": ("project", {"select": READ}),
    "chromium.logins": ("project", {"select": CREDENTIALS}),
    "chromium.cookies": ("project", {"select": CREDENTIALS}),
    "chromium.state_keys": ("project", {"select": CREDENTIALS}),
    "chromium.chrome_keys": ("project", {"select": CREDENTIALS}),
    "dpapi.masterkeys": ("project", {"select": CREDENTIALS}),
    "dpapi.system_credentials": ("project", {"select": CREDENTIALS}),
    "dpapi.domain_backup_keys": ("project", {"select": CREDENTIALS}),
    "public.file_tags": ("global", {"select": READ, "insert": ANNOTATE}),
    "public.yara_rules": ("global", {"select": READ, "insert": YARA, "update": YARA}),
    "public.agent_prompts": ("global", {"select": READ, "insert": SETTINGS, "update": SETTINGS}),
    "public.alert_settings": ("global", {"select": SETTINGS, "insert": SETTINGS, "update": SETTINGS}),
    "public.symbol_stores": (
        "global",
        {"select": SETTINGS, "insert": SETTINGS, "update": SETTINGS, "delete": SETTINGS},
    ),
}
# The views the filters read: tracked so that filters can name them, with no permission for anyone
RULE_VIEWS = {"auth.project_access", "auth.user_permissions"}
# Tables with a column saying who did it: Hasura fills it in from the session, the client can't. Their `automated`
# column (the agents did it) is always false through GraphQL: only the services write automated rows.
USERNAME_TABLES = {"public.files_feedback", "public.files_view_history", "public.findings_triage_history"}
USER_PRESETS = {"username": USER_NAME, "automated": False}
# Columns that say which file, finding or project a row belongs to: never changeable through an update
OWNERSHIP_COLUMNS = {"project", "object_id", "finding_id", "source"}
OPERATIONS = ("select", "insert", "update", "delete")


def holds(permission: Permission) -> dict:
    return {
        "_exists": {
            "_table": {"name": "user_permissions", "schema": "auth"},
            "_where": {"_and": [{"user_id": {"_eq": USER_ID}}, {"permission": {"_eq": permission.value}}]},
        }
    }


def rule(scope: str, permission: Permission) -> dict:
    reach = SCOPES[scope]
    return holds(permission) if reach is None else {"_and": [reach, holds(permission)]}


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
                "column_mapping": {"project": "project"},
            }
        }
    else:
        assert "project_access" not in relationships
    if scope == "file":
        assert relationships["files_enriched"] == {"foreign_key_constraint_on": "object_id"}
    if scope == "finding":
        assert relationships["finding"] == {"foreign_key_constraint_on": "finding_id"}
        assert TABLES["public.findings"][0] == "file"
    if scope == "workflow":
        assert relationships["file"] == {
            "manual_configuration": {
                "remote_table": {"name": "files", "schema": "public"},
                "column_mapping": {"object_id": "object_id"},
            }
        }
        assert TABLES["public.files"][0] == "project"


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


def test_tables_the_database_filters_by_project_are_filtered_here_too():
    """infra/postgres/01-schema.sql lists the tables that hold a project's data (row-level security, for the REST
    API). The same tables must be project-scoped here: a table can't be protected in one API and open in the other."""
    sql = SCHEMA.read_text()
    filtered = set(re.findall(r"ALTER TABLE (\S+) ENABLE ROW LEVEL SECURITY", sql))
    filtered.discard("%s")
    for block in re.findall(r"FOREACH t IN ARRAY ARRAY\[(.*?)\]::regclass\[\]", sql, re.S):
        filtered |= set(re.findall(r"'([\w.]+)'", block))
    filtered = {name if "." in name else f"public.{name}" for name in filtered} - {"public.projects"}
    assert len(filtered) > 15  # the parsing above found the lists

    scoped = {name for name, (scope, _) in TABLES.items() if scope != "global"}
    assert filtered & set(TABLES) <= scoped, sorted((filtered & set(TABLES)) - scoped)
    # ...and nothing is called a project's data here that the database doesn't filter (a view of filtered tables aside)
    assert scoped - filtered == {"public.document_search_results"}


def test_search_is_limited_to_the_callers_projects_inside_the_function():
    (function,) = yaml.safe_load((COMPOSE_METADATA / "functions.yaml").read_text())
    assert function["function"] == {"schema": "public", "name": "search_documents"}
    assert function["configuration"]["session_argument"] == "hasura_session"
    sql = SCHEMA.read_text()
    body = sql[sql.index("CREATE OR REPLACE FUNCTION public.search_documents") :]
    body = body[: body.index("$$;")]
    assert "hasura_session json DEFAULT NULL" in body
    assert "FROM auth.project_access pa" in body and "hasura_session ->> 'x-hasura-user-id'" in body
    assert body.index("auth.project_access") < body.index("LIMIT max_results")  # filtered before the limit
    assert "(hasura_session ->> 'x-hasura-projects')::text[]" in body  # and narrowed to the active project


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
