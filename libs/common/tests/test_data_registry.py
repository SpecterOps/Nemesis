"""Every table is declared in common.data_registry, and project data can be deleted and closed by project."""

import re

import pytest
from common.data_registry import STORES, TABLES, ProjectFrom, Retention, StoreKind, project_tables
from test_schema_constraints import SCHEMA, table_columns

PROJECT_DATA = [t for t in TABLES if t.retention in (Retention.RAW, Retention.RETAINED)]


def schema_tables() -> set[str]:
    return set(re.findall(r"^CREATE TABLE (?:IF NOT EXISTS )?([a-z_.]+) \(", SCHEMA, re.M))


def trigger_tables(trigger: str, function: str) -> set[str]:
    """The tables a DO loop in the schema attaches TRIGGER (running FUNCTION) to, plus single statements."""
    found: set[str] = set()
    for array, body in re.findall(
        r"FOREACH t IN ARRAY ARRAY\[(.*?)\]::regclass\[\]\s+LOOP(.*?)END LOOP;", SCHEMA, re.S
    ):
        if f"TRIGGER {trigger} " in body and f"{function}()" in body:
            found |= set(re.findall(r"'([a-z_.]+)'", array))
    single = rf"TRIGGER {trigger} BEFORE [A-Za-z_ ]+ ON ([a-z_.]+) '?\s*'?FOR EACH ROW EXECUTE FUNCTION {function}\(\)"
    return found | set(re.findall(single, SCHEMA))


def test_every_table_is_declared_once():
    names = [t.name for t in TABLES]
    assert len(names) == len(set(names))
    assert set(names) == schema_tables()


@pytest.mark.parametrize("table", PROJECT_DATA, ids=lambda t: t.name)
def test_project_data_names_its_project(table):
    column = table_columns(table.name)["project_id"]
    assert "NOT NULL" in column and "REFERENCES projects(id)" in column
    assert "ON DELETE" not in column  # a project's data is deleted by housekeeping, never by deleting the project


def test_nothing_else_cascades_from_a_project_but_its_shell():
    cascading = set()
    for name in schema_tables():
        match = re.search(rf"CREATE TABLE (?:IF NOT EXISTS )?{re.escape(name)} \((.*?)\n\);", SCHEMA, re.S)
        if match and re.search(r"REFERENCES projects\(id\) ON DELETE CASCADE", match.group(1)):
            cascading.add(name)
    assert cascading <= {t.name for t in TABLES if t.retention is Retention.SHELL}


def test_a_closed_project_is_fenced_on_every_project_data_table():
    assert trigger_tables("b_reject_closed_project", "reject_closed_project") == {t.name for t in PROJECT_DATA}
    assert "BEFORE INSERT OR UPDATE ON" in SCHEMA


def test_copied_projects_have_the_trigger_that_copies_them():
    from_file = {t.name for t in PROJECT_DATA if t.project_from is ProjectFrom.FILE}
    from_finding = {t.name for t in PROJECT_DATA if t.project_from is ProjectFrom.FINDING}
    assert trigger_tables("a_set_project", "set_project_from_file") == from_file
    assert trigger_tables("a_set_project", "set_project_from_finding") == from_finding
    # On insert and on any update of the column: Hasura's update permissions cover every column
    assert SCHEMA.count("TRIGGER a_set_project BEFORE INSERT OR UPDATE OF project_id ON") == 2
    assert "TRIGGER a_set_project BEFORE INSERT ON" not in SCHEMA
    for table in (*from_file, *from_finding):
        key = "finding_id" if table in from_finding else "object_id"
        assert key in table_columns(table)


def test_deletion_order_respects_what_rows_refer_to():
    order = project_tables()
    assert order.index("findings") < order.index("findings_triage_history")
    # A triage entry an MCP action wrote points at the action
    assert order.index("findings_triage_history") < order.index("mcp_actions")
    for child in ("chromium.logins", "chromium.cookies"):
        assert order.index(child) < order.index("chromium.state_keys")
    # The rows the others refer to go last
    assert order[-3:] == ("transforms", "files_enriched", "files")


def test_the_object_key_is_deleted_by_its_own_step():
    assert project_tables(own_step=True) == ("project_keys",)
    assert "project_keys" not in project_tables()


def test_every_kind_of_store_is_declared():
    assert {store.kind for store in STORES} == set(StoreKind)
    assert all(store.retention is Retention.RAW for store in STORES)
