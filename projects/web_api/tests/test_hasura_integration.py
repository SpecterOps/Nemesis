"""The Hasura permissions, checked against a running Hasura that loaded infra/hasura/metadata.

test_hasura_metadata.py shows the YAML says what it should; this shows Hasura then returns only the caller's rows.
It is skipped unless these are set, next to the two database URLs of test_rls_integration.py (same database):

    NEMESIS_TEST_HASURA_URL            e.g. http://127.0.0.1:8080 (Hasura's own port, not through the proxy)
    NEMESIS_TEST_HASURA_ADMIN_SECRET   lets the test act as the role `user` for a chosen user id, which is what
                                       Hasura does itself once web-api has told it who the caller is
"""

import os

import httpx
import pytest
import test_rls_integration as rls
from test_hasura_metadata import TABLES
from web_api.auth.service import pg_array

world = rls.world  # the fixture: two projects with a row in each table, and users with different access

HASURA_URL = os.environ.get("NEMESIS_TEST_HASURA_URL")
ADMIN_SECRET = os.environ.get("NEMESIS_TEST_HASURA_ADMIN_SECRET")

pytestmark = pytest.mark.skipif(
    not (HASURA_URL and ADMIN_SECRET and rls.OWNER_URL and rls.API_URL),
    reason="set NEMESIS_TEST_HASURA_URL and NEMESIS_TEST_HASURA_ADMIN_SECRET (and the database URLs) to run",
)

# How to read a row's project in GraphQL, per the way the table reaches it
PROJECT_OF = {
    "project": "project",
    "file": "files_enriched { project }",
    "finding": "finding { files_enriched { project } }",
    "workflow": "file { project }",
}
DATA_TABLES = sorted(name for name, (scope, _) in TABLES.items() if scope != "global")
# Tables the fixture puts a row of each project in
POPULATED = sorted({t if "." in t else f"public.{t}" for t in rls.SCOPED_TABLES} | {"public.document_search_results"})


def field(table: str) -> str:
    schema, name = table.split(".")
    return name if schema == "public" else f"{schema}_{name}"


def graphql(world, query: str, user_id=None, username="someone", variables=None, headers=None, *, project=None) -> dict:
    """Run QUERY as the user (None: with no credentials at all)."""
    if headers is None:
        headers = {}
        if user_id is not None:
            names = [
                name
                for (name,) in world["owner"].execute(
                    "SELECT project FROM auth.project_access WHERE user_id = %s", (user_id,)
                )
                if project is None or name == project
            ]
            headers = {
                "X-Hasura-Admin-Secret": ADMIN_SECRET,
                "X-Hasura-Role": "user",
                "X-Hasura-User-Id": str(user_id),
                "X-Hasura-User-Name": username,
                "X-Hasura-Projects": pg_array(names),
            }
    response = httpx.post(
        f"{HASURA_URL}/v1/graphql", json={"query": query, "variables": variables or {}}, headers=headers, timeout=30
    )
    return response.json()


def leaf(value):
    """The project at the end of a nested {relationship: {...: {project}}} result (None when a link is missing)."""
    while isinstance(value, dict):
        value = next(iter(value.values()))
    return value


def visible_projects(world, who: str, table: str) -> set[str]:
    scope = TABLES[table][0]
    answer = graphql(world, f"{{ {field(table)} {{ {PROJECT_OF[scope]} }} }}", world["users"][who])
    assert "errors" not in answer, answer
    projects = {leaf(row) for row in answer["data"][field(table)]}
    return {p for p in projects if p and p.endswith(world["tag"])}


def test_the_fixture_covers_the_tables_it_claims(world):
    assert set(POPULATED) <= set(DATA_TABLES)
    for table in POPULATED:
        assert visible_projects(world, "admin", table) == {world["alpha"], world["beta"]}, table


@pytest.mark.parametrize("table", POPULATED)
def test_operator_sees_only_the_assigned_project(world, table):
    assert visible_projects(world, "operator", table) == {world["alpha"]}


@pytest.mark.parametrize("table", POPULATED)
def test_manager_sees_every_project(world, table):
    assert visible_projects(world, "manager", table) == {world["alpha"], world["beta"]}


def test_graphql_session_projects_narrow_the_managers_view(world):
    reply = graphql(
        world,
        "query ($projects: [String!]!) { files_enriched(where: {project: {_in: $projects}}) { project } }",
        world["users"]["manager"],
        variables={"projects": [world["alpha"], world["beta"]]},
        project=world["beta"],
    )
    assert {row["project"] for row in reply["data"]["files_enriched"]} == {world["beta"]}


@pytest.mark.parametrize("table", DATA_TABLES)
@pytest.mark.parametrize("who", ["outsider", "no_role", "disabled"])
def test_users_without_access_see_nothing(world, table, who):
    answer = graphql(world, f"{{ {field(table)} {{ __typename }} }}", world["users"][who])
    rows = answer["data"][field(table)]
    if who == "outsider":  # an operator of no project: rows of other tests' projects aside, none of these two
        assert visible_projects(world, who, table) == set()
    else:
        assert rows == []


def test_a_role_without_the_permission_sees_no_rows_even_in_its_own_project(world):
    """The lead's role holds files:Read but neither findings:Read nor credentials:Read."""
    assert visible_projects(world, "lead", "public.files_enriched") == {world["alpha"]}
    for table in ("public.findings", "public.findings_triage_history", "chromium.logins", "dpapi.masterkeys"):
        assert visible_projects(world, "lead", table) == set(), table


def test_removing_a_membership_applies_to_the_next_query(world):
    owner, operator = world["owner"], world["users"]["operator"]
    owner.execute("DELETE FROM auth.project_members WHERE user_id = %s", (operator,))
    try:
        assert visible_projects(world, "operator", "public.files_enriched") == set()
        assert visible_projects(world, "operator", "public.findings") == set()
    finally:
        owner.execute("INSERT INTO auth.project_members (project, user_id) VALUES (%s, %s)", (world["alpha"], operator))
    assert visible_projects(world, "operator", "public.files_enriched") == {world["alpha"]}


def test_a_request_without_credentials_gets_nothing(world):
    answer = graphql(world, "{ files_enriched { object_id } }")
    assert "errors" in answer and not answer.get("data")
    # Role and user headers from the client count for nothing without the admin secret
    forged = {"X-Hasura-Role": "user", "X-Hasura-User-Id": str(world["users"]["admin"])}
    answer = graphql(world, "{ files_enriched { object_id } }", headers=forged)
    assert "errors" in answer and not answer.get("data")


def test_the_rule_views_and_the_accounts_are_not_in_the_api(world):
    for name in ("auth_project_access", "auth_user_permissions", "auth_users", "projects"):
        answer = graphql(world, f"{{ {name} {{ __typename }} }}", world["users"]["admin"])
        assert "errors" in answer and "not found" in answer["errors"][0]["message"], name


TRIAGE = """
mutation ($finding: bigint!) {
  insert_findings_triage_history_one(object: {finding_id: $finding, value: "true_positive"}) { id username }
}
"""


def finding_of(world, project: str) -> int:
    answer = graphql(world, "{ findings { finding_id files_enriched { project } } }", world["users"]["manager"])
    return next(f["finding_id"] for f in answer["data"]["findings"] if f["files_enriched"]["project"] == project)


def test_triage_is_recorded_under_the_callers_name_and_only_in_their_projects(world):
    operator = world["users"]["operator"]
    answer = graphql(
        world, TRIAGE, operator, username="the-operator", variables={"finding": finding_of(world, world["alpha"])}
    )
    assert answer["data"]["insert_findings_triage_history_one"]["username"] == "the-operator"

    refused = graphql(world, TRIAGE, operator, variables={"finding": finding_of(world, world["beta"])})
    assert "errors" in refused and "check constraint" in refused["errors"][0]["message"]

    # The name can't be supplied: the column isn't writable
    named = TRIAGE.replace('value: "true_positive"', 'value: "true_positive", username: "someone-else"')
    refused = graphql(world, named, operator, variables={"finding": finding_of(world, world["alpha"])})
    assert "errors" in refused and "username" in refused["errors"][0]["message"]

    # The lead reads files but doesn't hold findings:Triage
    refused = graphql(world, TRIAGE, world["users"]["lead"], variables={"finding": finding_of(world, world["alpha"])})
    assert "errors" in refused


def test_tags_can_only_be_changed_on_the_callers_files(world):
    mutation = """
    mutation ($id: uuid!) {
      update_files_enriched(where: {object_id: {_eq: $id}}, _set: {file_tags: ["seen"]}) { affected_rows }
    }
    """
    operator, objects = world["users"]["operator"], world["objects"]
    mine = graphql(world, mutation, operator, variables={"id": str(objects[world["alpha"]])})
    assert mine["data"]["update_files_enriched"]["affected_rows"] == 1
    theirs = graphql(world, mutation, operator, variables={"id": str(objects[world["beta"]])})
    assert theirs["data"]["update_files_enriched"]["affected_rows"] == 0
    row = (
        world["owner"]
        .execute("SELECT file_tags FROM files_enriched WHERE object_id = %s", (objects[world["beta"]],))
        .fetchone()
    )
    assert not row[0]


def test_search_returns_the_callers_projects_and_fills_the_limit_from_them(world):
    """Both projects hold a matching document, the other project's being newer. With a limit of one, the caller
    still gets their own: the function filters by project before it applies the limit."""
    owner, objects = world["owner"], world["objects"]
    owner.execute(
        "UPDATE files_enriched SET timestamp = now() + interval '1 hour' WHERE object_id = %s",
        (objects[world["beta"]],),
    )
    query = '{ search_documents(args: {search_query: "x", max_results: 1}) { project object_id } }'
    mine = graphql(world, query, world["users"]["operator"])
    assert [row["project"] for row in mine["data"]["search_documents"]] == [world["alpha"]]
    assert graphql(world, query, world["users"]["no_role"])["data"]["search_documents"] == []
    newest = graphql(world, query, world["users"]["manager"])["data"]["search_documents"]
    assert len(newest) == 1  # a manager's single result is the newest match of any project
