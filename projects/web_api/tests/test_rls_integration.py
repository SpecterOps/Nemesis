"""Project isolation, checked against a real PostgreSQL loaded with infra/postgres/01-schema.sql.

The unit tests can't show that the database's row-level security hides another project's rows; this does. It is
skipped unless both URLs are set:

    NEMESIS_TEST_POSTGRES_URL       a connection as the database owner (creates and removes the test rows)
    NEMESIS_TEST_POSTGRES_API_URL   a connection as nemesis_api (the role web-api's request queries run as)

Every row it creates carries a random suffix and is deleted afterwards, so it can run against a development database.
"""

import json
import os
import uuid
from contextlib import contextmanager
from datetime import timedelta

import psycopg
import pytest
from auth_helpers import make_principal
from common.auth.access import file_visible
from common.auth.permissions import ADMIN, MANAGER, OPERATOR, Permission
from common.auth.scoped import ScopedPool
from common.auth.store import mint_delegated_token, resolve_token
from common.auth.tokens import TokenKind, token_hash
from fastapi import HTTPException
from psycopg.errors import InsufficientPrivilege
from web_api.auth import projects, service

OWNER_URL = os.environ.get("NEMESIS_TEST_POSTGRES_URL")
API_URL = os.environ.get("NEMESIS_TEST_POSTGRES_API_URL")

pytestmark = pytest.mark.skipif(
    not (OWNER_URL and API_URL), reason="set NEMESIS_TEST_POSTGRES_URL and NEMESIS_TEST_POSTGRES_API_URL to run"
)

# Every table web-api reads for a request that holds rows of one project: (table, how its rows are counted)
SCOPED_TABLES = [
    "files",
    "files_enriched",
    "container_processing",
    "enrichments",
    "transforms",
    "findings",
    "findings_triage_history",
    "files_feedback",
    "files_view_history",
    "plaintext_content",
    "workflows",
    "chromium.logins",
    "chromium.cookies",
    "chromium.history",
    "chromium.downloads",
    "dpapi.masterkeys",
    "file_listings",
    "file_linkings",
]


class OnePool:
    """The `connection()` of a pool, over one connection (a transaction per use, like psycopg's pool)."""

    def __init__(self, conn):
        self.conn = conn

    @contextmanager
    def connection(self, timeout=None):
        with self.conn.transaction():
            yield self.conn


@pytest.fixture(scope="module")
def world():
    """Two projects with one file each (and a row per scoped table), and users with different access."""
    tag = uuid.uuid4().hex[:8]
    alpha, beta = f"rls-alpha-{tag}", f"rls-beta-{tag}"
    owner = psycopg.connect(OWNER_URL, autocommit=True)
    service.sync_builtin_roles(owner)

    def user(name, role, disabled=False):
        return owner.execute(
            "INSERT INTO auth.users (username, role_id, disabled) "
            "VALUES (%s, (SELECT id FROM auth.roles WHERE name = %s), %s) RETURNING id",
            (f"rls-{name}-{tag}", role, disabled),
        ).fetchone()[0]

    users = {
        "operator": user("operator", OPERATOR),
        "manager": user("manager", MANAGER),
        "admin": user("admin", ADMIN),
        "no_role": user("norole", None),
        "disabled": user("disabled", OPERATOR, disabled=True),
        "outsider": user("outsider", OPERATOR),
    }
    # A role that manages projects without reaching all of them. No role can be created so (projects:Manage requires
    # projects:AccessAll), so it is written directly: the functions must still keep to the caller's projects.
    lead_role = f"rls-lead-{tag}"
    with owner.transaction():
        (lead_role_id,) = owner.execute(
            "INSERT INTO auth.roles (name, description) VALUES (%s, '') RETURNING id", (lead_role,)
        ).fetchone()
        for permission in ("files:Read", "projects:Manage"):
            owner.execute(
                "INSERT INTO auth.role_permissions (role_id, permission) VALUES (%s, %s)", (lead_role_id, permission)
            )
    users["lead"] = user("lead", lead_role)
    objects, children = {}, {}
    for project in (alpha, beta):
        owner.execute("INSERT INTO projects (name) VALUES (%s)", (project,))
        oid, wf = uuid.uuid4(), f"wf-{uuid.uuid4().hex}"
        objects[project] = oid
        base = (oid, "agent", f"host://{project}", project)
        owner.execute(
            "INSERT INTO files (object_id, agent_id, source, project, timestamp, expiration, path) "
            "VALUES (%s, %s, %s, %s, now(), now() + interval '1 day', '/f')",
            base,
        )
        owner.execute(
            "INSERT INTO files_enriched (object_id, agent_id, source, project, timestamp, expiration, path, file_name, "
            "size, magic_type, mime_type, is_plaintext, is_container, hashes) "
            "VALUES (%s, %s, %s, %s, now(), now() + interval '1 day', '/f', 'f', 1, 'data', 'text/plain', true, "
            "false, '{}')",
            base,
        )
        owner.execute(
            "INSERT INTO container_processing (container_type, agent_id, source, project) VALUES ('zip', %s, %s, %s)",
            base[1:],
        )
        owner.execute("INSERT INTO enrichments (object_id, module_name, result_data) VALUES (%s, 'm', '{}')", (oid,))
        owner.execute(
            "INSERT INTO transforms (object_id, type, transform_object_id) VALUES (%s, 't', %s)", (oid, uuid.uuid4())
        )
        finding = owner.execute(
            "INSERT INTO findings (finding_name, category, severity, object_id, origin_type, origin_name, raw_data, "
            "data) VALUES ('f', 'misc', 1, %s, 'manual', 'test', '{}', '{}') RETURNING finding_id",
            (oid,),
        ).fetchone()[0]
        owner.execute(
            "INSERT INTO findings_triage_history (finding_id, username, value) VALUES (%s, 'x', 'needs_review')",
            (finding,),
        )
        owner.execute("INSERT INTO files_feedback (object_id) VALUES (%s)", (oid,))
        owner.execute("INSERT INTO files_view_history (object_id, username) VALUES (%s, 'x')", (oid,))
        owner.execute("INSERT INTO plaintext_content (object_id, chunk_number, content) VALUES (%s, 0, 'x')", (oid,))
        owner.execute("INSERT INTO workflows (wf_id, object_id, status) VALUES (%s, %s, 'COMPLETED')", (wf, oid))
        # A file extracted from the one above: a files_enriched row but no files row, and its own workflow
        child = uuid.uuid4()
        children[project] = child
        owner.execute(
            "INSERT INTO files_enriched (object_id, agent_id, source, project, timestamp, expiration, path, file_name, "
            "size, magic_type, mime_type, is_plaintext, is_container, hashes, originating_object_id, nesting_level) "
            "VALUES (%s, %s, %s, %s, now(), now() + interval '1 day', '/f/c', 'c', 1, 'data', 'text/plain', true, "
            "false, '{}', %s, 1)",
            (child, *base[1:], oid),
        )
        owner.execute(
            "INSERT INTO workflows (wf_id, object_id, status) VALUES (%s, %s, 'COMPLETED')",
            (f"wf-{uuid.uuid4().hex}", child),
        )
        for table in ("logins", "cookies", "history", "downloads"):
            owner.execute(
                f"INSERT INTO chromium.{table} (source, project) VALUES (%s, %s)", (f"host://{project}", project)
            )
        owner.execute("INSERT INTO dpapi.masterkeys (project, guid) VALUES (%s, %s)", (project, str(uuid.uuid4())))
        # The same host in both projects: its listings and linkings are separate per project
        owner.execute(
            "INSERT INTO file_listings (project, source, path, object_id, status) VALUES "
            "(%(p)s, %(s)s, %(own)s, %(oid)s, 'collected'), (%(p)s, %(s)s, '/C:/need', NULL, 'needs_to_be_collected')",
            {"p": project, "s": f"host://shared-{tag}", "own": f"/C:/{project}/secret.txt", "oid": oid},
        )
        owner.execute(
            "INSERT INTO file_linkings (project, source, file_path_1, file_path_2, link_type) "
            "VALUES (%s, %s, %s, '/C:/need', 't')",
            (project, f"host://shared-{tag}", f"/C:/{project}/secret.txt"),
        )
    for member in ("operator", "disabled", "lead"):
        owner.execute("INSERT INTO auth.project_members (project, user_id) VALUES (%s, %s)", (alpha, users[member]))

    api = psycopg.connect(API_URL)
    try:
        yield {
            "owner": owner, "api": api, "alpha": alpha, "beta": beta, "users": users, "objects": objects,
            "children": children, "tag": tag,
        }  # fmt: skip
    finally:
        api.close()
        for project in (alpha, beta):
            # files_enriched cascades to everything that describes a file
            owner.execute("DELETE FROM workflows WHERE object_id IN (%s, %s)", (objects[project], children[project]))
            for table in ("file_listings", "file_linkings", "files_enriched", "files", "container_processing", "chromium.logins", "chromium.cookies",
                          "chromium.history", "chromium.downloads", "dpapi.masterkeys"):  # fmt: skip
                owner.execute(f"DELETE FROM {table} WHERE project = %s", (project,))
            owner.execute("DELETE FROM projects WHERE name = %s", (project,))
        owner.execute("DELETE FROM projects WHERE name LIKE %s", (f"rls-%-{tag}",))
        owner.execute("DELETE FROM auth.users WHERE username LIKE %s", (f"rls-%-{tag}",))
        owner.execute("DELETE FROM auth.roles WHERE name = %s", (lead_role,))
        owner.close()


def visible_projects(world, principal, table):
    """Which of the two test projects PRINCIPAL sees rows of in TABLE."""
    tag = world["tag"]
    queries = {
        "enrichments": "SELECT fe.project FROM enrichments t JOIN files_enriched fe USING (object_id)",
        "transforms": "SELECT fe.project FROM transforms t JOIN files_enriched fe USING (object_id)",
        "findings": "SELECT fe.project FROM findings t JOIN files_enriched fe USING (object_id)",
        "files_feedback": "SELECT fe.project FROM files_feedback t JOIN files_enriched fe USING (object_id)",
        "files_view_history": "SELECT fe.project FROM files_view_history t JOIN files_enriched fe USING (object_id)",
        "plaintext_content": "SELECT fe.project FROM plaintext_content t JOIN files_enriched fe USING (object_id)",
        "workflows": "SELECT coalesce(f.project, fe.project) AS project FROM workflows t "
        "LEFT JOIN files f USING (object_id) LEFT JOIN files_enriched fe USING (object_id)",
        "findings_triage_history": "SELECT fe.project FROM findings_triage_history t JOIN findings f USING "
        "(finding_id) JOIN files_enriched fe ON fe.object_id = f.object_id",
    }
    sql = queries.get(table, f"SELECT project FROM {table} t")
    with ScopedPool(OnePool(world["api"]), principal).connection() as conn:
        rows = conn.execute(f"SELECT DISTINCT project FROM ({sql}) q WHERE project LIKE %s", (f"rls-%-{tag}",))
        return {row[0] for row in rows.fetchall()}


def test_the_workflow_of_an_extracted_file_is_visible_to_its_project_only(world):
    """An extracted file has a files_enriched row but no files row: its workflow is still its project's."""
    with ScopedPool(OnePool(world["api"]), as_user(world, "operator")).connection() as conn:
        rows = conn.execute(
            "SELECT object_id FROM workflows WHERE object_id IN (%s, %s)", (world["children"][world["alpha"]],
                                                                             world["children"][world["beta"]])
        ).fetchall()  # fmt: skip
    assert [row[0] for row in rows] == [world["children"][world["alpha"]]]


def as_user(world, name, **overrides):
    return make_principal(user_id=world["users"][name], **overrides)


@pytest.mark.parametrize("table", SCOPED_TABLES)
def test_operator_sees_only_the_assigned_project(world, table):
    assert visible_projects(world, as_user(world, "operator"), table) == {world["alpha"]}


@pytest.mark.parametrize("table", SCOPED_TABLES)
@pytest.mark.parametrize("who", ["manager", "admin"])
def test_manager_and_admin_see_every_project(world, table, who):
    assert visible_projects(world, as_user(world, who), table) == {world["alpha"], world["beta"]}


@pytest.mark.parametrize("table", SCOPED_TABLES)
@pytest.mark.parametrize("who", ["outsider", "no_role", "disabled"])
def test_users_without_access_see_nothing(world, table, who):
    """Not a member; no role at all; a member whose account is disabled."""
    assert visible_projects(world, as_user(world, who), table) == set()


@pytest.mark.parametrize("table", SCOPED_TABLES)
def test_a_connection_that_names_no_caller_sees_nothing(world, table):
    api = world["api"]
    with api.transaction():
        name = table if "." in table else f"public.{table}"
        assert api.execute(f"SELECT count(*) FROM {name}").fetchone()[0] == 0


def test_the_caller_is_forgotten_when_the_transaction_ends(world):
    api = world["api"]
    with ScopedPool(OnePool(api), as_user(world, "manager")).connection() as conn:
        assert conn.execute("SELECT count(*) FROM files_enriched").fetchone()[0] >= 2
    with api.transaction():
        assert api.execute("SELECT count(*) FROM files_enriched").fetchone()[0] == 0


def test_an_api_token_limited_to_a_project_narrows_a_manager(world):
    limited = as_user(world, "manager", credential=TokenKind.API, token_projects=(world["beta"],))
    assert visible_projects(world, limited, "files_enriched") == {world["beta"]}


def test_an_api_token_cannot_reach_a_project_its_owner_cannot(world):
    """The token names beta, but its owner is only a member of alpha: nothing."""
    limited = as_user(world, "operator", credential=TokenKind.API, token_projects=(world["beta"],))
    assert visible_projects(world, limited, "files_enriched") == set()
    both = as_user(world, "operator", credential=TokenKind.API, token_projects=(world["alpha"], world["beta"]))
    assert visible_projects(world, both, "files_enriched") == {world["alpha"]}


@pytest.mark.parametrize("table", SCOPED_TABLES)
def test_the_active_project_narrows_what_a_request_sees(world, table):
    """The web interface's active project: a manager sees only it, and nobody reaches past their own projects."""
    beta = world["beta"]
    assert visible_projects(world, as_user(world, "manager", active_project=beta), table) == {beta}
    assert visible_projects(world, as_user(world, "operator", active_project=beta), table) == set()


def test_graphql_is_told_the_projects_the_request_may_see(world):
    """What the Hasura hook names in X-Hasura-Projects (with and without an active project)."""
    from web_api.auth.service import visible_projects as hook_projects

    alpha, beta = world["alpha"], world["beta"]
    with psycopg.connect(OWNER_URL) as owner:
        ours = lambda principal: {p for p in hook_projects(owner, principal) if p in (alpha, beta)}  # noqa: E731
        assert ours(as_user(world, "manager")) == {alpha, beta}
        assert ours(as_user(world, "manager", active_project=beta)) == {beta}
        assert ours(as_user(world, "operator")) == {alpha}
        assert ours(as_user(world, "operator", active_project=beta)) == set()


def test_document_search_keeps_to_the_projects_graphql_names(world):
    from web_api.auth.service import pg_array

    alpha, beta = world["alpha"], world["beta"]
    with psycopg.connect(OWNER_URL) as owner:

        def found(projects):
            session = {"x-hasura-role": "user", "x-hasura-user-id": str(world["users"]["manager"])}
            session["x-hasura-projects"] = pg_array(projects)
            rows = owner.execute(
                "SELECT DISTINCT project FROM search_documents('x', max_results => 1000, hasura_session => %s)",
                (json.dumps(session),),
            ).fetchall()
            return {row[0] for row in rows} & {alpha, beta}

        assert found([alpha, beta]) == {alpha, beta}
        assert found([beta]) == {beta}
        assert found([]) == set()


def test_a_files_project_is_found_in_any_of_the_callers_projects_but_no_other(world):
    """What the file viewer asks when a link names a file the active project doesn't have."""
    from dataclasses import replace

    from web_api.main import _OBJECT_PROJECT

    alpha, beta = world["alpha"], world["beta"]

    def project_of(principal, project):
        # As user_db_any_project() connects: the caller without their active project
        scoped = ScopedPool(OnePool(world["api"]), replace(principal, active_project=None))
        with scoped.connection() as conn:
            row = conn.execute(_OBJECT_PROJECT, {"id": world["objects"][project]}).fetchone()
            return row[0] if row else None

    manager_in_alpha = as_user(world, "manager", active_project=alpha)
    assert project_of(manager_in_alpha, beta) == beta
    assert project_of(as_user(world, "operator", active_project=alpha), beta) is None  # not one of theirs
    limited = as_user(world, "manager", credential=TokenKind.API, token_projects=(alpha,))
    assert project_of(limited, beta) is None  # the token's own limit still applies


def test_removing_a_membership_applies_to_the_next_query(world):
    owner, operator = world["owner"], as_user(world, "operator")
    assert visible_projects(world, operator, "findings") == {world["alpha"]}
    owner.execute(
        "DELETE FROM auth.project_members WHERE project = %s AND user_id = %s",
        (world["alpha"], world["users"]["operator"]),
    )
    try:
        assert visible_projects(world, operator, "findings") == set()
    finally:
        owner.execute(
            "INSERT INTO auth.project_members (project, user_id) VALUES (%s, %s)",
            (world["alpha"], world["users"]["operator"]),
        )


def test_operator_cannot_write_into_another_project(world):
    api, operator = world["api"], as_user(world, "operator")
    insert = (
        "INSERT INTO files (object_id, agent_id, source, project, timestamp, expiration, path) "
        "VALUES (%s, 'a', 'host://x', %s, now(), now() + interval '1 day', '/x')"
    )
    with pytest.raises(InsufficientPrivilege, match="row-level security"):
        with ScopedPool(OnePool(api), operator).connection() as conn:
            conn.execute(insert, (uuid.uuid4(), world["beta"]))
    # ...nor attach a finding to another project's file, or change its rows
    with pytest.raises(InsufficientPrivilege, match="row-level security"):
        with ScopedPool(OnePool(api), operator).connection() as conn:
            conn.execute(
                "INSERT INTO findings (finding_name, category, severity, object_id, origin_type, origin_name, "
                "raw_data, data) VALUES ('f', 'misc', 1, %s, 'manual', 'test', '{}', '{}')",
                (world["objects"][world["beta"]],),
            )
    with ScopedPool(OnePool(api), operator).connection() as conn:
        updated = conn.execute("UPDATE files_enriched SET file_name = 'x' WHERE project = %s", (world["beta"],))
        assert updated.rowcount == 0
        deleted = conn.execute("DELETE FROM files_enriched WHERE project = %s", (world["beta"],))
        assert deleted.rowcount == 0


def test_the_file_browser_keeps_one_host_apart_per_project(world):
    """Both projects hold listings of the same source; an operator browses only their own project's."""
    from web_api import file_browser_routes as fb

    alpha, beta, source = world["alpha"], world["beta"], f"host://shared-{world['tag']}"
    operator = ScopedPool(OnePool(world["api"]), as_user(world, "operator"))
    manager = ScopedPool(OnePool(world["api"]), as_user(world, "manager"))

    assert [(s["project"], s["total_files"]) for s in fb.list_sources(operator) if s["source"] == source] == [
        (alpha, 2)
    ]
    assert {s["project"] for s in fb.list_sources(manager) if s["source"] == source} == {alpha, beta}

    own = fb.list_children(operator, alpha, source, f"C:/{alpha}")
    assert [f["path"] for f in own["files"]] == [f"/C:/{alpha}/secret.txt"]
    assert [f["name"] for f in fb.list_children(operator, alpha, source, "C:")["folders"]] == [alpha]
    # Naming the other project returns nothing: not its files, not even its folder names
    other = fb.list_children(operator, beta, source, "C:")
    assert other["folders"] == [] and other["files"] == [] and other["total_files"] == 0
    assert fb.list_collection_paths(operator, beta, source)["total"] == 0

    needed = fb.list_collection_paths(operator, alpha, source)["paths"]
    assert [(p["path"], [link["requiredBy"] for link in p["linkings"]]) for p in needed] == [
        ("/C:/need", [f"/C:/{alpha}/secret.txt"])
    ]
    # A manager asking for one project gets that project's rows only, not the same host's rows elsewhere
    needed = fb.list_collection_paths(manager, beta, source)["paths"]
    assert [link["requiredBy"] for link in needed[0]["linkings"]] == [f"/C:/{beta}/secret.txt"]


def test_listings_are_read_only_for_the_api(world):
    with pytest.raises(InsufficientPrivilege, match="permission denied"):
        with ScopedPool(OnePool(world["api"]), as_user(world, "admin")).connection() as conn:
            conn.execute("DELETE FROM file_listings")


def test_operator_can_write_into_their_own_project(world):
    api, operator = world["api"], as_user(world, "operator")
    with ScopedPool(OnePool(api), operator).connection() as conn:
        oid = world["objects"][world["alpha"]]
        conn.execute(
            "INSERT INTO transforms (object_id, type, transform_object_id) VALUES (%s, 'mine', %s)", (oid, uuid.uuid4())
        )
        assert conn.execute("DELETE FROM transforms WHERE type = 'mine'").rowcount == 1


def test_the_scoped_role_cannot_read_accounts_or_name_its_own_projects(world):
    api = world["api"]
    for table in ("auth.users", "auth.sessions", "auth.api_tokens", "auth.project_members", "auth.project_access"):
        with pytest.raises(InsufficientPrivilege):
            with api.transaction():
                api.execute(f"SELECT * FROM {table} LIMIT 1")
    # It can't move a file to a project it then claims, either: the claim is checked against the membership table
    with api.transaction():
        api.execute("SELECT set_config('nemesis.user_id', %s, true)", (str(uuid.uuid4()),))
        assert api.execute("SELECT auth.current_projects()").fetchone()[0] == []


# --- managing projects (web_api.auth.projects, on the owner's connection) ------------------------------------


def manage(world, call):
    """Run a projects function the way a request does: one transaction on the owner's connection."""
    with world["owner"].transaction():
        return call(world["owner"])


def lead(world):
    return as_user(world, "lead", permissions=frozenset({"files:Read", "projects:Manage"}))


def status_of(world, call):
    with pytest.raises(HTTPException) as e:
        manage(world, call)
    return e.value.status_code


def test_a_project_lead_manages_only_the_projects_they_are_assigned_to(world):
    alpha, beta, someone = world["alpha"], world["beta"], world["users"]["outsider"]
    assert [p["name"] for p in manage(world, lambda c: projects.list_projects(c, lead(world)))] == [alpha]

    # The other project is "not found" for every operation, and nothing changes in it
    assert status_of(world, lambda c: projects.update_project(c, lead(world), beta, "mine now", True)) == 404
    assert status_of(world, lambda c: projects.list_members(c, lead(world), beta)) == 404
    assert status_of(world, lambda c: projects.add_member(c, lead(world), beta, world["users"]["lead"])) == 404
    assert status_of(world, lambda c: projects.delete_project(c, lead(world), beta)) == 404
    row = world["owner"].execute("SELECT description, archived FROM projects WHERE name = %s", (beta,)).fetchone()
    assert row == ("", False)
    assert visible_projects(world, lead(world), "files_enriched") == {alpha}

    # Their own project they staff: the new member sees its data on their next query, and loses it when removed
    manage(world, lambda c: projects.add_member(c, lead(world), alpha, someone))
    manage(world, lambda c: projects.add_member(c, lead(world), alpha, someone))  # again: no error
    assert visible_projects(world, as_user(world, "outsider"), "files_enriched") == {alpha}
    members = manage(world, lambda c: projects.list_members(c, lead(world), alpha))
    assert f"rls-outsider-{world['tag']}" in {m["username"] for m in members}
    manage(world, lambda c: projects.remove_member(c, lead(world), alpha, someone))
    assert visible_projects(world, as_user(world, "outsider"), "files_enriched") == set()
    assert status_of(world, lambda c: projects.remove_member(c, lead(world), alpha, someone)) == 404


def test_a_project_lead_cannot_create_projects_or_learn_the_names_of_others(world):
    """A taken name would answer 409: a caller who doesn't see every project is refused before the name is tried."""
    assert status_of(world, lambda c: projects.create_project(c, lead(world), world["beta"], "")) == 403
    assert status_of(world, lambda c: projects.create_project(c, lead(world), f"rls-new-{world['tag']}", "")) == 403


def test_projects_manage_cannot_be_given_without_access_to_every_project(world):
    with pytest.raises(HTTPException) as e, world["owner"].transaction():
        service.create_role(
            world["owner"], make_principal(*Permission), f"rls-x-{world['tag']}", "", ["files:Read", "projects:Manage"]
        )
    assert e.value.status_code == 422 and "projects:AccessAll" in e.value.detail


def test_a_manager_creates_a_project_without_becoming_a_member(world):
    name = f"rls-mgr-{world['tag']}"
    manager = as_user(
        world,
        "manager",
        permissions=frozenset({"projects:Manage", "projects:AccessAll"}),
        active_project=world["alpha"],
    )
    try:
        assert manage(world, lambda c: projects.create_project(c, manager, name, ""))["members"] == 0
        assert name in {p["name"] for p in manage(world, lambda c: projects.list_projects(c, manager))}
    finally:
        manage(world, lambda c: projects.delete_project(c, manager, name))


def test_project_management_ignores_the_active_view_but_keeps_token_limits(world):
    alpha, beta = world["alpha"], world["beta"]
    manager = as_user(world, "manager", active_project=alpha)
    assert {alpha, beta} <= {p["name"] for p in manage(world, lambda c: projects.list_projects(c, manager))}
    assert manage(world, lambda c: projects.update_project(c, manager, beta, None, False))["name"] == beta

    token = as_user(world, "manager", active_project=beta, credential=TokenKind.API, token_projects=(alpha,))
    assert [p["name"] for p in manage(world, lambda c: projects.list_projects(c, token))] == [alpha]
    assert status_of(world, lambda c: projects.update_project(c, token, beta, "denied", None)) == 404
    assert status_of(world, lambda c: projects.create_project(c, token, "denied", "")) == 403


def test_a_project_with_data_is_archived_not_deleted(world):
    manager = as_user(world, "manager")
    assert status_of(world, lambda c: projects.delete_project(c, manager, world["alpha"])) == 409
    assert visible_projects(world, manager, "files") == {world["alpha"], world["beta"]}


def test_assigning_an_unknown_user_is_404(world):
    manager = as_user(world, "manager")
    assert status_of(world, lambda c: projects.add_member(c, manager, world["alpha"], uuid.uuid4())) == 404


def test_people_are_listed_with_whether_they_reach_every_project(world):
    people = {p["username"]: p for p in manage(world, projects.list_people)}
    tag = world["tag"]
    assert people[f"rls-manager-{tag}"]["all_projects"] is True
    assert people[f"rls-operator-{tag}"]["all_projects"] is False
    assert people[f"rls-norole-{tag}"]["role"] is None


def test_a_tokens_project_list_must_name_its_owners_projects(world):
    operator, manager = world["users"]["operator"], world["users"]["manager"]
    token = manage(world, lambda c: service.create_token(c, operator, "one", [world["alpha"]], None))
    assert token["projects"] == [world["alpha"]]
    assert status_of(world, lambda c: service.create_token(c, operator, "two", [world["beta"]], None)) == 422
    assert status_of(world, lambda c: service.create_token(c, manager, "typo", ["no-such-project"], None)) == 422
    assert manage(world, lambda c: service.create_token(c, manager, "all", [world["beta"]], None))["token"]


# --- acting for a user at the agents service -----------------------------------------------------------------


def delegated(world, principal, audience="agents", **kwargs):
    with world["owner"].transaction():
        return mint_delegated_token(world["owner"], principal, audience, **kwargs)


def test_a_delegated_token_is_the_user_at_the_service_it_names_and_nobody_elsewhere(world):
    owner = world["owner"]
    operator = as_user(world, "operator")
    token = delegated(world, operator)

    at_agents = resolve_token(owner, token, audience="agents")
    assert at_agents is not None and at_agents.user_id == operator.user_id
    assert at_agents.credential is TokenKind.DELEGATED
    assert "agents:Run" in at_agents.permissions  # read from the user's role now, not copied into the token
    assert resolve_token(owner, token) is None  # web-api itself
    assert resolve_token(owner, token, audience="other") is None
    # Only its hash is stored
    assert owner.execute("SELECT count(*) FROM auth.delegated_tokens WHERE token_sha256 = %s", (token,)).fetchone() == (
        0,
    )


def test_a_delegated_token_expires(world):
    token = delegated(world, as_user(world, "operator"), ttl=timedelta(seconds=-1))
    assert resolve_token(world["owner"], token, audience="agents") is None


def test_a_delegated_token_stops_working_when_its_user_is_disabled(world):
    owner = world["owner"]
    token = delegated(world, as_user(world, "outsider"))
    assert resolve_token(owner, token, audience="agents") is not None
    owner.execute("UPDATE auth.users SET disabled = TRUE WHERE id = %s", (world["users"]["outsider"],))
    try:
        assert resolve_token(owner, token, audience="agents") is None
    finally:
        owner.execute("UPDATE auth.users SET disabled = FALSE WHERE id = %s", (world["users"]["outsider"],))


def agent_sees(world, principal, project):
    """What the agents service decides, on its owner-role connection, about PROJECT's file for PRINCIPAL."""
    with world["owner"].transaction():
        return file_visible(world["owner"], principal, world["objects"][project])


def test_the_agents_service_works_only_on_files_in_the_users_projects(world):
    alpha, beta = world["alpha"], world["beta"]
    operator = resolve_token(world["owner"], delegated(world, as_user(world, "operator")), audience="agents")
    assert agent_sees(world, operator, alpha) is True
    assert agent_sees(world, operator, beta) is False
    manager = as_user(world, "manager")
    assert agent_sees(world, manager, alpha) and agent_sees(world, manager, beta)
    for nobody in ("no_role", "disabled", "outsider"):
        assert agent_sees(world, as_user(world, nobody), alpha) is False


def test_the_delegated_token_keeps_an_api_tokens_project_limit(world):
    alpha, beta = world["alpha"], world["beta"]
    limited = as_user(world, "manager", credential=TokenKind.API, token_projects=(beta,))
    at_agents = resolve_token(world["owner"], delegated(world, limited), audience="agents")
    assert at_agents.token_projects == (beta,)
    assert agent_sees(world, at_agents, beta) is True
    assert agent_sees(world, at_agents, alpha) is False


def test_the_owner_connection_is_not_left_acting_as_the_user(world):
    agent_sees(world, as_user(world, "operator"), world["alpha"])
    assert world["owner"].execute("SELECT auth.current_projects()").fetchone() == ([],)


def test_the_scoped_role_cannot_read_or_mint_delegated_tokens(world):
    with pytest.raises(InsufficientPrivilege), world["api"].transaction():
        world["api"].execute("SELECT 1 FROM auth.delegated_tokens")
    with pytest.raises(InsufficientPrivilege), world["api"].transaction():
        world["api"].execute(
            "INSERT INTO auth.delegated_tokens (token_sha256, user_id, audience, expires_at) "
            "VALUES (repeat('a', 64), %s, 'agents', now() + interval '1 hour')",
            (world["users"]["admin"],),
        )


def test_automated_triage_has_an_account_nobody_can_sign_in_as(world):
    row = (
        world["owner"]
        .execute(
            "SELECT kind, r.name, password_hash, oidc_subject, (SELECT count(*) FROM auth.api_tokens t WHERE t.user_id = u.id) "
            "FROM auth.users u LEFT JOIN auth.roles r ON r.id = u.role_id WHERE username = 'triage-agent'"
        )
        .fetchone()
    )
    # The Agent role, given by the start that created that role (test_agent_schema_integration.py covers the rule)
    assert row == ("service", "Agent", None, None, 0)
    with pytest.raises(psycopg.errors.UniqueViolation), world["owner"].transaction():
        world["owner"].execute("INSERT INTO auth.users (username) VALUES ('Triage-Agent')")


# --- connectors ----------------------------------------------------------------------------------------------


def test_the_scoped_role_cannot_read_connectors_or_anyones_credentials(world):
    for table in ("auth.connectors", "auth.user_connections", "auth.connector_logins"):
        with pytest.raises(InsufficientPrivilege), world["api"].transaction():
            world["api"].execute(f"SELECT * FROM {table} LIMIT 1")


def test_a_connection_is_stored_sealed_used_by_its_owner_only_and_gone_with_the_user_or_connector(world, monkeypatch):
    from contextlib import nullcontext
    from types import SimpleNamespace

    from web_api.connectors import sealing
    from web_api.connectors import service as connectors

    monkeypatch.setattr(sealing, "get_settings", lambda: SimpleNamespace(nemesis_secrets_key="k" * 40))
    owner, users = world["owner"], world["users"]
    name = f"rls-{uuid.uuid4().hex[:8]}"
    with owner.transaction():
        connector = connectors.create_connector(
            owner, users["admin"], name=name, kind="static_bearer", url="https://mcp.example.test/mcp",
            description="", enabled=True, client_id=None, client_secret=None, issuer=None,
        )  # fmt: skip
        connectors.connect_with_token(owner, users["operator"], connector["id"], "operator-token")
    cid = connector["id"]

    stored = owner.execute("SELECT secret FROM auth.user_connections WHERE connector_id = %s", (cid,)).fetchall()
    assert len(stored) == 1 and b"operator-token" not in bytes(stored[0][0])
    with owner.transaction():
        assert connectors.usable_connection(lambda: nullcontext(owner), None, users["operator"], cid) == {
            "name": name,
            "url": "https://mcp.example.test/mcp",
            "token": "operator-token",
        }
        assert connectors.usable_connection(lambda: nullcontext(owner), None, users["manager"], cid) is None
        assert connectors.connected_ids(owner, users["manager"]) == []
        listed = {
            c["name"]: c["connected"]
            for c in connectors.list_connectors(owner, users["operator"], include_disabled=False)
        }
        assert listed[name] is True

    # Switched off: listed for nobody but its managers, and not used
    with owner.transaction():
        connectors.update_connector(owner, users["admin"], cid, {"enabled": False})
        assert connectors.usable_connection(lambda: nullcontext(owner), None, users["operator"], cid) is None
        assert name not in [
            c["name"] for c in connectors.list_connectors(owner, users["operator"], include_disabled=False)
        ]
        connectors.update_connector(owner, users["admin"], cid, {"enabled": True})

    # A name is taken once; a connector's kinds and names are checked by the database too
    with pytest.raises(HTTPException) as raised, owner.transaction():
        connectors.create_connector(
            owner, users["admin"], name=name, kind="static_bearer", url="https://x.example.test", description="",
            enabled=True, client_id=None, client_secret=None, issuer=None,
        )  # fmt: skip
    assert raised.value.status_code == 409

    # A state works once
    with owner.transaction():
        owner.execute(
            "INSERT INTO auth.connector_logins (state_sha256, user_id, connector_id, code_verifier, expires_at) "
            "VALUES (%s, %s, %s, 'verifier', now() + interval '5 minutes')",
            (token_hash("the-state"), users["operator"], cid),
        )
        assert connectors.take_login(owner, "the-state") == (users["operator"], cid, "verifier")
        assert connectors.take_login(owner, "the-state") is None

    # Deleting the connector removes every credential stored for it
    with owner.transaction():
        connectors.delete_connector(owner, cid)
    assert owner.execute("SELECT count(*) FROM auth.user_connections WHERE connector_id = %s", (cid,)).fetchone() == (
        0,
    )
