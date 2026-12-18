"""Who sees what, checked against a real PostgreSQL loaded with infra/postgres/01-schema.sql.

The unit tests can't show that the database's row-level security applies grants, tool switches and project dates;
this does. It is skipped unless both URLs are set:

    NEMESIS_TEST_POSTGRES_URL       a connection as the database owner (creates and removes the test rows)
    NEMESIS_TEST_POSTGRES_API_URL   a connection as nemesis_api (the role web-api's request queries run as)

Every row it creates carries a random suffix and is deleted afterwards, so it can run against a development database
(the history of the test accounts' global access grants stays: it is append-only).
"""

import json
import os
import uuid
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

import psycopg
import pytest
from auth_helpers import make_principal
from common.auth import roles
from common.auth.access import file_visible
from common.auth.permissions import Permission
from common.auth.scoped import ScopedPool
from common.auth.store import (
    load_project_permissions,
    mint_delegated_token,
    resolve_token,
    resolve_user,
    sync_oidc_groups,
)
from common.auth.tokens import TokenKind, token_hash
from common.workspaces import OUTBOUND, TOOLS
from fastapi import HTTPException
from narrow_roles import NARROW_ROLES, ensure_narrow_roles
from psycopg import sql
from psycopg.errors import InsufficientPrivilege, RaiseException
from web_api.auth import grants, groups, projects, service

OWNER_URL = os.environ.get("NEMESIS_TEST_POSTGRES_URL")
API_URL = os.environ.get("NEMESIS_TEST_POSTGRES_API_URL")
# web-api's own role (nemesis_web), which the service functions run as when given; the owner otherwise. The owner's
# connection takes it on for the transaction (SET ROLE), so the owner must be a superuser or a member of it.
SERVICE_ROLE = urlsplit(os.environ.get("NEMESIS_TEST_POSTGRES_SERVICE_DSN") or "").username

pytestmark = pytest.mark.skipif(
    not (OWNER_URL and API_URL), reason="set NEMESIS_TEST_POSTGRES_URL and NEMESIS_TEST_POSTGRES_API_URL to run"
)

FAR_FUTURE = datetime.now(UTC) + timedelta(days=365)

# Every table web-api reads for a request that holds rows of one project, with the permission that shows its rows
# (the policies in 01-schema.sql)
TABLE_PERMISSION = {
    "files": "files:List",
    "files_enriched": "files:List",
    "container_processing": "files:List",
    "workflows": "files:List",
    "file_listings": "files:List",
    "file_linkings": "files:List",
    "files_feedback": "files:List",
    "files_view_history": "files:List",
    "enrichments": "files:View",
    "transforms": "files:View",
    "plaintext_content": "files:View",
    "findings": "findings:List",
    "findings_triage_history": "findings:List",
    "chromium.logins": "credentials:ViewChromium",
    "chromium.cookies": "credentials:ViewChromium",
    "chromium.history": "credentials:ViewChromium",
    "chromium.downloads": "credentials:ViewChromium",
    "dpapi.masterkeys": "credentials:ViewDpapi",
}
SCOPED_TABLES = list(TABLE_PERMISSION)
# The seeded project roles, and two narrower ones made for these tests
PROJECT_ROLES = [role for role in roles.SEEDED_ROLES if role.kind == roles.PROJECT] + list(NARROW_ROLES)


class OnePool:
    """The `connection()` of a pool, over one connection (a transaction per use, like psycopg's pool)."""

    def __init__(self, conn):
        self.conn = conn

    @contextmanager
    def connection(self, timeout=None):
        with self.conn.transaction():
            yield self.conn


def role_id(owner, name, kind=roles.PROJECT):
    return owner.execute("SELECT id FROM auth.roles WHERE name = %s AND kind = %s", (name, kind)).fetchone()[0]


def give(owner, project, role, *, user=None, group=None, **columns):
    """A grant written directly (the rules for who may give one are web_api.auth.grants', tested below)."""
    values = {"project_id": project, "user_id": user, "group_id": group, "role_id": role_id(owner, role), **columns}
    names = ", ".join(values)
    placeholders = ", ".join(f"%({k})s" for k in values)
    sql = f"INSERT INTO auth.grants ({names}) VALUES ({placeholders}) RETURNING id"  # noqa: S608
    return owner.execute(sql, values).fetchone()[0]


@pytest.fixture(scope="module")
def world():
    """Two projects with one file each (and a row per scoped table), and accounts holding different grants."""
    tag = uuid.uuid4().hex[:8]
    alpha_name, beta_name = f"rls-alpha-{tag}", f"rls-beta-{tag}"
    owner = psycopg.connect(OWNER_URL, autocommit=True)
    service.sync_builtin_roles(owner)
    ensure_narrow_roles(owner)

    def user(name, role=roles.OPERATOR, disabled=False):
        # An account and, with ROLE, a system grant of it
        return owner.execute(
            "WITH u AS (INSERT INTO auth.users (username, disabled) VALUES (%s, %s) RETURNING id), "
            "g AS (INSERT INTO auth.grants (user_id, role_id, role_kind) "
            "SELECT u.id, r.id, 'system' FROM u, auth.roles r WHERE r.name = %s AND r.kind = 'system') "
            "SELECT id FROM u",
            (f"rls-{name}-{tag}", disabled, role),
        ).fetchone()[0]

    names = [
        "operator", "pm", "lead", "support", "viewer", "multi", "cross", "grouped", "global", "future", "lapsed", "revoked", "outsider", "creator",
    ]  # fmt: skip
    users = {name: user(name, roles.PM if name == "creator" else roles.OPERATOR) for name in names}
    users["admin"] = user("admin", roles.ADMIN)
    users["no_role"] = user("norole", None)
    users["disabled"] = user("disabled", disabled=True)
    for role in PROJECT_ROLES:
        users[f"role:{role.name}"] = user("seeded-" + role.name.lower().replace(" ", "-"))

    objects, children, ids = {}, {}, {}
    for name in (alpha_name, beta_name):
        (project,) = owner.execute(
            "INSERT INTO projects (name, starts_at) VALUES (%s, now() - interval '30 days') RETURNING id", (name,)
        ).fetchone()
        ids[name] = project
        for tool in TOOLS:
            owner.execute(
                "INSERT INTO auth.project_tools (project_id, tool, enabled) VALUES (%s, %s, TRUE)", (project, tool)
            )
        oid, wf = uuid.uuid4(), f"wf-{uuid.uuid4().hex}"
        objects[project] = oid
        base = (oid, "agent", f"host://{project}", project)
        owner.execute(
            "INSERT INTO files (object_id, agent_id, source, project_id, timestamp, path) "
            "VALUES (%s, %s, %s, %s, now(), '/f')",
            base,
        )
        owner.execute(
            "INSERT INTO files_enriched (object_id, agent_id, source, project_id, timestamp, path, file_name, "
            "size, magic_type, mime_type, is_plaintext, is_container, hashes) "
            "VALUES (%s, %s, %s, %s, now(), '/f', 'f', 1, 'data', 'text/plain', true, "
            "false, '{}')",
            base,
        )
        owner.execute(
            "INSERT INTO container_processing (container_type, agent_id, source, project_id) VALUES ('zip', %s, %s, %s)",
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
        owner.execute(
            "INSERT INTO plaintext_content (object_id, chunk_number, content) VALUES (%s, 0, %s)",
            (oid, f"needle{tag}"),
        )
        owner.execute(
            "INSERT INTO workflows (wf_id, object_id, status, project_id) VALUES (%s, %s, 'COMPLETED', %s)",
            (wf, oid, project),
        )
        # A file extracted from the one above: a files_enriched row but no files row, and its own workflow
        child = uuid.uuid4()
        children[project] = child
        owner.execute(
            "INSERT INTO files_enriched (object_id, agent_id, source, project_id, timestamp, path, file_name, "
            "size, magic_type, mime_type, is_plaintext, is_container, hashes, originating_object_id, nesting_level) "
            "VALUES (%s, %s, %s, %s, now(), '/f/c', 'c', 1, 'data', 'text/plain', true, "
            "false, '{}', %s, 1)",
            (child, *base[1:], oid),
        )
        owner.execute(
            "INSERT INTO workflows (wf_id, object_id, status, project_id) VALUES (%s, %s, 'COMPLETED', %s)",
            (f"wf-{uuid.uuid4().hex}", child, project),
        )
        for table in ("logins", "cookies", "history", "downloads"):
            owner.execute(
                f"INSERT INTO chromium.{table} (source, project_id) VALUES (%s, %s)", (f"host://{project}", project)
            )
        owner.execute("INSERT INTO dpapi.masterkeys (project_id, guid) VALUES (%s, %s)", (project, str(uuid.uuid4())))
        # The same host in every project: its listings and linkings are separate per project
        owner.execute(
            "INSERT INTO file_listings (project_id, source, path, object_id, status) VALUES "
            "(%(p)s, %(s)s, %(own)s, %(oid)s, 'collected'), (%(p)s, %(s)s, '/C:/need', NULL, 'needs_to_be_collected')",
            {"p": project, "s": f"host://shared-{tag}", "own": f"/C:/{project}/secret.txt", "oid": oid},
        )
        owner.execute(
            "INSERT INTO file_linkings (project_id, source, file_path_1, file_path_2, link_type) "
            "VALUES (%s, %s, %s, '/C:/need', 't')",
            (project, f"host://shared-{tag}", f"/C:/{project}/secret.txt"),
        )

    alpha, beta = ids[alpha_name], ids[beta_name]
    (group,) = owner.execute(
        "INSERT INTO auth.groups (name) VALUES (%s) RETURNING id", (f"rls-group-{tag}",)
    ).fetchone()
    owner.execute("INSERT INTO auth.group_members (group_id, user_id) VALUES (%s, %s)", (group, users["grouped"]))

    now = datetime.now(UTC)
    for name, role in (
        ("operator", roles.OPERATOR),
        ("disabled", roles.OPERATOR),
        ("pm", roles.PM),
        ("lead", roles.LEAD),
        ("viewer", "Files Viewer"),
        ("multi", "Files Viewer"),
        ("multi", "Findings Viewer"),
        ("cross", roles.OPERATOR),
    ):
        give(owner, alpha, role, user=users[name])
    give(owner, alpha, roles.SUPPORT, user=users["support"], retention_access=True)
    give(owner, beta, "Files Viewer", user=users["cross"])
    give(owner, beta, roles.OPERATOR, group=group)
    give(owner, None, roles.OPERATOR, user=users["global"])
    give(owner, None, roles.LEAD, user=users["admin"], retention_access=True)
    give(owner, alpha, roles.OPERATOR, user=users["future"], starts_at=now + timedelta(days=1))
    give(
        owner, alpha, roles.OPERATOR, user=users["lapsed"], starts_at=now - timedelta(days=2),
        ends_at=now - timedelta(days=1),
    )  # fmt: skip
    give(owner, alpha, roles.OPERATOR, user=users["revoked"], revoked_at=now)
    for role in PROJECT_ROLES:
        give(owner, alpha, role.name, user=users[f"role:{role.name}"])

    api = psycopg.connect(API_URL)
    try:
        yield {
            "owner": owner, "api": api, "alpha": alpha, "beta": beta, "users": users,
            "alpha_name": alpha_name, "beta_name": beta_name,
            "objects": objects, "children": children, "tag": tag, "group": group,
        }  # fmt: skip
    finally:
        api.close()
        for project in (alpha, beta):
            # files_enriched cascades to everything that describes a file
            owner.execute("DELETE FROM workflows WHERE object_id IN (%s, %s)", (objects[project], children[project]))
            for table in ("file_listings", "file_linkings", "files_enriched", "files", "container_processing", "chromium.logins", "chromium.cookies",
                          "chromium.history", "chromium.downloads", "dpapi.masterkeys"):  # fmt: skip
                owner.execute(f"DELETE FROM {table} WHERE project_id = %s", (project,))
        owner.execute("DELETE FROM projects WHERE name LIKE %s", (f"rls-%-{tag}",))
        owner.execute("DELETE FROM auth.users WHERE username LIKE %s", (f"rls-%-{tag}",))
        owner.execute("DELETE FROM auth.groups WHERE name LIKE %s", (f"rls-%-{tag}",))
        owner.close()


def as_user(world, name, **overrides):
    """The account as a request sees it: its system roles' permissions, and its permissions in each project now
    (read from auth.user_permissions and auth.project_access as the authenticator does)."""
    owner, user_id = world["owner"], world["users"][name]
    held = owner.execute("SELECT permission FROM auth.user_permissions WHERE user_id = %s", (user_id,)).fetchall()
    principal = make_principal(
        user_id=user_id, username=f"rls-{name}", projects=(), permissions=frozenset(p for (p,) in held)
    )
    principal = replace(principal, **{k: v for k, v in overrides.items() if k != "active_project_id"})
    principal = load_project_permissions(owner, principal)
    return replace(principal, active_project_id=overrides.get("active_project_id"))


def visible_projects(world, principal, table):
    """Which of the test projects PRINCIPAL sees rows of in TABLE."""
    with ScopedPool(OnePool(world["api"]), principal).connection() as conn:
        rows = conn.execute(
            f"SELECT DISTINCT project_id FROM {table} WHERE project_id = ANY(%s)",  # noqa: S608
            ([world["alpha"], world["beta"]],),
        )
        return {row[0] for row in rows.fetchall()}


def seen(world, name, table="files_enriched", **overrides):
    return visible_projects(world, as_user(world, name, **overrides), table)


# --- grants --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("table", SCOPED_TABLES)
def test_an_operator_sees_only_the_project_of_their_grant(world, table):
    assert seen(world, "operator", table) == {world["alpha"]}


@pytest.mark.parametrize("table", SCOPED_TABLES)
@pytest.mark.parametrize("who", ["global", "admin"])
def test_a_global_grant_reaches_every_project(world, table, who):
    assert seen(world, who, table) == {world["alpha"], world["beta"]}


@pytest.mark.parametrize("table", SCOPED_TABLES)
def test_a_groups_grant_reaches_its_members(world, table):
    assert seen(world, "grouped", table) == {world["beta"]}


@pytest.mark.parametrize("table", SCOPED_TABLES)
@pytest.mark.parametrize("who", ["outsider", "no_role", "disabled", "future", "lapsed", "revoked", "creator", "pm"])
def test_accounts_without_a_grant_in_force_or_a_tool_permission_see_nothing(world, table, who):
    """No grant; no role at all; disabled; a grant not started yet, ended, or revoked; a system role only; a
    Pm (runs the project, holds no tool permission)."""
    assert seen(world, who, table) == set()


@pytest.mark.parametrize("role", PROJECT_ROLES, ids=lambda role: role.name)
def test_each_seeded_role_sees_the_tables_of_its_permissions(world, role):
    principal = as_user(world, f"role:{role.name}")
    held = {p.value for p in role.permissions}
    for table, permission in TABLE_PERMISSION.items():
        expected = {world["alpha"]} if permission in held else set()
        assert visible_projects(world, principal, table) == expected, (role.name, table)


def test_roles_add_up(world):
    """Files Viewer and Findings Viewer in the same project: files and findings, no credentials."""
    assert seen(world, "multi", "files_enriched") == {world["alpha"]}
    assert seen(world, "multi", "findings") == {world["alpha"]}
    assert seen(world, "multi", "dpapi.masterkeys") == set()
    assert seen(world, "viewer", "findings") == set()


def test_reads_span_the_callers_projects_each_with_its_own_permissions(world):
    """Operator in alpha, Files Viewer in beta, no active project: files of both, findings of alpha only."""
    alpha, beta = world["alpha"], world["beta"]
    assert seen(world, "cross", "files_enriched") == {alpha, beta}
    assert seen(world, "cross", "findings") == {alpha}
    assert seen(world, "cross", "files_enriched", active_project_id=beta) == {beta}
    assert seen(world, "cross", "findings", active_project_id=beta) == set()


@pytest.mark.parametrize("table", SCOPED_TABLES)
def test_a_connection_that_names_no_caller_sees_nothing(world, table):
    api = world["api"]
    with api.transaction():
        name = table if "." in table else f"public.{table}"
        assert api.execute(f"SELECT count(*) FROM {name}").fetchone()[0] == 0


def test_the_caller_is_forgotten_when_the_transaction_ends(world):
    api = world["api"]
    with ScopedPool(OnePool(api), as_user(world, "admin")).connection() as conn:
        assert conn.execute("SELECT count(*) FROM files_enriched").fetchone()[0] >= 2
    with api.transaction():
        assert api.execute("SELECT count(*) FROM files_enriched").fetchone()[0] == 0


def test_an_api_tokens_project_limit_narrows_and_never_widens(world):
    alpha, beta = world["alpha"], world["beta"]
    assert seen(world, "global", credential=TokenKind.API, token_project_ids=(beta,)) == {beta}
    assert seen(world, "operator", credential=TokenKind.API, token_project_ids=(beta,)) == set()
    assert seen(world, "operator", credential=TokenKind.API, token_project_ids=(alpha, beta)) == {alpha}


@pytest.mark.parametrize("table", SCOPED_TABLES)
def test_the_active_project_narrows_what_a_request_sees(world, table):
    beta = world["beta"]
    assert seen(world, "admin", table, active_project_id=beta) == {beta}
    assert seen(world, "operator", table, active_project_id=beta) == set()


def test_a_revoked_grant_applies_to_the_next_query(world):
    owner = world["owner"]
    temp = give(owner, world["beta"], roles.OPERATOR, user=world["users"]["outsider"])
    try:
        assert seen(world, "outsider", "findings") == {world["beta"]}
        owner.execute("UPDATE auth.grants SET revoked_at = now() WHERE id = %s", (temp,))
        assert seen(world, "outsider", "findings") == set()
    finally:
        owner.execute("DELETE FROM auth.grants WHERE id = %s", (temp,))


def test_leaving_a_group_applies_to_the_next_query(world):
    owner, group, user_id = world["owner"], world["group"], world["users"]["grouped"]
    owner.execute("DELETE FROM auth.group_members WHERE group_id = %s AND user_id = %s", (group, user_id))
    try:
        assert seen(world, "grouped") == set()
    finally:
        owner.execute("INSERT INTO auth.group_members (group_id, user_id) VALUES (%s, %s)", (group, user_id))


def test_a_new_project_is_reached_by_global_grants_at_once(world):
    owner, name = world["owner"], f"rls-delta-{world['tag']}"
    (delta,) = owner.execute("INSERT INTO projects (name) VALUES (%s) RETURNING id", (name,)).fetchone()
    owner.execute("INSERT INTO auth.project_tools (project_id, tool, enabled) VALUES (%s, 'files', TRUE)", (delta,))
    try:
        assert "files:List" in as_user(world, "global").project_permissions[delta]
        assert "project:View" in as_user(world, "admin").project_permissions[delta]
    finally:
        owner.execute("DELETE FROM projects WHERE name = %s", (name,))


# --- tool switches -------------------------------------------------------------------------------------------


@contextmanager
def switched_off(world, tool, project=None):
    owner = world["owner"]
    if project is None:
        owner.execute("UPDATE auth.tool_settings SET enabled = FALSE WHERE tool = %s", (tool,))
    else:
        owner.execute(
            "UPDATE auth.project_tools SET enabled = FALSE WHERE project_id = %s AND tool = %s", (project, tool)
        )
    try:
        yield
    finally:
        if project is None:
            owner.execute("UPDATE auth.tool_settings SET enabled = TRUE WHERE tool = %s", (tool,))
        else:
            owner.execute(
                "UPDATE auth.project_tools SET enabled = TRUE WHERE project_id = %s AND tool = %s", (project, tool)
            )


def test_a_tool_switched_off_for_the_deployment_hides_its_data_everywhere(world):
    with switched_off(world, "findings"):
        assert seen(world, "admin", "findings") == set()
        assert seen(world, "admin", "files_enriched") == {world["alpha"], world["beta"]}
        held = as_user(world, "admin").project_permissions[world["alpha"]]
        assert "findings:List" not in held and "project:View" in held
    assert seen(world, "admin", "findings") == {world["alpha"], world["beta"]}


def test_a_tool_switched_off_in_a_project_hides_its_data_there_only(world):
    alpha, beta = world["alpha"], world["beta"]
    with switched_off(world, "files", alpha):
        assert seen(world, "admin", "files_enriched") == {beta}
        assert seen(world, "admin", "findings") == {alpha, beta}
    assert seen(world, "admin", "files_enriched") == {alpha, beta}


def test_a_missing_switch_is_off(world):
    owner, alpha = world["owner"], world["alpha"]
    owner.execute("DELETE FROM auth.project_tools WHERE project_id = %s AND tool = 'credentials'", (alpha,))
    try:
        assert seen(world, "operator", "dpapi.masterkeys") == set()
    finally:
        owner.execute(
            "INSERT INTO auth.project_tools (project_id, tool, enabled) VALUES (%s, 'credentials', TRUE)", (alpha,)
        )


# --- project dates -------------------------------------------------------------------------------------------


def test_access_follows_the_project_end_retention_access_keeps_it_through_retention(world):
    owner, alpha = world["owner"], world["alpha"]
    yesterday = datetime.now(UTC) - timedelta(days=1)
    ends = owner.execute("SELECT ends_at FROM projects WHERE id = %s", (alpha,)).fetchone()[0]
    owner.execute("UPDATE projects SET ends_at = %s WHERE id = %s", (yesterday, alpha))
    try:
        assert seen(world, "operator") == set()  # its grant ends with the project
        assert seen(world, "support") == {alpha}  # Support, with retention access
        assert alpha in seen(world, "admin")  # the administrator's global access grant has it too
        support = as_user(world, "support").project_permissions[alpha]
        assert "files:List" in support and "project:ManageDates" in support
        assert "project:DeleteData" not in support
    finally:
        # Moving the end back out gives the access back: nothing was stored on the grants
        owner.execute("UPDATE projects SET ends_at = %s WHERE id = %s", (ends, alpha))
    assert seen(world, "operator") == {alpha}


def test_a_grants_own_end_comes_first_and_never_outlasts_the_project(world):
    owner, alpha = world["owner"], world["alpha"]
    project_end = owner.execute("SELECT ends_at FROM projects WHERE id = %s", (alpha,)).fetchone()[0]

    def access_ends(name):
        return owner.execute(
            "SELECT max(access_ends_at) FROM auth.effective_grants WHERE user_id = %s AND project_id = %s",
            (world["users"][name], alpha),
        ).fetchone()[0]

    assert access_ends("operator") == project_end
    temp = give(owner, alpha, roles.OPERATOR, user=world["users"]["outsider"], ends_at=project_end + timedelta(days=9))
    try:
        assert access_ends("outsider") == project_end
        owner.execute("UPDATE auth.grants SET ends_at = %s WHERE id = %s", (project_end - timedelta(days=9), temp))
        assert access_ends("outsider") == project_end - timedelta(days=9)
    finally:
        owner.execute("DELETE FROM auth.grants WHERE id = %s", (temp,))


def test_no_grant_reaches_a_project_whose_data_is_being_deleted(world):
    owner, alpha = world["owner"], world["alpha"]
    owner.execute("UPDATE projects SET state = 'expunging_raw' WHERE id = %s", (alpha,))
    try:
        assert seen(world, "support") == set() and alpha not in seen(world, "admin")
    finally:
        owner.execute("UPDATE projects SET state = 'active' WHERE id = %s", (alpha,))


# --- giving grants (web_api.auth.grants, on the owner's connection) ------------------------------------------


def manage(world, call):
    """Run a service function the way a request does: one transaction on web-api's own connection."""
    with world["owner"].transaction():
        if SERVICE_ROLE:
            world["owner"].execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(SERVICE_ROLE)))
        return call(world["owner"])


def status_of(world, call):
    with pytest.raises(HTTPException) as e:
        manage(world, call)
    return e.value.status_code


def new_grant(world, principal, project, role, *, user=None, group=None, **kwargs):
    values = {"starts_at": None, "ends_at": None, "retention_access": False, **kwargs}
    return lambda c: grants.create_grant(
        c, principal, project, user_id=user, group_id=group, role_id=role_id(c, role), **values
    )


def test_a_project_manager_gives_access_but_not_to_themselves(world):
    alpha, users = world["alpha"], world["users"]
    pm = as_user(world, "pm")
    assert status_of(world, new_grant(world, pm, alpha, roles.OPERATOR, user=users["pm"])) == 403
    # ... nor to a group they belong to
    group = world["group"]
    world["owner"].execute("INSERT INTO auth.group_members (group_id, user_id) VALUES (%s, %s)", (group, users["pm"]))
    try:
        assert status_of(world, new_grant(world, pm, alpha, roles.OPERATOR, group=group)) == 403
    finally:
        world["owner"].execute(
            "DELETE FROM auth.group_members WHERE group_id = %s AND user_id = %s", (group, users["pm"])
        )
    # Someone else, any project role, including ones the Pm doesn't hold
    granted = manage(world, new_grant(world, pm, alpha, roles.LEAD, user=users["outsider"]))
    try:
        assert granted["status"] == "current" and granted["role"]["name"] == roles.LEAD
        assert seen(world, "outsider") == {alpha}
        manage(world, lambda c: grants.revoke_grant(c, pm, alpha, granted["id"]))
        assert seen(world, "outsider") == set()
        assert status_of(world, lambda c: grants.revoke_grant(c, pm, alpha, granted["id"])) == 409
        assert status_of(world, lambda c: grants.update_grant(c, pm, alpha, granted["id"], {"ends_at": None})) == 409
    finally:
        world["owner"].execute("DELETE FROM auth.grants WHERE id = %s", (granted["id"],))


def test_a_lead_can_change_their_own_access(world):
    alpha, users = world["alpha"], world["users"]
    lead = as_user(world, "lead")
    granted = manage(world, new_grant(world, lead, alpha, roles.SUPPORT, user=users["lead"], retention_access=True))
    world["owner"].execute("DELETE FROM auth.grants WHERE id = %s", (granted["id"],))


def test_a_grant_of_one_project_is_not_found_through_another(world):
    alpha, beta, users = world["alpha"], world["beta"], world["users"]
    lead = as_user(world, "lead")
    granted = manage(world, new_grant(world, lead, alpha, roles.OPERATOR, user=users["outsider"]))
    try:
        assert status_of(world, lambda c: grants.revoke_grant(c, lead, beta, granted["id"])) == 404
        assert status_of(world, lambda c: grants.revoke_grant(c, lead, None, granted["id"])) == 404
    finally:
        world["owner"].execute("DELETE FROM auth.grants WHERE id = %s", (granted["id"],))


def test_only_project_roles_are_granted(world):
    lead = as_user(world, "lead")
    admin_role = role_id(world["owner"], roles.ADMIN, roles.SYSTEM)
    call = lambda c: grants.create_grant(  # noqa: E731
        c, lead, world["alpha"], user_id=world["users"]["outsider"], group_id=None, role_id=admin_role,
        starts_at=None, ends_at=None, retention_access=False,
    )  # fmt: skip
    assert status_of(world, call) == 422
    # ... and the schema agrees: a grant's role is of its kind, and a system grant is in no project
    with pytest.raises(psycopg.errors.ForeignKeyViolation), world["owner"].transaction():
        world["owner"].execute(
            "INSERT INTO auth.grants (project_id, user_id, role_id) VALUES (%s, %s, %s)",
            (world["alpha"], world["users"]["outsider"], admin_role),
        )
    with pytest.raises(psycopg.errors.ForeignKeyViolation), world["owner"].transaction():
        world["owner"].execute(
            "INSERT INTO auth.grants (user_id, role_id, role_kind) VALUES (%s, %s, 'system')",
            (world["users"]["outsider"], role_id(world["owner"], roles.LEAD)),
        )
    with pytest.raises(psycopg.errors.CheckViolation), world["owner"].transaction():
        world["owner"].execute(
            "INSERT INTO auth.grants (project_id, user_id, role_id, role_kind) VALUES (%s, %s, %s, 'system')",
            (world["alpha"], world["users"]["outsider"], admin_role),
        )
    with pytest.raises(psycopg.errors.CheckViolation), world["owner"].transaction():
        world["owner"].execute(
            "INSERT INTO auth.grants (user_id, role_id, role_kind, retention_access) VALUES (%s, %s, 'system', true)",
            (world["users"]["outsider"], admin_role),
        )


def test_the_project_lists_its_grants_and_the_global_ones(world):
    listed = manage(world, lambda c: grants.list_grants(c, world["alpha"]))
    subjects = {(g["subject"]["name"], g["is_global"]) for g in listed}
    tag = world["tag"]
    assert (f"rls-operator-{tag}", False) in subjects and (f"rls-global-{tag}", True) in subjects
    assert (f"rls-revoked-{tag}", False) not in subjects
    assert (f"rls-revoked-{tag}", False) in {
        (g["subject"]["name"], g["is_global"])
        for g in manage(world, lambda c: grants.list_grants(c, world["alpha"], True))
    }
    statuses = {g["subject"]["name"]: g["status"] for g in listed}
    assert statuses[f"rls-future-{tag}"] == "scheduled" and statuses[f"rls-lapsed-{tag}"] == "ended"


def test_every_change_to_a_grant_is_in_the_history_which_outlives_its_account(world):
    owner, alpha, tag = world["owner"], world["alpha"], world["tag"]
    lead = as_user(world, "lead")
    temp = owner.execute(
        "INSERT INTO auth.users (username) VALUES (%s) RETURNING id",
        (f"rls-temp-{tag}",),
    ).fetchone()[0]
    granted = manage(world, new_grant(world, lead, alpha, roles.OPERATOR, user=temp))
    manage(world, lambda c: grants.update_grant(c, lead, alpha, granted["id"], {"retention_access": True}))
    manage(world, lambda c: grants.update_grant(c, lead, alpha, granted["id"], {}))  # nothing changed: no entry
    manage(world, lambda c: grants.revoke_grant(c, lead, alpha, granted["id"]))
    owner.execute("DELETE FROM auth.users WHERE id = %s", (temp,))  # its grants go with it

    events = [e for e in manage(world, lambda c: grants.history(c, alpha, 1000)) if e["grant_id"] == granted["id"]]
    assert [e["event"] for e in events] == ["removed", "revoked", "changed", "granted"]
    assert {e["subject_name"] for e in events} == {f"rls-temp-{tag}"}  # the name as it was
    assert {e["actor"] for e in events[1:]} == {f"rls-lead-{tag}"}
    assert events[1]["retention_access"] is True and events[3]["retention_access"] is False
    # Append-only
    with pytest.raises(RaiseException, match="append-only"), owner.transaction():
        owner.execute("UPDATE auth.grant_events SET subject_name = 'x' WHERE grant_id = %s", (granted["id"],))
    with pytest.raises(RaiseException, match="append-only"), owner.transaction():
        owner.execute("DELETE FROM auth.grant_events WHERE grant_id = %s", (granted["id"],))
    # Paged back by id
    newest = manage(world, lambda c: grants.history(c, alpha, 1))
    older = manage(world, lambda c: grants.history(c, alpha, 1, before=newest[0]["id"]))
    assert older[0]["id"] < newest[0]["id"]


def test_groups_follow_the_identity_provider_at_sign_in(world):
    owner, tag = world["owner"], world["tag"]
    red = manage(world, lambda c: groups.create_group(c, f"rls-red-{tag}", "", f"red-{tag}"))
    blue = manage(world, lambda c: groups.create_group(c, f"rls-blue-{tag}", "", f"blue-{tag}"))
    user_id = world["users"]["outsider"]
    try:
        with owner.transaction(), owner.cursor() as cur:
            sync_oidc_groups(cur, user_id, [f"red-{tag}", "unknown"])
        assert [m["id"] for m in manage(world, lambda c: groups.list_members(c, red["id"]))] == [user_id]
        with owner.transaction(), owner.cursor() as cur:
            sync_oidc_groups(cur, user_id, [f"blue-{tag}"])
        assert manage(world, lambda c: groups.list_members(c, red["id"])) == []
        assert manage(world, lambda c: groups.get_group(c, blue["id"]))["members"] == 1
        # The group managed in Nemesis is left alone
        assert manage(world, lambda c: groups.list_members(c, world["group"]))[0]["id"] == world["users"]["grouped"]
        admin = as_user(world, "admin")
        assert status_of(world, lambda c: groups.add_member(c, admin, red["id"], user_id)) == 409
        assert status_of(world, lambda c: groups.create_group(c, f"RLS-RED-{tag}", "", None)) == 409
        assert status_of(world, lambda c: groups.create_group(c, f"rls-other-{tag}", "", f"red-{tag}")) == 409
    finally:
        owner.execute("DELETE FROM auth.groups WHERE id IN (%s, %s)", (red["id"], blue["id"]))


# --- system roles ----------------------------------------------------------------------------------------------


def system_grant(owner, role, *, user=None, group=None, **columns):
    """A system grant written directly (who may give one is web_api.auth.grants', tested below)."""
    values = {
        "user_id": user,
        "group_id": group,
        "role_id": role_id(owner, role, roles.SYSTEM),
        "role_kind": "system",
        **columns,
    }
    names = ", ".join(values)
    placeholders = ", ".join(f"%({k})s" for k in values)
    sql = f"INSERT INTO auth.grants ({names}) VALUES ({placeholders}) RETURNING id"  # noqa: S608
    return owner.execute(sql, values).fetchone()[0]


def system_roles(world, user_id):
    return {r for (r,) in world["owner"].execute(
        "SELECT r.name FROM auth.effective_system_grants e JOIN auth.roles r ON r.id = e.role_id WHERE e.user_id = %s",
        (user_id,),
    )}  # fmt: skip


def system_permissions(world, user_id):
    rows = world["owner"].execute("SELECT permission FROM auth.user_permissions WHERE user_id = %s", (user_id,))
    return {p for (p,) in rows}


def test_system_roles_are_held_through_grants_in_force_direct_or_through_a_group(world):
    owner, tag = world["owner"], world["tag"]
    account = owner.execute(
        "INSERT INTO auth.users (username) VALUES (%s) RETURNING id", (f"rls-sys-{tag}",)
    ).fetchone()[0]
    group = owner.execute("INSERT INTO auth.groups (name) VALUES (%s) RETURNING id", (f"rls-sys-{tag}",)).fetchone()[0]
    try:
        assert system_roles(world, account) == set() and system_permissions(world, account) == set()
        system_grant(owner, roles.OPERATOR, user=account)
        # Scheduled, ended and revoked grants hold nothing
        system_grant(owner, roles.ADMIN, user=account, starts_at=datetime.now(UTC) + timedelta(days=1))
        system_grant(owner, roles.ADMIN, user=account, starts_at=datetime.now(UTC) - timedelta(days=2),
                     ends_at=datetime.now(UTC) - timedelta(days=1))  # fmt: skip
        system_grant(owner, roles.ADMIN, user=account, revoked_at=datetime.now(UTC))
        assert system_roles(world, account) == {roles.OPERATOR}
        operator = {p for (p,) in owner.execute(
            "SELECT permission FROM auth.role_permissions WHERE role_id = %s", (role_id(owner, roles.OPERATOR, roles.SYSTEM),)
        )}  # fmt: skip
        assert system_permissions(world, account) == operator
        # A group's grant reaches its members while they are in it
        system_grant(owner, roles.PM, group=group)
        owner.execute("INSERT INTO auth.group_members (group_id, user_id) VALUES (%s, %s)", (group, account))
        assert system_roles(world, account) == {roles.OPERATOR, roles.PM}
        principal = resolve_user(owner, account, credential=TokenKind.SESSION, credential_id="test")
        assert principal.roles == tuple(sorted({roles.OPERATOR, roles.PM}))
        assert Permission.PROJECTS_CREATE in principal.permissions
        owner.execute("DELETE FROM auth.group_members WHERE group_id = %s", (group,))
        assert system_roles(world, account) == {roles.OPERATOR}
        # A disabled account holds nothing
        owner.execute("UPDATE auth.users SET disabled = true WHERE id = %s", (account,))
        assert system_roles(world, account) == set() and system_permissions(world, account) == set()
    finally:
        owner.execute("DELETE FROM auth.users WHERE id = %s", (account,))
        owner.execute("DELETE FROM auth.groups WHERE id = %s", (group,))


def test_a_system_grant_reaches_no_project(world, table="files_enriched"):
    owner, tag = world["owner"], world["tag"]
    account = owner.execute(
        "INSERT INTO auth.users (username) VALUES (%s) RETURNING id", (f"rls-sysp-{tag}",)
    ).fetchone()[0]
    try:
        system_grant(owner, roles.ADMIN, user=account)
        assert (
            owner.execute("SELECT count(*) FROM auth.effective_grants WHERE user_id = %s", (account,)).fetchone()[0]
            == 0
        )
        assert (
            owner.execute("SELECT count(*) FROM auth.project_access WHERE user_id = %s", (account,)).fetchone()[0] == 0
        )
    finally:
        owner.execute("DELETE FROM auth.users WHERE id = %s", (account,))


def test_system_grants_are_given_changed_and_revoked_by_the_rules_with_a_history_of_their_own(world):
    owner = world["owner"]
    admin = as_user(world, "admin")
    operator = as_user(world, "operator")
    target = world["users"]["outsider"]
    manager_role = role_id(owner, roles.MANAGER, roles.SYSTEM)
    lead_role = role_id(owner, roles.LEAD)

    def create(principal, **kwargs):
        values = {"user_id": target, "group_id": None, "role_id": manager_role, "starts_at": None, "ends_at": None,
                  "retention_access": False, **kwargs}  # fmt: skip
        return lambda c: grants.create_grant(c, principal, None, kind=roles.SYSTEM, **values)

    # A role with permissions the giver doesn't hold (the route also asks for users:Manage)
    assert status_of(world, create(operator, role_id=role_id(owner, roles.ADMIN, roles.SYSTEM))) == 403
    assert status_of(world, create(admin, role_id=lead_role)) == 422  # a project role
    assert status_of(world, create(admin, retention_access=True)) == 422
    assert status_of(world, create(admin, user_id=world["users"]["admin"])) == 409  # their own account
    granted = manage(world, create(admin))
    try:
        assert granted["kind"] == roles.SYSTEM and granted["project_id"] is None and not granted["is_global"]
        assert roles.MANAGER in system_roles(world, target)
        # Listed with the system grants, not the global access ones
        assert granted["id"] in {g["id"] for g in manage(world, lambda c: grants.list_unscoped_grants(c, roles.SYSTEM))}
        assert granted["id"] not in {
            g["id"] for g in manage(world, lambda c: grants.list_unscoped_grants(c, roles.PROJECT))
        }
        assert granted["id"] not in {g["id"] for g in manage(world, lambda c: grants.list_grants(c, world["alpha"]))}
        # Not reachable as a global access grant
        assert status_of(world, lambda c: grants.revoke_grant(c, admin, None, granted["id"])) == 404
        manage(world, lambda c: grants.revoke_grant(c, admin, None, granted["id"], kind=roles.SYSTEM))
        assert roles.MANAGER not in system_roles(world, target)
        events = [
            e
            for e in manage(world, lambda c: grants.history(c, None, 1000, kind=roles.SYSTEM))
            if e["grant_id"] == granted["id"]
        ]
        assert [(e["event"], e["kind"]) for e in events] == [("revoked", roles.SYSTEM), ("granted", roles.SYSTEM)]
        assert not [e for e in manage(world, lambda c: grants.history(c, None, 1000)) if e["grant_id"] == granted["id"]]
    finally:
        owner.execute("DELETE FROM auth.grants WHERE id = %s", (granted["id"],))


def test_the_bootstrap_admin_holds_admin_through_a_grant_in_force_at_every_start(world):
    owner, tag = world["owner"], world["tag"]
    name = f"rls-boot-{tag}"
    try:
        for _ in range(2):
            with owner.transaction(), owner.cursor() as cur:
                assert service.ensure_local_account(cur, name, "a long enough password", roles.ADMIN, global_role=None)
        user_id = owner.execute("SELECT id FROM auth.users WHERE username = %s", (name,)).fetchone()[0]
        assert system_roles(world, user_id) == {roles.ADMIN}
        count = "SELECT count(*) FROM auth.grants WHERE user_id = %s AND role_kind = 'system' AND revoked_at IS NULL"
        assert owner.execute(count, (user_id,)).fetchone()[0] == 1  # no second grant while one is in force
        owner.execute("UPDATE auth.grants SET revoked_at = now() WHERE user_id = %s", (user_id,))
        with owner.transaction(), owner.cursor() as cur:
            service.ensure_local_account(cur, name, "a long enough password", roles.ADMIN, global_role=None)
        assert system_roles(world, user_id) == {roles.ADMIN}
    finally:
        owner.execute("DELETE FROM auth.users WHERE username = %s", (name,))


# --- what the API asks the database ---------------------------------------------------------------------------


def test_graphql_is_told_the_projects_the_request_may_see(world):
    """What the Hasura hook names in X-Hasura-Projects: where the caller holds any permission now."""
    from web_api.auth.service import visible_projects as hook_projects

    alpha, beta = world["alpha"], world["beta"]
    with psycopg.connect(OWNER_URL) as owner:
        ours = lambda principal: set(hook_projects(owner, principal)) & {alpha, beta}  # noqa: E731
        assert ours(as_user(world, "admin")) == {alpha, beta}
        assert ours(as_user(world, "admin", active_project_id=beta)) == {beta}
        assert ours(as_user(world, "operator")) == {alpha}
        assert ours(as_user(world, "pm")) == {alpha}  # the tables then filter by their own permission
        assert ours(as_user(world, "operator", active_project_id=beta)) == set()


def test_graphql_shows_a_files_number_of_findings_only_where_findings_may_be_listed(world):
    """files_enriched.findings_count in GraphQL (a computed field over the stored findings_total): null unless the
    hook named the file's project in x-hasura-findings-projects; the planner inlines it, so a sort on it calls no
    function per row."""
    from web_api.auth.service import pg_array

    alpha, beta = world["alpha"], world["beta"]
    sql = (
        "SELECT fe.project_id, fe.findings_total, files_enriched_findings_count(fe, %s) FROM files_enriched fe "
        "WHERE fe.project_id = ANY(%s)"
    )
    with psycopg.connect(OWNER_URL) as owner:

        def counts(session: dict) -> list[tuple]:
            return owner.execute(sql, (json.dumps(session), [alpha, beta])).fetchall()

        user = {"x-hasura-role": "user", "x-hasura-user-id": str(world["users"]["operator"])}
        rows = counts({**user, "x-hasura-findings-projects": pg_array([alpha])})
        assert {project for project, total, _ in rows if total > 0} == {alpha, beta}  # each has a file with findings
        assert all(shown == total for project, total, shown in rows if project == alpha)
        assert all(shown is None for project, _, shown in rows if project == beta)
        # Not named (an older hook, a files-only user): nothing shows
        assert all(shown is None for _, _, shown in counts(user))
        assert all(shown is None for _, _, shown in counts({**user, "x-hasura-findings-projects": "{}"}))
        # Hasura's own admin role (the admin secret) sees every count
        assert all(shown == total for _, total, shown in counts({"x-hasura-role": "admin"}))
        plan = "\n".join(
            row[0]
            for row in owner.execute(
                "EXPLAIN (VERBOSE) SELECT fe.object_id FROM files_enriched fe "
                "ORDER BY files_enriched_findings_count(fe, %s) DESC NULLS LAST LIMIT 10",
                (json.dumps({**user, "x-hasura-findings-projects": pg_array([alpha])}),),
            )
        )
        assert "files_enriched_findings_count" not in plan, plan
        assert "findings_total" in plan


def test_document_search_needs_files_view_in_each_project(world):
    from web_api.auth.service import pg_array

    alpha, beta = world["alpha"], world["beta"]
    with psycopg.connect(OWNER_URL) as owner:

        def found(who, projects_named):
            session = {"x-hasura-role": "user", "x-hasura-user-id": str(world["users"][who])}
            session["x-hasura-projects"] = pg_array(projects_named)
            rows = owner.execute(
                "SELECT DISTINCT project_id FROM search_documents(%s, max_results => 1000, hasura_session => %s)",
                (f"needle{world['tag']}", json.dumps(session)),
            ).fetchall()
            return {row[0] for row in rows}

        assert found("admin", [alpha, beta]) == {alpha, beta}
        assert found("admin", [beta]) == {beta}
        assert found("viewer", [alpha]) == {alpha}
        assert found("pm", [alpha]) == set()
        assert found("cross", [alpha, beta]) == {alpha, beta}


def test_a_files_project_is_found_in_any_of_the_callers_projects_but_no_other(world):
    """What the file viewer asks when a link names a file the active project doesn't have."""
    from web_api.main import _OBJECT_PROJECT

    alpha, beta = world["alpha"], world["beta"]

    def project_of(principal, project):
        # As user_db_any_project() connects: the caller without their active project
        scoped = ScopedPool(OnePool(world["api"]), replace(principal, active_project_id=None))
        with scoped.connection() as conn:
            row = conn.execute(_OBJECT_PROJECT, {"id": world["objects"][project]}).fetchone()
            return row[0] if row else None

    assert project_of(as_user(world, "admin", active_project_id=alpha), beta) == beta
    assert project_of(as_user(world, "operator", active_project_id=alpha), beta) is None
    limited = as_user(world, "admin", credential=TokenKind.API, token_project_ids=(alpha,))
    assert project_of(limited, beta) is None


def test_an_operator_cannot_write_into_another_project(world):
    api, operator = world["api"], as_user(world, "operator")
    insert = (
        "INSERT INTO files (object_id, agent_id, source, project_id, timestamp, path) "
        "VALUES (%s, 'a', 'host://x', %s, now(), '/x')"
    )
    with pytest.raises(InsufficientPrivilege, match="row-level security"):
        with ScopedPool(OnePool(api), operator).connection() as conn:
            conn.execute(insert, (uuid.uuid4(), world["beta"]))
    with pytest.raises(InsufficientPrivilege, match="row-level security"):
        with ScopedPool(OnePool(api), operator).connection() as conn:
            conn.execute(
                "INSERT INTO findings (finding_name, category, severity, object_id, origin_type, origin_name, "
                "raw_data, data) VALUES ('f', 'misc', 1, %s, 'manual', 'test', '{}', '{}')",
                (world["objects"][world["beta"]],),
            )
    with ScopedPool(OnePool(api), operator).connection() as conn:
        updated = conn.execute("UPDATE files_enriched SET file_name = 'x' WHERE project_id = %s", (world["beta"],))
        assert updated.rowcount == 0
        deleted = conn.execute("DELETE FROM files_enriched WHERE project_id = %s", (world["beta"],))
        assert deleted.rowcount == 0


def test_a_viewer_cannot_write_where_they_only_read(world):
    with pytest.raises(InsufficientPrivilege, match="row-level security"):
        with ScopedPool(OnePool(world["api"]), as_user(world, "viewer")).connection() as conn:
            conn.execute(
                "INSERT INTO findings (finding_name, category, severity, object_id, origin_type, origin_name, "
                "raw_data, data) VALUES ('f', 'misc', 1, %s, 'manual', 'test', '{}', '{}')",
                (world["objects"][world["alpha"]],),
            )


def test_an_operator_can_write_into_their_own_project(world):
    with ScopedPool(OnePool(world["api"]), as_user(world, "operator")).connection() as conn:
        oid = world["objects"][world["alpha"]]
        conn.execute(
            "INSERT INTO transforms (object_id, type, transform_object_id) VALUES (%s, 'mine', %s)", (oid, uuid.uuid4())
        )
        assert conn.execute("DELETE FROM transforms WHERE type = 'mine'").rowcount == 1


def test_the_file_browser_keeps_one_host_apart_per_project(world):
    """Every project holds listings of the same source; an operator browses only their own project's."""
    from web_api import file_browser_routes as fb

    alpha, beta, source = world["alpha"], world["beta"], f"host://shared-{world['tag']}"
    operator = ScopedPool(OnePool(world["api"]), as_user(world, "operator"))
    admin = ScopedPool(OnePool(world["api"]), as_user(world, "admin"))

    assert [(s["project_id"], s["total_files"]) for s in fb.list_sources(operator) if s["source"] == source] == [
        (alpha, 2)
    ]
    assert {s["project_id"] for s in fb.list_sources(admin) if s["source"] == source} == {alpha, beta}

    own = fb.list_children(operator, alpha, source, f"C:/{alpha}")
    assert [f["path"] for f in own["files"]] == [f"/C:/{alpha}/secret.txt"]
    other = fb.list_children(operator, beta, source, "C:")
    assert other["folders"] == [] and other["files"] == [] and other["total_files"] == 0
    assert fb.list_collection_paths(operator, beta, source)["total"] == 0
    needed = fb.list_collection_paths(admin, beta, source)["paths"]
    assert [link["requiredBy"] for link in needed[0]["linkings"]] == [f"/C:/{beta}/secret.txt"]


def test_listings_are_read_only_for_the_api(world):
    with pytest.raises(InsufficientPrivilege, match="permission denied"):
        with ScopedPool(OnePool(world["api"]), as_user(world, "admin")).connection() as conn:
            conn.execute("DELETE FROM file_listings")


def test_the_scoped_role_cannot_read_accounts_grants_or_name_its_own_projects(world):
    api = world["api"]
    for table in (
        "auth.users", "auth.sessions", "auth.api_tokens", "auth.grants", "auth.grant_events", "auth.groups",
        "auth.group_members", "auth.tool_settings", "auth.project_tools", "auth.project_access",
        "auth.effective_grants", "auth.project_alert_destinations", "auth.deployment_alert_destinations",
        "auth.project_alert_settings",
    ):  # fmt: skip
        with pytest.raises(InsufficientPrivilege):
            with api.transaction():
                api.execute(f"SELECT * FROM {table} LIMIT 1")
    with api.transaction():
        api.execute("SELECT set_config('nemesis.user_id', %s, true)", (str(uuid.uuid4()),))
        assert api.execute("SELECT auth.current_projects()").fetchone()[0] == []


# --- projects (web_api.auth.projects) ------------------------------------------------------------------------


def test_the_project_list_says_what_the_caller_may_do_in_each(world):
    alpha, beta = world["alpha"], world["beta"]
    listed = {p["id"]: p for p in manage(world, lambda c: projects.list_projects(c, as_user(world, "cross")))}
    assert set(listed) == {alpha, beta}
    assert "findings:List" in listed[alpha]["permissions"] and "findings:List" not in listed[beta]["permissions"]
    assert listed[alpha]["access_ends_at"] == listed[alpha]["ends_at"]
    # A Pm sees every project (projects:ViewAll), with nothing they may do in it; an Operator none
    seen = {p["id"]: p for p in manage(world, lambda c: projects.list_projects(c, as_user(world, "creator")))}
    assert {alpha, beta} <= set(seen)
    assert seen[alpha]["permissions"] == seen[beta]["permissions"] == []
    assert seen[alpha]["access_ends_at"] is None
    assert manage(world, lambda c: projects.list_projects(c, as_user(world, "outsider"))) == []


def test_a_project_manager_runs_only_their_project(world):
    beta, pm = world["beta"], as_user(world, "pm")
    assert status_of(world, lambda c: projects.update_project(c, pm, beta, "mine now", None, None, None)) == 404
    assert status_of(world, lambda c: projects.expunge_project(c, pm, beta, world["beta_name"])) == 404
    assert world["owner"].execute("SELECT description FROM projects WHERE id = %s", (beta,)).fetchone() == ("",)
    assert manage(world, lambda c: projects.update_project(c, pm, world["alpha"], "ours", None, None, None))


def test_a_project_creator_creates_a_project_with_a_lead_and_no_access_of_their_own(world):
    name, creator = f"rls-new-{world['tag']}", as_user(world, "creator")
    created = manage(
        world,
        lambda c: projects.create_project(
            c, creator, name, "", FAR_FUTURE, 90, lead=world["users"]["outsider"], tools={"findings": False}
        ),
    )
    try:
        assert created["members"] == 1 and created["permissions"] == []
        outsider = as_user(world, "outsider").project_permissions[created["id"]]
        assert "files:List" in outsider and "findings:List" not in outsider and "assistants:Chat" not in outsider
        tools = {
            t["name"]: t["enabled"] for t in manage(world, lambda c: projects.list_project_tools(c, created["id"]))
        }
        # What was not asked for takes its default: the external integrations start off
        assert tools == {
            **dict.fromkeys(TOOLS, True),
            **dict.fromkeys((t.name for t in OUTBOUND.tools), False),
            "findings": False,
            "assistants": False,
        }
        assert status_of(world, lambda c: projects.create_project(c, creator, name, "", FAR_FUTURE, 90)) == 409
    finally:
        world["owner"].execute("DELETE FROM projects WHERE name = %s", (name,))


def test_naming_oneself_a_new_projects_lead_is_a_self_grant(world):
    """A Pm without data access can't give themself the new project's data by naming themself its
    first Lead (refused, nothing created); one whom a global access grant already gives it (the admin) can."""
    creator_id, admin_id = world["users"]["creator"], world["users"]["admin"]
    refused, allowed, other = (f"rls-{kind}-{world['tag']}" for kind in ("selflead", "adminlead", "otherlead"))
    creator = as_user(world, "creator")
    try:
        assert (
            status_of(
                world, lambda c: projects.create_project(c, creator, refused, "", FAR_FUTURE, 90, lead=creator_id)
            )
            == 403
        )
        assert world["owner"].execute("SELECT 1 FROM projects WHERE name = %s", (refused,)).fetchone() is None
        # Naming someone else is the usual case
        assert (
            manage(
                world,
                lambda c: projects.create_project(
                    c, creator, other, "", FAR_FUTURE, 90, lead=world["users"]["outsider"]
                ),
            )["members"]
            == 1
        )
        admin = as_user(world, "admin")
        created = manage(world, lambda c: projects.create_project(c, admin, allowed, "", FAR_FUTURE, 90, lead=admin_id))
        assert created["members"] == 1
        assert "files:List" in as_user(world, "admin").project_permissions[created["id"]]
    finally:
        world["owner"].execute("DELETE FROM projects WHERE name = ANY(%s)", ([refused, allowed, other],))


@pytest.fixture
def through_the_api(world, test_client, monkeypatch):
    """Requests to the real web-api app (its authenticator and access routes) against this database: (client,
    token of a user)."""
    import web_api.auth.access_routes as access_routes
    import web_api.auth.deps as auth_deps
    from auth_helpers import signed_in_as

    pool = OnePool(world["owner"])
    monkeypatch.setattr(auth_deps, "get_db_pool", lambda: pool)
    monkeypatch.setattr(access_routes, "get_db_pool", lambda: pool)

    def token(who, limit=None):
        with world["owner"].transaction():
            return service.create_token(world["owner"], world["users"][who], f"api-{uuid.uuid4()}", limit, None)[
                "token"
            ]

    with signed_in_as(None):
        yield test_client, token


def test_project_routes_act_on_the_project_they_name_whatever_the_active_one(world, through_the_api):
    """The web interface names its active project on every request: /projects/{project_id} must still reach another
    project the caller has access to, and nothing more (no access: 404; a token's own project limit holds)."""
    client, token = through_the_api
    alpha, beta = world["alpha"], world["beta"]

    def call(method, path, who_token, json=None):
        headers = {"Authorization": f"Bearer {who_token}", "X-Nemesis-Project": str(alpha)}
        return client.request(method, f"/projects/{path}", headers=headers, json=json)

    admin = token("admin")
    assert call("GET", beta, admin).status_code == 200
    before = world["owner"].execute("SELECT description FROM projects WHERE id = %s", (beta,)).fetchone()[0]
    try:
        patched = call("PATCH", beta, admin, {"description": "changed from alpha"})
        assert patched.status_code == 200 and patched.json()["description"] == "changed from alpha"
    finally:
        world["owner"].execute("UPDATE projects SET description = %s WHERE id = %s", (before, beta))
    assert call("GET", f"{beta}/grants", admin).status_code == 200
    # No access to beta: as if it didn't exist
    operator = token("operator")
    assert call("GET", beta, operator).status_code == 404
    assert call("PATCH", beta, operator, {"description": "x"}).status_code == 404
    assert call("POST", f"{beta}/expunge", operator, {"confirm_name": world["beta_name"]}).status_code == 404
    # A token limited to alpha stays limited to it
    limited = token("admin", [alpha])
    assert call("GET", beta, limited).status_code == 404
    assert call("PATCH", beta, limited, {"description": "x"}).status_code == 404
    assert call("POST", f"{beta}/expunge", limited, {"confirm_name": world["beta_name"]}).status_code == 404
    assert call("GET", alpha, limited).status_code == 200
    # Deleting a project's data now, from another project
    doomed = f"rls-doomed-{world['tag']}"
    created = manage(world, lambda c: projects.create_project(c, as_user(world, "admin"), doomed, "", FAR_FUTURE, 90))
    try:
        expunged = call("POST", f"{created['id']}/expunge", admin, {"confirm_name": doomed})
        assert expunged.status_code == 200 and expunged.json()["phase"] == "expunging_raw"
    finally:
        world["owner"].execute("DELETE FROM projects WHERE name = %s", (doomed,))


def test_a_lead_switches_a_tool_off_in_their_project(world):
    alpha, lead = world["alpha"], as_user(world, "lead")
    manage(world, lambda c: projects.set_project_tool(c, lead, alpha, "credentials", False))
    try:
        assert seen(world, "operator", "dpapi.masterkeys") == set()
    finally:
        manage(world, lambda c: projects.set_project_tool(c, lead, alpha, "credentials", True))
    assert seen(world, "operator", "dpapi.masterkeys") == {alpha}


def test_people_are_listed_with_their_system_roles(world):
    people = {p["username"]: p for p in manage(world, projects.list_people)}
    tag = world["tag"]
    assert people[f"rls-admin-{tag}"]["roles"] == [roles.ADMIN]
    assert people[f"rls-norole-{tag}"]["roles"] == []
    assert "all_projects" not in people[f"rls-admin-{tag}"]


def test_a_tokens_project_list_must_name_its_owners_projects(world):
    operator, admin = world["users"]["operator"], world["users"]["admin"]
    token = manage(world, lambda c: service.create_token(c, operator, "one", [world["alpha"]], None))
    assert token["project_ids"] == [world["alpha"]] and token["project_names"] == [world["alpha_name"]]
    assert status_of(world, lambda c: service.create_token(c, operator, "two", [world["beta"]], None)) == 422
    assert status_of(world, lambda c: service.create_token(c, admin, "typo", [uuid.uuid4()], None)) == 422
    assert manage(world, lambda c: service.create_token(c, admin, "all", [world["beta"]], None))["token"]


def test_get_me_lists_the_users_projects_and_their_access(world):
    me = manage(world, lambda c: service.get_me(c, as_user(world, "viewer")))
    (alpha,) = [p for p in me["projects"] if p["name"].endswith(world["tag"])]
    assert alpha["id"] == world["alpha"] and alpha["name"] == world["alpha_name"] and alpha["phase"] == "active"
    assert "files:View" in alpha["permissions"] and "findings:List" in alpha["assistants_missing"]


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
    assert "tokens:Manage" in at_agents.permissions  # read from the user's role now, not copied into the token
    assert resolve_token(owner, token) is None  # web-api itself
    assert resolve_token(owner, token, audience="other") is None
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


def agent_sees(world, principal, project, permission=Permission.FILES_VIEW):
    """What the agents service decides, on its owner-role connection, about PROJECT's file for PRINCIPAL."""
    with world["owner"].transaction():
        return file_visible(world["owner"], principal, world["objects"][project], permission)


def test_the_agents_service_works_only_on_files_the_user_may_view(world):
    alpha, beta = world["alpha"], world["beta"]
    operator = resolve_token(world["owner"], delegated(world, as_user(world, "operator")), audience="agents")
    assert agent_sees(world, operator, alpha) is True
    assert agent_sees(world, operator, beta) is False
    assert agent_sees(world, operator, alpha, Permission.ASSISTANTS_RUN_ANALYSIS) is True
    assert agent_sees(world, as_user(world, "viewer"), alpha, Permission.ASSISTANTS_RUN_ANALYSIS) is False
    with switched_off(world, "assistants", alpha):
        assert agent_sees(world, operator, alpha, Permission.ASSISTANTS_RUN_ANALYSIS) is False
    admin = as_user(world, "admin")
    assert agent_sees(world, admin, alpha) and agent_sees(world, admin, beta)
    for nobody in ("no_role", "disabled", "outsider", "pm", "lapsed"):
        assert agent_sees(world, as_user(world, nobody), alpha) is False


def test_the_delegated_token_keeps_an_api_tokens_project_limit(world):
    alpha, beta = world["alpha"], world["beta"]
    limited = as_user(world, "admin", credential=TokenKind.API, token_project_ids=(beta,))
    at_agents = resolve_token(world["owner"], delegated(world, limited), audience="agents")
    assert at_agents.token_project_ids == (beta,)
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
            "SELECT kind, password_hash, oidc_subject, "
            "(SELECT count(*) FROM auth.api_tokens t WHERE t.user_id = u.id), "
            "ARRAY(SELECT r.name || ':' || g.role_kind || ':' || (g.project_id IS NULL)::text FROM auth.grants g "
            "JOIN auth.roles r ON r.id = g.role_id WHERE g.user_id = u.id AND g.revoked_at IS NULL) "
            "FROM auth.users u WHERE username = 'triage-agent'"
        )
        .fetchone()
    )
    # Its one grant: the project role Agent in every project, given by the start that created that role
    assert row == ("service", None, None, 0, ["Agent:project:true"])
    with pytest.raises(psycopg.errors.UniqueViolation), world["owner"].transaction():
        world["owner"].execute("INSERT INTO auth.users (username) VALUES ('Triage-Agent')")


# --- connectors ----------------------------------------------------------------------------------------------


def test_the_scoped_role_cannot_read_connectors_or_anyones_credentials(world):
    for table in ("auth.connectors", "auth.user_connections", "auth.connector_logins"):
        with pytest.raises(InsufficientPrivilege), world["api"].transaction():
            world["api"].execute(f"SELECT * FROM {table} LIMIT 1")


def test_a_connection_is_stored_sealed_used_by_its_owner_only_and_gone_with_the_user_or_connector(world, monkeypatch):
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

    @contextmanager
    def use_owner():
        yield owner

    stored = owner.execute("SELECT secret FROM auth.user_connections WHERE connector_id = %s", (cid,)).fetchall()
    assert len(stored) == 1 and b"operator-token" not in bytes(stored[0][0])
    with owner.transaction():
        assert connectors.usable_connection(use_owner, None, users["operator"], cid) == {
            "name": name,
            "url": "https://mcp.example.test/mcp",
            "token": "operator-token",
        }
        assert connectors.usable_connection(use_owner, None, users["global"], cid) is None
        assert connectors.connected_ids(owner, users["global"]) == []
        listed = {
            c["name"]: c["connected"]
            for c in connectors.list_connectors(owner, users["operator"], include_disabled=False)
        }
        assert listed[name] is True

    # Switched off: listed for nobody but its managers, and not used
    with owner.transaction():
        connectors.update_connector(owner, users["admin"], cid, {"enabled": False})
        assert connectors.usable_connection(use_owner, None, users["operator"], cid) is None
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


# --- project lifecycle ---------------------------------------------------------------------------------------


def phase_seen_by(world, principal, project):
    """The phase as the upload check reads it: through the caller's own (nemesis_api) connection."""
    with ScopedPool(OnePool(world["api"]), principal).connection() as conn:
        row = conn.execute("SELECT phase FROM project_lifecycle WHERE id = %s", (project,)).fetchone()
    return row[0] if row else None


def test_a_project_follows_its_dates_and_a_member_sees_only_their_own(world):
    alpha, beta = world["alpha"], world["beta"]
    support, operator = as_user(world, "support"), as_user(world, "operator")
    assert phase_seen_by(world, operator, alpha) == "active"
    assert phase_seen_by(world, operator, beta) is None  # not theirs: the view applies the caller's rules
    assert phase_seen_by(world, as_user(world, "pm"), alpha) == "active"  # any permission there

    original = world["owner"].execute("SELECT ends_at FROM projects WHERE id = %s", (alpha,)).fetchone()[0]
    yesterday = datetime.now(UTC) - timedelta(days=1)
    # Ending it sooner deletes its data sooner: not Support's to do, the Lead's
    early = lambda c: projects.update_project(c, support, alpha, None, yesterday, None, None)  # noqa: E731
    assert status_of(world, early) == 403
    lead = as_user(world, "lead")
    ended = manage(world, lambda c: projects.update_project(c, lead, alpha, None, yesterday, None, None))
    assert ended["phase"] == "retention" and ended["raw_expunge_at"] == yesterday + timedelta(days=90)
    assert phase_seen_by(world, as_user(world, "support"), alpha) == "retention"
    assert phase_seen_by(world, as_user(world, "operator"), alpha) is None  # their access ended with the project

    # Moving the end date back out reopens it: nothing was stored on the data or the grants
    reopened = manage(world, lambda c: projects.update_project(c, support, alpha, None, original, None, None))
    assert reopened["phase"] == "active"
    assert phase_seen_by(world, as_user(world, "operator"), alpha) == "active"


def test_a_projects_start_date_moves_and_is_only_on_record(world):
    alpha, support = world["alpha"], as_user(world, "support")
    original = world["owner"].execute("SELECT starts_at, ends_at FROM projects WHERE id = %s", (alpha,)).fetchone()
    tomorrow = datetime.now(UTC) + timedelta(days=1)

    def move(starts_at, ends_at=None):
        return lambda c: projects.update_project(c, support, alpha, None, ends_at, None, None, starts_at=starts_at)

    try:
        # A start in the future: the grants already in force still reach the project's data
        moved = manage(world, move(tomorrow))
        assert moved["starts_at"] == tomorrow and moved["ends_at"] == original[1] and moved["phase"] == "active"
        assert phase_seen_by(world, as_user(world, "operator"), alpha) == "active"
        # Not at or after the end, whether the end stays or moves with it
        assert status_of(world, move(original[1])) == 422
        assert status_of(world, move(FAR_FUTURE, tomorrow)) == 422
    finally:
        world["owner"].execute("UPDATE projects SET starts_at = %s WHERE id = %s", (original[0], alpha))


def test_dates_already_past_need_the_name_and_a_claimed_project_no_longer_changes(world):
    alpha, support = world["alpha"], as_user(world, "support")
    long_ago = datetime.now(UTC) - timedelta(days=200)
    assert status_of(world, lambda c: projects.update_project(c, support, alpha, None, long_ago, None, None)) == 422
    assert status_of(world, lambda c: projects.expunge_project(c, support, alpha, "not-" + world["alpha_name"])) == 422

    try:
        assert (
            manage(world, lambda c: projects.expunge_project(c, support, alpha, world["alpha_name"]))["phase"]
            == "expunging_raw"
        )
        assert phase_seen_by(world, as_user(world, "support"), alpha) is None  # no grant reaches it any more
        assert (
            status_of(world, lambda c: projects.update_project(c, support, alpha, None, FAR_FUTURE, None, None)) == 409
        )
        assert status_of(world, lambda c: projects.expunge_project(c, support, alpha, world["alpha_name"])) == 409
        assert (
            status_of(world, new_grant(world, support, alpha, roles.OPERATOR, user=world["users"]["outsider"])) == 409
        )
    finally:
        world["owner"].execute("UPDATE projects SET state = 'active' WHERE id = %s", (alpha,))  # for other tests


def test_the_schema_refuses_dates_that_make_no_sense(world):
    owner = world["owner"]
    # The creation date and the retained data's 365 days are fixed when the project is created
    fixed = ("created_at = now() - interval '1 day'", "retained_retention_days = 400")
    for change in ("ends_at = starts_at", "raw_retention_days = 366", "state = 'archived'", *fixed):
        with pytest.raises(psycopg.errors.CheckViolation), owner.transaction():
            owner.execute(f"UPDATE projects SET {change} WHERE id = %s", (world["alpha"],))  # noqa: S608
    with pytest.raises(psycopg.errors.CheckViolation), owner.transaction():
        owner.execute(
            "INSERT INTO auth.grants (project_id, user_id, role_id, starts_at, ends_at) VALUES (%s, %s, %s, now(), now())",
            (world["alpha"], world["users"]["outsider"], role_id(owner, roles.OPERATOR)),
        )


def test_rows_about_a_file_take_its_project_whatever_the_writer_says(world):
    owner, alpha, beta = world["owner"], world["alpha"], world["beta"]
    oid = world["objects"][alpha]
    row = owner.execute(
        "INSERT INTO enrichments (object_id, module_name, result_data, project_id) VALUES (%s, %s, '{}', %s) "
        "RETURNING enrichment_id, project_id",
        (oid, f"spoof-{world['tag']}", beta),
    ).fetchone()
    assert row[1] == alpha
    moved = owner.execute(
        "UPDATE enrichments SET project_id = %s WHERE enrichment_id = %s RETURNING project_id", (beta, row[0])
    ).fetchone()
    assert moved[0] == alpha  # nor can an update relabel it
    owner.execute("DELETE FROM enrichments WHERE enrichment_id = %s", (row[0],))
    for table in ("findings", "transforms", "plaintext_content", "files_view_history", "files_feedback"):
        projects_seen = owner.execute(
            f"SELECT DISTINCT project_id FROM {table} WHERE object_id = %s",  # noqa: S608
            (oid,),
        ).fetchall()
        assert projects_seen == [(alpha,)], table
