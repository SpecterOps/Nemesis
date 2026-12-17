"""The file browser's queries against a real PostgreSQL loaded with infra/postgres/01-schema.sql, through row level
security as web-api runs them. Under RLS a predicate on a function that is not leakproof is never an index condition,
so a browse predicate on an expression scans every row of the project: these check that each folder and container
lookup is an index condition. Skipped unless both URLs are set (see test_rls_integration):

    NEMESIS_TEST_POSTGRES_URL       a connection as the database owner (creates and removes the test rows)
    NEMESIS_TEST_POSTGRES_API_URL   a connection as nemesis_api
"""

import os
import re
import uuid
from contextlib import contextmanager
from typing import Any

import psycopg
import pytest
from auth_helpers import make_principal
from common.auth import roles
from common.auth.scoped import ScopedPool
from common.auth.store import load_project_permissions
from common.workspaces import TOOLS
from web_api import file_browser_routes as fb
from web_api.auth import service

OWNER_URL = os.environ.get("NEMESIS_TEST_POSTGRES_URL")
API_URL = os.environ.get("NEMESIS_TEST_POSTGRES_API_URL")

pytestmark = pytest.mark.skipif(
    not (OWNER_URL and API_URL), reason="set NEMESIS_TEST_POSTGRES_URL and NEMESIS_TEST_POSTGRES_API_URL to run"
)

SOURCE = "host://BROWSE"
CONTAINERS = 50


class ExplainingCursor:
    """A cursor that also records the plan of every statement on the browser's tables (run with seq scans off, so a
    predicate that can be an index condition is one)."""

    def __init__(self, cur, plans):
        self.cur, self.plans = cur, plans

    def execute(self, sql, params=None):
        if "file_listings" in sql or "container_processing" in sql:
            self.cur.execute("SET LOCAL enable_seqscan = off")
            plan = "\n".join(row[0] for row in self.cur.execute("EXPLAIN " + sql, params).fetchall())
            self.cur.execute("RESET enable_seqscan")
            self.plans.append((sql, params, plan))
        self.cur.execute(sql, params)
        return self

    def fetchall(self):
        return self.cur.fetchall()

    def fetchone(self):
        return self.cur.fetchone()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.cur.close()


class ExplainingConnection:
    def __init__(self, conn, plans):
        self.conn, self.plans = conn, plans

    def cursor(self):
        return ExplainingCursor(self.conn.cursor(), self.plans)


class OnePool:
    """One nemesis_api connection, a transaction per use, recording the plans of the browser's statements."""

    def __init__(self, conn):
        self.conn = conn
        self.plans: list[tuple[str, Any, str]] = []

    @contextmanager
    def connection(self, timeout=None):
        with self.conn.transaction():
            yield ExplainingConnection(self.conn, self.plans)


@pytest.fixture(scope="module")
def world():
    """A project with a wide Downloads folder of unstored containers (as uploads leave them, '/'-prefixed), one stored
    container and its members, and an operator of the project."""
    tag = uuid.uuid4().hex[:8]
    owner = psycopg.connect(OWNER_URL, autocommit=True)
    service.sync_builtin_roles(owner)
    (project,) = owner.execute(
        "INSERT INTO projects (name, starts_at) VALUES (%s, now() - interval '1 day') RETURNING id", (f"browse-{tag}",)
    ).fetchone()
    for tool in TOOLS:
        owner.execute(
            "INSERT INTO auth.project_tools (project_id, tool, enabled) VALUES (%s, %s, TRUE)", (project, tool)
        )
    (user,) = owner.execute(
        "WITH u AS (INSERT INTO auth.users (username) VALUES (%s) RETURNING id), "
        "g AS (INSERT INTO auth.grants (user_id, role_id, role_kind) "
        "SELECT u.id, r.id, 'system' FROM u, auth.roles r WHERE r.name = %s AND r.kind = 'system') "
        "SELECT id FROM u",
        (f"browse-operator-{tag}", roles.OPERATOR),
    ).fetchone()
    owner.execute(
        "INSERT INTO auth.grants (project_id, user_id, role_id) "
        "SELECT %s, %s, id FROM auth.roles WHERE name = %s AND kind = %s",
        (project, user, roles.OPERATOR, roles.PROJECT),
    )
    downloads = "C:/Users/op/Downloads"
    listings = [f"/{downloads}/stored.zip", f"/{downloads}/stored.zip!/inside/a.txt", f"/{downloads}/plain.txt"]
    imports = [f"/{downloads}/stored.zip"]
    for n in range(CONTAINERS):
        listings += [f"/{downloads}/arch{n}.zip!/dir/m{i}.bin" for i in range(5)]
        imports.append(f"/{downloads}/arch{n}.zip")
    listings += [f"/C:/Windows/f{n}.dll" for n in range(2000)]
    # Sub-folders whose names sort between a folder's own files and its sub-folders ('c-x', 'c.y' between 'c' and
    # 'c/'), and a folder holding only deeper folders
    listings += [f"/C:/Tree/{p}" for p in ("c/f", "c/d/f", "c/d/e/f", "c-x/f", "c.y/g/f", "c0/f", "z/y/x/f")]
    with owner.cursor() as cur:
        cur.executemany(
            "INSERT INTO file_listings (project_id, source, path, status) VALUES (%s, %s, %s, 'collected')",
            [(project, SOURCE, path) for path in listings],
        )
        cur.executemany(
            "INSERT INTO container_processing (container_type, agent_id, source, project_id, container_path) "
            "VALUES ('zip', 'test', %s, %s, %s)",
            [(SOURCE, project, path) for path in imports],
        )
        # Many rows elsewhere in the source, so that the browse indexes are the selective ones (of a small table the
        # planner may pick any index)
        cur.execute(
            "INSERT INTO container_processing (container_type, agent_id, source, project_id, container_path) "
            "SELECT 'zip', 'test', %s, %s, '/C:/Other/other' || n || '.zip' FROM generate_series(1, 50000) n",
            (SOURCE, project),
        )
        cur.execute(
            "INSERT INTO file_listings (project_id, source, path, status) "
            "SELECT %s, %s, '/C:/Other/f' || n || '.dll', 'collected' FROM generate_series(1, 50000) n",
            (project, SOURCE),
        )
    owner.execute("ANALYZE file_listings")
    owner.execute("ANALYZE container_processing")

    held = owner.execute("SELECT permission FROM auth.user_permissions WHERE user_id = %s", (user,)).fetchall()
    principal = make_principal(
        user_id=user, username=f"browse-operator-{tag}", projects=(), permissions=frozenset(p for (p,) in held)
    )
    principal = load_project_permissions(owner, principal)
    api = psycopg.connect(API_URL)
    try:
        yield {"api": api, "project": project, "principal": principal, "downloads": downloads}
    finally:
        api.close()
        for table in ("file_listings", "container_processing"):
            owner.execute(f"DELETE FROM {table} WHERE project_id = %s", (project,))  # noqa: S608
        owner.execute("DELETE FROM projects WHERE id = %s", (project,))
        owner.execute("DELETE FROM auth.users WHERE id = %s", (user,))
        owner.close()


def browse(world, path, **kwargs):
    pool = OnePool(world["api"])
    result = fb.list_children(ScopedPool(pool, world["principal"]), world["project"], SOURCE, path, **kwargs)
    return result, pool.plans


def index_conditions(plan):
    return "\n".join(re.findall(r"Index Cond: (.*)", plan))


def container_paths(params):
    return params["paths"] if isinstance(params, dict) else params[2]


def assert_browse_predicates_are_index_conditions(plans):
    for sql, params, plan in plans:
        assert "Seq Scan" not in plan, f"{sql}\n{plan}"
        conditions = index_conditions(plan)
        # For a few containers the browse index is the cheapest, wherever the predicate is allowed in it; for a page
        # of them the planner may as well read the project's imports and test each against a hash of the paths
        if "FROM container_processing" in sql and len(container_paths(params)) <= 10:
            assert "container_path = ANY" in conditions, f"{sql}\n{plan}"
        if re.search(r"parent_path = %(\(folder\))?s", sql):  # a folder's files
            assert "parent_path = '" in conditions, f"{sql}\n{plan}"
        if "WITH c AS MATERIALIZED" in sql:  # a container's members
            assert "parent_path >= c.contents" in conditions, f"{sql}\n{plan}"
        if "WITH RECURSIVE" in sql:  # sub-folders: the step to the next parent, and the skip past a sub-folder's tree
            assert "(parent_path > w.parent)" in conditions, f"{sql}\n{plan}"
            assert "(parent_path >= w.skip)" in conditions, f"{sql}\n{plan}"


def test_a_folder_of_containers_lists_them_with_every_lookup_on_an_index(world):
    result, plans = browse(world, world["downloads"])
    names = {folder["name"]: folder for folder in result["folders"]}
    assert len(names) == CONTAINERS  # the stored container's members are reached through its file row
    assert all(folder.get("container") for folder in names.values())
    files = {file["name"]: file for file in result["files"]}
    assert files["stored.zip"]["contents_path"] == f"{world['downloads']}/stored.zip!"
    assert "contents_path" not in files["plain.txt"]
    assert any("FROM container_processing" in sql for sql, _, _ in plans)
    assert_browse_predicates_are_index_conditions(plans)


def test_inside_a_container_names_it_with_every_lookup_on_an_index(world):
    result, plans = browse(world, f"{world['downloads']}/arch7.zip!/dir")
    assert [file["name"] for file in result["files"]] == [f"m{i}.bin" for i in range(5)]
    assert [container["name"] for container in result["containers"]] == ["arch7.zip"]
    assert_browse_predicates_are_index_conditions(plans)


def test_the_root_and_a_wide_folder_page_on_an_index(world):
    root, root_plans = browse(world, "")
    assert [folder["name"] for folder in root["folders"]] == ["C:"]
    wide, wide_plans = browse(world, "C:/Windows", limit=100)
    assert wide["total_files"] == 2000 and len(wide["files"]) == 100
    assert_browse_predicates_are_index_conditions(root_plans + wide_plans)


def test_sub_folders_are_found_whatever_sorts_between_them(world):
    result, plans = browse(world, "C:/Tree")
    assert [folder["name"] for folder in result["folders"]] == ["c", "c-x", "c.y", "c0", "z"]
    assert [folder["name"] for folder in browse(world, "C:/Tree/c")[0]["folders"]] == ["d"]
    assert_browse_predicates_are_index_conditions(plans)


def test_the_browser_transaction_is_read_only_with_a_statement_timeout(world):
    with fb._read(ScopedPool(OnePool(world["api"]), world["principal"])) as conn:
        with conn.cursor() as cur:
            assert cur.execute("SHOW statement_timeout").fetchone() == ("30s",)
            assert cur.execute("SHOW transaction_read_only").fetchone() == ("on",)
    # Transaction-local: the connection's next user does not inherit them
    assert world["api"].execute("SHOW statement_timeout").fetchone() != ("30s",)
    world["api"].rollback()
