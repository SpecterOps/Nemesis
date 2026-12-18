"""Helpers for the agent runtime's tests against a real Postgres (the run queue depends on row locking, which a fake
can't show). They run when NEMESIS_AGENTS_TEST_POSTGRES_DSN names a database with infra/postgres/01-schema.sql
loaded, and are skipped otherwise:

    NEMESIS_AGENTS_TEST_POSTGRES_DSN=postgresql://nemesis:pw@127.0.0.1:55432/enrichment uv run pytest -q

Each test starts from empty agent tables and its own users, roles and two projects, made by the helpers below with the
database owner's connection whatever connection they are handed. The code under test connects with connect(): as
the agents' own role (nemesis_agents) when NEMESIS_AGENTS_TEST_SERVICE_DSN names it, else as the owner too."""

import functools
import os
from collections.abc import Awaitable, Callable, Iterable
from contextlib import asynccontextmanager
from uuid import UUID, uuid4

import psycopg
import pytest
from agents.definitions import AgentDefinition
from agents.settings import RuntimeSettings
from common.auth.principal import Principal
from common.auth.roles import AGENT, PROJECT_ROLES
from common.auth.tokens import TokenKind
from common.data_registry import project_tables
from common.workspaces import SWITCHES, tool_permissions
from psycopg.types.json import Jsonb

DSN = os.getenv("NEMESIS_AGENTS_TEST_POSTGRES_DSN")
# The service's connection string, for the code under test
SERVICE_DSN = os.getenv("NEMESIS_AGENTS_TEST_SERVICE_DSN") or DSN
needs_postgres = pytest.mark.skipif(not DSN, reason="NEMESIS_AGENTS_TEST_POSTGRES_DSN not set")

# Two projects, by ID (their names are agents-test-alpha and agents-test-beta)
PROJECT_A, PROJECT_B = UUID(int=0xA6E0A), UUID(int=0xA6E0B)
PROJECT_NAMES = {PROJECT_A: "agents-test-alpha", PROJECT_B: "agents-test-beta"}

# What a person in a project holds unless a test says otherwise: every tool permission (the seeded Operator's)
EVERYTHING: frozenset[str] = frozenset(p.value for p in tool_permissions())
# What the agents' service account holds: the seeded Agent project role
AGENT_ROLE: frozenset[str] = frozenset(
    p.value for role in PROJECT_ROLES if role.name == AGENT for p in role.permissions
)


@asynccontextmanager
async def connect():
    """A connection of the service (autocommit), as the code under test makes them."""
    assert SERVICE_DSN
    async with await psycopg.AsyncConnection.connect(SERVICE_DSN, autocommit=True) as conn:
        yield conn


@asynccontextmanager
async def owner():
    """The database owner's connection (autocommit), for what a test sets up or looks at beyond the service's rights."""
    assert DSN
    async with await psycopg.AsyncConnection.connect(DSN, autocommit=True) as conn:
        yield conn


def setup[**P, R](helper: Callable[P, Awaitable[R]]) -> Callable[P, Awaitable[R]]:
    """HELPER(conn, ...) run with the owner's connection instead of CONN when the service has a role of its own."""

    @functools.wraps(helper)
    async def as_owner(*args: P.args, **kwargs: P.kwargs) -> R:
        if SERVICE_DSN == DSN:
            return await helper(*args, **kwargs)
        async with owner() as conn:
            return await helper(*(conn, *args[1:]), **kwargs)  # ty: ignore[invalid-argument-type]

    return as_owner


@setup
async def sql(conn: psycopg.AsyncConnection, query: str, params: tuple = ()) -> list[tuple]:
    """QUERY run by the owner (when the service has a role of its own): to arrange or check what the service may not
    touch. Its rows, if any."""
    cur = await conn.execute(query, params)  # ty: ignore[no-matching-overload]
    return await cur.fetchall() if cur.description else []


@setup
async def reset(conn: psycopg.AsyncConnection) -> None:
    """Empty agent tables, and the two projects anew: active, with every tool switched on (for the deployment and
    in both), and none of the test users, roles or data of an earlier test."""
    await conn.execute("TRUNCATE agent_runs, agent_batches, agent_spend, agent_definitions CASCADE")
    await conn.execute("DELETE FROM agent_global_pause")
    for table in project_tables():
        await conn.execute(
            f"DELETE FROM {table} WHERE project_id = ANY(%s)",  # noqa: S608  # a table name from the registry
            ([PROJECT_A, PROJECT_B],),
        )
    await conn.execute("DELETE FROM auth.users WHERE username LIKE 'agents-test-%'")  # their grants go with them
    await conn.execute("DELETE FROM auth.roles WHERE name LIKE 'agents-test-%'")
    await conn.execute("DELETE FROM projects WHERE id = ANY(%s)", ([PROJECT_A, PROJECT_B],))
    for tool in SWITCHES:
        await set_tool(conn, None, tool, True)
    for project_id, name in PROJECT_NAMES.items():
        await conn.execute("INSERT INTO projects (id, name) VALUES (%s, %s)", (project_id, name))
        for tool in SWITCHES:
            await set_tool(conn, project_id, tool, True)


@setup
async def set_tool(conn: psycopg.AsyncConnection, project_id: UUID | None, tool: str, enabled: bool) -> None:
    """Switch TOOL (a name in common.workspaces.SWITCHES, e.g. "assistants") on or off in PROJECT_ID, or for the
    deployment when PROJECT_ID is None."""
    if project_id is None:
        await conn.execute(
            "INSERT INTO auth.tool_settings (tool, enabled) VALUES (%s, %s) "
            "ON CONFLICT (tool) DO UPDATE SET enabled = EXCLUDED.enabled",
            (tool, enabled),
        )
    else:
        await conn.execute(
            "INSERT INTO auth.project_tools (project_id, tool, enabled) VALUES (%s, %s, %s) "
            "ON CONFLICT (project_id, tool) DO UPDATE SET enabled = EXCLUDED.enabled",
            (project_id, tool, enabled),
        )


@setup
async def close_project(conn: psycopg.AsyncConnection, project_id: UUID, state: str = "expunging_raw") -> None:
    """Housekeeping has claimed PROJECT_ID: it takes no more data, and no grant reaches it."""
    await conn.execute("UPDATE projects SET state = %s WHERE id = %s", (state, project_id))


@setup
async def add_role(conn: psycopg.AsyncConnection, name: str, permissions: Iterable[str]) -> UUID:
    """A project role agents-test-NAME holding PERMISSIONS."""
    cur = await conn.execute(
        "INSERT INTO auth.roles (name, kind) VALUES (%s, 'project') RETURNING id", (f"agents-test-{name}",)
    )
    role_id = (await cur.fetchone())[0]
    for permission in sorted(set(permissions)):
        await conn.execute(
            "INSERT INTO auth.role_permissions (role_id, permission) VALUES (%s, %s)", (role_id, permission)
        )
    return role_id


@setup
async def grant(conn: psycopg.AsyncConnection, user_id: UUID, role_id: UUID, project_id: UUID | None) -> UUID:
    """USER_ID holds project role ROLE_ID in PROJECT_ID, or in every project (None: a global access grant)."""
    cur = await conn.execute(
        "INSERT INTO auth.grants (project_id, user_id, role_id, role_kind, starts_at) "
        "VALUES (%s, %s, %s, 'project', now() - interval '1 minute') RETURNING id",
        (project_id, user_id, role_id),
    )
    return (await cur.fetchone())[0]


@setup
async def revoke(conn: psycopg.AsyncConnection, grant_id: UUID) -> None:
    await conn.execute("UPDATE auth.grants SET revoked_at = now() WHERE id = %s", (grant_id,))


@setup
async def add_account(
    conn: psycopg.AsyncConnection,
    name: str,
    *,
    kind: str = "service",
    projects: tuple[UUID, ...] = (),
    everywhere: bool = False,
    permissions: Iterable[str] | None = None,
    disabled: bool = False,
) -> UUID:
    """An account (agents-test-NAME) of KIND, disabled or not, holding a project role of its own (PERMISSIONS: the
    Agent role's for a service account and every tool permission for a person, unless given) in each of PROJECTS, or
    in every project when EVERYWHERE (a global access grant). With neither, it holds nothing anywhere."""
    cur = await conn.execute(
        "INSERT INTO auth.users (username, kind, disabled) VALUES (%s, %s, %s) RETURNING id",
        (f"agents-test-{name}", kind, disabled),
    )
    user_id = (await cur.fetchone())[0]
    if projects or everywhere:
        if permissions is None:
            permissions = AGENT_ROLE if kind == "service" else EVERYTHING
        role_id = await add_role(conn, f"{name}-role", permissions)
        for project_id in (None,) if everywhere else projects:
            await grant(conn, user_id, role_id, project_id)
    return user_id


@setup
async def add_user(
    conn: psycopg.AsyncConnection,
    name: str,
    *,
    projects: tuple[UUID, ...] = (),
    everywhere: bool = False,
    permissions: Iterable[str] | None = None,
) -> UUID:
    """A person (agents-test-NAME) holding every tool permission (or PERMISSIONS) in each of PROJECTS, or in every
    project when EVERYWHERE."""
    return await add_account(conn, name, kind="user", projects=projects, everywhere=everywhere, permissions=permissions)


@setup
async def add_file(conn: psycopg.AsyncConnection, project_id: UUID, path: str = "/data/a.txt") -> UUID:
    object_id = uuid4()
    await conn.execute(
        "INSERT INTO files_enriched (object_id, agent_id, source, project_id, timestamp, path, file_name, "
        "extension, size, magic_type, mime_type, is_plaintext, is_container, hashes) VALUES "
        "(%s, 'agent', 'agents-test-src', %s, now(), %s, %s, '.txt', 1, 'text', 'text/plain', true, false, '{}')",
        (object_id, project_id, path, path.rsplit("/", 1)[-1]),
    )
    return object_id


@setup
async def add_finding(
    conn: psycopg.AsyncConnection,
    object_id: UUID,
    *,
    category: str = "credential",
    severity: int = 7,
    origin_name: str = "agents-test-module",
    summary: str | None = "password=hunter2",
    triaged: bool = False,
) -> int:
    data = [{"metadata": {"summary": summary}}] if summary else []
    cur = await conn.execute(
        "INSERT INTO findings (finding_name, category, severity, object_id, origin_type, origin_name, raw_data, data) "
        "VALUES ('A finding', %s, %s, %s, 'enrichment_module', %s, %s, %s) RETURNING finding_id",
        (category, severity, object_id, origin_name, Jsonb({"n": uuid4().hex}), Jsonb(data)),
    )
    finding_id = (await cur.fetchone())[0]
    if triaged:
        await conn.execute(
            "INSERT INTO findings_triage_history (finding_id, username, value, explanation, automated) "
            "VALUES (%s, 'agents-test-triager', 'true_positive', 'x', true)",
            (finding_id,),
        )
    return finding_id


def principal(
    user_id: UUID,
    name: str,
    *,
    projects: tuple[UUID, ...] = (PROJECT_A,),
    permissions: Iterable[str] | None = None,
    project_permissions: dict[UUID, frozenset[str]] | None = None,
    token_project_ids: tuple[UUID, ...] | None = None,
    active_project_id: UUID | None = None,
) -> Principal:
    """The Principal of a request by USER_ID: holding PERMISSIONS (every tool permission unless given) in each of
    PROJECTS, or exactly PROJECT_PERMISSIONS when given."""
    if project_permissions is None:
        held = frozenset(EVERYTHING if permissions is None else permissions)
        project_permissions = dict.fromkeys(projects, held)
    return Principal(
        user_id=user_id,
        username=f"agents-test-{name}",
        kind="user",
        roles=(),
        permissions=frozenset(),
        credential=TokenKind.SESSION,
        credential_id="test",
        token_project_ids=token_project_ids,
        active_project_id=active_project_id,
        project_permissions=project_permissions,
    )


def definition(name: str = "summarizer", **fields) -> AgentDefinition:
    data = {"name": name, "display_name": name.title(), "input_kind": "text", **fields}
    return AgentDefinition.model_validate(data)


async def store_definition(conn: psycopg.AsyncConnection, defn: AgentDefinition) -> AgentDefinition:
    from agents import definitions  # noqa: PLC0415

    return await definitions.create(conn, defn, username="agents-test-editor")


def settings(**values) -> RuntimeSettings:
    base = {"agent_worker_id": f"worker-{uuid4().hex[:8]}"}
    return RuntimeSettings(**{**base, **values})
