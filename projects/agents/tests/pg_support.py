"""Helpers for the agent runtime's tests against a real Postgres (the run queue depends on row locking, which a fake
can't show). They run when NEMESIS_AGENTS_TEST_POSTGRES_DSN names a database with infra/postgres/01-schema.sql
loaded (the database owner's DSN), and are skipped otherwise:

    NEMESIS_AGENTS_TEST_POSTGRES_DSN=postgresql://nemesis:pw@127.0.0.1:55432/enrichment uv run pytest -q

The service under test connects as the agents service does: as nemesis_agents (agents/database.py), never as the
owner. DSN is that role's (the owner's with the role and its password in place of the owner's login); the session
sets the role's password first (conftest.py, NEMESIS_AGENTS_TEST_ROLE_PASSWORD or a default). What a test sets up or
checks that the service may not touch (users, grants, files, findings, triage rows) goes through the owner's
connection: `connect()` yields the role's connection with the owner's beside it, as `conn.owner` (owner(conn)), and
the helpers below write with it.

Each test starts from empty agent tables and its own users, roles and two projects."""

import os
from collections.abc import Iterable
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit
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
from psycopg import sql
from psycopg.types.json import Jsonb

OWNER_DSN = os.getenv("NEMESIS_AGENTS_TEST_POSTGRES_DSN")
needs_postgres = pytest.mark.skipif(not OWNER_DSN, reason="NEMESIS_AGENTS_TEST_POSTGRES_DSN not set")

AGENTS_ROLE = "nemesis_agents"  # agents.database.ROLE
AGENTS_ROLE_PASSWORD = os.getenv("NEMESIS_AGENTS_TEST_ROLE_PASSWORD") or "agents-test-pw"


def as_role(dsn: str, role: str, password: str) -> str:
    """DSN (a postgresql:// URL) logging in as ROLE with PASSWORD: the same server, database and parameters."""
    parts = urlsplit(dsn)
    host = parts.hostname or ""
    location = f"{host}:{parts.port}" if parts.port else host
    return urlunsplit(parts._replace(netloc=f"{quote(role, safe='')}:{quote(password, safe='')}@{location}"))


# The service's DSN: nemesis_agents'
DSN = as_role(OWNER_DSN, AGENTS_ROLE, AGENTS_ROLE_PASSWORD) if OWNER_DSN else None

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
    """A connection as the agents service makes them (nemesis_agents), with the owner's as `conn.owner`. Also the
    service's Connect in these tests."""
    assert DSN and OWNER_DSN
    async with (
        await psycopg.AsyncConnection.connect(DSN, autocommit=True) as conn,
        await psycopg.AsyncConnection.connect(OWNER_DSN, autocommit=True) as owner_conn,
    ):
        conn.owner = owner_conn  # ty: ignore[unresolved-attribute]  # the test's own handle, beside the role's
        yield conn


@asynccontextmanager
async def connect_owner():
    """The database owner's connection (setting up and checking what the service may not touch)."""
    assert OWNER_DSN
    async with await psycopg.AsyncConnection.connect(OWNER_DSN, autocommit=True) as conn:
        yield conn


def owner(conn: Any) -> psycopg.AsyncConnection:
    """The owner's connection beside CONN (connect()), or CONN itself when it is the owner's."""
    return getattr(conn, "owner", conn)


def set_role_password() -> None:
    """Give nemesis_agents the password DSN logs in with (the schema gives it none). Once per session (conftest.py)."""
    if not OWNER_DSN:
        return
    with psycopg.connect(OWNER_DSN, autocommit=True) as conn:
        conn.execute(
            sql.SQL("ALTER ROLE {} WITH PASSWORD {}").format(
                sql.Identifier(AGENTS_ROLE), sql.Literal(AGENTS_ROLE_PASSWORD)
            )
        )


async def reset(conn: psycopg.AsyncConnection) -> None:
    """Empty agent tables, and the two projects anew: active, with every tool switched on (for the deployment and
    in both), and none of the test users, roles or data of an earlier test."""
    conn = owner(conn)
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


async def set_tool(conn: psycopg.AsyncConnection, project_id: UUID | None, tool: str, enabled: bool) -> None:
    """Switch TOOL (a name in common.workspaces.SWITCHES, e.g. "assistants") on or off in PROJECT_ID, or for the
    deployment when PROJECT_ID is None."""
    conn = owner(conn)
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


async def close_project(conn: psycopg.AsyncConnection, project_id: UUID, state: str = "expunging_raw") -> None:
    """Housekeeping has claimed PROJECT_ID: it takes no more data, and no grant reaches it."""
    conn = owner(conn)
    await conn.execute("UPDATE projects SET state = %s WHERE id = %s", (state, project_id))


async def add_role(conn: psycopg.AsyncConnection, name: str, permissions: Iterable[str]) -> UUID:
    """A project role agents-test-NAME holding PERMISSIONS."""
    conn = owner(conn)
    cur = await conn.execute(
        "INSERT INTO auth.roles (name, kind) VALUES (%s, 'project') RETURNING id", (f"agents-test-{name}",)
    )
    role_id = (await cur.fetchone())[0]
    for permission in sorted(set(permissions)):
        await conn.execute(
            "INSERT INTO auth.role_permissions (role_id, permission) VALUES (%s, %s)", (role_id, permission)
        )
    return role_id


async def grant(conn: psycopg.AsyncConnection, user_id: UUID, role_id: UUID, project_id: UUID | None) -> UUID:
    """USER_ID holds project role ROLE_ID in PROJECT_ID, or in every project (None: a global access grant)."""
    conn = owner(conn)
    cur = await conn.execute(
        "INSERT INTO auth.grants (project_id, user_id, role_id, role_kind, starts_at) "
        "VALUES (%s, %s, %s, 'project', now() - interval '1 minute') RETURNING id",
        (project_id, user_id, role_id),
    )
    return (await cur.fetchone())[0]


async def revoke(conn: psycopg.AsyncConnection, grant_id: UUID) -> None:
    conn = owner(conn)
    await conn.execute("UPDATE auth.grants SET revoked_at = now() WHERE id = %s", (grant_id,))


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
    conn = owner(conn)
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


async def add_file(
    conn: psycopg.AsyncConnection,
    project_id: UUID,
    path: str = "/data/a.txt",
    *,
    extension: str = ".txt",
    mime_type: str = "text/plain",
    tags: list[str] | None = None,
) -> UUID:
    conn = owner(conn)
    object_id = uuid4()
    await conn.execute(
        "INSERT INTO files_enriched (object_id, agent_id, source, project_id, timestamp, path, file_name, "
        "extension, size, magic_type, mime_type, is_plaintext, is_container, hashes, file_tags) VALUES "
        "(%s, 'agent', 'agents-test-src', %s, now(), %s, %s, %s, 1, 'text', %s, true, false, '{}', %s)",
        (object_id, project_id, path, path.rsplit("/", 1)[-1], extension, mime_type, tags or []),
    )
    return object_id


async def add_workflow(
    conn: psycopg.AsyncConnection,
    object_id: UUID,
    project_id: UUID,
    *,
    status: str = "COMPLETED",
    ago: str = "1 hour",
    runtime: float | None = 5,
) -> None:
    """An enrichment workflow of OBJECT_ID that started AGO and, COMPLETED, ran RUNTIME seconds."""
    await owner(conn).execute(
        "INSERT INTO workflows (wf_id, object_id, project_id, status, start_time, runtime_seconds) "
        "VALUES (%s, %s, %s, %s, CURRENT_TIMESTAMP - %s::interval, %s)",
        (uuid4().hex, object_id, project_id, status, ago, runtime),
    )


async def arrived(conn: psycopg.AsyncConnection, object_id: UUID, ago: str) -> None:
    """OBJECT_ID's row in files_enriched was made AGO."""
    await owner(conn).execute(
        "UPDATE files_enriched SET created_at = CURRENT_TIMESTAMP - %s::interval WHERE object_id = %s", (ago, object_id)
    )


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
    conn = owner(conn)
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
