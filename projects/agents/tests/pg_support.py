"""Helpers for the agent runtime's tests against a real Postgres (the run queue depends on row locking, which a fake
can't show). They run when NEMESIS_AGENTS_TEST_POSTGRES_DSN names a database with infra/postgres/01-schema.sql
loaded, and are skipped otherwise:

    NEMESIS_AGENTS_TEST_POSTGRES_DSN=postgresql://nemesis:pw@127.0.0.1:55432/enrichment uv run pytest -q

Each test starts from empty agent tables and its own users and projects (the database owner's connection)."""

import os
from contextlib import asynccontextmanager
from uuid import UUID, uuid4

import psycopg
import pytest
from agents.definitions import AgentDefinition
from agents.settings import RuntimeSettings
from common.auth.permissions import Permission
from common.auth.principal import Principal
from common.auth.tokens import TokenKind

DSN = os.getenv("NEMESIS_AGENTS_TEST_POSTGRES_DSN")
needs_postgres = pytest.mark.skipif(not DSN, reason="NEMESIS_AGENTS_TEST_POSTGRES_DSN not set")

PROJECT_A, PROJECT_B = "agents-test-alpha", "agents-test-beta"


@asynccontextmanager
async def connect():
    assert DSN
    async with await psycopg.AsyncConnection.connect(DSN, autocommit=True) as conn:
        yield conn


async def reset(conn: psycopg.AsyncConnection) -> None:
    await conn.execute("TRUNCATE agent_runs, agent_batches, agent_spend, agent_definitions CASCADE")
    await conn.execute("DELETE FROM auth.users WHERE username LIKE 'agents-test-%'")
    await conn.execute("DELETE FROM auth.roles WHERE name LIKE 'agents-test-%'")
    await conn.execute("DELETE FROM projects WHERE name LIKE 'agents-test-%'")
    for project in (PROJECT_A, PROJECT_B):
        await conn.execute("INSERT INTO projects (name) VALUES (%s)", (project,))


async def add_user(
    conn: psycopg.AsyncConnection, name: str, *, projects: tuple[str, ...] = (), access_all: bool = False
) -> UUID:
    """A user (agents-test-NAME) who is a member of PROJECTS, or reaches every project through a role."""
    role_id = None
    if access_all:
        cur = await conn.execute(
            "INSERT INTO auth.roles (name) VALUES (%s) RETURNING id", (f"agents-test-{name}-role",)
        )
        role_id = (await cur.fetchone())[0]
        await conn.execute(
            "INSERT INTO auth.role_permissions (role_id, permission) VALUES (%s, %s), (%s, %s)",
            (role_id, Permission.PROJECTS_ACCESS_ALL.value, role_id, Permission.AGENTS_RUN.value),
        )
    cur = await conn.execute(
        "INSERT INTO auth.users (username, role_id) VALUES (%s, %s) RETURNING id", (f"agents-test-{name}", role_id)
    )
    user_id = (await cur.fetchone())[0]
    for project in projects:
        await conn.execute("INSERT INTO auth.project_members (project, user_id) VALUES (%s, %s)", (project, user_id))
    return user_id


def principal(
    user_id: UUID,
    name: str,
    *,
    access_all: bool = False,
    token_projects: tuple[str, ...] | None = None,
    active_project: str | None = None,
) -> Principal:
    permissions = {Permission.AGENTS_RUN.value}
    if access_all:
        permissions.add(Permission.PROJECTS_ACCESS_ALL.value)
    return Principal(
        user_id=user_id,
        username=f"agents-test-{name}",
        kind="user",
        role="test",
        permissions=frozenset(permissions),
        credential=TokenKind.SESSION,
        credential_id="test",
        token_projects=token_projects,
        active_project=active_project,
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
