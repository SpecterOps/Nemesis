"""Delegated tokens against a real Postgres: minting with and without an agent run, reading the run back, expiry, and
the cascade from a deleted run (auth.delegated_tokens.agent_run_id).

Opt-in: NEMESIS_TEST_POSTGRES_URL, the database owner's URL of a database loaded from infra/postgres/01-schema.sql.
"""

import asyncio
import os
import uuid
from collections.abc import Generator
from datetime import timedelta
from typing import Any

import psycopg
import pytest
from common.auth.principal import Principal
from common.auth.store import mint_delegated_token, mint_delegated_token_async, resolve_token
from common.auth.tokens import TokenKind, token_hash

URL = os.getenv("NEMESIS_TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not URL, reason="NEMESIS_TEST_POSTGRES_URL not set")


@pytest.fixture
def world() -> Generator[dict[str, Any]]:
    tag = uuid.uuid4().hex[:8]
    with psycopg.connect(URL, autocommit=True) as conn:
        user_id = conn.execute(
            "INSERT INTO auth.users (username) VALUES (%s) RETURNING id", (f"deleg-{tag}",)
        ).fetchone()[0]
        project_id = conn.execute("INSERT INTO projects (name) VALUES (%s) RETURNING id", (f"deleg-{tag}",)).fetchone()[
            0
        ]
        run_id = conn.execute(
            "INSERT INTO agent_runs (agent_name, definition_snapshot, trigger_type, started_by, principal_user_id, "
            "project_id, status) VALUES ('deleg-test', '{}', 'manual', %s, %s, %s, 'running') RETURNING id",
            (f"deleg-{tag}", user_id, project_id),
        ).fetchone()[0]
        try:
            yield {"user_id": user_id, "username": f"deleg-{tag}", "project_id": project_id, "run_id": run_id}
        finally:
            conn.execute("DELETE FROM agent_runs WHERE project_id = %s", (project_id,))
            conn.execute("DELETE FROM projects WHERE id = %s", (project_id,))
            conn.execute("DELETE FROM auth.users WHERE id = %s", (user_id,))


def principal(world: dict[str, Any]) -> Principal:
    return Principal(
        user_id=world["user_id"],
        username=world["username"],
        kind="user",
        roles=(),
        permissions=frozenset(),
        credential=TokenKind.DELEGATED,
        credential_id="",
        token_project_ids=(world["project_id"],),
    )


def test_a_token_minted_for_a_run_resolves_with_the_run_and_the_project_limit(world):
    with psycopg.connect(URL, autocommit=True) as conn:
        token = mint_delegated_token(
            conn, principal(world), "web-api", timedelta(minutes=5), agent_run_id=world["run_id"]
        )
        found = resolve_token(conn, token, "web-api")
    assert found is not None
    assert found.user_id == world["user_id"] and found.credential is TokenKind.DELEGATED
    assert found.agent_run_id == world["run_id"]
    assert found.token_project_ids == (world["project_id"],)


def test_the_async_twin_writes_a_token_the_sync_lookup_resolves(world):
    async def mint() -> str:
        async with await psycopg.AsyncConnection.connect(URL, autocommit=True) as conn:
            return await mint_delegated_token_async(conn, principal(world), "web-api", agent_run_id=world["run_id"])

    token = asyncio.run(mint())
    with psycopg.connect(URL, autocommit=True) as conn:
        found = resolve_token(conn, token, "web-api")
    assert found is not None and found.agent_run_id == world["run_id"]


def test_a_token_minted_without_a_run_resolves_without_one(world):
    with psycopg.connect(URL, autocommit=True) as conn:
        token = mint_delegated_token(conn, principal(world), "agents")
        found = resolve_token(conn, token, "agents")
    assert found is not None and found.agent_run_id is None


def test_only_the_audience_it_was_minted_for_accepts_it(world):
    with psycopg.connect(URL, autocommit=True) as conn:
        token = mint_delegated_token(conn, principal(world), "web-api", agent_run_id=world["run_id"])
        assert resolve_token(conn, token, "agents") is None
        assert resolve_token(conn, token) is None  # a service without an audience: the REST API
        assert resolve_token(conn, token, "web-api") is not None


def test_an_expired_token_is_refused(world):
    with psycopg.connect(URL, autocommit=True) as conn:
        token = mint_delegated_token(conn, principal(world), "web-api", agent_run_id=world["run_id"])
        conn.execute(
            "UPDATE auth.delegated_tokens SET expires_at = now() - interval '1 second' WHERE token_sha256 = %s",
            (token_hash(token),),
        )
        assert resolve_token(conn, token, "web-api") is None


def test_a_disabled_user_s_token_is_refused(world):
    with psycopg.connect(URL, autocommit=True) as conn:
        token = mint_delegated_token(conn, principal(world), "web-api", agent_run_id=world["run_id"])
        conn.execute("UPDATE auth.users SET disabled = TRUE WHERE id = %s", (world["user_id"],))
        assert resolve_token(conn, token, "web-api") is None


def test_deleting_the_run_deletes_its_tokens(world):
    with psycopg.connect(URL, autocommit=True) as conn:
        token = mint_delegated_token(conn, principal(world), "web-api", agent_run_id=world["run_id"])
        conn.execute("DELETE FROM agent_runs WHERE id = %s", (world["run_id"],))
        count = conn.execute(
            "SELECT count(*) FROM auth.delegated_tokens WHERE token_sha256 = %s", (token_hash(token),)
        ).fetchone()
        assert count == (0,)
        assert resolve_token(conn, token, "web-api") is None


def test_a_token_cannot_name_a_run_that_does_not_exist(world):
    with psycopg.connect(URL, autocommit=True) as conn, pytest.raises(psycopg.errors.ForeignKeyViolation):
        mint_delegated_token(conn, principal(world), "web-api", agent_run_id=uuid.uuid4())
