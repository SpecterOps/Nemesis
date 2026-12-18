"""mint_run_token against a real Postgres (pg_support.py says how to run it): the token it stores resolves, for web-api's
MCP route (audience web-api) only, to the run's principal limited to the run's project and naming the run."""

from datetime import UTC, datetime, timedelta
from uuid import UUID

import psycopg
import pytest
from agents.run_access import RunRefused
from agents.toolsets import RUN_TOKEN_MARGIN, mint_run_token
from common.auth.store import resolve_token
from common.auth.tokens import AGENTS_AUDIENCE, WEB_API_AUDIENCE, TokenKind, token_hash
from pg_support import DSN, PROJECT_A, PROJECT_B, connect, definition, needs_postgres, owner
from psycopg.types.json import Jsonb
from runner_support import claimed

pytestmark = [needs_postgres, pytest.mark.asyncio]


async def stored_run(conn, user: UUID, project_id: UUID, **fields):
    """A running run of USER in PROJECT_ID, in agent_runs (the token's agent_run_id references it)."""
    run = claimed(definition("summ"), principal_user_id=user, project_id=project_id, **fields)
    await conn.execute(
        "INSERT INTO agent_runs (id, agent_name, definition_snapshot, trigger_type, started_by, principal_user_id, "
        "token_project_ids, project_id, status, attempt) "
        "VALUES (%s, %s, %s, 'manual', 'agents-test-starter', %s, %s, %s, 'running', 1)",
        (run.id, run.agent_name, Jsonb(run.definition.model_dump()), user, run.token_project_ids, project_id),
    )
    return run


def resolve(token: str, audience: str | None):
    assert DSN
    with psycopg.connect(DSN, autocommit=True) as conn:
        return resolve_token(conn, token, audience)


async def test_the_token_resolves_to_the_runs_principal_in_the_runs_project_only(world):
    async with connect() as conn:
        run = await stored_run(conn, world.bob, PROJECT_B)  # bob reaches A and B; the token reaches B only
        token = await mint_run_token(conn, run, 600)
        cur = await conn.execute(
            "SELECT audience, expires_at FROM auth.delegated_tokens WHERE token_sha256 = %s", (token_hash(token),)
        )
        audience, expires_at = await cur.fetchone()

    found = resolve(token, WEB_API_AUDIENCE)
    assert found is not None
    assert (found.user_id, found.credential, found.agent_run_id) == (world.bob, TokenKind.DELEGATED, run.id)
    assert found.token_project_ids == (PROJECT_B,)
    assert audience == WEB_API_AUDIENCE
    expected = datetime.now(UTC) + timedelta(seconds=600) + RUN_TOKEN_MARGIN
    assert timedelta(0) <= expected - expires_at < timedelta(seconds=30)
    # not a token for the agents service, nor for anything that takes no delegated token (web-api's REST API)
    assert resolve(token, AGENTS_AUDIENCE) is None
    assert resolve(token, None) is None


async def test_a_service_accounts_triggered_run_gets_a_token_for_the_account(world):
    from pg_support import add_account  # noqa: PLC0415

    async with connect() as conn:
        account = await add_account(conn, "triager", projects=(PROJECT_A,))
        run = await stored_run(conn, account, PROJECT_A, trigger_type="finding", started_by="trigger")
        token = await mint_run_token(conn, run, 60)
    found = resolve(token, WEB_API_AUDIENCE)
    assert found is not None and found.user_id == account and found.kind == "service"
    assert found.token_project_ids == (PROJECT_A,) and found.agent_run_id == run.id


async def test_a_disabled_principal_gets_no_token(world):
    async with connect() as conn:
        run = await stored_run(conn, world.dave, PROJECT_A)  # dave is disabled
        with pytest.raises(RunRefused):
            await mint_run_token(conn, run, 60)
        cur = await conn.execute("SELECT count(*) FROM auth.delegated_tokens WHERE agent_run_id = %s", (run.id,))
        assert await cur.fetchone() == (0,)


async def test_a_principal_disabled_after_the_mint_makes_the_token_useless(world):
    async with connect() as conn:
        run = await stored_run(conn, world.alice, PROJECT_A)
        token = await mint_run_token(conn, run, 60)
        assert resolve(token, WEB_API_AUDIENCE) is not None
        await owner(conn).execute("UPDATE auth.users SET disabled = TRUE WHERE id = %s", (world.alice,))
    assert resolve(token, WEB_API_AUDIENCE) is None


async def test_deleting_the_run_deletes_its_token(world):
    async with connect() as conn:
        run = await stored_run(conn, world.alice, PROJECT_A)
        token = await mint_run_token(conn, run, 60)
        await conn.execute("DELETE FROM agent_runs WHERE id = %s", (run.id,))
    assert resolve(token, WEB_API_AUDIENCE) is None
