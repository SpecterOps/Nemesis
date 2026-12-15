"""An agent's service account takes no API tokens (plan D17), against a real Postgres (pg_support.py says how to run
them): a definition naming an account with active tokens is refused, and the runtime's start revokes those tokens."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID, uuid4

import agents.main as agents_main
import agents.runtime as runtime_module
import pytest
import pytest_asyncio
from agents import definitions
from agents.definitions import AccountHasTokens
from agents.dispatcher import Dispatcher
from agents.runtime import Runtime
from common.auth.permissions import Permission
from common.auth.principal import Principal
from common.auth.tokens import TokenKind
from fastapi import Request
from fastapi.testclient import TestClient
from pg_support import SERVICE_DSN, add_account, connect, definition, needs_postgres, owner, reset, settings, setup

pytestmark = [needs_postgres, pytest.mark.asyncio]

TRIGGERED = {
    "input_kind": "finding_id",
    "input_builder": "finding_summary",
    "prompt_template": "{summary}",
    "triggers": [{"type": "finding"}],
}


@setup
async def add_token(conn, user_id: UUID, *, revoked: bool = False, expired: bool = False) -> UUID:
    cur = await conn.execute(
        "INSERT INTO auth.api_tokens (token_sha256, user_id, name, revoked_at, expires_at) "
        "VALUES (%s, %s, 'tool', %s, %s) RETURNING id",
        (
            uuid4().hex + uuid4().hex,
            user_id,
            datetime.now(UTC) if revoked else None,
            datetime.now(UTC) - timedelta(days=1) if expired else None,
        ),
    )
    return (await cur.fetchone())[0]


async def active_tokens(conn, user_id: UUID) -> int:
    cur = await conn.execute(
        "SELECT count(*) FROM auth.api_tokens WHERE user_id = %s AND revoked_at IS NULL", (user_id,)
    )
    return (await cur.fetchone())[0]


async def triage_agent(conn) -> UUID:
    cur = await conn.execute("SELECT id FROM auth.users WHERE username = 'triage-agent'")
    return (await cur.fetchone())[0]


@pytest_asyncio.fixture
async def conn():
    async with connect() as c:
        await reset(c)
        triage = await triage_agent(c)
        async with owner() as o:
            await o.execute("DELETE FROM auth.api_tokens WHERE user_id = %s", (triage,))
            yield c
            await o.execute("DELETE FROM auth.api_tokens WHERE user_id = %s", (triage,))


# --- saving a definition ---


async def test_a_definition_naming_an_account_with_active_tokens_is_refused(conn):
    svc = await add_account(conn, "svc")
    await add_token(conn, svc)
    # Named in another case than the account's: usernames are unique case-insensitively
    with pytest.raises(AccountHasTokens, match="AGENTS-TEST-SVC has active API tokens"):
        await definitions.create(
            conn, definition("notes", service_account="AGENTS-TEST-SVC", **TRIGGERED), username="a"
        )
    assert await definitions.load(conn, "notes") is None


async def test_revoked_or_expired_tokens_dont_count(conn):
    svc = await add_account(conn, "svc")
    await add_token(conn, svc, revoked=True)
    await add_token(conn, svc, expired=True)
    saved = await definitions.create(
        conn, definition("notes", service_account="agents-test-svc", **TRIGGERED), username="a"
    )
    assert saved.service_account == "agents-test-svc"


async def test_an_edit_naming_an_account_with_active_tokens_is_refused(conn):
    clean, tokened = await add_account(conn, "clean"), await add_account(conn, "tokened")
    await add_token(conn, tokened)
    saved = await definitions.create(
        conn, definition("notes", service_account="agents-test-clean", **TRIGGERED), username="a"
    )
    with pytest.raises(AccountHasTokens):
        await definitions.update(
            conn, saved.model_copy(update={"service_account": "agents-test-tokened"}), username="a"
        )
    assert (await definitions.load(conn, "notes")).service_account == "agents-test-clean"
    # A token created for the named account since (by a path that didn't check): the next save is refused too
    await add_token(conn, clean)
    with pytest.raises(AccountHasTokens):
        await definitions.update(conn, saved.model_copy(update={"description": "x"}), username="a")
    assert await active_tokens(conn, clean) == 1  # refused, not revoked: revoking is the start's or an administrator's


async def test_a_definition_without_a_service_account_is_not_checked(conn):
    await definitions.create(conn, definition("plain"), username="a")


def _editor(user_id: UUID) -> Principal:
    return Principal(
        user_id=user_id,
        username="agents-test-editor",
        kind="user",
        roles=("test",),
        permissions=frozenset(p.value for p in (Permission.SETTINGS_MANAGE, Permission.USERS_MANAGE)),
        credential=TokenKind.SESSION,
        credential_id="test",
    )


async def test_the_definition_routes_answer_409(conn, monkeypatch):
    svc = await add_account(conn, "svc")
    editor = await add_account(conn, "editor", kind="user")
    await add_token(conn, svc)
    await definitions.create(conn, definition("notes"), username="a")
    cfg = settings()
    monkeypatch.setattr(agents_main, "_connect", connect)
    monkeypatch.setattr(agents_main, "get_postgres_connection_str", lambda: SERVICE_DSN)
    monkeypatch.setattr(
        agents_main, "runtime", SimpleNamespace(settings=cfg, seeds=[], dispatcher=Dispatcher(connect, cfg), keys=None)
    )

    def fake_authenticator(request: Request) -> None:
        request.state.principal = _editor(editor)

    body = {"name": "notes", "display_name": "Notes", "service_account": "agents-test-svc", **TRIGGERED}
    agents_main.app.dependency_overrides[agents_main.authenticator] = fake_authenticator
    try:
        client = TestClient(agents_main.app)
        created = client.post("/agents/definitions", json={**body, "name": "notes-2"})
        edited = client.put("/agents/definitions/notes", json=body)
    finally:
        agents_main.app.dependency_overrides.clear()
    for response in (created, edited):
        assert response.status_code == 409, response.text
        assert "has active API tokens" in response.json()["detail"]
    assert await definitions.load(conn, "notes-2") is None
    assert (await definitions.load(conn, "notes")).service_account is None


# --- revoking at start ---


async def test_revocation_takes_every_named_account_and_triage_agent_and_nothing_else(conn):
    named, other = await add_account(conn, "named"), await add_account(conn, "other")
    await definitions.create(conn, definition("notes", service_account="agents-test-named", **TRIGGERED), username="a")
    triage = await triage_agent(conn)
    named_token, triage_token = await add_token(conn, named), await add_token(conn, triage)
    already = await add_token(conn, named, revoked=True)
    expired = await add_token(conn, named, expired=True)
    other_token = await add_token(conn, other)

    revoked = await definitions.revoke_agent_account_tokens(conn)

    assert sorted(revoked) == sorted([("agents-test-named", named_token), ("triage-agent", triage_token)])
    assert await active_tokens(conn, named) == 1  # the expired one stays as it was: it can't be used anyway
    assert await active_tokens(conn, triage) == 0
    assert await active_tokens(conn, other) == 1
    cur = await conn.execute(
        "SELECT id FROM auth.api_tokens WHERE id = ANY(%s) AND revoked_at IS NULL", ([already, expired, other_token],)
    )
    assert {row[0] for row in await cur.fetchall()} == {expired, other_token}
    # Idempotent: nothing is left to revoke
    assert await definitions.revoke_agent_account_tokens(conn) == []


async def test_the_runtime_start_revokes_after_seeding_and_logs_each_token(conn, monkeypatch):
    triage = await triage_agent(conn)
    token = await add_token(conn, triage)
    logger = MagicMock()
    monkeypatch.setattr(runtime_module, "logger", logger)
    worker, dispatcher = MagicMock(start=AsyncMock()), MagicMock(start=AsyncMock())
    seeds = definitions.load_seed_files()
    rt = Runtime(
        settings=settings(),
        conninfo=SERVICE_DSN or "",
        connect=connect,
        runner=MagicMock(),
        worker=worker,
        dispatcher=dispatcher,
        seeds=seeds,
    )

    await rt.start()

    assert await active_tokens(conn, triage) == 0
    (call,) = logger.warning.call_args_list
    assert call.kwargs == {"token_id": str(token)}  # the token's ID says whose it is; no username in the log
    worker.start.assert_awaited_once()
    # A second start finds nothing to revoke and logs nothing
    logger.reset_mock()
    await rt.start()
    logger.warning.assert_not_called()
