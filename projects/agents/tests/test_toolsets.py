"""mint_run_token without a database: what it asks for and what it stores (the Postgres side is in
test_toolsets_postgres.py)."""

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from agents.run_access import RunRefused
from agents.toolsets import RUN_TOKEN_MARGIN, mint_run_token
from common.auth.tokens import WEB_API_AUDIENCE, TokenKind, token_hash, token_kind
from pg_support import definition
from runner_support import claimed

pytestmark = pytest.mark.asyncio

PROJECT = UUID(int=0xA1)
OTHER = UUID(int=0xB2)


class Cursor:
    def __init__(self, row):
        self.row = row

    async def fetchone(self):
        return self.row


class Transaction:
    def __init__(self, conn):
        self.conn = conn

    async def __aenter__(self):
        self.conn.in_transaction = True

    async def __aexit__(self, *exc):
        self.conn.in_transaction = False
        return False


class InsertCursor:
    def __init__(self, conn):
        self.conn = conn

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def execute(self, sql, params=None):
        self.conn.writes.append((sql, params, self.conn.in_transaction))


class Conn:
    """An async connection: the principal lookup answers ROW; the token's statements are recorded."""

    def __init__(self, row):
        self.row = row
        self.lookups: list[tuple[str, tuple]] = []
        self.writes: list[tuple[str, tuple | None, bool]] = []
        self.in_transaction = False

    async def execute(self, sql, params=None):
        self.lookups.append((sql, params))
        return Cursor(self.row)

    def transaction(self):
        return Transaction(self)

    def cursor(self):
        return InsertCursor(self)


def run_of(**fields):
    return claimed(definition("summ"), project_id=PROJECT, **fields)


async def test_the_token_is_for_the_runs_principal_project_and_run_and_lives_the_timeout_plus_the_margin():
    user = uuid4()
    run = run_of(principal_user_id=user)
    conn = Conn(("agents-test-alice", "user"))

    token = await mint_run_token(conn, run, 300)

    assert token_kind(token) is TokenKind.DELEGATED
    ((sql, params),) = conn.lookups
    assert "auth.users" in sql and "NOT disabled" in sql and params == (user,)
    (cleanup, _, _), (insert, row, in_transaction) = conn.writes
    assert "DELETE FROM auth.delegated_tokens" in cleanup and "INSERT INTO auth.delegated_tokens" in insert
    assert in_transaction  # the cleanup and the insert together
    hashed, user_id, audience, project_ids, expires_at, agent_run_id = row
    assert (hashed, user_id, audience, project_ids, agent_run_id) == (
        token_hash(token),
        user,
        WEB_API_AUDIENCE,
        [PROJECT],
        run.id,
    )
    expected = datetime.now(UTC) + timedelta(seconds=300) + RUN_TOKEN_MARGIN
    assert timedelta(0) <= expected - expires_at < timedelta(seconds=5)
    assert token not in str(conn.writes)  # only its hash is stored


async def test_a_starters_token_limit_that_has_the_runs_project_narrows_to_it():
    run = run_of(token_project_ids=(OTHER, PROJECT))
    conn = Conn(("agents-test-alice", "user"))
    await mint_run_token(conn, run, 60)
    assert conn.writes[1][1][3] == [PROJECT]


async def test_a_disabled_or_missing_principal_gets_no_token():
    conn = Conn(None)  # the lookup finds no enabled account
    with pytest.raises(RunRefused, match="no longer exists or is disabled"):
        await mint_run_token(conn, run_of(), 60)
    assert conn.writes == []


async def test_a_run_outside_its_starters_token_limit_gets_no_token():
    conn = Conn(("agents-test-alice", "user"))
    with pytest.raises(RunRefused, match="outside the project limit"):
        await mint_run_token(conn, run_of(token_project_ids=(OTHER,)), 60)
    assert conn.writes == []
