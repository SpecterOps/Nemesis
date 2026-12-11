"""mcp/db.py: read tools query as the caller, in a read-only transaction with a statement timeout."""

from contextlib import contextmanager

import pytest
import web_api.db as web_db
from auth_helpers import ALPHA_PROJECT_ID, make_principal
from common.auth.deps import bound_caller
from common.auth.permissions import Permission
from fake_db import FakePool
from web_api.mcp import db as mcp_db

ALICE = make_principal(Permission.FILES_LIST, Permission.FILES_VIEW, username="alice")
SET_CALLER = "SELECT set_config('nemesis.user_id', %s, true), set_config('nemesis.token_projects', %s, true)"


class Pool(FakePool):
    """FakePool whose connection() takes the pool's timeout argument, as psycopg's does."""

    @contextmanager
    def connection(self, timeout=None):
        with super().connection() as conn:
            yield conn


@pytest.fixture
def pool(monkeypatch):
    fake = Pool([[None], [(1,)]])
    monkeypatch.setattr(web_db, "_get_scoped_pool", lambda: fake)
    return fake


def test_read_connection_is_read_only_time_limited_and_as_the_caller(pool):
    with bound_caller(ALICE), mcp_db.read_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT 1")
    (first_sql, first_params), (second_sql, _) = pool.cursor_obj.executed
    assert first_sql == (
        SET_CALLER + ", set_config('transaction_read_only', 'on', true), set_config('statement_timeout', %s, true)"
    )
    assert first_params == (str(ALICE.user_id), "", str(mcp_db.READ_STATEMENT_TIMEOUT_MS))
    assert second_sql == "SELECT 1"


def test_read_connection_takes_another_timeout(pool):
    with bound_caller(ALICE), mcp_db.read_connection(statement_timeout_ms=250):
        pass
    assert pool.cursor_obj.executed[0][1][-1] == "250"


def test_read_connection_narrows_to_the_active_project(pool):
    with (
        bound_caller(make_principal(Permission.FILES_LIST, Permission.FILES_VIEW, active_project_id=ALPHA_PROJECT_ID)),
        mcp_db.read_connection(),
    ):
        pass
    assert pool.cursor_obj.executed[0][1][1] == f'["{ALPHA_PROJECT_ID}"]'


def test_read_connection_refuses_to_run_without_a_caller(pool):
    with pytest.raises(LookupError), mcp_db.read_connection():
        pass
    assert pool.cursor_obj.executed == []
