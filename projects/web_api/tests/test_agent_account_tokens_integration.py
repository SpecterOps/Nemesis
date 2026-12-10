"""An agent's service account takes no API tokens (plan D17): both token routes, against a real PostgreSQL loaded with
infra/postgres/01-schema.sql.

Skipped unless NEMESIS_TEST_POSTGRES_URL (the database owner, which web-api's account routes use) is set. Each test
works inside one transaction that is rolled back, so nothing it writes is kept.
"""

import os
import uuid
from contextlib import contextmanager

import psycopg
import pytest
from auth_helpers import ADMIN, make_principal, signed_in_as
from common.auth.permissions import Permission
from web_api.auth import routes

OWNER_URL = os.environ.get("NEMESIS_TEST_POSTGRES_URL")

pytestmark = pytest.mark.skipif(not OWNER_URL, reason="set NEMESIS_TEST_POSTGRES_URL to run")


class _OnePool:
    """get_db_pool() over one connection whose transaction the test rolls back."""

    def __init__(self, conn):
        self.conn = conn

    @contextmanager
    def connection(self):
        yield self.conn


@pytest.fixture
def db(monkeypatch):
    conn = psycopg.connect(OWNER_URL)
    monkeypatch.setattr(routes, "get_db_pool", lambda: _OnePool(conn))
    try:
        yield conn
    finally:
        conn.rollback()
        conn.close()


def _user(db, username, kind="service"):
    return db.execute(
        "INSERT INTO auth.users (username, kind) VALUES (%s, %s) RETURNING id", (username, kind)
    ).fetchone()[0]


def _definition(db, name, service_account):
    db.execute(
        "INSERT INTO agent_definitions (name, display_name, input_kind, service_account) "
        "VALUES (%s, 'Test agent', 'finding_id', %s)",
        (name, service_account),
    )


@pytest.fixture
def accounts(db):
    """An account a definition names (in another case than the account's), another service account, a person a
    definition names, and the built-in agents' account."""
    tag = uuid.uuid4().hex[:8]
    named = _user(db, f"Agent-Acct-{tag}")
    person = _user(db, f"person-{tag}", kind="user")
    _definition(db, f"agent-{tag}", f"agent-acct-{tag}")
    _definition(db, f"person-agent-{tag}", f"PERSON-{tag}")
    (triage,) = db.execute("SELECT id FROM auth.users WHERE username = 'triage-agent'").fetchone()
    return {"named": named, "other": _user(db, f"tool-{tag}"), "person": person, "triage": triage}


def _tokens(db, user_id):
    return db.execute("SELECT count(*) FROM auth.api_tokens WHERE user_id = %s", (user_id,)).fetchone()[0]


@pytest.mark.parametrize("which", ["named", "triage"])
def test_no_service_account_token_for_an_account_an_agent_acts_as(test_client, db, accounts, which):
    with signed_in_as(ADMIN):
        response = test_client.post(f"/users/{accounts[which]}/tokens", json={"name": "tool"})
    assert response.status_code == 409
    assert "separate service account" in response.json()["detail"]
    assert _tokens(db, accounts[which]) == 0


def test_triage_agent_is_refused_even_when_no_definition_names_it(test_client, db, accounts):
    """The built-in definitions are seeded only once the agents service starts: until then triage-agent is still the
    agents' account."""
    db.execute("UPDATE agent_definitions SET service_account = NULL WHERE lower(service_account) = 'triage-agent'")
    with signed_in_as(ADMIN):
        assert test_client.post(f"/users/{accounts['triage']}/tokens", json={"name": "t"}).status_code == 409


def test_another_service_account_still_gets_its_token(test_client, db, accounts):
    with signed_in_as(ADMIN):
        response = test_client.post(f"/users/{accounts['other']}/tokens", json={"name": "tool"})
    assert response.status_code == 201 and response.json()["token"].startswith("nem_")
    assert _tokens(db, accounts["other"]) == 1


def test_no_token_of_your_own_when_an_agent_acts_as_you(test_client, db, accounts):
    """The self route too: a definition may name any account, and its runs act as it."""
    me = make_principal(Permission.TOKENS_MANAGE, user_id=accounts["person"])
    with signed_in_as(me):
        response = test_client.post("/tokens", json={"name": "mine"})
    assert response.status_code == 409
    assert _tokens(db, accounts["person"]) == 0


def test_your_own_token_otherwise(test_client, db, accounts):
    me = make_principal(Permission.TOKENS_MANAGE, user_id=accounts["other"])
    with signed_in_as(me):
        assert test_client.post("/tokens", json={"name": "mine"}).status_code == 201
