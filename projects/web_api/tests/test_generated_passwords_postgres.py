"""Passwords an administrator generates, against a real PostgreSQL loaded with infra/postgres/01-schema.sql: the
account's person must replace one before anything else, and a reset takes the account back. Skipped unless
NEMESIS_TEST_POSTGRES_URL (the database owner) is set. Every account it creates carries a random suffix and is
deleted afterwards."""

import os
import uuid
from types import SimpleNamespace

import psycopg
import pytest
from common.auth.permissions import Permission
from common.auth.principal import Principal
from common.auth.store import resolve_token
from common.auth.tokens import TokenKind
from fastapi import HTTPException
from web_api.auth import service

OWNER_URL = os.environ.get("NEMESIS_TEST_POSTGRES_URL")
# web-api's own role (nemesis_web) when NEMESIS_TEST_POSTGRES_SERVICE_DSN names it, else the owner
SERVICE_URL = os.environ.get("NEMESIS_TEST_POSTGRES_SERVICE_DSN") or OWNER_URL

pytestmark = pytest.mark.skipif(not OWNER_URL, reason="set NEMESIS_TEST_POSTGRES_URL to run")

NEW_PASSWORD = "a password of my own"


@pytest.fixture
def db():
    tag = uuid.uuid4().hex[:8]
    with psycopg.connect(SERVICE_URL, autocommit=True) as conn:
        admin_id = conn.execute(
            "WITH u AS (INSERT INTO auth.users (username) VALUES (%s) RETURNING id), "
            "g AS (INSERT INTO auth.grants (user_id, role_id, role_kind) "
            "SELECT u.id, r.id, 'system' FROM u, auth.roles r WHERE r.name = 'Admin' AND r.kind = 'system') "
            "SELECT id FROM u",
            (f"admin-{tag}",),
        ).fetchone()[0]
        admin = Principal(
            user_id=admin_id,
            username=f"admin-{tag}",
            kind="user",
            roles=("Admin",),
            permissions=frozenset(Permission),
            credential=TokenKind.SESSION,
            credential_id="admin-session",
        )
        yield SimpleNamespace(conn=conn, admin=admin, tag=tag)
        conn.execute("DELETE FROM auth.users WHERE username LIKE %s", (f"%-{tag}",))


def create(db, name, kind="user"):
    return service.create_user(
        db.conn,
        db.admin,
        username=f"{name}-{db.tag}",
        kind=kind,
        display_name="",
        email=None,
        role="Operator" if kind == "user" else None,
    )


def sign_in(conn, username, password):
    session = service.login(conn, username, password, 8, "127.0.0.1")
    assert session is not None, "the sign-in was refused"
    principal = resolve_token(conn, session[0])
    assert principal is not None
    return principal


def test_a_new_account_signs_in_with_its_generated_password_then_must_replace_it(db):
    conn = db.conn
    created = create(db, "bob")
    assert created["password_must_change"] and created["password"]

    bob = sign_in(conn, created["username"], created["password"])
    assert bob.password_must_change
    service.change_own_password(conn, bob, created["password"], NEW_PASSWORD)

    assert not sign_in(conn, created["username"], NEW_PASSWORD).password_must_change
    assert service.login(conn, created["username"], created["password"], 8, "127.0.0.1") is None


def test_a_reset_takes_the_account_back(db):
    conn = db.conn
    created = create(db, "eve")
    eve = sign_in(conn, created["username"], created["password"])
    service.change_own_password(conn, eve, created["password"], NEW_PASSWORD)
    session, _ = service.login(conn, created["username"], NEW_PASSWORD, 8, "127.0.0.1") or ("", None)
    api_token = service.create_token(conn, created["id"], "script", None, None)["token"]

    password = service.reset_password(conn, db.admin, created["id"])

    # Every credential from before is gone; the old password no longer works and the new one must be replaced
    assert resolve_token(conn, session) is None
    assert resolve_token(conn, api_token) is None
    assert service.login(conn, created["username"], NEW_PASSWORD, 8, "127.0.0.1") is None
    eve = sign_in(conn, created["username"], password)
    assert eve.password_must_change
    with pytest.raises(HTTPException) as same:
        service.change_own_password(conn, eve, password, password)
    assert same.value.status_code == 422


def test_nobody_resets_their_own_password_or_a_service_accounts(db):
    robot = create(db, "robot", "service")
    assert robot["password"] is None
    for user_id, status in ((db.admin.user_id, 409), (robot["id"], 422)):
        with pytest.raises(HTTPException) as refused:
            service.reset_password(db.conn, db.admin, user_id)
        assert refused.value.status_code == status
