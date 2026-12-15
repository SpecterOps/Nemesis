"""Accounts made beforehand for someone's first single sign-on, against a real PostgreSQL loaded with
infra/postgres/01-schema.sql: what a sign-in may take, and what it never does. Skipped unless
NEMESIS_TEST_POSTGRES_URL (the database owner) is set. Every account it creates carries a random suffix and is
deleted afterwards."""

import os
import uuid

import psycopg
import pytest
from web_api.auth import sso
from web_api.auth.passwords import hash_password

OWNER_URL = os.environ.get("NEMESIS_TEST_POSTGRES_URL")
# web-api's own role (nemesis_web) when NEMESIS_TEST_POSTGRES_SERVICE_DSN names it, else the owner
SERVICE_URL = os.environ.get("NEMESIS_TEST_POSTGRES_SERVICE_DSN") or OWNER_URL

pytestmark = pytest.mark.skipif(not OWNER_URL, reason="set NEMESIS_TEST_POSTGRES_URL to run")

ISSUER = "https://idp.example.test/realms/nemesis"
CONFIG = sso.SsoConfig(
    scopes="openid profile email",
    groups_claim="groups",
    required_group="",
    auto_provision=True,
    redirect_uri="https://nemesis.example.test/api/auth/oidc/callback",
)


@pytest.fixture
def db():
    conn = psycopg.connect(SERVICE_URL, autocommit=True)
    tag = uuid.uuid4().hex[:8]

    def account(name: str, email: str | None, *, pending: bool = False, password: bool = False, **columns) -> uuid.UUID:
        fields = {
            "username": f"{name}-{tag}",
            "email": email,
            "sso_pending": pending,
            "sso_pending_issuer": ISSUER if pending else None,
            "password_hash": hash_password("a long enough password") if password else None,
            **columns,
        }
        return conn.execute(
            f"INSERT INTO auth.users ({', '.join(fields)}) VALUES ({', '.join(['%s'] * len(fields))}) RETURNING id",
            list(fields.values()),
        ).fetchone()[0]

    def sign_in(
        subject: str, email: str | None, *, verified: object = True, config: sso.SsoConfig = CONFIG, issuer=ISSUER
    ):
        claims = {"sub": f"{subject}-{tag}", "preferred_username": f"{subject}-{tag}", "email_verified": verified}
        if email is not None:
            claims["email"] = email
        return sso.resolve_user(conn, issuer, claims, config)

    def row(user_id):
        return conn.execute(
            "SELECT oidc_subject, sso_pending, password_hash IS NOT NULL FROM auth.users WHERE id = %s", (user_id,)
        ).fetchone()

    yield account, sign_in, row, tag
    conn.execute("DELETE FROM auth.users WHERE username LIKE %s", (f"%-{tag}%",))
    conn.close()


def test_the_first_verified_sign_in_takes_the_waiting_account_and_only_that_one(db):
    account, sign_in, row, tag = db
    email = f"kim-{tag}@example.test"
    waiting = account("kim", email, pending=True)
    assert sign_in("kim-sub", email.upper()) == waiting
    assert row(waiting) == (f"kim-sub-{tag}", False, False)
    # The same person again, whatever their address says now
    assert sign_in("kim-sub", None, verified=False) == waiting
    # Someone else with that address afterwards gets an account of their own
    other = sign_in("mallory-sub", email)
    assert other != waiting and row(waiting)[0] == f"kim-sub-{tag}"


@pytest.mark.parametrize("verified", [False, None, "true", 1])
def test_an_unverified_address_takes_nothing(db, verified):
    account, sign_in, row, tag = db
    email = f"kim-{tag}@example.test"
    waiting = account("kim", email, pending=True)
    assert sign_in("mallory-sub", email, verified=verified) != waiting
    assert row(waiting) == (None, True, False)


def test_an_account_someone_can_sign_in_to_is_never_taken_by_address(db):
    account, sign_in, row, tag = db
    email = f"admin-{tag}@example.test"
    local = account("admin", email, password=True)
    linked = account("old", email, oidc_issuer=ISSUER, oidc_subject=f"old-sub-{tag}")
    unused = account("unused", email)  # no password, no identity, but nobody made it for a single sign-on
    service = account("ci", None, kind="service")
    with pytest.raises(psycopg.errors.CheckViolation):  # a service account can't even hold an address
        account("ci2", email, kind="service")
    mallory = sign_in("mallory-sub", email)
    assert mallory not in (local, linked, unused, service)
    assert row(local) == (None, False, True) and row(linked)[0] == f"old-sub-{tag}"
    assert row(unused) == (None, False, False) and row(service) == (None, False, False)


def test_an_address_that_folds_onto_the_accounts_takes_nothing(db):
    """In this database lower() folds the dotted capital I onto i: such an address is someone else's."""
    account, sign_in, row, tag = db
    waiting = account("bob", f"bob-{tag}@ibm.example", pending=True)
    assert sign_in("mallory-sub", f"bob-{tag}@\u0130bm.example") != waiting
    assert row(waiting) == (None, True, False)


def test_the_bootstrap_administrator_leaves_a_waiting_account_of_its_name_alone(db):
    account, _, row, tag = db
    from web_api.auth import service

    waiting = account("root", f"root-{tag}@example.test", pending=True)
    with psycopg.connect(SERVICE_URL) as conn:
        service.ensure_bootstrap_admin(conn, f"ROOT-{tag}", "a long enough password")
    assert row(waiting) == (None, True, False)


def test_another_provider_takes_nothing(db):
    """The account waits for the provider it was made for: one configured later is other people."""
    account, sign_in, row, tag = db
    email = f"kim-{tag}@example.test"
    waiting = account("kim", email, pending=True)
    assert sign_in("kim-sub", email, issuer="https://other-idp.example.test") != waiting
    assert row(waiting) == (None, True, False)
    assert sign_in("kim-sub", email) == waiting


def test_a_local_account_moved_to_single_sign_on_keeps_nothing_of_its_old_ways_in(db):
    account, sign_in, row, tag = db
    from unittest.mock import MagicMock

    from web_api.auth import service

    email = f"lee-{tag}@example.test"
    local = account("lee", email, password=True)
    admin = MagicMock(user_id=uuid.uuid4(), permissions=frozenset({"users:Manage", "tokens:Manage"}), credential_id="x")
    with psycopg.connect(SERVICE_URL) as conn:
        conn.execute(
            "INSERT INTO auth.sessions (token_sha256, user_id, expires_at) VALUES (%s, %s, now() + interval '1 hour')",
            (f"s-{tag}", local),
        )
        conn.execute(
            "INSERT INTO auth.api_tokens (token_sha256, user_id, name) VALUES (%s, %s, 't')", (f"t-{tag}", local)
        )
        moved = service.update_user(conn, admin, local, {"sso_issuer": ISSUER})
        assert moved["sso_pending"] and not moved["has_password"] and not moved["sso"]
        assert conn.execute("SELECT count(*) FROM auth.sessions WHERE user_id = %s", (local,)).fetchone()[0] == 0
        assert (
            conn.execute(
                "SELECT count(*) FROM auth.api_tokens WHERE user_id = %s AND revoked_at IS NULL", (local,)
            ).fetchone()[0]
            == 0
        )
    assert row(local) == (None, True, False)
    assert sign_in("lee-sub", email) == local
    assert row(local) == (f"lee-sub-{tag}", False, False)


def test_a_disabled_waiting_account_refuses_the_sign_in(db):
    account, sign_in, row, tag = db
    email = f"kim-{tag}@example.test"
    waiting = account("kim", email, pending=True, disabled=True)
    with pytest.raises(sso.SsoDenied):
        sign_in("kim-sub", email)
    assert row(waiting) == (None, True, False)


def test_a_waiting_account_admits_its_person_where_no_accounts_are_created(db):
    account, sign_in, _, tag = db
    closed = sso.SsoConfig(**{**CONFIG.__dict__, "auto_provision": False})
    email = f"kim-{tag}@example.test"
    waiting = account("kim", email, pending=True)
    with pytest.raises(sso.SsoDenied):
        sign_in("mallory-sub", f"mallory-{tag}@example.test", config=closed)
    assert sign_in("kim-sub", email, config=closed) == waiting


def test_the_database_keeps_a_waiting_account_unusable_and_alone_on_its_address(db):
    account, _, _, tag = db
    email = f"kim-{tag}@example.test"
    account("kim", email, pending=True)
    with pytest.raises(psycopg.errors.UniqueViolation):
        account("kim2", f"  {email.upper()} ", pending=True)
    for columns in (
        {"email": None},
        {"email": "  "},
        {"email": f"x-{tag}@example.test", "password": True},
        {"email": f"y-{tag}@example.test", "kind": "service"},
        {"email": f"z-{tag}@example.test", "oidc_issuer": ISSUER, "oidc_subject": f"z-{tag}"},
        {"email": f"b\u00f6b-{tag}@example.test"},
        {"email": f"w-{tag}@example.test", "sso_pending_issuer": None},
    ):
        with pytest.raises(psycopg.errors.CheckViolation):
            account("bad", columns.pop("email"), pending=True, **columns)
