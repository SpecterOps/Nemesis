"""common.auth: permissions and built-in roles, tokens, the token lookup, and the FastAPI dependencies."""

import asyncio
import threading
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from common.auth.access import file_visible
from common.auth.deps import (
    ACTIVE_PROJECT_HEADER,
    Authenticator,
    bind_caller,
    bound_caller,
    caller,
    internal,
    public,
    require,
    route_permissions,
    unprotected_routes,
)
from common.auth.permissions import ADMIN, BUILTIN_ROLES, MANAGER, OPERATOR, Permission, validate_permissions
from common.auth.principal import ExternalIdentity, Principal
from common.auth.scoped import ScopedPool, scoped_connection_str
from common.auth.store import DELEGATED_TOKEN_TTL, mint_delegated_token, resolve_identity, resolve_token
from common.auth.tokens import TokenKind, new_token, token_hash, token_kind
from fastapi import Depends, FastAPI, Request
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

USER_ID = UUID("00000000-0000-0000-0000-000000000001")


class FakeCursor:
    """Scripted results, one per execute(); records what ran."""

    def __init__(self, results):
        self.results = list(results)
        self.executed = []
        self.current = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        self.executed.append((sql, params))
        self.current = self.results.pop(0) if self.results else None

    def fetchone(self):
        return self.current


class FakeConn:
    def __init__(self, results=()):
        self.cur = FakeCursor(results)

    def cursor(self):
        return self.cur


def user_row(permissions=("files:Read",), projects=None, credential_id="cred", expires_at=None):
    return (USER_ID, "alice", "user", "Operator", list(permissions), projects, credential_id, expires_at)


# --- permissions ---------------------------------------------------------------------------------------------


def test_builtin_roles_nest_and_admin_has_everything():
    roles = {role.name: role.permissions for role in BUILTIN_ROLES}
    assert set(roles) == {OPERATOR, MANAGER, ADMIN}
    assert roles[OPERATOR] < roles[MANAGER] < roles[ADMIN]
    assert roles[ADMIN] == frozenset(Permission)


def test_operator_is_limited_to_assigned_projects_and_cannot_administer():
    operator = next(role.permissions for role in BUILTIN_ROLES if role.name == OPERATOR)
    for permission in (
        Permission.PROJECTS_ACCESS_ALL,
        Permission.PROJECTS_MANAGE,
        Permission.USERS_MANAGE,
        Permission.ROLES_MANAGE,
        Permission.SYSTEM_CLEANUP,
        Permission.CHATBOT_USE,
        Permission.MCP_RUN_SQL,
    ):
        assert permission not in operator


def test_manager_and_admin_may_run_mcp_sql():
    roles = {role.name: role.permissions for role in BUILTIN_ROLES}
    assert Permission.MCP_RUN_SQL in roles[MANAGER]
    assert Permission.MCP_RUN_SQL in roles[ADMIN]


def test_builtin_roles_are_valid_role_definitions():
    for role in BUILTIN_ROLES:
        assert validate_permissions({p.value for p in role.permissions}) == role.permissions


def test_validate_permissions_rejects_unknown_names():
    with pytest.raises(ValueError, match=r"Unknown permission.*files:Destroy"):
        validate_permissions(["files:Read", "files:Destroy"])


def test_validate_permissions_rejects_unscoped_permission_without_all_projects():
    with pytest.raises(ValueError, match=r"chatbot:Use.*projects:AccessAll"):
        validate_permissions(["chatbot:Use"])
    assert validate_permissions(["chatbot:Use", "projects:AccessAll"]) == {
        Permission.CHATBOT_USE,
        Permission.PROJECTS_ACCESS_ALL,
    }
    with pytest.raises(ValueError, match=r"mcp:RunSql.*projects:AccessAll"):
        validate_permissions(["mcp:RunSql", "files:Read"])
    assert Permission.MCP_RUN_SQL in validate_permissions(["mcp:RunSql", "projects:AccessAll"])


# --- tokens --------------------------------------------------------------------------------------------------


def test_new_tokens_are_distinct_and_carry_their_kind():
    first, second = new_token(TokenKind.SESSION), new_token(TokenKind.SESSION)
    assert first != second
    assert token_kind(first) is TokenKind.SESSION
    assert token_kind(new_token(TokenKind.API)) is TokenKind.API
    assert len(first.split("_", 1)[1]) >= 43  # 256 bits, URL-safe base64


@pytest.mark.parametrize("token", ["", "nms", "nms_", "_abc", "xyz_abc", "Bearer nms_abc", "abc"])
def test_token_kind_rejects_malformed_tokens(token):
    assert token_kind(token) is None


def test_token_hash_is_sha256_hex_and_never_the_token():
    token = new_token(TokenKind.API)
    hashed = token_hash(token)
    assert len(hashed) == 64 and token not in hashed
    assert hashed == token_hash(token)


# --- resolve_token -------------------------------------------------------------------------------------------


def test_resolve_session_token():
    token = new_token(TokenKind.SESSION)
    conn = FakeConn([user_row(credential_id=token_hash(token))])

    principal = resolve_token(conn, token)

    assert principal == Principal(
        user_id=USER_ID,
        username="alice",
        kind="user",
        role="Operator",
        permissions=frozenset({"files:Read"}),
        credential=TokenKind.SESSION,
        credential_id=token_hash(token),
    )
    ((sql, params),) = conn.cur.executed
    assert "auth.sessions" in sql and "expires_at > now()" in sql and "NOT u.disabled" in sql
    assert params == (token_hash(token),)  # looked up by hash: the token never reaches the database


def test_resolve_api_token_carries_its_project_limit_and_records_use():
    token = new_token(TokenKind.API)
    conn = FakeConn([user_row(projects=["alpha", "beta"], credential_id="token-id")])

    principal = resolve_token(conn, token)

    assert principal is not None
    assert principal.credential is TokenKind.API
    assert principal.token_projects == ("alpha", "beta")
    lookup, used = conn.cur.executed
    assert "revoked_at IS NULL" in lookup[0] and "expires_at IS NULL OR t.expires_at > now()" in lookup[0]
    assert "last_used_at" in used[0]


def test_resolve_token_returns_none_for_no_row():
    conn = FakeConn([None])
    assert resolve_token(conn, new_token(TokenKind.API)) is None
    assert len(conn.cur.executed) == 1  # no "used" write for a token that isn't valid


@pytest.mark.parametrize("token", ["", "garbage", "xyz_abc", new_token(TokenKind.DELEGATED)])
def test_resolve_token_skips_the_database_for_tokens_it_cannot_be(token):
    conn = FakeConn()
    assert resolve_token(conn, token) is None
    assert conn.cur.executed == []


# --- delegated tokens ----------------------------------------------------------------------------------------


def test_a_delegated_token_resolves_only_for_the_service_it_was_minted_for():
    token = new_token(TokenKind.DELEGATED)
    conn = FakeConn([user_row(projects=["alpha"], credential_id=token_hash(token))])

    principal = resolve_token(conn, token, audience="agents")

    assert principal is not None
    assert principal.credential is TokenKind.DELEGATED
    assert principal.token_projects == ("alpha",)
    ((sql, params),) = conn.cur.executed  # one lookup, and no "used" write
    assert "auth.delegated_tokens" in sql and "d.audience = %s" in sql
    assert "expires_at > now()" in sql and "NOT u.disabled" in sql
    assert params == (token_hash(token), "agents")


def test_a_service_without_an_audience_accepts_no_delegated_token():
    # web-api itself: a token minted for the agents service is not a way to call the API
    conn = FakeConn([user_row()])
    assert resolve_token(conn, new_token(TokenKind.DELEGATED)) is None
    assert resolve_token(conn, new_token(TokenKind.DELEGATED), audience="") is None
    assert conn.cur.executed == []


def test_an_audience_does_not_change_how_user_held_tokens_resolve():
    token = new_token(TokenKind.SESSION)
    conn = FakeConn([user_row(credential_id=token_hash(token))])
    assert resolve_token(conn, token, audience="agents") is not None
    assert conn.cur.executed[0][1] == (token_hash(token),)


def test_mint_delegated_token_stores_the_hash_the_audience_and_the_callers_project_limit():
    conn = FakeConn()
    principal = principal_with(token_projects=("alpha",))

    token = mint_delegated_token(conn, principal, "agents")

    assert token_kind(token) is TokenKind.DELEGATED
    cleanup, insert = conn.cur.executed
    assert "DELETE FROM auth.delegated_tokens WHERE expires_at < now()" in cleanup[0]
    hashed, user_id, audience, projects, expires_at = insert[1]
    assert (hashed, user_id, audience, projects) == (token_hash(token), principal.user_id, "agents", ["alpha"])
    assert token not in str(insert)
    remaining = expires_at - datetime.now(UTC)
    assert timedelta(0) < remaining <= DELEGATED_TOKEN_TTL


def test_mint_delegated_token_keeps_no_limit_as_no_limit():
    conn = FakeConn()
    mint_delegated_token(conn, principal_with(), "agents")
    assert conn.cur.executed[1][1][3] is None


def test_authenticator_passes_its_audience(monkeypatch):
    seen = []
    monkeypatch.setattr(
        "common.auth.deps.resolve_token", lambda conn, token, audience=None: seen.append(audience) or None
    )

    @contextmanager
    def connection():
        yield FakeConn()

    app = FastAPI(dependencies=[Depends(Authenticator(connection, audience="agents"))])

    @app.get("/x", dependencies=[Depends(require())])
    def x():
        return {}

    assert TestClient(app).get("/x", headers={"Authorization": "Bearer nmd_abc"}).status_code == 401
    assert seen == ["agents"]


# --- tokens from the identity provider ---------------------------------------------------------------------------


def identity(**overrides):
    values = {
        "issuer": "https://idp.example.test/realms/dev",
        "subject": "subject-1",
        "token_sha256": "f" * 64,
        "expires_at": datetime(2030, 1, 1, tzinfo=UTC),
    }
    return ExternalIdentity(**{**values, **overrides})


def test_resolve_identity_finds_the_user_linked_to_the_providers_subject():
    conn = FakeConn([(USER_ID, "alice", "user", "Operator", ["files:Read"])])

    principal = resolve_identity(conn, identity())

    assert principal == Principal(
        user_id=USER_ID,
        username="alice",
        kind="user",
        role="Operator",
        permissions=frozenset({"files:Read"}),
        credential=TokenKind.EXTERNAL,
        credential_id="f" * 64,
        expires_at=datetime(2030, 1, 1, tzinfo=UTC),
    )
    ((sql, params),) = conn.cur.executed
    assert "u.oidc_issuer = %s AND u.oidc_subject = %s" in sql and "NOT u.disabled" in sql
    assert params == ("https://idp.example.test/realms/dev", "subject-1")


def test_resolve_identity_is_none_for_a_subject_nobody_is_linked_to():
    assert resolve_identity(FakeConn([None]), identity()) is None


def test_no_token_prefix_claims_to_be_an_external_token():
    assert token_kind("external_abc") is None
    assert resolve_token(FakeConn(), "external_abc") is None


def external_app(external, rows=()):
    conn = FakeConn(rows)

    @contextmanager
    def connection():
        yield conn

    app = FastAPI(dependencies=[Depends(Authenticator(connection, external=external))])

    @app.get("/me", dependencies=[Depends(require())])
    def me(request: Request):
        return {"user": request.state.principal.username, "credential": request.state.principal.credential}

    return TestClient(app), conn


def test_a_token_that_is_not_nemesis_own_goes_to_the_external_verifier():
    seen = []

    def external(token):
        seen.append(token)
        return identity()

    client, conn = external_app(external, [(USER_ID, "alice", "user", "Operator", [])])
    response = client.get("/me", headers={"Authorization": "Bearer aaa.bbb.ccc"})

    assert response.json() == {"user": "alice", "credential": "external"}
    assert seen == ["aaa.bbb.ccc"]
    assert "oidc_subject" in conn.cur.executed[0][0]


def test_a_token_the_verifier_rejects_is_refused_without_a_database_lookup():
    client, conn = external_app(lambda token: None)
    assert client.get("/me", headers={"Authorization": "Bearer aaa.bbb.ccc"}).status_code == 401
    assert conn.cur.executed == []


def test_a_verified_token_for_an_unknown_subject_is_refused():
    client, _ = external_app(lambda token: identity(), [None])
    assert client.get("/me", headers={"Authorization": "Bearer aaa.bbb.ccc"}).status_code == 401


def test_nemesis_own_tokens_never_reach_the_external_verifier():
    seen = []
    client, conn = external_app(lambda token: seen.append(token), [None])
    for kind in (TokenKind.SESSION, TokenKind.API, TokenKind.DELEGATED):
        assert client.get("/me", headers={"Authorization": f"Bearer {new_token(kind)}"}).status_code == 401
    assert seen == []


def test_without_a_verifier_only_nemesis_own_tokens_are_looked_at():
    app, conn = build_app([])
    assert TestClient(app).get("/me", headers={"Authorization": "Bearer aaa.bbb.ccc"}).status_code == 401
    assert conn.cur.executed == []


# --- file_visible --------------------------------------------------------------------------------------------


def test_file_visible_names_the_caller_then_asks_with_the_callers_projects():
    conn = FakeConn([None, (True,)])
    principal = principal_with(token_projects=("alpha",))

    assert file_visible(conn, principal, USER_ID) is True

    named, asked = conn.cur.executed
    assert "set_config('nemesis.user_id'" in named[0]
    assert named[1] == (str(principal.user_id), '["alpha"]')
    assert "auth.current_projects()" in asked[0] and "files_enriched" in asked[0]
    assert asked[1] == {"id": USER_ID}


@pytest.mark.parametrize("row", [None, (False,)])
def test_file_visible_is_false_for_a_file_out_of_reach(row):
    assert file_visible(FakeConn([None, row]), principal_with(), USER_ID) is False


def test_principal_permission_checks():
    principal = resolve_token(FakeConn([user_row(permissions=["files:Read", "projects:AccessAll"])]), "nms_x")
    assert principal is not None
    assert principal.has(Permission.FILES_READ) and not principal.has(Permission.FILES_UPLOAD)
    assert principal.all_projects


# --- FastAPI dependencies ------------------------------------------------------------------------------------


def build_app(rows):
    """An app with one route of each kind; ROWS are the lookup results, one per authenticated request."""
    conn = FakeConn(rows)

    @contextmanager
    def connection():
        yield conn

    app = FastAPI(dependencies=[Depends(Authenticator(connection))])

    @app.get("/open")
    @public
    def open_route():
        return {"ok": True}

    @app.post("/events")
    @internal
    def events():
        return {"ok": True}

    @app.get("/dapr/subscribe")
    def subscriptions():
        return []

    @app.get("/me", dependencies=[Depends(require())])
    def me():
        return {"ok": True}

    @app.get("/files", dependencies=[Depends(require(Permission.FILES_READ))])
    def files():
        return {"ok": True}

    @app.post("/wipe", dependencies=[Depends(require(Permission.SYSTEM_CLEANUP, Permission.PROJECTS_ACCESS_ALL))])
    def wipe():
        return {"ok": True}

    @app.get("/forgotten")
    def forgotten():
        return {"ok": True}

    return app, conn


BEARER = {"Authorization": f"Bearer {new_token(TokenKind.SESSION)}"}


def test_public_route_needs_no_token_and_makes_no_lookup():
    app, conn = build_app([])
    assert TestClient(app).get("/open").status_code == 200
    assert conn.cur.executed == []


@pytest.mark.parametrize("path", ["/me", "/files", "/forgotten"])
def test_routes_refuse_requests_without_a_token(path):
    app, conn = build_app([])
    response = TestClient(app).get(path)
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"
    assert conn.cur.executed == []


@pytest.mark.parametrize(
    "header", ["Basic dXNlcjpwYXNz", "Bearer", "Bearer ", "nms_abc", f"Token {new_token(TokenKind.SESSION)}"]
)
def test_routes_refuse_other_authorization_schemes(header):
    app, _ = build_app([])
    assert TestClient(app).get("/me", headers={"Authorization": header}).status_code == 401


def test_unknown_token_is_refused():
    app, _ = build_app([None])
    assert TestClient(app).get("/me", headers=BEARER).status_code == 401


def test_a_route_without_a_marker_is_still_closed_to_anonymous_callers_but_open_to_any_user():
    app, _ = build_app([user_row(permissions=[])])
    assert TestClient(app).get("/forgotten", headers=BEARER).status_code == 200


def test_require_admits_a_holder_and_refuses_others_with_403():
    app, _ = build_app([user_row(permissions=["files:Read"]), user_row(permissions=["files:Upload"])])
    client = TestClient(app)
    assert client.get("/files", headers=BEARER).status_code == 200
    refused = client.get("/files", headers=BEARER)
    assert refused.status_code == 403
    assert "files:Read" in refused.json()["detail"]


def test_require_needs_every_permission_named():
    app, _ = build_app(
        [user_row(permissions=["system:Cleanup"]), user_row(permissions=["system:Cleanup", "projects:AccessAll"])]
    )
    client = TestClient(app)
    assert client.post("/wipe", headers=BEARER).status_code == 403
    assert client.post("/wipe", headers=BEARER).status_code == 200


def test_internal_routes_accept_only_the_sidecar_token(monkeypatch):
    app, conn = build_app([user_row(permissions=[p.value for p in Permission])])
    client = TestClient(app)
    monkeypatch.setenv("APP_API_TOKEN", "sidecar-secret")

    assert client.post("/events", headers={"dapr-api-token": "sidecar-secret"}).status_code == 200
    assert client.get("/dapr/subscribe", headers={"dapr-api-token": "sidecar-secret"}).status_code == 200
    assert client.post("/events").status_code == 401
    assert client.post("/events", headers={"dapr-api-token": "wrong"}).status_code == 401
    # A signed-in user, even an admin, is not the sidecar
    assert client.post("/events", headers=BEARER).status_code == 401
    assert conn.cur.executed == []


def test_internal_routes_are_closed_when_no_sidecar_token_is_configured(monkeypatch):
    app, _ = build_app([])
    monkeypatch.delenv("APP_API_TOKEN", raising=False)
    client = TestClient(app)
    assert client.post("/events").status_code == 401
    assert client.post("/events", headers={"dapr-api-token": ""}).status_code == 401


def test_unprotected_routes_lists_only_routes_that_declare_nothing():
    app, _ = build_app([])
    assert unprotected_routes(app) == ["GET /forgotten"]


def test_route_permissions_reports_what_a_route_declares():
    app, _ = build_app([])
    routes = {route.path: route for route in app.routes if isinstance(route, APIRoute)}
    assert route_permissions(routes["/files"]) == (Permission.FILES_READ,)
    assert route_permissions(routes["/me"]) == ()
    assert route_permissions(routes["/wipe"]) == (Permission.SYSTEM_CLEANUP, Permission.PROJECTS_ACCESS_ALL)
    assert route_permissions(routes["/forgotten"]) is None


# --- the caller's view of the database -----------------------------------------------------------------------


def principal_with(**overrides):
    values = {
        "user_id": USER_ID,
        "username": "alice",
        "kind": "user",
        "role": "Operator",
        "permissions": frozenset(),
        "credential": TokenKind.SESSION,
        "credential_id": "c",
    }
    return Principal(**{**values, **overrides})


class RecordingPool:
    def __init__(self):
        self.conn = FakeConn([None, None])
        self.timeouts = []

    @contextmanager
    def connection(self, timeout=None):
        self.timeouts.append(timeout)
        yield self.conn


def test_scoped_pool_names_the_caller_before_anything_else_runs():
    pool = RecordingPool()
    with ScopedPool(pool, principal_with()).connection(timeout=3) as conn:
        conn.cursor().execute("SELECT 1")

    (first_sql, first_params), (second_sql, _) = pool.conn.cur.executed
    # true: local to the transaction, so the setting can't outlive it on a pooled connection
    assert first_sql == (
        "SELECT set_config('nemesis.user_id', %s, true), set_config('nemesis.token_projects', %s, true)"
    )
    assert first_params == (str(USER_ID), "")
    assert second_sql == "SELECT 1"
    assert pool.timeouts == [3]


def test_scoped_pool_passes_an_api_tokens_project_limit_as_json():
    pool = RecordingPool()
    limited = principal_with(credential=TokenKind.API, token_projects=("alpha", 'we"ird, name'))
    with ScopedPool(pool, limited).connection():
        pass
    assert pool.conn.cur.executed[0][1] == (str(USER_ID), '["alpha", "we\\"ird, name"]')


def test_an_empty_project_limit_is_a_limit_not_the_absence_of_one():
    pool = RecordingPool()
    with ScopedPool(pool, principal_with(token_projects=())).connection():
        pass
    assert pool.conn.cur.executed[0][1][1] == "[]"


SET_CALLER = "SELECT set_config('nemesis.user_id', %s, true), set_config('nemesis.token_projects', %s, true)"


@pytest.mark.parametrize(
    ("options", "sql", "params"),
    [
        ({}, SET_CALLER, (str(USER_ID), "")),
        ({"read_only": False, "statement_timeout_ms": None}, SET_CALLER, (str(USER_ID), "")),
        ({"read_only": True}, SET_CALLER + ", set_config('transaction_read_only', 'on', true)", (str(USER_ID), "")),
        (
            {"statement_timeout_ms": 1500},
            SET_CALLER + ", set_config('statement_timeout', %s, true)",
            (str(USER_ID), "", "1500"),
        ),
        (
            {"read_only": True, "statement_timeout_ms": 15000},
            SET_CALLER + ", set_config('transaction_read_only', 'on', true), set_config('statement_timeout', %s, true)",
            (str(USER_ID), "", "15000"),
        ),
    ],
    ids=["defaults", "explicit-defaults", "read-only", "timeout", "read-only-and-timeout"],
)
def test_scoped_pool_folds_read_only_and_timeout_into_the_one_caller_statement(options, sql, params):
    pool = RecordingPool()
    with ScopedPool(pool, principal_with()).connection(**options) as conn:
        conn.cursor().execute("SELECT 1")
    # One statement before the caller's own, every setting transaction-local (true)
    (first_sql, first_params), (second_sql, _) = pool.conn.cur.executed
    assert (first_sql, first_params) == (sql, params)
    assert second_sql == "SELECT 1"


class ConnectionLevelGuard(FakeConn):
    """Fails the test if anything sets an attribute on the connection (psycopg's read_only, autocommit, ...):
    those outlive the transaction on a pooled connection."""

    def __setattr__(self, name, value):
        if name != "cur":
            raise AssertionError(f"connection-level {name} was set")
        super().__setattr__(name, value)


def test_scoped_pool_sets_nothing_on_the_connection_itself():
    pool = RecordingPool()
    pool.conn = ConnectionLevelGuard([None])
    with ScopedPool(pool, principal_with()).connection(read_only=True, statement_timeout_ms=1000):
        pass
    assert len(pool.conn.cur.executed) == 1


@pytest.mark.parametrize("timeout", [0, -5, 1.5, "1000", True])
def test_scoped_pool_refuses_a_timeout_that_is_not_a_positive_integer(timeout):
    pool = RecordingPool()
    with pytest.raises(ValueError, match="statement_timeout_ms"):
        with ScopedPool(pool, principal_with()).connection(statement_timeout_ms=timeout):
            pass
    assert pool.conn.cur.executed == []


def test_scoped_connection_str_swaps_only_the_login():
    owner = "postgresql://nemesis:s3cr%40t@postgres:5432/enrichment?sslmode=disable"
    assert (
        scoped_connection_str(owner, "p@ss/word")
        == "postgresql://nemesis_api:p%40ss%2Fword@postgres:5432/enrichment?sslmode=disable"
    )
    assert (
        scoped_connection_str(owner, "x", role="mcp_readonly")
        == "postgresql://mcp_readonly:x@postgres:5432/enrichment?sslmode=disable"
    )
    with pytest.raises(ValueError, match="connection string"):
        scoped_connection_str("postgres:5432/enrichment", "x")


def test_caller_is_bound_per_request_and_absent_outside_one():
    conn = FakeConn([user_row(), user_row()])

    @contextmanager
    def connection():
        yield conn

    app = FastAPI(dependencies=[Depends(Authenticator(connection)), Depends(bind_caller)])

    @app.get("/who", dependencies=[Depends(require())])
    def who():  # a synchronous handler runs in a worker thread, like the database helpers do
        return {"user": caller().username}

    @app.get("/open")
    @public
    def open_route():
        try:
            caller()
        except LookupError:
            return {"caller": None}
        return {"caller": "leaked"}

    client = TestClient(app)
    assert client.get("/who", headers=BEARER).json() == {"user": "alice"}
    assert client.get("/open").json() == {"caller": None}
    with pytest.raises(LookupError):
        caller()


def test_bound_caller_binds_for_the_block_and_restores_what_was_there():
    alice, bob = principal_with(), principal_with(username="bob")
    with pytest.raises(LookupError):
        caller()
    with bound_caller(alice):
        assert caller() is alice
        with bound_caller(bob):
            assert caller() is bob
        assert caller() is alice
    with pytest.raises(LookupError):
        caller()


def test_bound_caller_resets_when_the_block_raises():
    with pytest.raises(RuntimeError), bound_caller(principal_with()):
        raise RuntimeError("boom")
    with pytest.raises(LookupError):
        caller()


def test_bound_caller_with_none_binds_nobody():
    with bound_caller(principal_with()), bound_caller(None), pytest.raises(LookupError):
        caller()


def test_bound_caller_reaches_worker_threads_and_stays_in_its_own_task():
    async def request(principal, seen):
        with bound_caller(principal):
            await asyncio.sleep(0.01)  # the other request runs meanwhile
            seen.append((caller().username, await asyncio.to_thread(lambda: caller().username)))

    async def both():
        seen = []
        await asyncio.gather(
            request(principal_with(username="alice"), seen), request(principal_with(username="bob"), seen)
        )
        return seen

    assert sorted(asyncio.run(both())) == [("alice", "alice"), ("bob", "bob")]
    # Nothing leaked into this thread's context, nor into a thread started without the request's context
    with pytest.raises(LookupError):
        caller()
    errors = []
    thread = threading.Thread(target=lambda: errors.append(_raises_lookup_error(caller)))
    thread.start()
    thread.join()
    assert errors == [True]


def _raises_lookup_error(fn) -> bool:
    try:
        fn()
    except LookupError:
        return True
    return False


# --- the active project ----------------------------------------------------------------------------------------


def test_the_active_project_narrows_what_the_request_reaches():
    assert principal_with().project_limit is None
    assert principal_with(active_project="alpha").project_limit == ("alpha",)
    # A token's own limit still applies: the active project must be in it
    token = {"credential": TokenKind.API, "token_projects": ("alpha", "beta")}
    assert principal_with(**token).project_limit == ("alpha", "beta")
    assert principal_with(**token, active_project="beta").project_limit == ("beta",)
    assert principal_with(**token, active_project="gamma").project_limit == ()


def test_the_active_project_is_not_a_limit_of_the_credential():
    """Checks about what a credential may do (create projects, use the chatbot) look at token_projects only."""
    assert principal_with(active_project="alpha").token_projects is None


def test_scoped_pool_narrows_to_the_active_project():
    pool = RecordingPool()
    with ScopedPool(pool, principal_with(active_project="alpha")).connection():
        pass
    assert pool.conn.cur.executed[0][1] == (str(USER_ID), '["alpha"]')


@pytest.mark.parametrize(
    ("header", "expected"),
    [(None, None), ("", None), ("alpha", "alpha"), ("Op%20%C3%9Cn%C3%AFcode%2F1", "Op Ünïcode/1"), ("%20", None)],
)
def test_the_authenticator_reads_the_active_project_header(monkeypatch, header, expected):
    import common.auth.deps as deps

    monkeypatch.setattr(deps, "resolve_token", lambda conn, token, audience: principal_with())

    @contextmanager
    def connection():
        yield None

    app = FastAPI(dependencies=[Depends(Authenticator(connection))])

    @app.get("/me", dependencies=[Depends(require())])
    def me(request: Request):
        return {"active": request.state.principal.active_project}

    headers = {"Authorization": f"Bearer {new_token(TokenKind.SESSION)}"}
    if header is not None:
        headers[ACTIVE_PROJECT_HEADER] = header
    assert TestClient(app).get("/me", headers=headers).json() == {"active": expected}
