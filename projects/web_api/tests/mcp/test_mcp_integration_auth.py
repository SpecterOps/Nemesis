"""Who the MCP route says is calling, through the real Authenticator against the real `auth` tables.

mcp_helpers fakes the token lookup; here nothing is faked between the HTTP request and the database: the route's
McpAuth runs Authenticator.resolve, which reads auth.api_tokens, auth.sessions, auth.users and the permissions of the
account's grants (auth.project_access) in PostgreSQL (as the owner, which can read the auth schema; web_api uses its own connection the same way).

The one stand-in is the identity provider: a verified access token is a JWT only the provider can check, so the
provider object is a mock that vouches for one subject, behind the real web_api.auth.provider.external_identity.
Everything after that (finding the linked user, reading its role) is the real lookup.

Needs the database variables of mcp_pg.py.
"""

import uuid
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock

import common.auth.deps as auth_deps
import mcp_pg
import psycopg
import pytest
from common.auth import store
from common.auth.deps import Authenticator
from common.auth.permissions import Permission
from common.auth.roles import OPERATOR, PROJECT_ROLES
from common.auth.tokens import TokenKind, new_token, token_hash
from fastapi import FastAPI
from fastapi.testclient import TestClient
from mcp_helpers import BASE_URL, MODERN_PROTOCOL, NEMESIS_URL, call, headers, result, rpc, tool_names
from mcp_pg import OWNER_URL, needs_postgres
from web_api.auth import provider
from web_api.mcp.server import create_mcp

pytestmark = needs_postgres

ISSUER = "https://idp.example.test/realms/mcpit"
FINDINGS_TOOLS = {"search_findings", "get_finding"}


@pytest.fixture(scope="module")
def pg():
    with mcp_pg.harness() as h:
        yield h


@contextmanager
def owner_connection():
    conn = psycopg.connect(OWNER_URL, autocommit=True)
    try:
        yield conn
    finally:
        conn.close()


class Accounts:
    """A user of the seeded world with an API token, a session and an identity-provider link, made in the database."""

    def __init__(self, pg):
        self.pg = pg
        self.user_id = pg.world.users["a"]
        self.api = new_token(TokenKind.API)
        self.session = new_token(TokenKind.SESSION)
        self.idp_token = "aaa.bbb.ccc"  # shaped like a JWT; the mocked provider decides whose it is
        self.subject = f"subject-{pg.world.tag}"
        self.extra_roles: list[str] = []

    def sql(self, query, params=()):
        with owner_connection() as conn:
            cur = conn.execute(query, params)
            return cur.fetchall() if cur.description else []

    def setup(self):
        in_a_day = datetime.now(UTC) + timedelta(days=1)
        self.sql(
            "INSERT INTO auth.api_tokens (token_sha256, user_id, name) VALUES (%s, %s, 'mcpit')",
            (token_hash(self.api), self.user_id),
        )
        self.sql(
            "INSERT INTO auth.sessions (token_sha256, user_id, expires_at) VALUES (%s, %s, %s)",
            (token_hash(self.session), self.user_id, in_a_day),
        )
        self.sql(
            "UPDATE auth.users SET oidc_issuer = %s, oidc_subject = %s WHERE id = %s",
            (ISSUER, self.subject, self.user_id),
        )

    def role_without(self, *permissions: Permission) -> str:
        """A project role with the Operator's permissions minus PERMISSIONS; returns its name."""
        name = f"mcpit-role-{uuid.uuid4().hex[:8]}"
        ((role_id,),) = self.sql("INSERT INTO auth.roles (name, kind) VALUES (%s, 'project') RETURNING id", (name,))
        (operator,) = (r for r in PROJECT_ROLES if r.name == OPERATOR)
        gone = {p.value for p in permissions}
        for perm in sorted(p.value for p in operator.permissions if p.value not in gone):
            self.sql("INSERT INTO auth.role_permissions (role_id, permission) VALUES (%s, %s)", (role_id, perm))
        self.extra_roles.append(name)
        return name

    def set_role(self, name: str | None) -> None:
        """The account's grant in project A now gives the project role NAME (None: no grant at all)."""
        project = str(self.pg.world.a.id)
        self.sql("DELETE FROM auth.grants WHERE user_id = %s AND project_id = %s", (self.user_id, project))
        if name is not None:
            self.sql(
                "INSERT INTO auth.grants (project_id, user_id, role_id) "
                "VALUES (%s, %s, (SELECT id FROM auth.roles WHERE name = %s AND kind = 'project'))",
                (project, self.user_id, name),
            )

    def set_disabled(self, disabled: bool) -> None:
        self.sql("UPDATE auth.users SET disabled = %s WHERE id = %s", (disabled, self.user_id))

    def teardown(self):
        self.set_disabled(False)
        self.set_role(OPERATOR)
        self.sql("UPDATE auth.users SET oidc_issuer = NULL, oidc_subject = NULL WHERE id = %s", (self.user_id,))
        for table in ("auth.api_tokens", "auth.sessions"):
            self.sql(f"DELETE FROM {table} WHERE user_id = %s", (self.user_id,))
        for name in self.extra_roles:
            self.sql("DELETE FROM auth.roles WHERE name = %s", (name,))


@pytest.fixture
def accounts(pg, monkeypatch):
    acc = Accounts(pg)
    acc.setup()
    idp = MagicMock(issuer=ISSUER)
    idp.verify_access_token.side_effect = lambda token, audience: (
        {"sub": acc.subject, "exp": int((datetime.now(UTC) + timedelta(hours=1)).timestamp())}
        if token == acc.idp_token
        else (_ for _ in ()).throw(provider.OidcError("not this provider's token"))
    )
    monkeypatch.setattr(
        provider,
        "get_settings",
        lambda: SimpleNamespace(
            sso_enabled=True,
            oidc_accept_access_tokens=True,
            oidc_api_audience="nemesis-api",
            oidc_issuer_url=ISSUER,
            oidc_client_id="nemesis",
            oidc_client_secret="",
            oidc_proxy_url="",
            # No group rules: roles are assigned in Nemesis
            oidc_groups_claim="groups",
            group_roles={},
            oidc_required_group="",
        ),
    )
    monkeypatch.setattr(provider, "configured_provider", lambda: idp)
    try:
        yield acc
    finally:
        acc.teardown()


@pytest.fixture
def client(accounts, monkeypatch):
    """An MCP route whose callers are resolved by the real Authenticator over the real auth tables."""
    # The harness stands a table-backed fake in for the token lookup (for its own route); this route uses the real one
    monkeypatch.setattr(auth_deps, "resolve_token", store.resolve_token)
    monkeypatch.setattr(auth_deps, "load_project_permissions", store.load_project_permissions)
    authenticator = Authenticator(
        lambda: psycopg.connect(OWNER_URL, autocommit=True), external=provider.external_identity
    )
    server = create_mcp(NEMESIS_URL, authenticator.resolve)
    app = FastAPI(root_path="/api", lifespan=lambda _app: server.run())
    app.router.routes.append(server.route())
    with TestClient(app, base_url=BASE_URL) as c:
        yield c


def post(client, token, body, protocol=None, **extra):
    return client.post(
        "/mcp",
        json=body,
        headers=headers(token, **({"protocol": protocol} if protocol else {}), **extra),
        follow_redirects=False,
    )


def initialize_body():
    return rpc(
        "initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}
    )


def tools_of(client, token) -> set[str]:
    return tool_names(post(client, token, rpc("tools/list")))


BODIES = {
    "initialize": initialize_body,
    "tools/list": lambda: rpc("tools/list"),
    "tools/call": lambda: call("get_reference", {"topic": "guide"}),
}


def test_a_disabled_users_api_token_gets_401_on_every_kind_of_request(client, accounts):
    # the token works while the user is enabled, on each request kind
    for make in BODIES.values():
        assert post(client, accounts.api, make()).status_code == 200
    accounts.set_disabled(True)
    for name, make in BODIES.items():
        response = post(client, accounts.api, make())
        assert response.status_code == 401, name
        assert response.headers["WWW-Authenticate"] == "Bearer", name
    # enabling the user again restores the same token: nothing about the token itself changed
    accounts.set_disabled(False)
    assert post(client, accounts.api, rpc("tools/list")).status_code == 200


def test_a_disabled_users_session_and_provider_token_are_refused_too(client, accounts):
    assert post(client, accounts.session, rpc("tools/list")).status_code == 200
    assert post(client, accounts.idp_token, rpc("tools/list")).status_code == 200
    accounts.set_disabled(True)
    for token in (accounts.session, accounts.idp_token):
        response = post(client, token, rpc("tools/list"))
        assert response.status_code == 401 and response.headers["WWW-Authenticate"] == "Bearer"


def test_a_grant_change_between_two_requests_changes_the_tool_list(client, accounts):
    before = tools_of(client, accounts.api)
    assert FINDINGS_TOOLS <= before and "get_reference" in before
    accounts.set_role(accounts.role_without(Permission.FINDINGS_LIST, Permission.FINDINGS_VIEW))
    after = tools_of(client, accounts.api)
    assert after == before - FINDINGS_TOOLS
    # the tool is not just hidden: a call to it is refused as an unknown tool, and the others still work
    refused = post(client, accounts.api, call("search_findings", {}))
    assert result(refused)["isError"] is True
    assert "Unknown tool" in result(refused)["content"][0]["text"]
    # and the change reverses on the next request
    accounts.set_role(OPERATOR)
    assert tools_of(client, accounts.api) == before


def test_a_user_with_no_grant_sees_no_tools_and_gets_them_back_with_one(client, accounts):
    accounts.set_role(None)
    assert tools_of(client, accounts.api) == set()
    accounts.set_role(OPERATOR)
    assert "get_reference" in tools_of(client, accounts.api)


def test_session_and_provider_tokens_resolve_to_the_same_user_as_the_api_token(client, accounts, pg):
    """The same account through the three credentials: the same tool list, and the same rows from a tool that reads
    the database as that user (only the user's own project's files)."""
    w = pg.world
    lists = {
        name: tools_of(client, token)
        for name, token in (("api", accounts.api), ("session", accounts.session), ("provider", accounts.idp_token))
    }
    assert lists["session"] == lists["api"] == lists["provider"] and "search_files" in lists["api"]

    def files(token):
        out = mcp_pg.Out(result(post(client, token, call("search_files", {"limit": 200})))["content"][0]["text"], False)
        return out.total, out.rows

    answers = {
        name: files(token)
        for name, token in (("api", accounts.api), ("session", accounts.session), ("provider", accounts.idp_token))
    }
    assert answers["session"] == answers["api"] == answers["provider"]
    total, rows = answers["api"]
    assert total == len(rows) > 0
    assert {r["project_id"] for r in rows} == {str(w.a.id)}  # user a belongs to project A only


def test_a_provider_token_the_provider_does_not_vouch_for_is_refused(client, accounts):
    response = post(client, "xxx.yyy.zzz", rpc("tools/list"))
    assert response.status_code == 401 and response.headers["WWW-Authenticate"] == "Bearer"
    # a vouched-for subject nobody is linked to is refused as well
    accounts.sql("UPDATE auth.users SET oidc_issuer = NULL, oidc_subject = NULL WHERE id = %s", (accounts.user_id,))
    assert post(client, accounts.idp_token, rpc("tools/list")).status_code == 401


def test_initialize_does_not_exist_in_the_2026_07_28_protocol(client, accounts):
    """That protocol is sessionless: no handshake. The SDK answers `initialize` with a 404 and JSON-RPC 'Method not
    found' (-32601), after the caller was authenticated (an anonymous request still gets 401)."""
    body = rpc(
        "initialize",
        {"protocolVersion": MODERN_PROTOCOL, "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
        MODERN_PROTOCOL,
    )
    response = post(client, accounts.api, body, MODERN_PROTOCOL, **{"Mcp-Method": "initialize"})
    assert response.status_code == 404
    assert response.json()["error"]["code"] == -32601 and response.json()["error"]["data"] == "initialize"
    anonymous = post(client, None, body, MODERN_PROTOCOL, **{"Mcp-Method": "initialize"})
    assert anonymous.status_code == 401
    # the same account's tools/list works on that protocol, with no handshake first
    names = tool_names(
        post(
            client,
            accounts.api,
            rpc("tools/list", protocol=MODERN_PROTOCOL),
            MODERN_PROTOCOL,
            **{"Mcp-Method": "tools/list"},
        )
    )
    assert names == tools_of(client, accounts.api)
