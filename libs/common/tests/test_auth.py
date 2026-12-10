"""common.auth: permissions, roles and workspaces, tokens, the token lookup, and the FastAPI dependencies."""

import asyncio
import threading
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from common.auth import roles
from common.auth.access import file_visible
from common.auth.deps import (
    ACTIVE_PROJECT_HEADER,
    PROJECT_ACCESS_ENDED,
    Authenticator,
    any_project,
    bind_caller,
    bound_caller,
    caller,
    internal,
    public,
    require,
    require_any,
    require_in_project,
    route_any_permissions,
    route_permissions,
    unprotected_routes,
)
from common.auth.permissions import (
    PROJECT_PERMISSIONS,
    PROJECT_ROLE_PERMISSIONS,
    SYSTEM_PERMISSIONS,
    TOOL_PERMISSIONS,
    Permission,
    permission_group,
    tool_of,
    validate_permissions,
)
from common.auth.principal import ExternalIdentity, Principal
from common.auth.scoped import ScopedPool, scoped_connection_str
from common.auth.store import DELEGATED_TOKEN_TTL, mint_delegated_token, resolve_identity, resolve_token, resolve_user
from common.auth.tokens import TokenKind, new_token, token_hash, token_kind
from common.workspaces import TOOLS, WORKSPACES, read_permissions, tool_permissions
from fastapi import Depends, FastAPI, Request
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

USER_ID = UUID("00000000-0000-0000-0000-000000000001")


class FakeCursor:
    """Scripted results, one per execute(); records what ran."""

    def __init__(self, results, project_rows=()):
        self.results = list(results)
        self.project_rows = list(project_rows)
        self.project_lookups = []
        self.executed = []
        self.current = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        if "FROM auth.project_access" in sql and "array_agg" in sql:
            # The per-project permissions every authenticated request loads: one entry per lookup
            self.project_lookups.append(params)
            self.current = self.project_rows.pop(0) if self.project_rows else []
            return
        self.executed.append((sql, params))
        self.current = self.results.pop(0) if self.results else None

    def fetchone(self):
        return self.current

    def fetchall(self):
        return self.current or []


class FakeConn:
    def __init__(self, results=(), project_rows=()):
        self.cur = FakeCursor(results, project_rows)

    def cursor(self):
        return self.cur


def user_row(permissions=("tokens:Manage",), projects=None, credential_id="cred", expires_at=None):
    return (USER_ID, "alice", "user", "Operator", list(permissions), projects, credential_id, expires_at)


# --- permissions ---------------------------------------------------------------------------------------------


def seeded(name, kind):
    return next(role for role in roles.SEEDED_ROLES if role.name == name and role.kind == kind)


def test_every_permission_is_in_exactly_one_group():
    groups = (SYSTEM_PERMISSIONS, PROJECT_PERMISSIONS, TOOL_PERMISSIONS)
    for permission in Permission:
        assert sum(permission in group for group in groups) == 1, permission
        assert permission_group(permission) in {"system", "project", "tool"}


def test_every_tool_permission_belongs_to_a_tool_of_a_workspace_and_back():
    in_workspaces = {action for workspace in WORKSPACES for tool in workspace.tools for action in tool.actions}
    assert set(tool_permissions()) == in_workspaces == TOOL_PERMISSIONS
    for permission in TOOL_PERMISSIONS:
        assert tool_of(permission.value) in TOOLS
        assert permission.value.startswith(f"{tool_of(permission.value)}:")
    assert tool_of("project:View") is None and tool_of("users:Manage") is None and tool_of("nope:Nope") is None


def test_a_tools_read_actions_are_among_its_actions():
    for tool in TOOLS.values():
        assert set(tool.read_actions) <= set(tool.actions)
        # Only the MCP server's tool has no read action (approving writes is its one action)
        assert tool.read_actions or tool.name == "mcp"
    assert read_permissions() <= TOOL_PERMISSIONS


def test_every_tool_permission_is_in_some_seeded_project_role():
    held = set().union(*(role.permissions for role in roles.SEEDED_ROLES if role.kind == roles.PROJECT))
    assert TOOL_PERMISSIONS | PROJECT_PERMISSIONS <= held


def test_every_system_permission_is_in_some_seeded_system_role():
    held = set().union(*(role.permissions for role in roles.SEEDED_ROLES if role.kind == roles.SYSTEM))
    assert held == SYSTEM_PERMISSIONS


def test_seeded_roles_name_only_known_permissions_of_their_kind():
    names = [(role.name, role.kind) for role in roles.SEEDED_ROLES]
    assert len(names) == len(set(names))
    for role in roles.SEEDED_ROLES:
        assert validate_permissions({p.value for p in role.permissions}, role.kind) == role.permissions


def test_the_seeded_roles():
    system = {role.name for role in roles.SEEDED_ROLES if role.kind == roles.SYSTEM}
    assert system == {roles.ADMIN, roles.PROJECT_CREATOR, roles.MEMBER}
    assert seeded(roles.ADMIN, roles.SYSTEM).permissions == SYSTEM_PERMISSIONS
    assert Permission.PROJECTS_CREATE in seeded(roles.PROJECT_CREATOR, roles.SYSTEM).permissions
    assert Permission.PROJECTS_CREATE not in seeded(roles.MEMBER, roles.SYSTEM).permissions

    project = {role.name for role in roles.SEEDED_ROLES if role.kind == roles.PROJECT}
    per_tool = {f"{tool.title} Operator" for tool in TOOLS.values()}
    per_tool |= {f"{tool.title} Viewer" for tool in TOOLS.values() if tool.read_actions}
    assert project == {roles.PROJECT_MANAGER, roles.LEAD, roles.OPERATOR, roles.OP_SUPPORT} | per_tool
    assert seeded(roles.LEAD, roles.PROJECT).permissions == PROJECT_ROLE_PERMISSIONS
    # A Project Manager runs the project without seeing its data
    assert not seeded(roles.PROJECT_MANAGER, roles.PROJECT).permissions & TOOL_PERMISSIONS
    assert Permission.PROJECT_MANAGE_MEMBERS not in seeded(roles.OPERATOR, roles.PROJECT).permissions
    support = seeded(roles.OP_SUPPORT, roles.PROJECT)
    assert support.retention_access and support.permissions & TOOL_PERMISSIONS <= read_permissions()


def test_the_mcp_permissions_are_placed_by_role():
    """The MCP write tools' own permissions go with their tools; approvals are a tool of their own (mcp), which the
    Lead and its building block hold and the Operator doesn't."""
    assert tool_of("findings:Create") == "findings" and tool_of("files:AddTransform") == "files"
    assert tool_of("mcp:ApproveActions") == "mcp"
    assert TOOLS["mcp"] in WORKSPACES[0].tools and not TOOLS["mcp"].sends_data_out
    lead = seeded(roles.LEAD, roles.PROJECT).permissions
    operator = seeded(roles.OPERATOR, roles.PROJECT).permissions
    for permission in (Permission.FINDINGS_CREATE, Permission.FILES_ADD_TRANSFORM):
        assert permission in lead and permission in operator
    assert Permission.MCP_APPROVE_ACTIONS in lead and Permission.MCP_APPROVE_ACTIONS not in operator
    assert Permission.MCP_APPROVE_ACTIONS not in seeded(roles.PROJECT_MANAGER, roles.PROJECT).permissions
    assert seeded("MCP server Operator", roles.PROJECT).permissions == {Permission.MCP_APPROVE_ACTIONS}
    # It has no read action, so no Viewer role
    assert not TOOLS["mcp"].read_actions
    assert ("MCP server Viewer", roles.PROJECT) not in {(role.name, role.kind) for role in roles.SEEDED_ROLES}
    # Approving is no read: Op Support doesn't decide other people's writes
    assert Permission.MCP_APPROVE_ACTIONS not in seeded(roles.OP_SUPPORT, roles.PROJECT).permissions
    assert Permission.FINDINGS_CREATE in seeded("Findings Operator", roles.PROJECT).permissions
    assert Permission.FILES_ADD_TRANSFORM in seeded("Files Operator", roles.PROJECT).permissions
    assert Permission.FILES_ADD_TRANSFORM not in seeded("Files Viewer", roles.PROJECT).permissions


def test_validate_permissions_rejects_unknown_names():
    with pytest.raises(ValueError, match=r"Unknown permission.*files:Destroy"):
        validate_permissions(["files:List", "files:Destroy"], "project")


def test_a_role_holds_only_permissions_of_its_kind():
    with pytest.raises(ValueError, match=r"system role can't hold.*files:List"):
        validate_permissions(["users:Manage", "files:List"], "system")
    with pytest.raises(ValueError, match=r"project role can't hold.*users:Manage"):
        validate_permissions(["users:Manage", "files:List"], "project")
    assert validate_permissions(["project:View", "files:List"], "project") == {
        Permission.PROJECT_VIEW,
        Permission.FILES_LIST,
    }


@pytest.mark.parametrize("permission", ["system:Operate", "system:Reset", "users:Manage", "projects:Create"])
def test_a_token_limited_to_some_projects_cant_use_a_permission_that_reaches_every_project(permission):
    unlimited = Principal(
        UUID(int=1), "admin", "user", "Admin", frozenset(p.value for p in Permission), TokenKind.API, "t"
    )
    limited = Principal(**{**unlimited.__dict__, "token_projects": ("alpha",)})
    assert unlimited.has(Permission(permission))
    assert not limited.has(Permission(permission))
    assert limited.has(Permission.TOKENS_MANAGE)


def test_project_and_tool_permissions_come_from_the_project_not_the_role():
    principal = principal_with(
        permissions=frozenset({"files:List"}),  # a system role can't carry it, and it would mean nothing
        project_permissions={"alpha": frozenset({"files:List", "project:View"}), "beta": frozenset({"project:View"})},
    )
    assert principal.has(Permission.FILES_LIST) and principal.has_in("alpha", Permission.FILES_LIST)
    assert not principal.has_in("beta", Permission.FILES_LIST)
    assert principal.projects_with(Permission.PROJECT_VIEW) == ("alpha", "beta")
    assert not principal.has(Permission.FILES_UPLOAD)
    assert principal.reaches("beta") and not principal.reaches("gamma")


def test_the_active_project_narrows_project_permissions():
    held = {"alpha": frozenset({"files:List"}), "beta": frozenset({"files:Upload"})}
    principal = principal_with(project_permissions=held, active_project="beta")
    assert not principal.has(Permission.FILES_LIST) and principal.has(Permission.FILES_UPLOAD)
    assert not principal.has_in("alpha", Permission.FILES_LIST) and not principal.reaches("alpha")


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
        permissions=frozenset({"tokens:Manage"}),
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


def test_resolve_cli_access_token_needs_its_sign_in_and_records_use():
    token = new_token(TokenKind.CLI)
    conn = FakeConn([user_row(credential_id="login-id")])

    principal = resolve_token(conn, token)

    assert principal is not None and principal.credential is TokenKind.CLI
    assert principal.token_projects is None and principal.credential_id == "login-id"
    lookup, used = conn.cur.executed
    assert "JOIN auth.cli_logins l ON l.id = a.login_id" in lookup[0] and "l.revoked_at IS NULL" in lookup[0]
    assert "UPDATE auth.cli_logins SET last_used_at" in used[0] and used[1] == ("login-id",)


def test_resolve_token_returns_none_for_no_row():
    conn = FakeConn([None])
    assert resolve_token(conn, new_token(TokenKind.API)) is None
    assert len(conn.cur.executed) == 1  # no "used" write for a token that isn't valid


@pytest.mark.parametrize(
    "token", ["", "garbage", "xyz_abc", new_token(TokenKind.DELEGATED), new_token(TokenKind.CLI_REFRESH)]
)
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
    conn = FakeConn([(USER_ID, "alice", "user", "Operator", ["tokens:Manage"])])

    principal = resolve_identity(conn, identity())

    assert principal == Principal(
        user_id=USER_ID,
        username="alice",
        kind="user",
        role="Operator",
        permissions=frozenset({"tokens:Manage"}),
        credential=TokenKind.EXTERNAL,
        credential_id="f" * 64,
        expires_at=datetime(2030, 1, 1, tzinfo=UTC),
    )
    ((sql, params),) = conn.cur.executed
    assert "u.oidc_issuer = %s AND u.oidc_subject = %s" in sql and "NOT u.disabled" in sql
    assert params == ("https://idp.example.test/realms/dev", "subject-1")


def test_resolve_user_rebuilds_the_principal_as_the_user_is_now_within_the_credentials_limit():
    conn = FakeConn(
        [(USER_ID, "alice", "user", "Member", ["tokens:Manage"])],
        project_rows=[[("alpha", ["findings:Triage", "project:View"])]],
    )
    principal = resolve_user(
        conn, USER_ID, credential=TokenKind.API, credential_id="mcp-action:7", token_projects=("alpha",)
    )
    assert principal == Principal(
        user_id=USER_ID,
        username="alice",
        kind="user",
        role="Member",
        permissions=frozenset({"tokens:Manage"}),
        credential=TokenKind.API,
        credential_id="mcp-action:7",
        token_projects=("alpha",),
        # The grants as they are now, within the credential's limit
        project_permissions={"alpha": frozenset({"findings:Triage", "project:View"})},
    )
    assert conn.cur.project_lookups == [{"user": USER_ID, "limit": ["alpha"]}]
    ((sql, params),) = conn.cur.executed
    assert "u.id = %s" in sql and "NOT u.disabled" in sql and params == (USER_ID,)


def test_resolve_user_is_none_for_a_disabled_or_removed_user():
    assert resolve_user(FakeConn([None]), USER_ID, credential=TokenKind.SESSION, credential_id="x") is None


def test_resolve_identity_is_none_for_a_subject_nobody_is_linked_to():
    assert resolve_identity(FakeConn([None]), identity()) is None


def test_resolve_identity_leaves_the_role_alone_when_nemesis_assigns_roles():
    conn = FakeConn([(USER_ID, "alice", "user", "Operator", ["tokens:Manage"])])
    resolve_identity(conn, identity(role="Admin"))  # role_from_provider is off: the token's role means nothing
    assert len(conn.cur.executed) == 1 and "UPDATE" not in conn.cur.executed[0][0]


def test_resolve_identity_applies_the_role_the_providers_groups_give_before_reading_the_user():
    role_id = UUID(int=7)
    conn = FakeConn([(role_id,), None, (USER_ID, "alice", "user", "Project Creator", ["projects:Create"])])

    principal = resolve_identity(conn, identity(role_from_provider=True, role="Project Creator"))

    assert principal is not None and principal.role == "Project Creator"
    (lookup, lookup_params), (update, update_params), (select, _) = conn.cur.executed
    assert "FROM auth.roles WHERE name = %s AND kind = 'system'" in lookup and lookup_params == ("Project Creator",)
    assert update.lstrip().startswith("UPDATE auth.users SET role_id") and "IS DISTINCT FROM" in update
    assert "NOT disabled" in update
    assert update_params == {"role": role_id, "issuer": "https://idp.example.test/realms/dev", "subject": "subject-1"}
    assert "u.oidc_subject = %s" in select


def test_resolve_identity_removes_the_role_when_none_of_the_mapped_groups_is_in_the_token():
    conn = FakeConn([None, (USER_ID, "alice", "user", None, [])])
    principal = resolve_identity(conn, identity(role_from_provider=True, role=None))
    assert principal is not None and principal.role is None and principal.permissions == frozenset()
    assert conn.cur.executed[0][1]["role"] is None


def test_resolve_identity_refuses_when_the_map_names_a_role_that_does_not_exist():
    conn = FakeConn([None])
    assert resolve_identity(conn, identity(role_from_provider=True, role="Admn")) is None
    assert len(conn.cur.executed) == 1  # nothing written, nobody resolved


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
    client, _conn = external_app(lambda token: seen.append(token), [None])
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

    assert file_visible(conn, principal, USER_ID, Permission.FILES_VIEW) is True

    named, asked = conn.cur.executed
    assert "set_config('nemesis.user_id'" in named[0]
    assert named[1] == (str(principal.user_id), '["alpha"]')
    assert "auth.current_projects(%(permission)s)" in asked[0] and "files_enriched" in asked[0]
    assert asked[1] == {"id": USER_ID, "permission": "files:View"}


@pytest.mark.parametrize("row", [None, (False,)])
def test_file_visible_is_false_for_a_file_out_of_reach(row):
    assert file_visible(FakeConn([None, row]), principal_with(), USER_ID, Permission.FILES_VIEW) is False


def test_principal_permission_checks():
    principal = resolve_token(FakeConn([user_row(permissions=["tokens:Manage"])]), "nms_x")
    assert principal is not None
    assert principal.has(Permission.TOKENS_MANAGE) and not principal.has(Permission.USERS_MANAGE)
    assert not principal.has(Permission.FILES_LIST)  # no grant, no project permission


def test_the_authenticator_loads_the_callers_permissions_in_each_project_within_the_token_limit():
    held = [("alpha", ["files:List", "project:View"])]
    app, conn = build_app([user_row(projects=["alpha"])], project_rows=[held])
    token = {"Authorization": f"Bearer {new_token(TokenKind.API)}"}
    assert TestClient(app).get("/files", headers=token).status_code == 200
    (params,) = conn.cur.project_lookups
    assert params == {"user": USER_ID, "limit": ["alpha"]}


# --- FastAPI dependencies ------------------------------------------------------------------------------------


def build_app(rows, project_rows=None):
    """An app with one route of each kind; ROWS are the lookup results, one per authenticated request, and
    PROJECT_ROWS the caller's permissions per project for each (default: files:List in alpha)."""
    if project_rows is None:
        project_rows = [[("alpha", ["files:List"])]] * len(rows)
    conn = FakeConn(rows, project_rows)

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

    @app.get("/files", dependencies=[Depends(require(Permission.FILES_LIST))])
    def files():
        return {"ok": True}

    @app.post("/wipe", dependencies=[Depends(require(Permission.SYSTEM_RESET, Permission.SYSTEM_OPERATE))])
    def wipe():
        return {"ok": True}

    @app.get("/people", dependencies=[Depends(require_any(Permission.USERS_MANAGE, Permission.PROJECT_VIEW))])
    def people():
        return {"ok": True}

    @app.get("/projects/{name}", dependencies=[Depends(require())])
    @any_project
    def project(name: str, request: Request):
        principal = request.state.principal
        return {"active": principal.active_project, "reaches": principal.reaches(name)}

    @app.get("/forgotten")
    def forgotten():
        return {"ok": True}

    @app.get("/projects/{name}/grants", dependencies=[Depends(require_in_project(Permission.PROJECT_VIEW))])
    @any_project
    def grants(name: str):
        return {"ok": True}

    return app, conn


# A browser session, which names its active project (see test_a_browser_session_must_name_an_active_project...)
BEARER = {"Authorization": f"Bearer {new_token(TokenKind.SESSION)}", ACTIVE_PROJECT_HEADER: "alpha"}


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
    app, _ = build_app([user_row(), user_row()], [[("alpha", ["files:List"])], [("alpha", ["files:Upload"])]])
    client = TestClient(app)
    assert client.get("/files", headers=BEARER).status_code == 200
    refused = client.get("/files", headers=BEARER)
    assert refused.status_code == 403
    assert "files:List" in refused.json()["detail"]


def test_a_project_the_caller_no_longer_reaches_is_refused_as_ended():
    """The active project's grants ended (or were revoked) since the page loaded: the interface sends the user
    back to the project picker. Routes for any project still answer."""
    app, _ = build_app([user_row(), user_row()], [[("beta", ["files:List"])], [("beta", ["files:List"])]])
    client = TestClient(app)
    refused = client.get("/files", headers=BEARER)
    assert refused.status_code == 403 and refused.json()["detail"] == PROJECT_ACCESS_ENDED
    assert client.get("/projects/beta/grants", headers=BEARER).status_code == 403  # no project:View there


def test_require_in_project_checks_the_project_in_the_path_not_the_active_one():
    rows = [[("alpha", ["files:List"]), ("beta", ["project:View"])], [("alpha", ["files:List"])]] * 2
    app, _ = build_app([user_row()] * 4, rows)
    client = TestClient(app)
    assert client.get("/projects/beta/grants", headers=BEARER).status_code == 200
    assert client.get("/projects/beta/grants", headers=BEARER).status_code == 404  # beta out of reach
    refused = client.get("/projects/alpha/grants", headers=BEARER)
    assert refused.status_code == 403 and "project:View" in refused.json()["detail"]


def test_routes_for_any_project_ignore_the_active_project_but_keep_a_tokens_limit():
    """A route about a project (/projects/{name}) acts on the project it names: the web interface's active project
    must not hide the caller's other projects from it. A token limited to some projects stays limited."""
    rows = [[("alpha", ["files:List"]), ("beta", ["project:View"])]] * 3
    app, _ = build_app([user_row(), user_row(), user_row(projects=["alpha"])], rows)
    client = TestClient(app)
    assert client.get("/projects/beta", headers=BEARER).json() == {"active": None, "reaches": True}
    assert client.get("/projects/gamma", headers=BEARER).json() == {"active": None, "reaches": False}
    assert client.get("/projects/beta", headers=BEARER).json() == {"active": None, "reaches": False}


def test_require_needs_every_permission_named():
    app, _ = build_app(
        [user_row(permissions=["system:Reset"]), user_row(permissions=["system:Reset", "system:Operate"])]
    )
    client = TestClient(app)
    assert client.post("/wipe", headers=BEARER).status_code == 403
    assert client.post("/wipe", headers=BEARER).status_code == 200


def test_require_any_admits_a_holder_of_any_one_permission_named():
    app, _ = build_app(
        [user_row(permissions=[]), user_row(permissions=["users:Manage"]), user_row(permissions=[])],
        [[("alpha", ["files:List"])], [("alpha", ["files:List"])], [("alpha", ["project:View"])]],
    )
    client = TestClient(app)
    refused = client.get("/people", headers=BEARER)
    assert refused.status_code == 403
    assert "users:Manage" in refused.json()["detail"] and "project:View" in refused.json()["detail"]
    assert client.get("/people", headers=BEARER).status_code == 200  # the system permission
    assert client.get("/people", headers=BEARER).status_code == 200  # the project one, in the active project


def test_require_any_needs_a_permission_to_name():
    with pytest.raises(ValueError, match="at least one"):
        require_any()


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
    assert route_permissions(routes["/files"]) == (Permission.FILES_LIST,)
    assert route_permissions(routes["/me"]) == ()
    assert route_permissions(routes["/wipe"]) == (Permission.SYSTEM_RESET, Permission.SYSTEM_OPERATE)
    assert route_permissions(routes["/projects/{name}/grants"]) == (Permission.PROJECT_VIEW,)
    assert route_permissions(routes["/forgotten"]) is None
    # Any one of several: reported apart, since every one of them isn't needed
    assert route_permissions(routes["/people"]) is None
    assert route_any_permissions(routes["/people"]) == (Permission.USERS_MANAGE, Permission.PROJECT_VIEW)
    assert route_any_permissions(routes["/files"]) is None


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
    with pytest.raises(ValueError, match="connection string"):
        scoped_connection_str("postgres:5432/enrichment", "x")


def test_caller_is_bound_per_request_and_absent_outside_one():
    conn = FakeConn([user_row(), user_row()], [[("alpha", ["files:List"])]])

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
    monkeypatch.setattr(deps, "load_project_permissions", lambda conn, principal: principal)

    @contextmanager
    def connection():
        yield None

    authenticator = Authenticator(connection)
    app = FastAPI(dependencies=[Depends(authenticator)])

    # As the Hasura hook reads it (routes for any project ignore the active project; see the test above)
    @app.get("/me")
    @public
    def me(request: Request):
        return {"active": authenticator.resolve(request).active_project}

    headers = {"Authorization": f"Bearer {new_token(TokenKind.SESSION)}"}
    if header is not None:
        headers[ACTIVE_PROJECT_HEADER] = header
    assert TestClient(app).get("/me", headers=headers).json() == {"active": expected}


def test_a_browser_session_must_name_an_active_project_where_project_data_is(monkeypatch):
    """A web interface request without the header is a mistake in it: refused, not answered from all projects.
    Routes marked any_project (accounts, settings) don't need one, and scripts' tokens never do."""
    import common.auth.deps as deps

    kind = {"credential": TokenKind.SESSION}
    monkeypatch.setattr(deps, "resolve_token", lambda conn, token, audience: principal_with(**kind))
    held = {"alpha": frozenset({"files:List"})}
    monkeypatch.setattr(deps, "load_project_permissions", lambda conn, p: replace(p, project_permissions=held))

    @contextmanager
    def connection():
        yield None

    app = FastAPI(dependencies=[Depends(Authenticator(connection))])

    @app.get("/data", dependencies=[Depends(require())])
    def data():
        return {}

    @app.get("/settings", dependencies=[Depends(require())])
    @any_project
    def settings():
        return {}

    client = TestClient(app)
    session = {"Authorization": f"Bearer {new_token(TokenKind.SESSION)}"}
    refused = client.get("/data", headers=session)
    assert refused.status_code == 400 and "Choose a project" in refused.json()["detail"]
    assert client.get("/data", headers={**session, ACTIVE_PROJECT_HEADER: "%20"}).status_code == 400
    assert client.get("/data", headers={**session, ACTIVE_PROJECT_HEADER: "alpha"}).status_code == 200
    assert client.get("/settings", headers=session).status_code == 200
    kind["credential"] = TokenKind.API
    assert client.get("/data", headers={"Authorization": f"Bearer {new_token(TokenKind.API)}"}).status_code == 200
