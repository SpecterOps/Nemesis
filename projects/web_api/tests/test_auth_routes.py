"""The sign-in and account-management routes: what they accept, and which callers they turn away."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import UUID

import pytest
from auth_helpers import ADMIN, make_principal, signed_in_as
from common.auth.permissions import Permission
from common.auth.tokens import TokenKind
from fastapi import HTTPException
from web_api.auth import routes

UID = "00000000-0000-0000-0000-0000000000bb"
TID = "00000000-0000-0000-0000-0000000000dd"
NOW = datetime(2026, 1, 1, tzinfo=UTC)
A = UUID("00000000-0000-0000-0000-0000000000a1")
B = UUID("00000000-0000-0000-0000-0000000000b2")
C = UUID("00000000-0000-0000-0000-0000000000c3")
PASSWORD = "correct horse battery staple"
API_TOKEN_ADMIN = make_principal(*Permission, credential=TokenKind.API, credential_id="token-id")


def user(kind="user", permissions=("tokens:Manage",), **overrides):
    return {
        "id": UUID(UID),
        "username": "bob",
        "kind": kind,
        "display_name": "Bob",
        "email": None,
        "roles": ["Operator"],
        "disabled": False,
        "has_password": kind == "user",
        "sso": False,
        "locked": False,
        "last_login_at": None,
        "created_at": NOW,
        "permissions": list(permissions),
        **overrides,
    }


def token(**overrides):
    return {
        "id": UUID(TID),
        "name": "ci",
        "project_ids": None,
        "project_names": None,
        "created_at": NOW,
        "expires_at": None,
        "revoked_at": None,
        "last_used_at": None,
        **overrides,
    }


@pytest.fixture
def svc(monkeypatch):
    """The service layer and the pool, replaced: these tests are about the routes."""
    service = MagicMock()
    service.has_access_beyond.return_value = False
    service.accounts_for.side_effect = lambda _conn, _principal, users: [
        {**u, "manageable": True, "agent_account": False, "token_creatable": u["kind"] == "service"} for u in users
    ]
    monkeypatch.setattr(routes, "service", service)
    monkeypatch.setattr(routes, "get_db_pool", MagicMock())
    return service


def use_settings(monkeypatch, **values):
    settings = SimpleNamespace(
        nemesis_local_login=True,
        nemesis_session_ttl_hours=8,
        nemesis_url="https://nemesis.example.test/",
        sso_enabled=False,
        oidc_issuer_url="",
        oidc_client_id="",
        oidc_client_secret="",
        oidc_display_name="single sign-on",
        oidc_scopes="openid profile email",
        oidc_groups_claim="groups",
        oidc_required_group="",
        oidc_auto_provision=True,
        oidc_default_role="",
    )
    for name, value in values.items():
        setattr(settings, name, value)
    monkeypatch.setattr(routes, "get_settings", lambda: settings)


# --- signing in ----------------------------------------------------------------------------------------------


def test_auth_config_is_public(test_client, monkeypatch):
    use_settings(monkeypatch, nemesis_local_login=False)
    with signed_in_as(None):
        response = test_client.get("/auth/config")
    assert response.status_code == 200
    assert response.json() == {"local_login": False, "sso": False, "sso_name": "single sign-on"}


def test_login_returns_a_session_token(test_client, svc, monkeypatch):
    use_settings(monkeypatch, nemesis_session_ttl_hours=3)
    svc.login.return_value = ("nms_token", NOW)
    with signed_in_as(None):
        response = test_client.post("/auth/login", json={"username": "bob", "password": PASSWORD})
    assert response.status_code == 200
    assert response.json() == {"token": "nms_token", "expires_at": "2026-01-01T00:00:00Z"}
    assert svc.login.call_args.args[1:] == ("bob", PASSWORD, 3, "testclient")


def test_login_counts_failures_against_the_address_traefik_saw(test_client, svc):
    """Traefik appends the address it saw to X-Forwarded-For: what a client sent before it doesn't count."""
    svc.login.return_value = ("nms_token", NOW)
    with signed_in_as(None):
        test_client.post(
            "/auth/login",
            json={"username": "bob", "password": PASSWORD},
            headers={"X-Forwarded-For": "1.2.3.4, 203.0.113.9"},
        )
    assert svc.login.call_args.args[4] == "203.0.113.9"


def test_login_failure_is_one_answer_whatever_the_reason(test_client, svc, monkeypatch):
    use_settings(monkeypatch)
    svc.login.return_value = None
    with signed_in_as(None):
        response = test_client.post("/auth/login", json={"username": "bob", "password": "wrong"})
    assert response.status_code == 401
    assert response.json() == {"detail": "Invalid username or password"}


def test_login_is_refused_when_password_sign_in_is_off(test_client, svc, monkeypatch):
    use_settings(monkeypatch, nemesis_local_login=False)
    with signed_in_as(None):
        response = test_client.post("/auth/login", json={"username": "bob", "password": PASSWORD})
    assert response.status_code == 403
    svc.login.assert_not_called()


@pytest.mark.parametrize(
    "body",
    [{}, {"username": "bob"}, {"username": "", "password": "x"}, {"username": "bob", "password": "x" * 1025}],
)
def test_login_rejects_malformed_bodies(test_client, svc, monkeypatch, body):
    use_settings(monkeypatch)
    with signed_in_as(None):
        assert test_client.post("/auth/login", json=body).status_code == 422
    svc.login.assert_not_called()


def test_me_returns_the_caller(test_client, svc):
    svc.get_me.return_value = user(active_project_id=A, projects=[])
    with signed_in_as(make_principal()):  # no permissions needed
        response = test_client.get("/auth/me")
    assert response.status_code == 200
    assert response.json()["username"] == "bob" and response.json()["permissions"] == ["tokens:Manage"]
    assert response.json()["roles"] == ["Operator"] and response.json()["active_project_id"] == str(A)


def test_choosing_the_active_project(test_client, svc):
    caller = make_principal()  # no permissions needed
    with signed_in_as(caller):
        assert test_client.put("/auth/me/project", json={"project_id": str(A)}).status_code == 204
        assert test_client.put("/auth/me/project", json={"project_id": None}).status_code == 204
        assert test_client.put("/auth/me/project", json={"project_id": "Client A"}).status_code == 422
        assert test_client.put("/auth/me/project", json={"project": str(A)}).status_code == 422
        assert test_client.put("/auth/me/project", json={}).status_code == 422
    assert [c.args[1:] for c in svc.set_active_project.call_args_list] == [(caller, A), (caller, None)]


def test_an_api_token_cannot_choose_the_active_project(test_client, svc):
    with signed_in_as(make_principal(credential=TokenKind.API)):
        assert test_client.put("/auth/me/project", json={"project_id": str(A)}).status_code == 403
    svc.set_active_project.assert_not_called()


def test_logout(test_client, svc):
    caller = make_principal()
    with signed_in_as(caller):
        assert test_client.post("/auth/logout").status_code == 204
    assert svc.logout.call_args.args[1] is caller


def test_change_password_enforces_the_minimum_length(test_client, svc):
    with signed_in_as(make_principal()):
        short = test_client.put("/auth/password", json={"current_password": PASSWORD, "new_password": "short"})
        ok = test_client.put("/auth/password", json={"current_password": PASSWORD, "new_password": "long enough pw"})
    assert short.status_code == 422 and ok.status_code == 204
    svc.change_own_password.assert_called_once()


# --- API tokens can't manage accounts or credentials ---------------------------------------------------------


@pytest.mark.parametrize(
    ("method", "url", "body"),
    [
        ("PUT", "/auth/password", {"current_password": PASSWORD, "new_password": "long enough pw"}),
        ("POST", "/tokens", {"name": "another"}),
        ("POST", "/users", {"username": "eve"}),
        ("POST", f"/users/{UID}/password", None),
        ("PATCH", f"/users/{UID}", {"disabled": True}),
        ("DELETE", f"/users/{UID}", None),
        ("POST", f"/users/{UID}/tokens", {"name": "svc"}),
        ("POST", "/roles", {"name": "R", "kind": "system"}),
        ("PATCH", f"/roles/{UID}", {"permissions": []}),
        ("DELETE", f"/roles/{UID}", None),
    ],
)
def test_an_api_token_cannot_change_accounts_or_credentials(test_client, svc, method, url, body):
    with signed_in_as(API_TOKEN_ADMIN):
        response = test_client.request(method, url, json=body)
    assert response.status_code == 403
    assert "API tokens" in response.json()["detail"]
    assert svc.method_calls == []


def test_an_api_token_can_still_list_and_revoke_its_owners_tokens(test_client, svc):
    svc.list_tokens.return_value = [token()]
    with signed_in_as(API_TOKEN_ADMIN):
        assert test_client.get("/tokens").status_code == 200
        assert test_client.delete(f"/tokens/{TID}").status_code == 204


# --- users, roles, tokens ------------------------------------------------------------------------------------


def test_users_are_listed_with_what_the_caller_may_do_with_them(test_client, svc):
    svc.list_users.return_value = [user(), user(kind="service")]
    with signed_in_as(ADMIN):
        response = test_client.get("/users")
    assert response.status_code == 200
    assert [(u["manageable"], u["agent_account"], u["token_creatable"]) for u in response.json()] == [
        (True, False, False),
        (True, False, True),
    ]
    assert svc.accounts_for.call_args.args[1] is ADMIN


def test_update_user_passes_only_what_was_sent(test_client, svc):
    svc.update_user.return_value = user()
    with signed_in_as(ADMIN):
        response = test_client.patch(f"/users/{UID}", json={"email": None, "display_name": None, "disabled": False})
    assert response.status_code == 200
    # email: null removes the address; a null display_name is not a change; false is a value
    assert svc.update_user.call_args.args[3] == {"email": None, "disabled": False}


@pytest.mark.parametrize("role", ["Admin", None])
def test_a_role_is_no_longer_set_on_the_account(test_client, svc, role):
    """System roles are given by grants (/system-access)."""
    with signed_in_as(ADMIN):
        assert test_client.patch(f"/users/{UID}", json={"role": role}).status_code == 422
    svc.update_user.assert_not_called()


def test_update_user_rejects_unknown_fields(test_client, svc):
    with signed_in_as(ADMIN):
        assert test_client.patch(f"/users/{UID}", json={"permissions": ["users:Manage"]}).status_code == 422
    svc.update_user.assert_not_called()


@pytest.mark.parametrize("username", ["", " bob", "bob ", "a" * 256])
def test_create_user_rejects_bad_usernames(test_client, svc, username):
    with signed_in_as(ADMIN):
        assert test_client.post("/users", json={"username": username}).status_code == 422


def test_a_single_sign_on_account_is_refused_where_there_is_no_single_sign_on(test_client, svc):
    with signed_in_as(ADMIN):
        response = test_client.post("/users", json={"username": "bob", "email": "bob@example.test", "sso": True})
    assert response.status_code == 409
    svc.create_user.assert_not_called()


def test_moving_an_account_to_single_sign_on_is_refused_where_there_is_no_single_sign_on(test_client, svc):
    with signed_in_as(ADMIN):
        assert test_client.patch(f"/users/{UID}", json={"sso": True}).status_code == 409
        assert test_client.patch(f"/users/{UID}", json={"sso": False}).status_code == 422
    svc.update_user.assert_not_called()


def test_create_user_answers_the_generated_password_once(test_client, svc):
    svc.create_user.return_value = user(
        password_must_change=True, password="abcde-fghjk-mnpqr-stuvw", permissions_reached=frozenset({"users:Manage"})
    )
    with signed_in_as(ADMIN):
        response = test_client.post("/users", json={"username": "bob", "role": "Operator"})
    assert response.status_code == 201
    assert svc.create_user.call_args.kwargs["role"] == "Operator"
    assert "password" not in svc.create_user.call_args.kwargs
    assert response.json()["password"] == "abcde-fghjk-mnpqr-stuvw"
    assert response.json()["password_must_change"] is True
    assert "permissions_reached" not in response.json()  # what the manageability check reads stays inside


def test_an_administrator_cannot_choose_a_users_password(test_client, svc):
    with signed_in_as(ADMIN):
        created = test_client.post("/users", json={"username": "bob", "password": PASSWORD})
        updated = test_client.patch(f"/users/{UID}", json={"password": PASSWORD})
    assert created.status_code == updated.status_code == 422
    assert svc.method_calls == []


def test_reset_password_answers_the_generated_password(test_client, svc):
    svc.reset_password.return_value = "abcde-fghjk-mnpqr-stuvw"
    with signed_in_as(ADMIN):
        response = test_client.post(f"/users/{UID}/password")
    assert response.status_code == 200
    assert response.json() == {"password": "abcde-fghjk-mnpqr-stuvw"}
    assert str(svc.reset_password.call_args.args[2]) == UID


def test_reset_password_needs_users_manage(test_client, svc):
    with signed_in_as(make_principal(Permission.TOKENS_MANAGE)):
        assert test_client.post(f"/users/{UID}/password").status_code == 403
    svc.reset_password.assert_not_called()


def test_permissions_lists_the_catalogue(test_client):
    with signed_in_as(make_principal()):
        listed = {p["name"]: p for p in test_client.get("/permissions").json()}
    assert set(listed) == {p.value for p in Permission}
    assert listed["users:Manage"] == {
        "name": "users:Manage", "group": "system", "tool": None, "workspace": None, "read": False,
        "description": "Create, change, disable and delete accounts, and reset their passwords.",
    }  # fmt: skip
    assert listed["project:ManageMembers"]["group"] == "project"
    assert listed["files:List"] == {
        "name": "files:List", "group": "tool", "tool": "files", "workspace": "file_triage", "read": True,
        "description": "List the project's files with their names, metadata and links.",
    }  # fmt: skip
    assert listed["files:Upload"]["read"] is False


def test_an_accounts_projects_are_listed_for_choosing_its_tokens_projects(test_client, svc):
    svc.account_projects.return_value = [{"id": A, "name": "alpha", "permissions": ["files:List"]}]
    with signed_in_as(make_principal(Permission.USERS_MANAGE)):
        response = test_client.get(f"/users/{UID}/projects")
    assert response.status_code == 200
    assert response.json() == [{"id": str(A), "name": "alpha", "permissions": ["files:List"]}]
    svc.get_user.assert_called_once()  # 404 for an unknown account comes from there
    assert svc.account_projects.call_args.args[1] == UUID(UID)
    with signed_in_as(make_principal(Permission.FILES_LIST)):
        assert test_client.get(f"/users/{UID}/projects").status_code == 403


def test_a_service_token_cannot_reach_project_data_beyond_its_creators(test_client, svc):
    svc.get_user.return_value = user(kind="service")
    svc.has_access_beyond.return_value = True
    with signed_in_as(ADMIN):
        response = test_client.post(f"/users/{UID}/tokens", json={"name": "svc"})
    assert response.status_code == 403
    svc.create_token.assert_not_called()


def test_create_token_returns_the_token(test_client, svc):
    svc.create_token.return_value = token(token="nem_secret", project_ids=[A], project_names=["alpha"])
    with signed_in_as(ADMIN):
        response = test_client.post(
            "/tokens", json={"name": "ci", "project_ids": [str(A), str(A)], "expires_at": "2030-01-01T00:00:00Z"}
        )
    assert response.status_code == 201 and response.json()["token"] == "nem_secret"
    args = svc.create_token.call_args.args
    assert args[1:4] == (ADMIN.user_id, "ci", [A])
    assert response.json()["project_ids"] == [str(A)] and response.json()["project_names"] == ["alpha"]
    assert args[4] == datetime(2030, 1, 1, tzinfo=UTC)


@pytest.mark.parametrize(
    "body",
    [
        {"name": "ci", "project_ids": []},
        {"name": "ci", "project_ids": ["alpha"]},
        {"name": "ci", "projects": [str(A)]},
        {"name": "ci", "expires_at": "2030-01-01T00:00:00"},
    ],
)
def test_create_token_rejects_an_empty_project_list_and_naive_expiry(test_client, svc, body):
    with signed_in_as(ADMIN):
        assert test_client.post("/tokens", json=body).status_code == 422
    svc.create_token.assert_not_called()


def test_a_token_cannot_be_created_for_another_person(test_client, svc):
    svc.get_user.return_value = user(kind="user")
    with signed_in_as(ADMIN):
        response = test_client.post(f"/users/{UID}/tokens", json={"name": "impersonate"})
    assert response.status_code == 409
    svc.create_token.assert_not_called()


def test_a_service_token_cannot_carry_more_access_than_its_creator(test_client, svc):
    svc.get_user.return_value = user(kind="service", permissions=("users:Manage", "roles:Manage"))
    with signed_in_as(make_principal(Permission.USERS_MANAGE)):
        response = test_client.post(f"/users/{UID}/tokens", json={"name": "svc"})
    assert response.status_code == 403
    svc.create_token.assert_not_called()


def test_create_service_account_token(test_client, svc):
    svc.get_user.return_value = user(kind="service")
    svc.create_token.return_value = token(token="nem_secret")
    with signed_in_as(ADMIN):
        response = test_client.post(f"/users/{UID}/tokens", json={"name": "svc"})
    assert response.status_code == 201
    assert svc.create_token.call_args.args[1] == UUID(UID)


def test_a_service_token_is_limited_to_projects_of_the_service_account_not_of_its_creator(test_client, svc):
    """The project list is checked against the token's owner: the service account, not the admin creating it."""
    svc.get_user.return_value = user(kind="service")
    svc.create_token.side_effect = HTTPException(
        status_code=422, detail=f"Not a project the token's owner has access to: {B}"
    )
    with signed_in_as(ADMIN):
        response = test_client.post(f"/users/{UID}/tokens", json={"name": "svc", "project_ids": [str(B)]})
    assert response.status_code == 422 and str(B) in response.json()["detail"]
    assert svc.create_token.call_args.args[1:4] == (UUID(UID), "svc", [B])


@pytest.mark.parametrize("path", ["/tokens", f"/users/{UID}/tokens"])
def test_both_token_routes_answer_the_agent_account_refusal(test_client, svc, path):
    """service.create_token refuses an account an agent acts as; each route that creates a token passes it on."""
    svc.get_user.return_value = user(kind="service")
    svc.create_token.side_effect = HTTPException(status_code=409, detail="separate service account")
    with signed_in_as(ADMIN):
        response = test_client.post(path, json={"name": "tool"})
    assert response.status_code == 409 and "separate service account" in response.json()["detail"]
    svc.create_token.assert_called_once()


# --- Hasura's authentication hook ----------------------------------------------------------------------------


@pytest.fixture
def resolved(monkeypatch):
    """What the app's authenticator resolves the request's token to (None: no valid token)."""
    from fastapi import HTTPException

    state = {"principal": None, "seen": [], "projects": [A, B], "asked": []}

    def resolve(request):
        state["seen"].append(request.headers.get("Authorization"))
        if state["principal"] is None:
            raise HTTPException(status_code=401, detail="Authentication required")
        return state["principal"]

    def visible_projects(conn, principal):
        state["asked"].append(principal)
        return state["projects"]

    monkeypatch.setattr(routes.authenticator, "resolve", resolve)
    monkeypatch.setattr(routes.service, "visible_projects", visible_projects)
    monkeypatch.setattr(routes, "get_db_pool", MagicMock())
    return state


def test_hasura_hook_names_the_caller_and_gives_everyone_the_one_role(test_client, resolved):
    expires = datetime(2030, 1, 2, 3, 4, 5, tzinfo=UTC)
    resolved["principal"] = make_principal(
        Permission.FILES_LIST, username="b\u00f6b", expires_at=expires, active_project_id=A
    )
    with signed_in_as(None):
        response = test_client.get("/auth/hasura", headers={"Authorization": "Bearer nms_token"})
    assert response.status_code == 200
    assert response.json() == {
        "X-Hasura-Role": "user",
        "X-Hasura-User-Id": str(ADMIN.user_id),
        "X-Hasura-User-Name": "b\u00f6b",
        "X-Hasura-Projects": f"{{{A},{B}}}",
        "X-Hasura-Findings-Projects": "{}",
    }
    # An open subscription's connection ends within minutes, not when the session would: a revoked credential
    # loses it then
    closes = parsedate_to_datetime(response.headers["Expires"])
    assert timedelta(minutes=4) < closes - datetime.now(UTC) <= timedelta(minutes=5)
    assert resolved["seen"] == ["Bearer nms_token"]


def test_hasura_hook_gives_a_browser_without_an_active_project_no_projects(test_client, resolved):
    """The REST API refuses such requests; GraphQL still answers the tables of no project (settings)."""
    resolved["principal"] = make_principal(Permission.FILES_LIST)
    with signed_in_as(None):
        response = test_client.get("/auth/hasura", headers={"Authorization": "Bearer nms_token"})
    assert response.json()["X-Hasura-Projects"] == "{}"
    assert resolved["asked"] == []
    # A script's token without the header reaches all of its projects
    resolved["principal"] = make_principal(Permission.FILES_LIST, credential=TokenKind.API)
    with signed_in_as(None):
        response = test_client.get("/auth/hasura", headers={"Authorization": "Bearer nem_token"})
    assert response.json()["X-Hasura-Projects"] == f"{{{A},{B}}}"


def test_hasura_hook_ends_the_connection_with_a_credential_that_runs_out_sooner(test_client, resolved):
    expires = datetime.now(UTC).replace(microsecond=0) + timedelta(minutes=1)
    resolved["principal"] = make_principal(Permission.FILES_LIST, expires_at=expires)
    with signed_in_as(None):
        response = test_client.get("/auth/hasura", headers={"Authorization": "Bearer nms_token"})
    assert parsedate_to_datetime(response.headers["Expires"]) == expires


def test_hasura_hook_gives_an_admin_no_other_role(test_client, resolved):
    """Nothing a user holds maps to Hasura's own admin role, which skips every filter."""
    resolved["principal"] = ADMIN
    with signed_in_as(None):
        response = test_client.get("/auth/hasura", headers={"Authorization": "Bearer nms_token"})
    assert response.json()["X-Hasura-Role"] == "user"
    assert set(response.json()) == {
        "X-Hasura-Role",
        "X-Hasura-User-Id",
        "X-Hasura-User-Name",
        "X-Hasura-Projects",
        "X-Hasura-Findings-Projects",
    }
    # A credential that never runs out still gets a connection that does
    assert "Expires" in response.headers


def test_hasura_hook_refuses_without_a_valid_token(test_client, resolved):
    with signed_in_as(None):
        assert test_client.get("/auth/hasura").status_code == 401
        assert test_client.get("/auth/hasura", headers={"Authorization": "Bearer nms_wrong"}).status_code == 401


def test_hasura_hook_refuses_a_user_who_must_still_choose_a_password(test_client, monkeypatch):
    """The hook answers 200 or 401 only: Hasura passes anything else on as an error of its own."""
    from common.auth import deps

    principal = make_principal(Permission.FILES_LIST, password_must_change=True)
    monkeypatch.setattr(deps, "resolve_token", lambda conn, token, audience: principal)
    monkeypatch.setattr(deps, "load_project_permissions", lambda conn, p: p)
    monkeypatch.setattr("web_api.auth.deps.get_db_pool", MagicMock())
    with signed_in_as(None):
        response = test_client.get("/auth/hasura", headers={"Authorization": "Bearer nms_token"})
    assert response.status_code == 401


def test_hasura_hook_ignores_role_headers_from_the_caller(test_client, resolved):
    resolved["principal"] = make_principal(Permission.FILES_LIST)
    headers = {"Authorization": "Bearer nms_token", "X-Hasura-Role": "admin", "X-Hasura-User-Id": UID}
    with signed_in_as(None):
        answer = test_client.get("/auth/hasura", headers=headers).json()
    assert answer["X-Hasura-Role"] == "user" and answer["X-Hasura-User-Id"] == str(ADMIN.user_id)


def test_hasura_hook_names_the_projects_the_request_may_see(test_client, resolved):
    """The active project narrows what GraphQL shows: the hook names the projects that are left, and none at all
    when the user can't reach the active project."""
    resolved["principal"] = make_principal(Permission.FILES_LIST, active_project_id=A)
    resolved["projects"] = [A]
    with signed_in_as(None):
        assert (
            test_client.get("/auth/hasura", headers={"Authorization": "Bearer nms_token"}).json()["X-Hasura-Projects"]
            == f"{{{A}}}"
        )
        resolved["projects"] = []
        assert (
            test_client.get("/auth/hasura", headers={"Authorization": "Bearer nms_token"}).json()["X-Hasura-Projects"]
            == "{}"
        )
    assert [p.active_project_id for p in resolved["asked"]] == [A, A]


def test_hasura_hook_names_the_projects_where_findings_counts_show(test_client, resolved):
    """A file's number of findings shows only where the caller may list findings: files:List alone (beta) doesn't
    tell them which files have findings."""
    resolved["principal"] = replace(
        make_principal(Permission.FILES_LIST, credential=TokenKind.API),
        project_permissions={
            A: frozenset({"files:List", "findings:List"}),
            B: frozenset({"files:List"}),
            C: frozenset({"findings:List"}),
        },
    )
    resolved["projects"] = [A, B]
    with signed_in_as(None):
        answer = test_client.get("/auth/hasura", headers={"Authorization": "Bearer nem_token"}).json()
    assert answer["X-Hasura-Projects"] == f"{{{A},{B}}}"
    # Only of the projects the request may see
    assert answer["X-Hasura-Findings-Projects"] == f"{{{A}}}"


def test_hasura_hook_refuses_a_token_limited_to_projects(test_client, resolved):
    resolved["principal"] = make_principal(Permission.FILES_LIST, credential=TokenKind.API, token_project_ids=(A,))
    with signed_in_as(None):
        response = test_client.get("/auth/hasura", headers={"Authorization": "Bearer nem_token"})
    assert response.status_code == 401 and "GraphQL" in response.json()["detail"]


def test_revoking_another_users_token_needs_a_session_and_their_access_within_yours(test_client, svc):
    caller = make_principal(Permission.USERS_MANAGE, Permission.TOKENS_MANAGE)
    svc.get_user.return_value = {"permissions": ["tokens:Manage", "settings:Manage"]}
    path = f"/users/{UUID(int=5)}/tokens/{UUID(int=6)}"
    with signed_in_as(caller):
        assert test_client.delete(path).status_code == 403
    with signed_in_as(make_principal(*Permission, credential=TokenKind.API)):
        assert test_client.delete(path).status_code == 403
    svc.revoke_token.assert_not_called()
    with signed_in_as(ADMIN):
        assert test_client.delete(path).status_code == 204
    svc.revoke_token.assert_called_once()
