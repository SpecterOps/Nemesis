"""Every web-api route states who may call it, and enforces it.

These run over the real app's route table, so a route added later is covered without touching this file.
"""

import re

import pytest
from auth_helpers import make_principal, signed_in_as
from common.auth.deps import (
    _is_any_project,
    _is_internal,
    _is_public,
    route_any_permissions,
    route_permissions,
    unprotected_routes,
)
from common.auth.permissions import Permission
from fastapi.routing import APIRoute
from web_api.main import app
from web_api.mcp.caller import McpAuth

# Routes anyone can call without signing in. Adding to this list is a decision to make in review.
PUBLIC = {
    ("HEAD", "/healthz"),
    ("GET", "/healthz"),
    ("GET", "/auth/config"),
    ("POST", "/auth/login"),
    ("GET", "/auth/oidc/login"),
    ("GET", "/auth/oidc/callback"),
    ("POST", "/auth/sso/token"),  # takes the one-time code of a completed sign-on (from its cookie)
    ("POST", "/auth/cli/token"),  # takes a one-time code with its PKCE verifier, or a refresh token
    ("GET", "/connectors/oauth/callback/{connector_name}"),  # the browser returns by navigation; the state says whose
    ("GET", "/auth/hasura"),  # authenticates the caller itself: Hasura needs 401, never a redirect or 403
    ("GET", "/auth/operations/check"),  # the proxy's check for the operations tools: authenticates the caller itself
    ("PUT", "/transform-uploads/{token}"),  # MCP add_transform's upload: the single-use token in the URL authorizes it
}

# Routes the web interface may call without naming an active project: they hold no project's data. Every other route
# refuses a browser session that names none. Adding to this list is a decision to make in review.
ANY_PROJECT_PREFIXES = (
    "/auth/",
    "/users",
    "/roles",
    "/permissions",
    "/tokens",
    "/projects",
    "/global-project-access",
    "/system-access",
    "/people",
    "/groups",
    "/workspaces",
    "/tools",
    "/connectors",
)
ANY_PROJECT = {
    ("GET", "/files/{object_id}/project"),  # which of the user's projects a linked file is in, to offer switching
    ("GET", "/enrichments"),
    ("GET", "/decompilers"),
    ("GET", "/queues"),
    ("GET", "/queues/{queue_name}"),
    ("GET", "/agents"),
    ("GET", "/agents/spend-data"),
    # the agents' definitions and the global pause hold no project's data (runs do: they are not here)
    ("GET", "/agents/definitions"),
    ("POST", "/agents/definitions"),
    ("GET", "/agents/definitions/{name}"),
    ("PUT", "/agents/definitions/{name}"),
    ("DELETE", "/agents/definitions/{name}"),
    ("POST", "/agents/definitions/{name}/reset"),
    ("POST", "/agents/definitions/{name}/resume"),
    ("GET", "/agents/pause"),
    ("PUT", "/agents/pause"),
    # the agent editor's preview counts files in every project where the caller holds files:View
    ("POST", "/agents/file-trigger-preview"),
    ("POST", "/system/cleanup"),
    ("GET", "/system/health"),
    ("GET", "/system/upload-health"),
    ("GET", "/system/storage-status"),
    ("GET", "/system/project-expunges"),
    ("GET", "/system/info"),
    # where the deployment's alerts go (Settings > Alerts): no project's data
    ("GET", "/system/alert-destination-options"),
    ("GET", "/system/alert-destinations"),
    ("PUT", "/system/alert-destinations/{purpose}"),
    ("DELETE", "/system/alert-destinations/{purpose}"),
    ("GET", "/system/features"),
    ("GET", "/system/container-monitor/status"),
}

# Routes that are not FastAPI routes: the app-level dependencies don't run for them and the checks below, which go
# by APIRoute, don't see them. Each is listed with what guards it; adding to this list is a decision to make in review.
NON_API_ROUTES = {
    "/openapi.json": "public: FastAPI's API description",
    "/docs": "public: FastAPI's API docs page",
    "/docs/oauth2-redirect": "public: part of the API docs page",
    "/redoc": "public: FastAPI's API docs page",
    "/mcp": "authenticates every request itself (web_api/mcp/caller.py McpAuth)",
}


def routes():
    return [route for route in app.routes if isinstance(route, APIRoute)]


def calls(route: APIRoute):
    """(method, URL) for each method of ROUTE, with placeholder path parameters."""
    url = re.sub(r"\{[^}]+\}", "00000000-0000-0000-0000-000000000000", route.path)
    return [(method, url) for method in sorted(route.methods)]


def route_id(route: APIRoute) -> str:
    return f"{','.join(sorted(route.methods))} {route.path}"


def test_every_route_declares_who_may_call_it():
    assert unprotected_routes(app) == []


def test_the_public_routes_are_exactly_the_reviewed_list():
    public = {(method, route.path) for route in routes() if _is_public(route) for method in route.methods}
    assert public == PUBLIC


def test_the_routes_usable_without_an_active_project_are_exactly_the_reviewed_list():
    marked = {
        (method, route.path)
        for route in routes()
        if _is_any_project(route) and not _is_public(route)
        for method in route.methods
    }
    expected = {
        (method, route.path)
        for route in routes()
        if route.path.startswith(ANY_PROJECT_PREFIXES) and not _is_public(route)
        for method in route.methods
    } | ANY_PROJECT
    assert marked == expected


def test_internal_routes_are_only_the_dapr_ones():
    internal = {route.path for route in routes() if _is_internal(route)}
    # Pub/sub deliveries, and the two routes other services call through Dapr: object keys and the project expunge
    allowed = {"/internal/object-keys", "/internal/projects/expunge"}
    assert all(path.startswith(("/dapr/", "/events/")) or path in allowed for path in internal), internal
    assert allowed <= internal


@pytest.mark.parametrize("route", [r for r in routes() if not _is_public(r)], ids=route_id)
def test_route_refuses_anonymous_callers(test_client, route, monkeypatch):
    monkeypatch.setenv("APP_API_TOKEN", "sidecar-secret")
    with signed_in_as(None):
        for method, url in calls(route):
            response = test_client.request(method, url)
            assert response.status_code == 401, f"{method} {url} answered {response.status_code} without a token"


@pytest.mark.parametrize("route", [r for r in routes() if route_permissions(r)], ids=route_id)
def test_route_refuses_callers_without_its_permission(test_client, route):
    required = set(route_permissions(route) or ())
    # Everything except one of the permissions the route needs: still refused
    for missing in required:
        with signed_in_as(make_principal(*(set(Permission) - {missing}))):
            for method, url in calls(route):
                response = test_client.request(method, url)
                assert response.status_code == 403, f"{method} {url} answered {response.status_code} without {missing}"
                assert missing.value in response.json()["detail"]


# The agents' definitions and the global pause: those who run agents and those who edit them
_AGENTS_READ = (Permission.ASSISTANTS_RUN_ANALYSIS, Permission.ASSISTANTS_RUN_TRIAGE, Permission.SETTINGS_MANAGE)
# Runs and batches: one of the assistants' run permissions (the agents service then checks the agent's own)
_AGENTS_RUN = (Permission.ASSISTANTS_RUN_ANALYSIS, Permission.ASSISTANTS_RUN_TRIAGE)

ANY_OF = {
    ("GET", "/agents"): (Permission.ASSISTANTS_RUN_ANALYSIS, Permission.SETTINGS_MANAGE),
    ("GET", "/agents/definitions"): _AGENTS_READ,
    ("GET", "/agents/definitions/{name}"): _AGENTS_READ,
    ("GET", "/agents/pause"): _AGENTS_READ,
    ("POST", "/agents/{name}/runs"): _AGENTS_RUN,
    ("GET", "/agent-runs"): _AGENTS_RUN,
    ("GET", "/agent-runs/{run_id}"): _AGENTS_RUN,
    ("POST", "/agent-runs/{run_id}/cancel"): _AGENTS_RUN,
    ("POST", "/agent-runs/{run_id}/rerun"): _AGENTS_RUN,
    ("POST", "/agents/{name}/batches"): _AGENTS_RUN,
    ("GET", "/agent-batches"): _AGENTS_RUN,
    ("GET", "/agent-batches/{batch_id}"): _AGENTS_RUN,
    ("POST", "/agent-batches/{batch_id}/cancel"): _AGENTS_RUN,
    ("GET", "/people"): (
        Permission.PROJECT_MANAGE_MEMBERS,
        Permission.PROJECTS_MANAGE_GLOBAL_ACCESS,
        Permission.PROJECTS_CREATE,
        Permission.USERS_MANAGE,
        Permission.GROUPS_MANAGE,
    ),
    ("GET", "/people/groups"): (
        Permission.PROJECT_MANAGE_MEMBERS,
        Permission.PROJECTS_MANAGE_GLOBAL_ACCESS,
        Permission.PROJECTS_CREATE,
        Permission.USERS_MANAGE,
        Permission.GROUPS_MANAGE,
    ),
    # The alert providers a project may use (no project data): for project creators and tool managers
    ("GET", "/projects/alert-destination-options"): (Permission.PROJECTS_CREATE, Permission.PROJECT_MANAGE_TOOLS),
    # Which providers the deployment's alerts go to (no credentials): for those who set them and those who watch it
    ("GET", "/system/alert-destinations"): (Permission.SETTINGS_MANAGE, Permission.SYSTEM_READ),
    # The dashboard's counts: each covers only the rows the caller may read
    ("GET", "/reports/dashboard-stats"): (Permission.FILES_LIST, Permission.FINDINGS_LIST),
}


def test_the_routes_any_one_of_several_permissions_admits_are_the_reviewed_list():
    declared = {
        (method, route.path): route_any_permissions(route)
        for route in routes()
        for method in route.methods
        if route_any_permissions(route)
    }
    assert declared == ANY_OF


@pytest.mark.parametrize("route", [r for r in routes() if route_any_permissions(r)], ids=route_id)
def test_route_refuses_callers_with_none_of_its_permissions(test_client, route):
    admitting = set(route_any_permissions(route) or ())
    with signed_in_as(make_principal(*(set(Permission) - admitting))):
        for method, url in calls(route):
            response = test_client.request(method, url)
            assert response.status_code == 403, f"{method} {url} answered {response.status_code}"
            assert all(p.value in response.json()["detail"] for p in admitting)


def test_data_wiping_and_account_routes_need_their_own_permissions():
    """A spot check that the declared permissions are the intended ones for the routes where it matters most."""
    declared = {
        (method, route.path): set(route_permissions(route) or ()) for route in routes() for method in route.methods
    }
    assert declared[("POST", "/system/cleanup")] == {Permission.SYSTEM_RESET}
    assert declared[("POST", "/users")] == {Permission.USERS_MANAGE}
    assert declared[("PATCH", "/users/{user_id}")] == {Permission.USERS_MANAGE}
    assert declared[("POST", "/roles")] == {Permission.ROLES_MANAGE}
    assert declared[("POST", "/files")] == {Permission.FILES_UPLOAD}
    # Reading a file's content needs files:View; saving it (download=true or a name) files:Download as well, checked
    # in the file's own project by the handler
    assert declared[("GET", "/files/{object_id}")] == {Permission.FILES_VIEW}
    # the chat: the caller's own chats (the agents service checks assistants:Chat in the chat's project too)
    for chat_route in (
        ("POST", "/chat/sessions"),
        ("GET", "/chat/sessions"),
        ("GET", "/chat/sessions/{session_id}"),
        ("DELETE", "/chat/sessions/{session_id}"),
        ("POST", "/chat/sessions/{session_id}/messages"),
    ):
        assert declared[chat_route] == {Permission.ASSISTANTS_CHAT}, chat_route
    # the agents' control surface: changing needs settings:Manage; reading the definitions and the pause, and
    # starting, cancelling and re-running, take any one of several permissions (ANY_OF), and the agent's
    # run_permission in the run's project in the agents service
    for write in (
        ("POST", "/agents/definitions"),
        ("PUT", "/agents/definitions/{name}"),
        ("DELETE", "/agents/definitions/{name}"),
        ("POST", "/agents/definitions/{name}/reset"),
        ("POST", "/agents/definitions/{name}/resume"),
        ("PUT", "/agents/pause"),
        # the agent editor's test run (the agents service also checks what a start of the draft needs) and preview
        ("POST", "/agents/test-runs"),
        ("POST", "/agents/file-trigger-preview"),
    ):
        assert declared[write] == {Permission.SETTINGS_MANAGE}, write
    for write in (("PUT", "/system/alert-destinations/{purpose}"), ("DELETE", "/system/alert-destinations/{purpose}")):
        assert declared[write] == {Permission.SETTINGS_MANAGE}, write
    assert declared[("GET", "/system/alert-destination-options")] == {Permission.SETTINGS_MANAGE}
    assert declared[("POST", "/auth/operations")] == {Permission.SYSTEM_OPERATE}
    assert declared[("POST", "/enrichments/{enrichment_name}/bulk")] == {
        Permission.FILES_RUN_ENRICHMENT,
        Permission.SYSTEM_OPERATE,
    }


def test_access_routes_need_their_own_permissions():
    declared = {
        (method, route.path): set(route_permissions(route) or ()) for route in routes() for method in route.methods
    }
    assert declared[("POST", "/projects")] == {Permission.PROJECTS_CREATE}
    assert declared[("POST", "/projects/{project_id}/expunge")] == {Permission.PROJECT_DELETE_DATA}
    assert declared[("GET", "/projects/{project_id}/grants")] == {Permission.PROJECT_VIEW}
    assert declared[("POST", "/projects/{project_id}/grants")] == {Permission.PROJECT_MANAGE_MEMBERS}
    assert declared[("PATCH", "/projects/{project_id}/grants/{grant_id}")] == {Permission.PROJECT_MANAGE_MEMBERS}
    assert declared[("DELETE", "/projects/{project_id}/grants/{grant_id}")] == {Permission.PROJECT_MANAGE_MEMBERS}
    assert declared[("PUT", "/projects/{project_id}/tools/{tool}")] == {Permission.PROJECT_MANAGE_TOOLS}
    assert declared[("POST", "/global-project-access")] == {Permission.PROJECTS_MANAGE_GLOBAL_ACCESS}
    for method, path in (
        ("GET", "/system-access"),
        ("POST", "/system-access"),
        ("PATCH", "/system-access/{grant_id}"),
        ("DELETE", "/system-access/{grant_id}"),
        ("GET", "/system-access/history"),
    ):
        assert declared[(method, path)] == {Permission.USERS_MANAGE}, path
    assert declared[("PUT", "/tools/{tool}")] == {Permission.TOOLS_MANAGE_GLOBAL}
    assert declared[("POST", "/groups")] == {Permission.GROUPS_MANAGE}
    assert ("DELETE", "/projects/{project_id}") not in declared


def test_routes_outside_fastapi_are_exactly_the_reviewed_list():
    others = {route.path for route in app.routes if not isinstance(route, APIRoute)}
    assert others == set(NON_API_ROUTES)


def test_the_mcp_route_authenticates_every_request(test_client):
    """The MCP endpoint is not an APIRoute, so the parametrized checks above skip it: it must authenticate on its
    own (tests/mcp/ cover what it does for signed-in callers)."""
    (route,) = [r for r in app.routes if getattr(r, "path", None) == "/mcp"]
    assert isinstance(getattr(route, "app", None), McpAuth)
    # The app-level authenticator replaced by a signed-in admin must not open it: it never runs for this route
    with signed_in_as(make_principal(*Permission)):
        for method in ("GET", "POST", "DELETE", "PUT", "PATCH"):
            for url in ("/mcp", "/api/mcp"):
                response = test_client.request(method, url, follow_redirects=False)
                assert response.status_code == 401, f"{method} {url} answered {response.status_code} without a token"
                assert response.headers["WWW-Authenticate"] == "Bearer"
