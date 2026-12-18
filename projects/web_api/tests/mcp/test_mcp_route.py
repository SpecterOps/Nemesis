"""The MCP route as web_api's real app serves it: its place in the route table, its own authentication, the
public URL under root_path /api without a redirect, and web_api's middleware in front of it."""

from contextlib import asynccontextmanager
from unittest.mock import MagicMock

import pytest
import web_api.auth.deps as web_auth
import web_api.main as main
from auth_helpers import ADMIN, make_principal, signed_in_as
from common.auth.permissions import Permission
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from mcp_helpers import Tokens, call, headers, rpc, text_of, tool_names
from starlette.routing import Route
from web_api.mcp import policy
from web_api.mcp.caller import McpAuth
from web_api.mcp.server import MCP_PATH, create_mcp
from web_api.settings import get_settings

# The app's configured Nemesis URL (the settings default unless the environment sets NEMESIS_URL)
APP_URL = get_settings().nemesis_url.rstrip("/")


def mcp_route() -> Route:
    (route,) = [r for r in main.app.routes if getattr(r, "path", None) == MCP_PATH]
    assert isinstance(route, Route) and not isinstance(route, APIRoute)
    return route


def test_the_mcp_route_is_the_authenticating_wrapper():
    route = mcp_route()
    assert isinstance(route.app, McpAuth)
    assert route.app is main.nemesis_mcp.endpoint
    # The MCP route's own Authenticator: the REST routes' (the same connection and external-token verifier), plus
    # the delegated tokens of agent runs (audience web-api), which the REST routes' refuses (it has no audience)
    assert route.app._resolve == web_auth.mcp_authenticator.resolve
    assert web_auth.mcp_authenticator._audience == "web-api"
    assert web_auth.mcp_authenticator._external is web_auth.authenticator._external
    assert web_auth.authenticator._audience is None


def test_the_endpoint_accepts_the_configured_nemesis_url():
    assert APP_URL.split("://", 1)[1] in main.nemesis_mcp.security.allowed_hosts
    assert APP_URL in main.nemesis_mcp.security.allowed_origins


@pytest.mark.parametrize("path", ["/mcp", "/api/mcp"])
@pytest.mark.parametrize("method", ["GET", "POST", "DELETE"])
def test_anonymous_callers_get_401_from_the_real_app(test_client, path, method):
    # signed_in_as only replaces the FastAPI dependency: the MCP route uses the Authenticator itself
    with signed_in_as(ADMIN):
        response = test_client.request(method, path, follow_redirects=False)
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


@pytest.fixture
def live(monkeypatch, mock_storage):
    """The real app with a fresh MCP server behind its /mcp route (its session manager runs once per server), the
    real Authenticator answering from Tokens instead of the database."""
    server = create_mcp(get_settings().nemesis_url, web_auth.mcp_authenticator.resolve)
    monkeypatch.setattr(mcp_route(), "app", server.endpoint)
    monkeypatch.setattr(web_auth, "get_db_pool", MagicMock())
    tokens = Tokens().install(monkeypatch)

    @asynccontextmanager
    async def lifespan(_app):
        async with server.run():
            yield

    original = main.app.router.lifespan_context
    main.app.router.lifespan_context = lifespan
    try:
        with TestClient(main.app, base_url=APP_URL, raise_server_exceptions=False) as client:
            yield client, tokens
    finally:
        main.app.router.lifespan_context = original


@pytest.mark.parametrize("path", ["/mcp", "/api/mcp"])
def test_the_route_answers_without_a_redirect_under_root_path(live, path):
    client, tokens = live
    response = client.post(path, json=rpc("tools/list"), headers=headers(tokens.issue(ADMIN)), follow_redirects=False)
    assert tool_names(response) == {
        name for name, entry in policy.TOOLS.items() if not entry.with_writes and entry.kind is policy.ToolKind.READ
    }


def test_a_tool_call_through_the_real_app(live):
    client, tokens = live
    response = client.post("/mcp", json=call("get_reference", {"topic": "guide"}), headers=headers(tokens.issue(ADMIN)))
    text, error = text_of(response)
    assert not error and "Nemesis" in text


def test_a_caller_without_files_read_sees_no_tools_through_the_real_app(live):
    client, tokens = live
    response = client.post("/mcp", json=rpc("tools/list"), headers=headers(tokens.issue(make_principal())))
    assert tool_names(response) == set()
    assert tool_names(
        client.post(
            "/mcp",
            json=rpc("tools/list"),
            headers=headers(tokens.issue(make_principal(Permission.FILES_LIST, Permission.FILES_VIEW))),
        )
    ) == {
        name
        for name, entry in policy.TOOLS.items()
        if entry.permissions <= {Permission.FILES_LIST, Permission.FILES_VIEW} and not entry.with_writes
    }


def test_a_dns_rebinding_request_is_refused(live):
    """Foreign Host with a matching Origin: web_api's cross-site check lets it through, the SDK's host check
    doesn't."""
    client, tokens = live
    response = client.post(
        "/mcp",
        json=rpc("tools/list"),
        headers=headers(tokens.issue(ADMIN), Host="rebind.evil.example", Origin="https://rebind.evil.example"),
    )
    assert response.status_code == 421


def test_a_browser_request_from_another_site_is_refused(live):
    client, tokens = live
    response = client.post(
        "/mcp", json=rpc("tools/list"), headers=headers(tokens.issue(ADMIN), Origin="https://evil.example")
    )
    assert response.status_code == 403
