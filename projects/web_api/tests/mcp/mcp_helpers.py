"""Shared helpers for the MCP tests: a fresh server per app, signed-in callers without a database, JSON-RPC calls.

Callers are authenticated by the real Authenticator; only the token lookup (common.auth.deps.resolve_token) is
replaced, so token parsing, the 401 and the X-Nemesis-Project header behave as in production.
"""

from collections.abc import Callable
from contextlib import nullcontext
from typing import Any

import common.auth.deps as auth_deps
from common.auth.deps import Authenticator
from common.auth.principal import Principal
from common.auth.tokens import TokenKind, new_token
from fastapi import FastAPI
from web_api.mcp.server import NemesisMcp, create_mcp

NEMESIS_URL = "https://nemesis.example.com:7443/"
BASE_URL = "https://nemesis.example.com:7443"
PROTOCOL = "2025-11-25"
MODERN_PROTOCOL = "2026-07-28"


class Tokens:
    """Bearer tokens for chosen principals. install() makes the Authenticator's lookup answer from here."""

    def __init__(self):
        self._principals: dict[str, Principal] = {}
        self.lookups = 0

    def issue(self, principal: Principal) -> str:
        token = new_token(TokenKind.API)
        self._principals[token] = principal
        return token

    def install(self, monkeypatch) -> "Tokens":
        def resolve_token(conn, token, audience=None):
            self.lookups += 1
            return self._principals.get(token)

        monkeypatch.setattr(auth_deps, "resolve_token", resolve_token)
        # The principals issued here carry their project permissions already
        monkeypatch.setattr(auth_deps, "load_project_permissions", lambda conn, principal: principal)
        # No database: the active project's id (for log lines) is not looked up
        from web_api.mcp import actions  # noqa: PLC0415

        monkeypatch.setattr(actions, "project_id_for", lambda project: None)
        return self


def resolver() -> Callable:
    """The real Authenticator's resolve, with no database behind it (the lookup is Tokens')."""
    return Authenticator(lambda: nullcontext()).resolve


def build_app(
    register: Callable[[NemesisMcp], None] | None = None, *, write_tools: bool = False
) -> tuple[FastAPI, NemesisMcp]:
    """An app shaped like web_api's (root_path /api) with a fresh MCP server attached and run by its lifespan
    (WRITE_TOOLS: as with MCP_ENABLE_WRITE_TOOLS on)."""
    server = create_mcp(NEMESIS_URL, resolver(), enable_write_tools=write_tools)
    if register is not None:
        register(server)
    app = FastAPI(root_path="/api", lifespan=lambda _app: server.run())
    app.router.routes.append(server.route())
    return app, server


def headers(token: str | None = None, protocol: str = PROTOCOL, **extra: str) -> dict[str, str]:
    values = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": protocol, **extra}
    if token is not None:
        values["Authorization"] = f"Bearer {token}"
    return values


def rpc(method: str, params: dict[str, Any] | None = None, protocol: str = PROTOCOL) -> dict[str, Any]:
    params = dict(params or {})
    if protocol == MODERN_PROTOCOL:
        # 2026-07-28 is sessionless: every request carries the version and capabilities itself
        params["_meta"] = {
            "io.modelcontextprotocol/protocolVersion": protocol,
            "io.modelcontextprotocol/clientCapabilities": {},
        }
    return {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}


def initialize(protocol: str = PROTOCOL) -> dict[str, Any]:
    return rpc(
        "initialize",
        {"protocolVersion": protocol, "capabilities": {}, "clientInfo": {"name": "tests", "version": "1"}},
    )


def call(name: str, arguments: dict[str, Any] | None = None, protocol: str = PROTOCOL) -> dict[str, Any]:
    return rpc("tools/call", {"name": name, "arguments": arguments or {}}, protocol)


def result(response) -> dict[str, Any]:
    assert response.status_code == 200, (response.status_code, response.text)
    body = response.json()
    assert "error" not in body, body
    return body["result"]


def tool_names(response) -> set[str]:
    return {tool["name"] for tool in result(response)["tools"]}


def text_of(response) -> tuple[str, bool]:
    """A tools/call answer: its text, and whether it is an error."""
    found = result(response)
    return "".join(block["text"] for block in found["content"]), bool(found.get("isError"))
