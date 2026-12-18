"""A user's own connectors (outside MCP servers) as toolsets for a chat turn.

web-api passes the asking user's connections with each message; each becomes a toolset named `<connector>_<tool>`
that talks to the server with that user's token, through the connectors proxy when one is set.
"""

from contextlib import AsyncExitStack
from typing import Any

import httpx
import structlog
from agents.settings import ConnectorSettings
from common.settings import cached_settings
from fastmcp.client.transports import StreamableHttpTransport
from pydantic import BaseModel, Field, SecretStr
from pydantic_ai.mcp import MCPToolset

logger = structlog.get_logger(__name__)


class Connection(BaseModel):
    """One MCP server to use as the asking user: its tools are offered as <name>_<tool>."""

    name: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")
    url: str
    token: SecretStr  # the user's bearer token for that server: never logged


CONNECTOR_CONNECT_TIMEOUT_SECONDS = 30.0
CONNECTOR_READ_TIMEOUT_SECONDS = 120.0


def _connector_http_client_factory(proxy: str | None):
    """What makes the HTTP client for one connector's requests: through the connectors proxy when one is set (its
    allow-list decides which hosts can be reached) and ignoring this process's own proxy settings.

    The transport asks for redirects to be followed; the client is made not to. The MCP client follows a redirect
    itself only when it stays on the connector's own origin, so the user's token is never sent anywhere else
    (tests/test_connections.py checks that against a real server)."""

    def factory(**kwargs: Any) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            headers=kwargs.get("headers"),
            auth=kwargs.get("auth"),
            timeout=kwargs.get("timeout")
            or httpx.Timeout(CONNECTOR_CONNECT_TIMEOUT_SECONDS, read=CONNECTOR_READ_TIMEOUT_SECONDS),
            proxy=proxy,
            trust_env=False,
            follow_redirects=False,
        )

    return factory


async def connection_toolsets(connections: list[Connection], stack: AsyncExitStack) -> list[Any]:
    """A toolset per connection that can be reached, each opened on STACK (which closes them).

    A server that is down or refuses the token must not take the chatbot's own tools with it: it is left out, and
    the reason is logged.
    """
    factory = _connector_http_client_factory(cached_settings(ConnectorSettings).connectors_proxy_url or None)
    toolsets = []
    for connection in connections:
        try:
            # The transport is built here, not by MCPToolset from the URL: that is the way to choose the HTTP client
            transport = StreamableHttpTransport(
                connection.url,
                auth=connection.token.get_secret_value(),  # sent as the bearer token
                httpx_client_factory=factory,
            )
            toolset = MCPToolset(transport, id=f"connector-{connection.name}")
            await stack.enter_async_context(toolset)
        except Exception as e:
            logger.warning(
                "A connector can't be used for this request", connector=connection.name, error=type(e).__name__
            )
            continue
        toolsets.append(toolset.prefixed(connection.name))
    return toolsets
