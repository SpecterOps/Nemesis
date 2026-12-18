"""The reference topics as MCP resources: `nemesis://<topic>` for every topic in reference.TOPICS this deployment has
(the agents topic only while the LLM services are configured).

Generated from the same registry as the get_reference tool, so the two never differ. The resource list and each read
are filtered per caller by NemesisMcp (server.py) with the topic's own check (`Topic.available`), and the read renders
the topic through `reference.render_topic`, which checks it again. Static resources only: no resource templates.

Resources serve clients that attach them to a conversation; the tool serves the clients whose models can't fetch
resources themselves.
"""

from common.auth.deps import caller
from web_api.mcp import reference
from web_api.mcp.server import NemesisMcp

from mcp.server.mcpserver.exceptions import ResourceError, ToolError
from mcp.server.mcpserver.resources import FunctionResource

URI_PREFIX = "nemesis://"


def topic_uri(topic: str) -> str:
    return f"{URI_PREFIX}{topic}"


def _reader(topic: str):
    async def read() -> str:
        try:
            return await reference.render_topic(reference.default_context(caller()), topic, None)
        except ToolError as e:
            raise ResourceError(str(e)) from e

    return read


def register(server: NemesisMcp) -> None:
    """Publish every reference topic this deployment has (reference.configured_topics) as a resource of SERVER."""
    for name, topic in reference.configured_topics().items():
        uri = topic_uri(name)
        server.mcp.add_resource(
            FunctionResource(uri=uri, name=name, description=topic.summary, mime_type="text/plain", fn=_reader(name))
        )
        server.resources[uri] = name
