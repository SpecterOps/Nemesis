"""Orientation tools: get_reference (get_overview and browse come later)."""

from typing import Annotated

from pydantic import Field
from web_api.mcp import reference
from web_api.mcp.caller import current_caller
from web_api.mcp.server import NemesisMcp


async def get_reference(
    topic: Annotated[str, Field(description="Topic to read; the first is 'guide'.", max_length=60)],
    name: Annotated[
        str | None, Field(description="Narrow the topic to one section, table, module or kind.", max_length=200)
    ] = None,
) -> str:
    ctx = reference.default_context(current_caller().principal)
    return await reference.render_topic(ctx, topic, name)


def register(server: NemesisMcp) -> None:
    server.add_tool(get_reference, description=reference.tool_description())
