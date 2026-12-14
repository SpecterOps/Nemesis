"""The MCP servers an agent definition may name, and their tools.

The catalog lives in libs/common (common.agent_policy), where web-api's MCP server reads it too, so the two sides
apply the same allowlists and the same untrusted-read rule. These names are kept for the runtime's own imports.
"""

from common.agent_policy import (
    CONTENT_TOOLS,
    MCP_SERVERS,
    NEMESIS_SERVER,
    NEMESIS_TOOLS,
    UNTRUSTED_AUTO_TOOLS,
    ToolKind,
    tool_kind,
)

__all__ = [
    "CONTENT_TOOLS",
    "MCP_SERVERS",
    "NEMESIS_SERVER",
    "NEMESIS_TOOLS",
    "UNTRUSTED_AUTO_TOOLS",
    "ToolKind",
    "tool_kind",
]
