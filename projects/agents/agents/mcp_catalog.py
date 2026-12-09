"""The MCP servers an agent definition may name, and their tools.

v1 has one server, `nemesis` (web-api's MCP server). Its tools are copied here from web-api's catalog
(`projects/web_api/web_api/mcp/policy.py`, TOOLS), with the same R/W kind: the runtime doesn't import web-api.
tests/test_mcp_catalog.py reads that file and fails when the two differ.
"""

from typing import Literal

ToolKind = Literal["R", "W"]

NEMESIS_SERVER = "nemesis"

NEMESIS_TOOLS: dict[str, ToolKind] = {
    "get_overview": "R",
    "get_reference": "R",
    "browse": "R",
    "search_files": "R",
    "search_content": "R",
    "get_file": "R",
    "read_file": "R",
    "get_enrichment": "R",
    "search_findings": "R",
    "get_finding": "R",
    "search_extracted_data": "R",
    "run_readonly_sql": "R",
    "get_action": "R",
    "create_finding": "W",
    "triage_finding": "W",
    "tag_file": "W",
    "add_transform": "W",
    "run_enrichment": "W",
    "submit_dpapi_credential": "W",
    "start_decompile": "W",
}

# Server name -> its tools. Every toolset entry of a definition names one of these servers.
MCP_SERVERS: dict[str, dict[str, ToolKind]] = {NEMESIS_SERVER: NEMESIS_TOOLS}

# Tools that return file-derived content (D12, plan §9): an agent with any of them receives untrusted text
CONTENT_TOOLS: frozenset[str] = frozenset(
    {"read_file", "search_content", "get_enrichment", "get_finding", "search_extracted_data", "run_readonly_sql"}
)

# Additive writes that stay `auto` for an agent that receives file-derived content (plan §9)
UNTRUSTED_AUTO_TOOLS: frozenset[str] = frozenset({"tag_file", "add_transform"})


def tool_kind(server: str, tool: str) -> ToolKind | None:
    """The kind of SERVER's TOOL, or None when either is unknown."""
    return MCP_SERVERS.get(server, {}).get(tool)
