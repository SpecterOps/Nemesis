"""The runtime's MCP catalog is libs/common's (common.agent_policy), the one web-api's MCP server applies: web-api's
tests (tests/mcp/test_mcp_agent_policy.py) check that catalog against its TOOLS table."""

from agents import definitions, mcp_catalog
from common import agent_policy


def test_the_runtime_uses_the_shared_catalog():
    assert mcp_catalog.NEMESIS_TOOLS is agent_policy.NEMESIS_TOOLS
    assert mcp_catalog.MCP_SERVERS is agent_policy.MCP_SERVERS
    assert mcp_catalog.CONTENT_TOOLS is agent_policy.CONTENT_TOOLS
    assert mcp_catalog.UNTRUSTED_AUTO_TOOLS is agent_policy.UNTRUSTED_AUTO_TOOLS
    assert definitions.WritePolicy is agent_policy.WritePolicy


def test_content_and_additive_tools_are_in_the_catalog():
    assert mcp_catalog.CONTENT_TOOLS <= set(mcp_catalog.NEMESIS_TOOLS)
    assert all(mcp_catalog.NEMESIS_TOOLS[t] == "W" for t in mcp_catalog.UNTRUSTED_AUTO_TOOLS)
