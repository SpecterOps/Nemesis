"""The runtime's copy of the nemesis MCP server's tools (agents/mcp_catalog.py) matches web-api's catalog, read as text
(the runtime doesn't import web-api): the same tools, each read or write."""

import re
from pathlib import Path

import pytest
from agents.mcp_catalog import CONTENT_TOOLS, NEMESIS_TOOLS, UNTRUSTED_AUTO_TOOLS

POLICY = next(
    (
        parent / "projects/web_api/web_api/mcp/policy.py"
        for parent in Path(__file__).resolve().parents
        if (parent / "projects/web_api/web_api/mcp/policy.py").is_file()
    ),
    None,
)
pytestmark = pytest.mark.skipif(POLICY is None, reason="web-api's MCP catalog is not in this checkout")


def web_api_tools() -> dict[str, str]:
    """TOOLS in web_api/mcp/policy.py: each entry's name and kind (_read/_write, or a ToolPolicy constant)."""
    assert POLICY is not None
    text = POLICY.read_text()
    body = re.search(r"^TOOLS: dict\[str, ToolPolicy\] = \{\n(.*?)^\}", text, re.MULTILINE | re.DOTALL)
    assert body, "TOOLS not found in policy.py"
    constants = {
        name: ("W" if "ToolKind.WRITE" in value else "R")
        for name, value in re.findall(r"^([A-Z_]+) = ToolPolicy\(\n?\s*(ToolKind\.\w+)", text, re.MULTILINE)
    }
    tools = {}
    for name, value in re.findall(r'^\s+"(\w+)": (.+?),?(?:\s+#.*)?$', body.group(1), re.MULTILINE):
        if value.startswith("_read("):
            tools[name] = "R"
        elif value.startswith("_write("):
            tools[name] = "W"
        elif value.startswith("ToolPolicy(ToolKind.READ"):
            tools[name] = "R"
        elif value.startswith("ToolPolicy(ToolKind.WRITE"):
            tools[name] = "W"
        else:
            tools[name] = constants[value.strip()]
    return tools


def test_the_catalog_matches_web_api():
    assert dict(NEMESIS_TOOLS) == web_api_tools()


def test_content_and_additive_tools_are_in_the_catalog():
    assert CONTENT_TOOLS <= set(NEMESIS_TOOLS)
    assert all(NEMESIS_TOOLS[t] == "W" for t in UNTRUSTED_AUTO_TOOLS)
