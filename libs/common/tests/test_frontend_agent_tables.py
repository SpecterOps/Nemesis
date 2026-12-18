"""The agent editor's tool tables in the frontend (projects/frontend/.../Settings/agentPolicy.js) equal the ones in
common.agent_policy. The JS file keeps them as plain literals so this can read them as text."""

import re
from pathlib import Path

import pytest
from common.agent_policy import CONTENT_TOOLS, HANDLER_TOOLS, NEMESIS_TOOLS

FRONTEND_FILE = Path(__file__).resolve().parents[3] / "projects/frontend/src/components/Settings/agentPolicy.js"

pytestmark = pytest.mark.skipif(
    not FRONTEND_FILE.exists(), reason=f"{FRONTEND_FILE} is not mounted (service images don't carry the frontend)"
)


def _literal(name: str, opener: str, closer: str) -> str:
    """The text inside the literal `export const NAME = <opener> ... <closer>;` of the JS file (its closer starts a
    line)."""
    text = FRONTEND_FILE.read_text(encoding="utf-8")
    pattern = f"export const {name} = {re.escape(opener)}(.*?)^{re.escape(closer)}"
    match = re.search(pattern, text, re.S | re.M) or re.search(
        f"export const {name} = {re.escape(opener)}(.*?){re.escape(closer)};", text, re.S
    )
    assert match, f"{name} not found in {FRONTEND_FILE.name}"
    return match.group(1)


def test_the_tool_catalog_matches():
    body = _literal("NEMESIS_TOOLS", "{", "}")
    found = dict(re.findall(r"^\s*(\w+): '([RW])',?\s*$", body, re.M))
    assert found == NEMESIS_TOOLS


def test_the_content_tools_match():
    body = _literal("CONTENT_TOOL_NAMES", "[", "]")
    assert set(re.findall(r"'(\w+)'", body)) == set(CONTENT_TOOLS)


def test_the_handler_tools_match():
    body = _literal("HANDLER_TOOLS", "{", "}")
    found = {
        handler: set(re.findall(r"'(\w+)'", tools))
        for handler, tools in re.findall(r"^\s*(\w+): \[(.*?)\],?\s*$", body, re.M)
    }
    assert found == {handler: set(tools) for handler, tools in HANDLER_TOOLS.items()}
