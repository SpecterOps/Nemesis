"""The tool budget (the plan's tests/mcp/test_budget.py, named like its neighbours): how many tools each kind of caller
sees, and how big `tools/list` is. Definitions are a running cost for every model request of a client that doesn't defer
them, so growth is a deliberate, reviewed change to the numbers below.

To re-measure after adding or changing a tool: run this module with `-s`; the sizes are printed. A deliberate increase
means updating BASELINE_LIST_BYTES (and the others, if they moved) in the same change, with the reason in the commit.
"""

import json

import pytest
from auth_helpers import make_principal
from common.auth.permissions import Permission
from fastapi.testclient import TestClient
from mcp_helpers import BASE_URL, Tokens, build_app, headers, result, rpc
from web_api.mcp import policy, reference

# Measured when this test was added (12 tools): compact-JSON bytes of the whole tools/list result (`{"tools":[...]}`
# as this test serializes it, not the JSON-RPC envelope) for the caller with every permission. Allowed to grow by 10%
# before the test fails. Step 4 measured 17,749 bytes over HTTP, with the envelope and a different serializer.
# Raised from 16,899 when read_file gained byte formats, search_extracted_data three kinds and get_overview a dpapi
# section (still 12 tools).
# Raised again from 17,732 when read_file gained zip members and the decompilers topic its options; lowered from
# 18,081 when run_readonly_sql was removed (11 tools). Raised from 17,222 when search_content gained pattern search in
# one file (pattern, object_id, ignore_case, context_lines, offset).
BASELINE_LIST_BYTES = 18_252
HEADROOM = 1.10
# The largest single tool definition, in compact-JSON bytes (plus 10%)
BASELINE_LARGEST_TOOL_BYTES = 3_286

EXPECTED_TOOLS = {"no_permissions": 0, "files_read_only": None, "everything": 11}

# With MCP_ENABLE_WRITE_TOOLS on, for the caller with every permission: the 11 read tools, get_action and the seven
# write tools (triage_finding, tag_file, create_finding, add_transform, run_enrichment, submit_dpapi_credential,
# start_decompile). Measured like BASELINE_LIST_BYTES; raised from 23,410 (17 tools) when the last three were added,
# lowered from 27,993 when run_readonly_sql was removed, raised from 27,134 with search_content's pattern search.
EXPECTED_TOOLS_WITH_WRITES = 19
BASELINE_LIST_WITH_WRITES_BYTES = 28_320

# With the LLM services configured as well (NEMESIS_LLM): run_agent too, 20 tools (mcp_rewrite.md's budget with
# run_agent), and get_reference's description names the agents topic. Measured like the others when run_agent was added;
# raised from 28,778 with search_content's pattern search.
EXPECTED_TOOLS_WITH_AGENTS = 20
BASELINE_LIST_WITH_AGENTS_BYTES = 29_923


def _principal(name: str):
    if name == "no_permissions":
        return make_principal(username="nobody")
    if name == "files_read_only":
        return make_principal(Permission.FILES_LIST, Permission.FILES_VIEW, username="reader")
    return make_principal(*Permission, username="admin")


def _compact(value) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def _lister(monkeypatch, *, write_tools: bool, llm: bool = False):
    monkeypatch.setattr(reference, "llm_configured", lambda: llm)
    tokens = Tokens().install(monkeypatch)
    app, _server = build_app(write_tools=write_tools)
    with TestClient(app, base_url=BASE_URL) as client:

        def tools_for(name: str) -> list[dict]:
            response = client.post("/mcp", json=rpc("tools/list"), headers=headers(tokens.issue(_principal(name))))
            return result(response)["tools"]

        yield tools_for


@pytest.fixture
def listing(monkeypatch):
    """tools/list as each caller type sees it, write tools off (the default)."""
    yield from _lister(monkeypatch, write_tools=False)


@pytest.fixture
def listing_with_writes(monkeypatch):
    """tools/list with MCP_ENABLE_WRITE_TOOLS on."""
    yield from _lister(monkeypatch, write_tools=True)


@pytest.fixture
def listing_with_agents(monkeypatch):
    """tools/list with MCP_ENABLE_WRITE_TOOLS on and the LLM services configured."""
    yield from _lister(monkeypatch, write_tools=True, llm=True)


def expected_count(name: str, *, write_tools: bool = False, llm: bool = False) -> int:
    """The tools of policy.TOOLS the caller type's permissions satisfy (so the table can't drift from the policy),
    without those that exist only with write tools enabled unless WRITE_TOOLS, and without run_agent unless LLM."""
    principal = _principal(name)
    return sum(
        1
        for tool, entry in policy.TOOLS.items()
        if entry.allows(principal)
        and (write_tools or not (entry.with_writes or entry.kind is policy.ToolKind.WRITE))
        and (llm or tool != "run_agent")
    )


@pytest.mark.parametrize("name", list(EXPECTED_TOOLS))
def test_the_number_of_tools_each_caller_sees(listing, name):
    shown = listing(name)
    assert len(shown) == expected_count(name)
    fixed = EXPECTED_TOOLS[name]
    if fixed is not None:
        assert len(shown) == fixed, f"{name} sees {len(shown)} tools; raising this is a deliberate, reviewed change"
    else:
        # files:List and files:View alone: exactly the tools that need one of them only
        assert {t["name"] for t in shown} == {
            n
            for n, e in policy.TOOLS.items()
            if e.permissions and e.permissions <= {Permission.FILES_LIST, Permission.FILES_VIEW}
        }


@pytest.mark.parametrize("name", list(EXPECTED_TOOLS))
def test_with_write_tools_on_every_caller_also_sees_get_action(listing_with_writes, name):
    shown = {t["name"] for t in listing_with_writes(name)}
    assert len(shown) == expected_count(name, write_tools=True)
    assert "get_action" in shown  # no permission: any signed-in caller, for its own actions
    if name == "everything":
        assert len(shown) == EXPECTED_TOOLS_WITH_WRITES


@pytest.mark.parametrize("name", list(EXPECTED_TOOLS))
def test_with_the_llm_configured_run_agent_is_listed_too(listing_with_agents, name):
    shown = {t["name"] for t in listing_with_agents(name)}
    assert len(shown) == expected_count(name, write_tools=True, llm=True)
    if name == "everything":
        assert "run_agent" in shown
        assert len(shown) == EXPECTED_TOOLS_WITH_AGENTS


def test_the_size_of_tools_list_with_the_llm_configured(listing_with_agents, capsys):
    tools = listing_with_agents("everything")
    total = len(_compact({"tools": tools}))
    with capsys.disabled():
        print(f"\nmcp tools/list with write tools and run_agent: {total} bytes for {len(tools)} tools")
    assert total <= BASELINE_LIST_WITH_AGENTS_BYTES * HEADROOM
    assert total > BASELINE_LIST_WITH_AGENTS_BYTES * 0.5
    for tool in tools:
        assert len(_compact(tool)) <= BASELINE_LARGEST_TOOL_BYTES * HEADROOM, tool["name"]


def test_the_size_of_tools_list_with_write_tools_on(listing_with_writes, capsys):
    tools = listing_with_writes("everything")
    total = len(_compact({"tools": tools}))
    with capsys.disabled():
        print(f"\nmcp tools/list with write tools: {total} bytes for {len(tools)} tools")
    assert total <= BASELINE_LIST_WITH_WRITES_BYTES * HEADROOM
    assert total > BASELINE_LIST_WITH_WRITES_BYTES * 0.5
    for tool in tools:
        assert len(_compact(tool)) <= BASELINE_LARGEST_TOOL_BYTES * HEADROOM, tool["name"]


def test_the_size_of_tools_list_for_the_widest_caller(listing, capsys):
    tools = listing("everything")
    total = len(_compact({"tools": tools}))
    largest = max(len(_compact(t)) for t in tools)
    with capsys.disabled():
        print(f"\nmcp tools/list: {total} bytes for {len(tools)} tools; largest tool {largest} bytes")
    assert total <= BASELINE_LIST_BYTES * HEADROOM, (
        f"tools/list is {total} bytes, over the budget of {BASELINE_LIST_BYTES} + 10%: shorten a description or "
        "parameter; if the growth is deliberate, update BASELINE_LIST_BYTES in this change"
    )
    assert total > BASELINE_LIST_BYTES * 0.5  # a baseline that is far too high is as wrong as one too low


def test_no_tool_definition_is_larger_than_the_per_tool_ceiling(listing):
    for tool in listing("everything"):
        size = len(_compact(tool))
        assert size <= BASELINE_LARGEST_TOOL_BYTES * HEADROOM, f"{tool['name']} is {size} bytes"


def test_no_definition_has_an_output_schema_or_parameter_titles(listing):
    for tool in listing("everything"):
        assert "outputSchema" not in tool, tool["name"]
        schema = tool["inputSchema"]
        assert "title" not in schema, tool["name"]
        for parameter, spec in schema.get("properties", {}).items():
            assert "title" not in spec, f"{tool['name']}.{parameter}"
