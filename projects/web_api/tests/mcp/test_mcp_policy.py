"""The tool permission table, the registration helper's rules, and the Host/Origin allow-lists."""

import asyncio

import pytest
from auth_helpers import make_principal
from common.auth.permissions import Permission
from mcp.types import ToolAnnotations
from mcp_helpers import NEMESIS_URL, build_app, resolver
from web_api.mcp import policy, reference
from web_api.mcp.actions import Performed, Prepared, WriteTool
from web_api.mcp.policy import ToolKind, ToolPolicy, may_call, visible_tools
from web_api.mcp.server import WRITE_NOTE, NemesisMcp, transport_security, write_annotations

# --- the permission table (docs/mcp.md) --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tool", "permissions"),
    [
        ("get_overview", {Permission.FILES_LIST}),
        ("get_reference", {Permission.FILES_LIST}),
        ("browse", {Permission.FILES_LIST}),
        ("search_files", {Permission.FILES_LIST}),
        ("search_content", {Permission.FILES_VIEW}),
        ("get_file", {Permission.FILES_LIST}),
        ("read_file", {Permission.FILES_VIEW}),
        ("get_enrichment", {Permission.FILES_VIEW}),
        ("search_findings", {Permission.FINDINGS_LIST}),
        ("get_finding", {Permission.FINDINGS_VIEW}),
        ("search_extracted_data", {Permission.FILES_VIEW}),
    ],
)
def test_phase_1_read_tools_need_the_permission_of_their_rest_counterpart(tool, permissions):
    assert policy.TOOLS[tool] == ToolPolicy(ToolKind.READ, frozenset(permissions))


def test_every_write_tool_has_one_permission_and_an_external_default():
    """Each write tool is added with its own reviewed entry: one permission, and a default for outside clients."""
    writes = {name: entry for name, entry in policy.TOOLS.items() if entry.kind is ToolKind.WRITE}
    for name, entry in writes.items():
        assert len(entry.permissions) == 1 and not entry.with_writes and name in policy.EXTERNAL_DEFAULTS, name
    assert policy.TOOLS["triage_finding"].permissions == {Permission.FINDINGS_TRIAGE}
    assert policy.TOOLS["tag_file"].permissions == {Permission.FILES_TAG}


def test_get_action_needs_no_permission_and_exists_only_with_write_tools():
    assert policy.TOOLS["get_action"] == ToolPolicy(ToolKind.READ, frozenset(), with_writes=True)
    assert [name for name, entry in policy.TOOLS.items() if entry.with_writes] == ["get_action"]


def test_nobody_unauthenticated_and_no_unknown_tool():
    assert not may_call(None, "get_reference")
    assert not may_call(make_principal(*Permission), "no_such_tool")
    assert visible_tools(None, policy.TOOLS) == set()


def test_visible_tools_follow_permissions():
    reader = make_principal(Permission.FILES_LIST, Permission.FILES_VIEW)
    assert visible_tools(reader, ["get_reference", "search_findings"]) == {"get_reference"}
    both = make_principal(
        Permission.FILES_LIST, Permission.FILES_VIEW, Permission.FINDINGS_LIST, Permission.FINDINGS_VIEW
    )
    assert visible_tools(both, ["get_reference", "search_findings"]) == {"get_reference", "search_findings"}


PHASE_1_TOOLS = {
    "get_overview",
    "get_reference",
    "browse",
    "search_files",
    "search_content",
    "get_file",
    "read_file",
    "get_enrichment",
    "search_findings",
    "get_finding",
    "search_extracted_data",
}


def _with_writes_only() -> set[str]:
    """The tools of the table that exist only while write tools are enabled: the write tools and get_action."""
    return {name for name, entry in policy.TOOLS.items() if entry.kind is ToolKind.WRITE or entry.with_writes}


# Registered only while the LLM services are configured (reference.llm_configured)
LLM_TOOLS = {"run_agent"}


def test_the_server_registers_exactly_the_phase_1_tools_from_the_table(monkeypatch):
    """A tool can't be silently dropped or added: the registered set, the table and this list all agree. Every tool of
    the table is registered but run_agent (without the LLM services); with write tools off (the default) get_action
    and every write tool are for agent runs only, leaving outside clients the 11 read tools."""
    monkeypatch.setattr(reference, "llm_configured", lambda: False)
    _app, server = build_app()
    assert set(server.tools) == set(policy.TOOLS) - LLM_TOOLS
    assert server.tools == {k: v for k, v in policy.TOOLS.items() if k not in LLM_TOOLS}
    assert set(server.tools) - set(server.agent_only_tools) == PHASE_1_TOOLS == set(policy.TOOLS) - _with_writes_only()
    assert len(PHASE_1_TOOLS) == 11
    assert set(server.agent_only_tools) == _with_writes_only() - LLM_TOOLS and "get_action" in server.agent_only_tools


def test_with_write_tools_on_the_server_adds_get_action_and_the_write_tools_of_the_table(monkeypatch):
    monkeypatch.setattr(reference, "llm_configured", lambda: False)
    _app, server = build_app(write_tools=True)
    assert set(server.tools) == PHASE_1_TOOLS | (_with_writes_only() - LLM_TOOLS) == set(policy.TOOLS) - LLM_TOOLS
    assert {"get_action", "triage_finding", "tag_file"} <= set(server.tools)
    assert server.agent_only_tools == []


@pytest.mark.parametrize("write_tools", [False, True])
def test_with_the_llm_configured_run_agent_is_registered_too(monkeypatch, write_tools):
    """Configured, not healthy: registered whatever the agents service's state (nothing is called to decide it)."""
    monkeypatch.setattr(reference, "llm_configured", lambda: True)
    _app, server = build_app(write_tools=write_tools)
    assert set(server.tools) == set(policy.TOOLS)
    assert ("run_agent" in server.agent_only_tools) is not write_tools


# --- the registration helper --------------------------------------------------------------------------------


def fresh(*, write_tools: bool = True) -> NemesisMcp:
    return NemesisMcp(nemesis_url=NEMESIS_URL, resolve=resolver(), enable_write_tools=write_tools)


async def get_reference() -> str:
    return "x"


async def unlisted() -> str:
    return "x"


def test_a_tool_without_a_policy_entry_cannot_be_registered():
    with pytest.raises(ValueError, match="no entry"):
        fresh().add_tool(unlisted)


def test_a_tool_is_registered_once():
    server = fresh()
    server.add_tool(get_reference)
    with pytest.raises(ValueError, match="already registered"):
        server.add_tool(get_reference)


def test_a_tool_must_be_async():
    def get_overview() -> str:
        return "x"

    with pytest.raises(TypeError, match="async"):
        fresh().add_tool(get_overview)


def test_a_read_tool_cannot_claim_to_write():
    with pytest.raises(ValueError, match="readOnlyHint"):
        fresh().add_tool(get_reference, annotations=ToolAnnotations(read_only_hint=False))


def test_a_write_tool_cannot_be_added_with_add_tool(monkeypatch):
    """A write tool's effect must go through the action flow: add_tool refuses it, annotations or not."""
    monkeypatch.setitem(policy.TOOLS, "tag_file", ToolPolicy(ToolKind.WRITE, frozenset({Permission.FILES_TAG})))

    async def tag_file() -> str:
        return "x"

    for annotations in (
        None,
        ToolAnnotations(read_only_hint=True),
        write_annotations(destructive=False, idempotent=True),
    ):
        with pytest.raises(ValueError, match="add_write_tool"):
            fresh().add_tool(tag_file, annotations=annotations)


async def _prepare() -> Prepared:
    return Prepared({}, "p", "s")


async def _perform(execution, arguments) -> Performed:
    return Performed({})


def test_a_write_tool_needs_its_own_annotations(monkeypatch):
    monkeypatch.setitem(policy.TOOLS, "tag_file", ToolPolicy(ToolKind.WRITE, frozenset({Permission.FILES_TAG})))
    tool = WriteTool("tag_file", _prepare, _perform)
    for annotations in (
        ToolAnnotations(read_only_hint=True),
        ToolAnnotations(read_only_hint=False),  # destructive and idempotent not stated
        ToolAnnotations(read_only_hint=False, destructive_hint=False),
    ):
        with pytest.raises(ValueError, match="annotations"):
            fresh().add_write_tool(tool, description="Tag a file.", annotations=annotations)
    server = fresh()
    server.add_write_tool(
        tool, description="Tag a file.", annotations=write_annotations(destructive=False, idempotent=True)
    )
    assert server.tools["tag_file"].kind is ToolKind.WRITE


def test_a_write_tool_needs_a_write_entry_and_an_external_default(monkeypatch):
    annotations = write_annotations(destructive=False, idempotent=True)
    with pytest.raises(ValueError, match="no entry"):
        fresh().add_write_tool(WriteTool("not_in_table", _prepare, _perform), description="x", annotations=annotations)
    with pytest.raises(ValueError, match="not a write tool"):
        fresh().add_write_tool(WriteTool("get_file", _prepare, _perform), description="x", annotations=annotations)
    monkeypatch.setitem(policy.TOOLS, "no_default", ToolPolicy(ToolKind.WRITE, frozenset({Permission.FILES_TAG})))
    with pytest.raises(ValueError, match="EXTERNAL_DEFAULTS"):
        fresh().add_write_tool(WriteTool("no_default", _prepare, _perform), description="x", annotations=annotations)


def test_a_write_tool_must_be_async(monkeypatch):
    monkeypatch.setitem(policy.TOOLS, "tag_file", ToolPolicy(ToolKind.WRITE, frozenset({Permission.FILES_TAG})))

    def blocking(execution, arguments):
        return Performed({})

    with pytest.raises(TypeError, match="async"):
        fresh().add_write_tool(
            WriteTool("tag_file", _prepare, blocking),  # ty: ignore[invalid-argument-type]
            description="x",
            annotations=write_annotations(destructive=False, idempotent=True),
        )


def test_a_write_tool_description_ends_with_the_shared_note(monkeypatch):
    monkeypatch.setitem(policy.TOOLS, "tag_file", ToolPolicy(ToolKind.WRITE, frozenset({Permission.FILES_TAG})))
    server = fresh()
    server.add_write_tool(
        WriteTool("tag_file", _prepare, _perform),
        description="Tag a file.",
        annotations=write_annotations(destructive=False, idempotent=True),
    )
    listed = {t.name: t for t in asyncio.run(server.mcp.list_tools())}
    assert listed["tag_file"].description == f"Tag a file. {WRITE_NOTE}"
    assert listed["tag_file"].annotations.read_only_hint is False
    assert "pending_approval" in WRITE_NOTE and "get_action" in WRITE_NOTE


# --- Host and Origin ------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "hosts", "origins"),
    [
        (
            "https://localhost:7443/",
            ["localhost:7443", "localhost", "localhost:*", "web-api", "web-api:*"],
            ["https://localhost:7443"],
        ),
        (
            "https://Nemesis.Example.com",
            ["nemesis.example.com", "nemesis.example.com:*", "web-api", "web-api:*"],
            ["https://nemesis.example.com"],
        ),
        (
            "https://nemesis.example.com:443/some/path",
            ["nemesis.example.com:443", "nemesis.example.com", "nemesis.example.com:*", "web-api", "web-api:*"],
            ["https://nemesis.example.com:443", "https://nemesis.example.com"],
        ),
        (
            "http://user:pw@[::1]:8080/",
            ["[::1]:8080", "[::1]", "[::1]:*", "web-api", "web-api:*"],
            ["http://[::1]:8080"],
        ),
    ],
)
def test_transport_security_is_built_from_the_nemesis_url(url, hosts, origins):
    settings = transport_security(url)
    assert settings.enable_dns_rebinding_protection
    assert settings.allowed_hosts == hosts
    assert settings.allowed_origins == origins


@pytest.mark.parametrize("url", ["", "localhost:7443", "ftp://nemesis.example.com/", "https:///path"])
def test_transport_security_refuses_a_url_without_scheme_or_host(url):
    with pytest.raises(ValueError, match="NEMESIS_URL"):
        transport_security(url)
