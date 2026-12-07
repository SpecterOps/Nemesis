"""The tool permission table, the registration helper's rules, and the Host/Origin allow-lists."""

import pytest
from auth_helpers import make_principal
from common.auth.permissions import Permission
from mcp.types import ToolAnnotations
from mcp_helpers import NEMESIS_URL, build_app, resolver
from web_api.mcp import policy
from web_api.mcp.policy import ToolKind, ToolPolicy, may_call, visible_tools
from web_api.mcp.server import NemesisMcp, transport_security

# --- the permission table (docs/mcp.md) --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tool", "permissions"),
    [
        ("get_overview", {Permission.FILES_READ}),
        ("get_reference", {Permission.FILES_READ}),
        ("browse", {Permission.FILES_READ}),
        ("search_files", {Permission.FILES_READ}),
        ("search_content", {Permission.FILES_READ}),
        ("get_file", {Permission.FILES_READ}),
        ("read_file", {Permission.FILES_READ}),
        ("get_enrichment", {Permission.FILES_READ}),
        ("search_findings", {Permission.FINDINGS_READ}),
        ("get_finding", {Permission.FINDINGS_READ}),
        ("search_extracted_data", {Permission.FILES_READ}),
    ],
)
def test_phase_1_read_tools_need_the_permission_of_their_rest_counterpart(tool, permissions):
    assert policy.TOOLS[tool] == ToolPolicy(ToolKind.READ, frozenset(permissions))


def test_run_readonly_sql_needs_its_permission_every_table_it_reads_and_all_projects():
    entry = policy.TOOLS["run_readonly_sql"]
    assert entry.kind is ToolKind.READ
    assert entry.permissions == {
        Permission.MCP_RUN_SQL,
        Permission.FILES_READ,
        Permission.FINDINGS_READ,
        Permission.CREDENTIALS_READ,
        Permission.PROJECTS_ACCESS_ALL,
    }
    assert entry.condition is not None


def test_a_policy_condition_is_required_on_top_of_the_permissions():
    entry = ToolPolicy(ToolKind.READ, frozenset({Permission.FILES_READ}), lambda p: p.username == "alice")
    assert entry.allows(make_principal(Permission.FILES_READ, username="alice"))
    assert not entry.allows(make_principal(Permission.FILES_READ, username="bob"))
    assert not entry.allows(make_principal(username="alice"))


def test_no_write_tools_yet():
    assert {entry.kind for entry in policy.TOOLS.values()} == {ToolKind.READ}


def test_nobody_unauthenticated_and_no_unknown_tool():
    assert not may_call(None, "get_reference")
    assert not may_call(make_principal(*Permission), "no_such_tool")
    assert visible_tools(None, policy.TOOLS) == set()


def test_visible_tools_follow_permissions():
    reader = make_principal(Permission.FILES_READ)
    assert visible_tools(reader, ["get_reference", "search_findings"]) == {"get_reference"}
    both = make_principal(Permission.FILES_READ, Permission.FINDINGS_READ)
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
    "run_readonly_sql",
}


def test_the_server_registers_exactly_the_phase_1_tools_from_the_table():
    """A tool can't be silently dropped or added: the registered set, the table and this list all agree."""
    _app, server = build_app()
    assert set(server.tools) == PHASE_1_TOOLS == set(policy.TOOLS)
    assert server.tools == {name: policy.TOOLS[name] for name in PHASE_1_TOOLS}
    assert len(server.tools) == 12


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


def test_a_write_tool_needs_its_own_annotations(monkeypatch):
    monkeypatch.setitem(policy.TOOLS, "tag_file", ToolPolicy(ToolKind.WRITE, frozenset({Permission.FILES_ANNOTATE})))

    async def tag_file() -> str:
        return "x"

    with pytest.raises(ValueError, match="annotations"):
        fresh().add_tool(tag_file)
    with pytest.raises(ValueError, match="annotations"):
        fresh().add_tool(tag_file, annotations=ToolAnnotations(read_only_hint=True))
    server = fresh()
    server.add_tool(tag_file, annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False))
    assert server.tools["tag_file"].kind is ToolKind.WRITE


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
