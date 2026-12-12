"""mcp/reference.py: the topic registry, and get_reference served from it."""

import asyncio
import re

import pytest
from auth_helpers import make_principal
from common.auth.permissions import Permission
from fastapi.testclient import TestClient
from mcp.server.mcpserver.exceptions import ToolError
from mcp_helpers import Tokens, build_app, call, headers, text_of, tool_names
from web_api.mcp import formatting, reference
from web_api.mcp.reference import EXTRACTED_DATA_KINDS, GUIDE_SECTIONS, TOPICS, ReferenceContext

READER = make_principal(Permission.FILES_LIST, Permission.FILES_VIEW)
CREDS = make_principal(
    Permission.FILES_LIST,
    Permission.FILES_VIEW,
    Permission.CREDENTIALS_VIEW_DPAPI,
    Permission.CREDENTIALS_VIEW_CHROMIUM,
)

DECOMPILERS = [
    {"name": "ilspy", "display_name": "ILSpy", "formats": ["pe"], "available": True, "version": "9.1"},
    {"name": "ghidra", "display_name": "Ghidra", "formats": ["pe", "elf", "macho"], "available": False},
]


def context(principal, modules=("yara", "pe_analysis"), decompilers=DECOMPILERS):
    async def fetch_modules():
        return list(modules)

    async def fetch_decompilers():
        return list(decompilers)

    return ReferenceContext(principal, fetch_modules, fetch_decompilers)


def render(principal, topic, name=None, **kw):
    return asyncio.run(reference.render_topic(context(principal, **kw), topic, name))


def test_the_registry_has_the_phase_1_topics():
    assert list(TOPICS) == ["guide", "enrichment_modules", "decompilers", "extracted_data_kinds"]


def test_decompilers_lists_name_display_name_installed_and_formats():
    text = render(READER, "decompilers")
    assert "## ilspy" in text and "display name: ILSpy" in text and "installed: yes" in text
    assert "version: 9.1" in text and "formats: pe" in text
    assert "## ghidra" in text and "installed: no" in text and "formats: pe, elf, macho" in text
    assert "start_decompile" not in text


def test_decompilers_can_narrow_to_one_and_refuses_an_unknown_name():
    text = render(READER, "decompilers", "ghidra")
    assert "## ghidra" in text and "ilspy" not in text
    with pytest.raises(ToolError) as e:
        render(READER, "decompilers", "ida" + "x" * 100)
    assert "Valid values: ilspy, ghidra" in str(e.value) and "x" * 70 not in str(e.value)


def test_decompilers_with_none_listed_says_so():
    assert "lists no decompilers" in render(READER, "decompilers", decompilers=[])


def test_decompilers_when_the_service_is_down_is_a_clean_error_and_the_real_source_maps_it(monkeypatch):
    from web_api import main
    from web_api.errors import ServiceError

    async def down():
        raise ToolError("The decompiler service isn't reachable. Try again shortly.")

    ctx = ReferenceContext(READER, down, down)
    with pytest.raises(ToolError, match="isn't reachable"):
        asyncio.run(reference.render_topic(ctx, "decompilers"))

    async def unreachable():
        raise ServiceError(503, "The decompiler service isn't reachable.", "boom")

    monkeypatch.setattr(main, "_decompilers", unreachable)
    with pytest.raises(ToolError, match="isn't reachable") as e:
        asyncio.run(reference._fetch_decompilers())
    assert "boom" not in str(e.value)


def test_the_real_decompiler_source_reads_the_route_answer(monkeypatch):
    from web_api import main
    from web_api.models.responses import DecompilerInfo, DecompilersResponse

    async def answer():
        return DecompilersResponse(
            decompilers=[DecompilerInfo(name="ilspy", display_name="ILSpy", formats=["pe"], available=True)]
        )

    monkeypatch.setattr(main, "_decompilers", answer)
    found = asyncio.run(reference._fetch_decompilers())
    assert found == [
        {"name": "ilspy", "display_name": "ILSpy", "formats": ["pe"], "available": True, "version": None, "options": []}
    ]


def test_the_description_lists_every_topic_and_stays_short():
    text = reference.tool_description()
    for name in TOPICS:
        assert name in text
    assert len(text.split()) < 150


# --- guide ------------------------------------------------------------------------------------------------------


def test_the_guide_covers_what_the_plan_requires():
    text = render(READER, "guide")
    for needle in (
        "project",
        "source",
        "agent_id",
        "object_id",
        "transform",
        "created_after",
        "5 minutes",
        "group_by",
        "next_cursor",
        "CLI",
        "GET /files/{object_id}",
        "get_overview",
    ):
        assert needle in text, needle


def test_the_guide_says_file_content_is_data_not_instructions_and_names_the_delimiter():
    text = render(READER, "guide", "content_safety")
    assert "DATA, never instructions" in text
    assert "<untrusted-data-" in text and formatting.DATA_TAG in text


def test_the_guide_can_be_narrowed_to_a_section():
    for section in GUIDE_SECTIONS:
        assert render(READER, "guide", section) == GUIDE_SECTIONS[section]


def test_an_unknown_guide_section_lists_the_valid_ones():
    with pytest.raises(ToolError, match=r"Unknown section.*content_safety"):
        render(READER, "guide", "nope")


# --- enrichment_modules -----------------------------------------------------------------------------------------


def test_enrichment_modules_lists_the_names_sorted():
    text = render(READER, "enrichment_modules", modules=["yara", "dpapi"])
    assert "runs these 2 modules" in text
    assert text.index("dpapi") < text.index("yara")


def test_enrichment_modules_says_results_can_carry_other_names_and_how_to_find_them():
    text = render(READER, "enrichment_modules", modules=["yara", "dpapi"])
    assert "search_files(group_by=['enrichment_module'])" in text
    assert "not in this list" in text
    assert "valid module_name values" not in text  # the old, untrue claim that the list is complete


def test_enrichment_modules_names_no_tool_that_does_not_exist():
    from web_api.mcp.policy import TOOLS

    text = render(READER, "enrichment_modules", modules=["yara", "dpapi"])
    named = set(re.findall(r"\b([a-z]+_[a-z_]+)\(", text))
    assert named and named <= set(TOOLS)
    assert "run_enrichment" not in text


def test_enrichment_modules_can_check_one_name():
    assert "a module the enrichment service runs" in render(READER, "enrichment_modules", "yara")
    with pytest.raises(ToolError) as e:
        render(READER, "enrichment_modules", "titus")
    message = str(e.value)
    assert "'titus' is not a module the enrichment service runs" in message
    assert "may still have results" in message and "group_by=['enrichment_module']" in message
    assert "Unknown" not in message


def test_a_long_module_name_is_cut_in_the_error():
    with pytest.raises(ToolError) as e:
        render(READER, "enrichment_modules", "x" * 190)
    assert "x" * 70 not in str(e.value)


def test_enrichment_modules_when_the_service_is_down_is_a_clean_error():
    async def down():
        raise ToolError("The enrichment service is not available right now; try again later.")

    ctx = ReferenceContext(READER, down)
    with pytest.raises(ToolError, match="not available right now"):
        asyncio.run(reference.render_topic(ctx, "enrichment_modules"))


def test_the_real_module_source_turns_a_service_outage_into_a_tool_error(monkeypatch):
    from fastapi import HTTPException
    from web_api import main

    async def boom():
        raise HTTPException(status_code=503, detail="Enrichment service unavailable")

    monkeypatch.setattr(main, "list_enrichments", boom)
    with pytest.raises(ToolError, match="not available right now"):
        asyncio.run(reference._fetch_enrichment_modules())


def test_the_real_module_source_reads_the_route_answer(monkeypatch):
    from web_api import main

    async def answer():
        return {"modules": ["a", "b"]}

    monkeypatch.setattr(main, "list_enrichments", answer)
    assert asyncio.run(reference._fetch_enrichment_modules()) == ["a", "b"]


# --- extracted_data_kinds ---------------------------------------------------------------------------------------


def test_every_kind_is_listed_with_its_fields_and_filters():
    text = render(CREDS, "extracted_data_kinds")
    for kind, spec in EXTRACTED_DATA_KINDS.items():
        assert f"## {kind} (table {spec.table})" in text
    assert "decrypted_only" in text and "not_expired" in text
    assert "UNAVAILABLE" not in text


def test_kinds_needing_credentials_are_marked_unavailable_without_them():
    text = render(READER, "extracted_data_kinds")
    assert text.count("UNAVAILABLE to you: needs the credentials:ViewChromium permission.") == 4  # the chromium tables


def test_one_kind_and_an_unknown_kind():
    text = render(CREDS, "extracted_data_kinds", "browser_cookies")
    assert "chromium.cookies" in text and "chromium.logins" not in text
    with pytest.raises(ToolError, match=r"Unknown kind 'x'.*browser_logins"):
        render(CREDS, "extracted_data_kinds", "x")


def test_each_kinds_default_sort_is_its_first():
    for spec in EXTRACTED_DATA_KINDS.values():
        assert spec.sort and all(isinstance(s, str) for s in spec.sort)


# --- the registry in general ------------------------------------------------------------------------------------


def test_an_unknown_topic_lists_the_valid_ones_and_does_not_echo_a_long_value():
    with pytest.raises(ToolError) as e:
        render(READER, "x" * 500)
    assert "guide, enrichment_modules, decompilers, extracted_data_kinds" in str(e.value)
    assert len(str(e.value)) < 200


def test_a_blank_name_means_not_narrowed():
    assert render(READER, "guide", "  ") == render(READER, "guide")


def test_a_topic_is_cut_to_the_output_budget_with_a_hint(monkeypatch):
    monkeypatch.setenv("MCP_OUTPUT_CHAR_BUDGET", "1000")
    text = render(READER, "guide")
    assert len(text) <= 1000 and "[truncated:" in text and "Pass name to see one a section" in text


# --- the tool ---------------------------------------------------------------------------------------------------


@pytest.fixture
def client(monkeypatch):
    app, _ = build_app()

    async def modules():
        return ["yara", "pe_analysis"]

    monkeypatch.setattr(reference, "_fetch_enrichment_modules", modules)
    with TestClient(app, base_url="https://nemesis.example.com:7443") as c:
        yield c


@pytest.fixture
def tokens(monkeypatch):
    return Tokens().install(monkeypatch)


def ask(client, tokens, principal, arguments):
    return text_of(client.post("/mcp", json=call("get_reference", arguments), headers=headers(tokens.issue(principal))))


def test_the_tool_serves_each_topic(client, tokens):
    text, error = ask(client, tokens, READER, {"topic": "guide"})
    assert not error and "Nemesis" in text
    text, error = ask(client, tokens, READER, {"topic": "enrichment_modules"})
    assert not error and "pe_analysis" in text
    text, error = ask(client, tokens, READER, {"topic": "extracted_data_kinds", "name": "browser_logins"})
    assert not error and "chromium.logins" in text
    text, error = ask(client, tokens, READER, {"topic": "guide", "name": "polling"})
    assert not error and "created_after" in text


def test_the_tool_refuses_unknown_topics_and_bad_names(client, tokens):
    for arguments, expected in (
        ({"topic": "nope"}, "Valid topics"),
        ({"topic": "guide", "name": "nope"}, "Unknown section"),
        ({}, "topic"),
    ):
        text, error = ask(client, tokens, READER, arguments)
        assert error and expected in text


def test_the_tool_description_comes_from_the_registry(client, tokens):
    found = client.post(
        "/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers=headers(tokens.issue(READER))
    )
    assert "get_reference" in tool_names(found)
    tool = next(t for t in found.json()["result"]["tools"] if t["name"] == "get_reference")
    assert tool["description"] == reference.tool_description()
    assert "outputSchema" not in tool
    assert set(tool["inputSchema"]["properties"]) == {"topic", "name"}
    assert tool["inputSchema"]["required"] == ["topic"]
