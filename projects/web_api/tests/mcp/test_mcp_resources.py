"""nemesis://<topic> resources: generated from reference.TOPICS, listed and read per caller, within the budget."""

from dataclasses import replace

import pytest
from auth_helpers import make_principal
from common.auth.permissions import Permission
from fastapi.testclient import TestClient
from mcp_helpers import BASE_URL, Tokens, build_app, headers, result, rpc
from web_api.mcp import reference, resources
from web_api.mcp.policy import may_call

READER = make_principal(Permission.FILES_LIST, Permission.FILES_VIEW, username="reader")
NOBODY = make_principal(username="nobody")
# The built-in Operator role's kind of caller: may read files, findings and credentials, may not approve MCP writes
OPERATOR = make_principal(
    Permission.FILES_LIST,
    Permission.FILES_VIEW,
    Permission.FINDINGS_LIST,
    Permission.FINDINGS_VIEW,
    Permission.CREDENTIALS_VIEW_DPAPI,
    Permission.CREDENTIALS_VIEW_CHROMIUM,
    username="operator",
)
EVERYTHING = make_principal(*Permission, username="admin")
# The topics every deployment has (the agents topic needs the LLM services: its own tests below)
BASE_TOPICS = [name for name in reference.TOPICS if name != "agents"]
AGENTS = {
    "agents": [
        {
            "name": "text-summarizer",
            "display_name": "Text summarizer",
            "description": "Summarizes a file's text.",
            "input_kind": "object_id",
            "input": {"required": {"object_id": "a file's object_id"}, "optional": {}},
            "run_permission": "assistants:RunAnalysis",
            "enabled": True,
            "paused": False,
            "runnable_in": [],
        }
    ],
    "working_project_id": None,
}


@pytest.fixture
def tokens(monkeypatch):
    return Tokens().install(monkeypatch)


@pytest.fixture(autouse=True)
def offline_sources(monkeypatch):
    """The topics' live data (file-enrichment service, catalog) replaced by fixed values."""

    async def modules():
        return ["pe", "dpapi"]

    monkeypatch.setattr(reference, "_fetch_enrichment_modules", modules)

    async def decompilers():
        return [{"name": "ilspy", "display_name": "ILSpy", "formats": ["pe"], "available": True}]

    monkeypatch.setattr(reference, "_fetch_decompilers", decompilers)

    async def agents(principal):
        return AGENTS

    monkeypatch.setattr(reference, "_fetch_agents", agents)
    # Without the LLM services unless a test says otherwise (the agents topic)
    monkeypatch.setattr(reference, "llm_configured", lambda: False)


@pytest.fixture
def client():
    app, _server = build_app()
    with TestClient(app, base_url=BASE_URL) as c:
        yield c


def post(client, tokens, principal, method, params=None):
    return client.post("/mcp", json=rpc(method, params), headers=headers(tokens.issue(principal)))


def listed(client, tokens, principal) -> set[str]:
    return {r["uri"] for r in result(post(client, tokens, principal, "resources/list"))["resources"]}


def expected(principal) -> set[str]:
    """The topics' resources, for a caller who may call get_reference (the same text), the topics it may read."""
    if not may_call(principal, "get_reference"):
        return set()
    return {resources.topic_uri(name) for name in reference.topic_names(principal)}


@pytest.mark.parametrize("llm", [False, True])
def test_every_topic_is_a_resource_named_like_it(monkeypatch, llm):
    """The agents topic only while the LLM services are configured, like run_agent."""
    monkeypatch.setattr(reference, "llm_configured", lambda: llm)
    _app, server = build_app()
    assert server.resources == {resources.topic_uri(name): name for name in reference.configured_topics()}
    assert ("nemesis://agents" in server.resources) is llm
    assert all(uri.startswith("nemesis://") for uri in server.resources)


@pytest.mark.parametrize("principal", [NOBODY, READER, EVERYTHING], ids=["nobody", "reader", "everything"])
def test_the_list_holds_the_topics_the_caller_may_read(client, tokens, principal):
    found = listed(client, tokens, principal)
    assert found == expected(principal)


def test_every_topic_is_listed_for_a_reader_and_none_for_an_outsider(client, tokens):
    assert {"nemesis://guide", "nemesis://enrichment_modules", "nemesis://decompilers"} <= listed(
        client, tokens, READER
    )
    assert "nemesis://decompilers" not in listed(client, tokens, NOBODY)


def test_the_list_stays_minimal(client, tokens):
    found = result(post(client, tokens, EVERYTHING, "resources/list"))["resources"]
    for entry in found:
        assert set(entry) <= {"uri", "name", "description", "mimeType"}
    assert result(post(client, tokens, EVERYTHING, "resources/templates/list"))["resourceTemplates"] == []


@pytest.mark.parametrize("topic", BASE_TOPICS)
def test_each_topic_reads_as_get_reference_serves_it(client, tokens, topic):
    contents = result(post(client, tokens, EVERYTHING, "resources/read", {"uri": f"nemesis://{topic}"}))["contents"]
    assert len(contents) == 1 and contents[0]["uri"] == f"nemesis://{topic}"
    ctx = reference.default_context(EVERYTHING)
    import asyncio

    assert contents[0]["text"] == asyncio.run(reference.render_topic(ctx, topic, None))


@pytest.mark.parametrize(
    "uri", ["nemesis://nope", "nemesis://", "file:///etc/passwd", "nemesis://guide/../decompilers", ""]
)
def test_an_unknown_resource_is_refused(client, tokens, uri):
    response = post(client, tokens, EVERYTHING, "resources/read", {"uri": uri})
    body = response.json()
    assert "result" not in body and body["error"]["message"] == "Unknown resource"


@pytest.fixture
def guide_for_leads_only(monkeypatch):
    """The guide topic made readable only with mcp:ApproveActions (a Lead's), as a topic gated per caller would be."""
    gated = replace(
        reference.TOPICS["guide"], available=lambda principal: principal.has(Permission.MCP_APPROVE_ACTIONS)
    )
    monkeypatch.setitem(reference.TOPICS, "guide", gated)


def test_a_resource_the_caller_may_not_read_is_refused_like_an_unknown_one(client, tokens, guide_for_leads_only):
    denied = post(client, tokens, READER, "resources/read", {"uri": "nemesis://guide"}).json()
    unknown = post(client, tokens, READER, "resources/read", {"uri": "nemesis://nope"}).json()
    assert denied["error"]["message"] == unknown["error"]["message"] == "Unknown resource"
    assert "Nemesis" not in str(denied)


@pytest.mark.parametrize(
    ("principal", "shown"),
    [
        (NOBODY, set()),
        (OPERATOR, {"guide", "enrichment_modules", "decompilers", "extracted_data_kinds"}),
    ],
    ids=["outsider", "operator"],
)
def test_resources_are_listed_like_the_get_reference_tool_and_its_topics(client, tokens, principal, shown):
    assert listed(client, tokens, principal) == {resources.topic_uri(t) for t in shown}


@pytest.mark.parametrize("topic", BASE_TOPICS)
def test_a_caller_without_get_reference_reads_no_resource_and_is_told_it_is_unknown(client, tokens, topic):
    # The outsider has no permissions: no tools, so no resources either; the refusal is the unknown-resource one
    body = post(client, tokens, NOBODY, "resources/read", {"uri": f"nemesis://{topic}"}).json()
    assert "result" not in body and body["error"]["message"] == "Unknown resource"


@pytest.mark.parametrize(("principal", "readable"), [(OPERATOR, False), (EVERYTHING, True)], ids=["operator", "admin"])
def test_a_gated_resource_is_listed_and_read_only_by_callers_its_topic_allows(
    client, tokens, guide_for_leads_only, principal, readable
):
    body = post(client, tokens, principal, "resources/read", {"uri": "nemesis://guide"}).json()
    assert (resources.topic_uri("guide") in listed(client, tokens, principal)) is readable
    if readable:
        assert "Nemesis" in body["result"]["contents"][0]["text"]
    else:
        assert body["error"]["message"] == "Unknown resource"
    modules = post(client, tokens, principal, "resources/read", {"uri": "nemesis://enrichment_modules"}).json()
    assert "pe" in modules["result"]["contents"][0]["text"]


def test_a_resource_read_without_a_token_is_401(client):
    assert client.post("/mcp", json=rpc("resources/list"), headers=headers()).status_code == 401


def test_a_resource_respects_the_output_budget(client, tokens, monkeypatch):
    monkeypatch.setenv("MCP_OUTPUT_CHAR_BUDGET", "1000")
    text = result(post(client, tokens, EVERYTHING, "resources/read", {"uri": "nemesis://guide"}))["contents"][0]["text"]
    assert len(text) <= 1000 and "truncated" in text


def test_a_topic_that_fails_is_an_error_not_a_crash(client, tokens, monkeypatch):
    from mcp.server.mcpserver.exceptions import ToolError

    async def down():
        raise ToolError("The enrichment service is not available right now; try again later.")

    monkeypatch.setattr(reference, "_fetch_enrichment_modules", down)
    body = post(client, tokens, READER, "resources/read", {"uri": "nemesis://enrichment_modules"}).json()
    assert "not available" in body["error"]["message"]


def test_with_the_llm_configured_the_agents_topic_is_a_resource_for_who_may_run_agents(monkeypatch, tokens):
    monkeypatch.setattr(reference, "llm_configured", lambda: True)
    app, _server = build_app()
    with TestClient(app, base_url=BASE_URL) as client:
        assert "nemesis://agents" in listed(client, tokens, EVERYTHING)
        assert "nemesis://agents" not in listed(client, tokens, READER)  # no assistants run permission
        contents = result(post(client, tokens, EVERYTHING, "resources/read", {"uri": "nemesis://agents"}))["contents"]
        assert "## text-summarizer" in contents[0]["text"]
        denied = post(client, tokens, READER, "resources/read", {"uri": "nemesis://agents"}).json()
        assert denied["error"]["message"] == "Unknown resource"
