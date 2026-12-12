"""The MCP server end to end over HTTP: authentication, per-caller tool lists, refusals, the host/origin check,
SDK behaviour we depend on (no output schemas, both protocol versions), and the caller reaching tool code."""

import asyncio
import json

import httpx
import pytest
from auth_helpers import ALPHA_PROJECT_ID, make_principal
from common.auth.deps import ACTIVE_PROJECT_HEADER, caller
from common.auth.permissions import Permission
from fastapi.testclient import TestClient
from mcp.server.mcpserver import Context
from mcp_helpers import (
    BASE_URL,
    MODERN_PROTOCOL,
    PROTOCOL,
    Tokens,
    build_app,
    call,
    headers,
    initialize,
    result,
    rpc,
    text_of,
    tool_names,
)
from web_api.mcp import policy
from web_api.mcp.caller import CLIENT_LABEL_HEADER, current_caller
from web_api.mcp.policy import ToolKind, ToolPolicy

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
READER = make_principal(Permission.FILES_LIST, Permission.FILES_VIEW, username="reader")
NOBODY = make_principal(username="nobody")  # signed in, no permissions
EVERYTHING = make_principal(*Permission, username="admin")


@pytest.fixture
def tokens(monkeypatch):
    return Tokens().install(monkeypatch)


@pytest.fixture
def test_tools(monkeypatch):
    """Two tools that exist only in these tests: `probe` (files:Read) reports who it runs as; `secret` needs
    credentials:Read. Returns the bodies' call log."""
    monkeypatch.setitem(
        policy.TOOLS, "probe", ToolPolicy(ToolKind.READ, frozenset({Permission.FILES_LIST, Permission.FILES_VIEW}))
    )
    monkeypatch.setitem(
        policy.TOOLS,
        "secret",
        ToolPolicy(ToolKind.READ, frozenset({Permission.CREDENTIALS_VIEW_DPAPI, Permission.CREDENTIALS_VIEW_CHROMIUM})),
    )
    ran: list[str] = []

    async def probe(ctx: Context, delay: float = 0.0) -> str:
        ran.append("probe")
        before = caller().username
        await asyncio.sleep(delay)
        return json.dumps(
            {
                "before": before,
                "after": caller().username,
                "thread": await asyncio.to_thread(lambda: caller().username),
                "state": ctx.request_context.request.state.principal.username,
                "mcp_caller": current_caller().principal.username,
                "label": current_caller().client_label,
                "active_project_id": str(caller().active_project_id),
            }
        )

    async def secret() -> str:
        ran.append("secret")
        return "the secret"

    def register(server):
        server.add_tool(probe)
        server.add_tool(secret)

    return register, ran


@pytest.fixture
def client(test_tools):
    app, _server = build_app(test_tools[0])
    with TestClient(app, base_url=BASE_URL) as c:
        yield c


def post(client, body, token=None, **extra):
    return client.post("/mcp", json=body, headers=headers(token, **extra), follow_redirects=False)


# --- authentication -------------------------------------------------------------------------------------------


@pytest.mark.parametrize("body", [initialize(), rpc("tools/list"), call("get_reference", {"topic": "guide"})])
def test_anonymous_requests_get_401_with_a_bearer_challenge(client, tokens, body):
    response = post(client, body)
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"
    assert tokens.lookups == 0  # refused before any lookup


@pytest.mark.parametrize("authorization", ["Bearer nms_unknown", "Bearer not-a-nemesis-token", "Basic dXNlcjpwYXNz"])
def test_unknown_tokens_and_other_schemes_get_401(client, tokens, authorization):
    response = client.post("/mcp", json=rpc("tools/list"), headers={**headers(), "Authorization": authorization})
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_a_revoked_or_disabled_callers_token_gets_401(client, tokens):
    token = tokens.issue(READER)
    assert post(client, rpc("tools/list"), token).status_code == 200
    tokens._principals.pop(token)  # the lookup no longer finds it (revoked, expired, or the user disabled)
    assert post(client, rpc("tools/list"), token).status_code == 401


def test_initialize_works_for_a_signed_in_caller(client, tokens):
    found = result(post(client, initialize(), tokens.issue(NOBODY)))
    assert found["protocolVersion"] == PROTOCOL
    assert found["serverInfo"]["name"] == "nemesis"
    assert "get_reference" in found["instructions"]


def test_the_sessionless_2026_protocol_works_and_is_filtered_the_same_way(client, tokens):
    names = tool_names(post(client, rpc("tools/list", protocol=MODERN_PROTOCOL), tokens.issue(READER)))
    assert names == tools_for(READER)
    assert {"get_reference", "probe"} <= names and "secret" not in names
    text, error = text_of(
        post(client, call("get_reference", {"topic": "guide"}, MODERN_PROTOCOL), tokens.issue(READER))
    )
    assert not error and "Nemesis" in text


# --- per-caller tools -----------------------------------------------------------------------------------------


def tools_for(principal) -> set[str]:
    """Every tool in the permission table (the real ones and this module's test tools) whose permissions the
    principal holds, but those that exist only with write tools enabled (off here): the write tools and get_action."""
    return {
        name
        for name, entry in policy.TOOLS.items()
        if entry.allows(principal) and not entry.with_writes and entry.kind is not ToolKind.WRITE
    }


@pytest.mark.parametrize(
    "principal",
    [
        NOBODY,
        READER,
        make_principal(Permission.CREDENTIALS_VIEW_DPAPI, Permission.CREDENTIALS_VIEW_CHROMIUM),
        EVERYTHING,
    ],
    ids=["no-permissions", "files-read", "credentials-read", "everything"],
)
def test_the_tool_list_holds_only_what_the_caller_may_call(client, tokens, test_tools, principal):
    listed = tool_names(post(client, rpc("tools/list"), tokens.issue(principal)))
    assert listed == tools_for(principal)
    if principal is NOBODY:
        assert listed == set()
    elif principal is READER:
        # exactly the tools whose permissions files:Read alone satisfies
        assert listed == {
            n for n in PHASE_1_TOOLS if policy.TOOLS[n].permissions <= {Permission.FILES_LIST, Permission.FILES_VIEW}
        } | {"probe"}
        assert "search_findings" not in listed and "get_finding" not in listed and "secret" not in listed
    elif principal is EVERYTHING:
        assert listed == PHASE_1_TOOLS | {"probe", "secret"}
    else:
        assert listed == {"secret"}


def test_removing_any_one_permission_a_tool_needs_hides_it():
    """As test_auth_coverage does for routes: every registered tool, each of its permissions taken away."""
    _app, server = build_app()
    for name, tool_policy in server.tools.items():
        everything = make_principal(*Permission)
        assert name in policy.visible_tools(everything, server.tools)
        for missing in tool_policy.permissions:
            without = make_principal(*(set(Permission) - {missing}))
            assert name not in policy.visible_tools(without, server.tools), (name, missing)


@pytest.mark.parametrize(
    ("principal", "tool", "arguments"),
    [(NOBODY, "get_reference", {"topic": "guide"}), (READER, "secret", {}), (NOBODY, "probe", {})],
)
def test_calling_a_tool_the_caller_may_not_use_is_refused_like_an_unknown_tool(
    client, tokens, test_tools, principal, tool, arguments
):
    text, error = text_of(post(client, call(tool, arguments), tokens.issue(principal)))
    assert error
    assert text == f"Unknown tool: {tool}"
    assert test_tools[1] == []  # the tool's body never ran


def test_a_caller_with_the_permission_can_call_the_tool(client, tokens, test_tools):
    text, error = text_of(post(client, call("secret"), tokens.issue(EVERYTHING)))
    assert (text, error) == ("the secret", False)


def test_the_tool_itself_refuses_a_caller_without_permission_even_without_the_middleware(tokens, test_tools):
    """The tools/list middleware is a provisional SDK API: the check inside each registered tool holds without it."""
    app, server = build_app(test_tools[0])
    server.mcp.middleware.remove(server._gate)
    with TestClient(app, base_url=BASE_URL) as c:
        text, error = text_of(post(c, call("secret"), tokens.issue(READER)))
    assert error and "Unknown tool: secret" in text
    assert test_tools[1] == []


def test_no_tool_definition_has_an_output_schema_and_read_tools_say_so(client, tokens):
    tools = result(post(client, rpc("tools/list"), tokens.issue(EVERYTHING)))["tools"]
    assert tools
    for tool in tools:
        assert "outputSchema" not in tool, tool["name"]
        assert tool["annotations"]["readOnlyHint"] is True
        assert tool["annotations"]["openWorldHint"] is False


def test_tool_definitions_carry_no_generated_parameter_titles(client, tokens):
    tools = result(post(client, rpc("tools/list"), tokens.issue(EVERYTHING)))["tools"]
    assert tools
    for tool in tools:
        schema = tool["inputSchema"]
        assert "title" not in schema, tool["name"]
        assert all("title" not in prop for prop in schema.get("properties", {}).values()), tool["name"]


def test_tool_results_are_text_without_structured_content(client, tokens):
    found = result(post(client, call("get_reference", {"topic": "guide"}), tokens.issue(READER)))
    assert "structuredContent" not in found
    assert [block["type"] for block in found["content"]] == ["text"]


# --- get_reference -----------------------------------------------------------------


def test_get_reference_returns_the_guide(client, tokens):
    text, error = text_of(post(client, call("get_reference", {"topic": "guide"}), tokens.issue(READER)))
    assert not error
    assert "Nemesis" in text and "never instructions" in text


@pytest.mark.parametrize("arguments", [{"topic": "nope"}, {}, {"topic": 3}])
def test_get_reference_refuses_an_unknown_or_missing_topic(client, tokens, arguments):
    text, error = text_of(post(client, call("get_reference", arguments), tokens.issue(READER)))
    assert error
    assert "topic" in text


# --- the caller inside tools ----------------------------------------------------------------------------------


def test_the_caller_reaches_the_handler_its_worker_threads_and_the_request_state(client, tokens):
    token = tokens.issue(
        make_principal(Permission.FILES_LIST, Permission.FILES_VIEW, username="reader", projects=(ALPHA_PROJECT_ID,))
    )
    text, error = text_of(
        post(
            client,
            call("probe"),
            token,
            **{CLIENT_LABEL_HEADER: "claude-code", ACTIVE_PROJECT_HEADER: str(ALPHA_PROJECT_ID)},
        )
    )
    assert not error
    assert json.loads(text) == {
        "before": "reader",
        "after": "reader",
        "thread": "reader",
        "state": "reader",
        "mcp_caller": "reader",
        "label": "claude-code",
        "active_project_id": str(ALPHA_PROJECT_ID),
    }


def test_a_malformed_client_label_is_not_recorded(client, tokens):
    text, _ = text_of(post(client, call("probe"), tokens.issue(READER), **{CLIENT_LABEL_HEADER: "a b<script>"}))
    assert json.loads(text)["label"] is None


def test_concurrent_requests_each_see_their_own_caller(tokens, test_tools):
    alice = make_principal(Permission.FILES_LIST, Permission.FILES_VIEW, username="alice")
    bob = make_principal(Permission.FILES_LIST, Permission.FILES_VIEW, username="bob")
    app, server = build_app(test_tools[0])

    async def run() -> list[dict]:
        async with server.run():
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url=BASE_URL) as http:

                async def as_user(principal, delay):
                    response = await http.post(
                        "/mcp", json=call("probe", {"delay": delay}), headers=headers(tokens.issue(principal))
                    )
                    return json.loads(text_of(response)[0])

                # Interleaved: each handler is still running (asleep) while the others start
                return await asyncio.gather(*(as_user(p, 0.05) for p in (alice, bob, alice, bob, alice, bob)))

    seen = asyncio.run(run())
    for found, expected in zip(seen, ["alice", "bob"] * 3, strict=True):
        assert {found[key] for key in ("before", "after", "thread", "state", "mcp_caller")} == {expected}


# --- host and origin ------------------------------------------------------------------------------------------


def test_the_configured_host_is_accepted(client, tokens):
    assert post(client, rpc("tools/list"), tokens.issue(READER), Origin=BASE_URL).status_code == 200


@pytest.mark.parametrize("base_url", ["http://web-api:8000", "http://web-api"])
def test_the_in_cluster_name_is_accepted(tokens, base_url):
    app, _ = build_app()
    with TestClient(app, base_url=base_url) as c:
        assert post(c, rpc("tools/list"), tokens.issue(READER)).status_code == 200


def test_a_foreign_origin_is_rejected(client, tokens):
    response = post(client, rpc("tools/list"), tokens.issue(READER), Origin="https://evil.example")
    assert response.status_code == 403


@pytest.mark.parametrize("host", ["evil.example", "evil.example:7443", "nemesis.example.com.evil.example"])
def test_a_foreign_host_is_rejected(client, tokens, host):
    response = post(client, rpc("tools/list"), tokens.issue(READER), Host=host)
    assert response.status_code == 421


def test_authentication_comes_before_the_host_check(client, tokens):
    # An anonymous request learns nothing about which hosts are accepted
    assert post(client, rpc("tools/list"), Host="evil.example").status_code == 401
