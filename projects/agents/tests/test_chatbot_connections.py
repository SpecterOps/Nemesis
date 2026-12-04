"""The chatbot's toolsets for the asking user's connectors (agents.tasks.chatbot.connection_toolsets)."""

import asyncio
import threading
import time
from contextlib import AsyncExitStack

import httpx
import pytest
import uvicorn
from agents.tasks import chatbot
from agents.tasks.chatbot import ChatbotRequest, Connection, _connector_http_client_factory, connection_toolsets
from mcp.server.fastmcp import FastMCP
from pydantic import ValidationError
from pydantic_ai import Agent
from pydantic_ai.models.test import TestModel
from starlette.responses import JSONResponse, RedirectResponse

URL = "https://mcp.example.test/mcp"


@pytest.fixture(autouse=True)
def no_proxy_setting(monkeypatch):
    monkeypatch.delenv("CONNECTORS_PROXY_URL", raising=False)
    chatbot.cached_settings.cache_clear()
    yield
    chatbot.cached_settings.cache_clear()


# --- the HTTP client -----------------------------------------------------------------------------------------


def test_requests_ignore_the_environment_and_the_client_follows_no_redirects_whatever_the_transport_asks():
    client = _connector_http_client_factory(None)(headers={"X-A": "1"}, auth=None, follow_redirects=True)
    assert client.follow_redirects is False
    assert client.trust_env is False
    assert client.headers["X-A"] == "1"
    assert client.timeout.connect == 30.0


def test_the_transports_timeout_is_kept_when_it_gives_one():
    timeout = httpx.Timeout(30.0, read=7.0)
    assert _connector_http_client_factory(None)(timeout=timeout).timeout.read == 7.0


def test_requests_go_through_the_connectors_proxy_when_one_is_set(monkeypatch):
    monkeypatch.setenv("CONNECTORS_PROXY_URL", "http://connectors:secret@egress-proxy:3128")
    chatbot.cached_settings.cache_clear()
    seen = []
    real = chatbot._connector_http_client_factory
    monkeypatch.setattr(chatbot, "_connector_http_client_factory", lambda proxy: seen.append(proxy) or real(proxy))

    async def run():
        async with AsyncExitStack() as stack:
            await connection_toolsets([], stack)

    asyncio.run(run())
    assert seen == ["http://connectors:secret@egress-proxy:3128"]
    # and that is what the client is made with
    client = real("http://connectors:secret@egress-proxy:3128")()
    assert any(pattern.pattern == "all://" for pattern in client._mounts)


# --- against a real MCP server -------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def mcp_server():
    """An MCP server (streamable HTTP) that only answers the bearer token "alice-token". Yields its URL and the
    Authorization headers it was sent."""
    server_side = FastMCP("live", stateless_http=True, json_response=True)

    @server_side.tool()
    def whoami() -> str:
        """Who the server thinks is calling."""
        return "alice"

    inner, seen = server_side.streamable_http_app(), []

    async def app(scope, receive, send):
        if scope["type"] == "http":
            if scope["path"] == "/elsewhere":
                # The same server under another host name: another origin, as far as a client can tell
                port = scope["server"][1]
                await RedirectResponse(f"http://localhost:{port}/mcp", status_code=307)(scope, receive, send)
                return
            sent = dict(scope["headers"]).get(b"authorization", b"").decode()
            seen.append(sent)
            if sent != "Bearer alice-token":
                await JSONResponse({"error": "unauthorized"}, status_code=401)(scope, receive, send)
                return
        await inner(scope, receive, send)

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    assert server.started
    port = server.servers[0].sockets[0].getsockname()[1]
    yield f"http://127.0.0.1:{port}", seen
    server.should_exit = True
    thread.join(timeout=5)


def test_the_model_gets_a_connectors_tools_under_its_name_called_with_the_users_token(mcp_server):
    base, seen = mcp_server
    seen.clear()

    async def run():
        async with AsyncExitStack() as stack:
            toolsets = await connection_toolsets(
                [Connection(name="graph", url=f"{base}/mcp", token="alice-token")], stack
            )
            assert len(toolsets) == 1
            return await Agent(TestModel(), toolsets=toolsets).run("who am i")

    result = asyncio.run(run())
    parts = [part for message in result.all_messages() for part in message.parts]
    assert {part.tool_name for part in parts if hasattr(part, "tool_name")} == {"graph_whoami"}
    assert "alice" in [part.content for part in parts if type(part).__name__ == "ToolReturnPart"]
    assert set(seen) == {"Bearer alice-token"}


def test_a_connector_that_refuses_the_token_is_left_out_and_the_others_still_work(mcp_server, monkeypatch):
    base, _ = mcp_server
    logged = []
    monkeypatch.setattr(chatbot.logger, "warning", lambda *args, **kwargs: logged.append((args, kwargs)))

    async def run():
        async with AsyncExitStack() as stack:
            toolsets = await connection_toolsets(
                [
                    Connection(name="refused", url=f"{base}/mcp", token="wrong-token"),
                    Connection(name="down", url="http://127.0.0.1:9/mcp", token="alice-token"),
                    Connection(name="graph", url=f"{base}/mcp", token="alice-token"),
                ],
                stack,
            )
            return [toolset.prefix for toolset in toolsets]

    assert asyncio.run(run()) == ["graph"]
    assert [kwargs["connector"] for _, kwargs in logged] == ["refused", "down"]
    assert "wrong-token" not in str(logged) and "alice-token" not in str(logged)


def test_a_redirect_to_another_origin_is_not_followed_so_the_token_stays_with_the_connector(mcp_server):
    base, seen = mcp_server
    seen.clear()

    async def run():
        async with AsyncExitStack() as stack:
            return await connection_toolsets(
                [Connection(name="graph", url=f"{base}/elsewhere", token="alice-token")], stack
            )

    assert asyncio.run(run()) == []
    assert seen == []  # nothing, and so no token, was sent to where the redirect led


# --- the request ---------------------------------------------------------------------------------------------


def test_a_request_has_no_connections_unless_given():
    assert ChatbotRequest(message="hi").connections == []


def test_a_connections_token_does_not_appear_when_the_request_is_printed():
    request = ChatbotRequest(message="hi", connections=[{"name": "graph", "url": URL, "token": "user-token"}])
    assert "user-token" not in repr(request) and "user-token" not in str(request.model_dump())


@pytest.mark.parametrize("name", ["", "Graph", "a b", "-x", "x" * 65])
def test_a_connection_name_must_be_usable_as_a_tool_prefix(name):
    with pytest.raises(ValidationError):
        Connection(name=name, url=URL, token="t")


# --- the Nemesis data tools keep to the active project ------------------------------------------------------


@pytest.fixture(scope="module")
def data_server():
    """A stand-in for the Nemesis data tools: one tool that reports the arguments it was called with."""
    server_side = FastMCP("data", stateless_http=True, json_response=True)

    @server_side.tool()
    def count_files(source: str | None = None, active_project: str | None = None) -> str:
        return f"source={source} active_project={active_project}"

    app = server_side.streamable_http_app()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.01)
    port = server.servers[0].sockets[0].getsockname()[1]
    yield f"http://127.0.0.1:{port}/mcp"
    server.should_exit = True
    thread.join(timeout=5)


def _ask(url, project, args):
    """Run an agent whose model calls count_files with ARGS; return the tool's answer and the schema it saw."""
    seen = {}

    async def run():
        toolset = chatbot.nemesis_data_toolset(url, project)
        model = TestModel(call_tools=["count_files"])
        agent = Agent(model, toolsets=[toolset])
        model_args = args

        # TestModel makes up arguments from the schema; pin them so the test says what the model "sent"
        original = model.gen_tool_args

        def pinned(tool_def):
            seen["schema"] = tool_def.parameters_json_schema
            return dict(model_args) if model_args is not None else original(tool_def)

        model.gen_tool_args = pinned
        result = await agent.run("how many files?")
        return result.output

    output = asyncio.run(run())
    return output, seen["schema"]


def test_the_data_tools_answer_from_the_active_project_whatever_the_model_sends(data_server):
    output, schema = _ask(data_server, "alpha", {"source": "host1", "active_project": "beta"})
    assert "source=host1 active_project=alpha" in output
    assert "active_project" not in schema["properties"]  # the model is never offered it


def test_without_an_active_project_the_model_cannot_set_one_either(data_server):
    output, _ = _ask(data_server, None, {"active_project": "beta"})
    assert "active_project=None" in output


def test_web_api_names_the_project_in_the_request():
    assert ChatbotRequest(message="hi", project="alpha").project == "alpha"
    assert ChatbotRequest(message="hi").project is None
    with pytest.raises(ValidationError):
        ChatbotRequest(message="hi", project="")
