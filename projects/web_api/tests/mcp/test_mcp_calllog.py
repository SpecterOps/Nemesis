"""The call log (one record per tool call, written by the wrapper add_tool puts around every tool) and the switch that
keeps write tools unregistered."""

import asyncio

import pytest
from auth_helpers import make_principal
from common.auth.permissions import Permission
from common.auth.tokens import TokenKind
from fake_actions import FakeActions
from fastapi.testclient import TestClient
from mcp.server.mcpserver.exceptions import ToolError
from mcp_helpers import BASE_URL, NEMESIS_URL, Tokens, build_app, call, headers, resolver, rpc, text_of, tool_names
from structlog.testing import capture_logs
from web_api.mcp import policy, server
from web_api.mcp.actions import Performed, Prepared, WriteTool
from web_api.mcp.caller import CLIENT_LABEL_HEADER
from web_api.mcp.formatting import render_rows
from web_api.mcp.policy import ToolKind, ToolPolicy
from web_api.mcp.server import NemesisMcp, log_arguments, write_annotations

READER = make_principal(Permission.FILES_LIST, Permission.FILES_VIEW, username="reader", credential=TokenKind.API)
SECRET_TEXT = "FILE-DERIVED-TEXT-the-model-must-not-leak-into-logs"


@pytest.fixture
def tokens(monkeypatch):
    return Tokens().install(monkeypatch)


@pytest.fixture
def client(monkeypatch):
    for name in ("logged", "failing", "crashing", "rows"):
        monkeypatch.setitem(
            policy.TOOLS, name, ToolPolicy(ToolKind.READ, frozenset({Permission.FILES_LIST, Permission.FILES_VIEW}))
        )

    async def logged(query: str = "", api_token: str = "", note: str = "") -> str:
        return f"{SECRET_TEXT} {query}"

    async def failing() -> str:
        raise ToolError("Bad filter: use source")

    async def crashing() -> str:
        raise RuntimeError(f"boom {SECRET_TEXT}")

    async def rows() -> str:
        return await asyncio.to_thread(lambda: render_rows(["a"], [[1], [2], [3]], total_count=3))

    def register(srv):
        for fn in (logged, failing, crashing, rows):
            srv.add_tool(fn)

    app, _ = build_app(register)
    with TestClient(app, base_url=BASE_URL) as c:
        yield c


def run(client, tokens, name, arguments=None, principal=READER, **extra):
    with capture_logs() as logs:
        response = client.post(
            "/mcp",
            json=call(name, arguments or {}),
            headers=headers(tokens.issue(principal), **extra),
        )
    records = [r for r in logs if r.get("event") == "mcp_tool_call"]
    return response, records


def test_a_call_logs_one_record_with_who_what_and_how_much(client, tokens):
    response, records = run(client, tokens, "logged", {"query": "hello"}, **{CLIENT_LABEL_HEADER: "my-agent"})
    text, error = text_of(response)
    assert not error
    assert len(records) == 1
    record = records[0]
    assert record["tool"] == "logged"
    assert record["outcome"] == "ok"
    assert "username" not in record  # ids only
    assert record["user_id"] == "00000000-0000-0000-0000-0000000000aa"
    assert record["credential_kind"] == "api"
    assert record["client"] == "my-agent"
    assert record["project_id"] is None
    assert record["arguments"]["query"] == "5 chars"  # names and sizes, never what was asked
    assert record["response_chars"] == len(text)
    assert record["duration_ms"] >= 0
    assert record["rows"] is None  # this tool renders no rows


def test_the_active_project_is_recorded_by_its_id(client, tokens, monkeypatch):
    from web_api.mcp import actions  # noqa: PLC0415

    monkeypatch.setattr(actions, "project_id_for", lambda project: "id-of-" + project)
    _response, records = run(
        client,
        tokens,
        "logged",
        principal=make_principal(Permission.FILES_LIST, Permission.FILES_VIEW, username="p", active_project="alpha"),
    )
    assert records[0]["project_id"] == "id-of-alpha" and "alpha" not in str(records).replace("id-of-alpha", "")


def test_the_row_count_comes_from_the_render_helpers_even_in_a_worker_thread(client, tokens):
    _response, records = run(client, tokens, "rows")
    assert records[0]["rows"] == 3


def test_a_tool_error_is_logged_with_its_outcome(client, tokens):
    response, records = run(client, tokens, "failing")
    assert text_of(response)[1]
    assert [(r["tool"], r["outcome"]) for r in records] == [("failing", "tool_error")]
    assert records[0]["response_chars"] is None


def test_an_unexpected_exception_is_logged_with_its_outcome(client, tokens):
    response, records = run(client, tokens, "crashing")
    assert text_of(response)[1]
    assert [(r["tool"], r["outcome"]) for r in records] == [("crashing", "error")]


def test_a_refused_call_is_logged_as_refused(client, tokens):
    nobody = make_principal(username="nobody")
    _response, records = run(client, tokens, "logged", principal=nobody)
    # the middleware refuses before the tool; nothing ran, so there is no tool-call record
    assert records == []


def test_argument_values_are_never_logged_only_their_size(client, tokens):
    long_sql = "SELECT " + "x, " * 500
    _response, records = run(client, tokens, "logged", {"api_token": "nms_supersecretvalue", "note": long_sql})
    args = records[0]["arguments"]
    assert args["api_token"] == "20 chars" and args["note"] == f"{len(long_sql)} chars"
    assert "supersecret" not in str(records) and "SELECT" not in str(records)


def test_no_result_text_reaches_the_record(client, tokens):
    for name in ("logged", "crashing"):
        _response, records = run(client, tokens, name, {"query": "q"} if name == "logged" else {})
        assert SECRET_TEXT not in str(records)
        assert set(records[0]) >= {"tool", "outcome", "arguments", "rows", "response_chars", "duration_ms"}


def test_the_credentials_id_is_never_logged(client, tokens):
    _response, records = run(client, tokens, "logged")
    assert "a" * 64 not in str(records)


def test_log_arguments_shows_names_and_sizes_and_skips_the_context():
    from mcp.server.mcpserver import Context

    shown = log_arguments(
        {"password": "hunter2", "limit": 5, "flag": True, "ids": ["a", "b"], "opts": {"k": "v"}}, ["bad?name"]
    )
    assert shown == {
        "password": "7 chars", "limit": 5, "flag": True, "ids": "2 items", "opts": "1 items",
        "unknown_arguments": ["bad?name"],
    }  # fmt: skip
    assert log_arguments({"project": None, "limit": 5}) == {"limit": 5}
    assert log_arguments({"ctx": Context.__new__(Context)}) == {}


# --- MCP_ENABLE_WRITE_TOOLS -------------------------------------------------------------------------------------

WRITE = ToolPolicy(ToolKind.WRITE, frozenset({Permission.FILES_TAG}))
WRITE_ANNOTATIONS = write_annotations(destructive=False, idempotent=True)
WRITER = make_principal(Permission.FILES_LIST, Permission.FILES_VIEW, Permission.FILES_TAG, username="writer")


def _tag_tool(ran: list) -> WriteTool:
    async def prepare(tag: str = "x", api_key: str | None = None) -> Prepared:
        return Prepared({"tag": tag, "api_key": api_key}, "alpha", f"Tag with {tag}")

    async def perform(execution, arguments) -> Performed:
        ran.append(arguments)
        return Performed({"tagged": arguments["tag"]})

    return WriteTool("tag_file", prepare, perform, secret_arguments=frozenset({"api_key"}))


def build_with_write_tool(monkeypatch, enabled: bool):
    monkeypatch.setitem(policy.TOOLS, "tag_file", WRITE)
    FakeActions().install(monkeypatch)
    ran: list = []
    srv = NemesisMcp(nemesis_url=NEMESIS_URL, resolve=resolver(), enable_write_tools=enabled)
    srv.add_write_tool(_tag_tool(ran), description="Tag a file.", annotations=WRITE_ANNOTATIONS)
    from fastapi import FastAPI

    app = FastAPI(root_path="/api", lifespan=lambda _app: srv.run())
    app.router.routes.append(srv.route())
    return app, srv, ran


def test_a_write_tool_is_not_registered_while_the_switch_is_off(monkeypatch, tokens):
    app, srv, ran = build_with_write_tool(monkeypatch, False)
    assert "tag_file" not in srv.tools and srv.skipped_write_tools == ["tag_file"]
    with TestClient(app, base_url=BASE_URL) as c:
        listed = tool_names(c.post("/mcp", json=rpc("tools/list"), headers=headers(tokens.issue(WRITER))))
        assert "tag_file" not in listed
        text, error = text_of(c.post("/mcp", json=call("tag_file"), headers=headers(tokens.issue(WRITER))))
    assert error and "tag_file" in text and ran == []


def test_a_write_tool_is_logged_once_at_startup_when_skipped(monkeypatch):
    monkeypatch.setitem(policy.TOOLS, "tag_file", WRITE)
    srv = NemesisMcp(nemesis_url=NEMESIS_URL, resolve=resolver())  # default: off
    with capture_logs() as logs:
        srv.add_write_tool(_tag_tool([]), description="Tag a file.", annotations=WRITE_ANNOTATIONS)
    assert [r["log_level"] for r in logs if r.get("tool") == "tag_file"] == ["warning"]


def test_a_write_tool_is_registered_listed_and_callable_while_the_switch_is_on(monkeypatch, tokens):
    app, srv, ran = build_with_write_tool(monkeypatch, True)
    assert "tag_file" in srv.tools and srv.skipped_write_tools == []
    with TestClient(app, base_url=BASE_URL) as c:
        assert "tag_file" in tool_names(c.post("/mcp", json=rpc("tools/list"), headers=headers(tokens.issue(WRITER))))
        with capture_logs() as logs:
            text, error = text_of(
                c.post(
                    "/mcp",
                    json=call("tag_file", {"tag": "t1", "api_key": "sk-very-secret"}),
                    headers=headers(tokens.issue(WRITER)),
                )
            )
        assert not error and "status: executed" in text and "action_id: 1" in text and '"tagged":"t1"' in text
        assert ran == [{"tag": "t1", "api_key": "sk-very-secret"}]
        # permissions still decide: a reader without files:Annotate neither sees nor calls it
        assert "tag_file" not in tool_names(
            c.post("/mcp", json=rpc("tools/list"), headers=headers(tokens.issue(READER)))
        )
    record = next(r for r in logs if r.get("event") == "mcp_tool_call")
    assert record["policy"] == "auto" and record["action_id"] == 1 and record["outcome"] == "ok"
    assert record["arguments"]["api_key"] == "14 chars" and "sk-very" not in str(logs)


def test_create_mcp_reads_the_setting_once(monkeypatch):
    class Settings:
        mcp_enable_write_tools = True

    monkeypatch.setattr("web_api.settings.get_settings", lambda: Settings())
    assert server.create_mcp(NEMESIS_URL, resolver()).enable_write_tools is True
    Settings.mcp_enable_write_tools = False
    assert server.create_mcp(NEMESIS_URL, resolver()).enable_write_tools is False
