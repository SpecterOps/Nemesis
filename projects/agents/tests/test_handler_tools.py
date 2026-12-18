"""An output handler's MCP write tools (toolsets.HandlerTools) against the stand-in for web-api's MCP server
(mcp_support.py): what each call answers and records (`"by": "handler"`), the up-front check, the outcomes the runner
maps (a tool error `tool`, the approval queue full `limit`, a refused token ToolsRefused), and an add_transform
upload: its public URL mapped to web-api's internal route, PUT with no bearer token."""

from typing import Any

import pytest
from agents.hooks import ToolResult
from agents.limits import ToolFailed
from agents.toolsets import HandlerTools, ToolsRefused, internal_upload_url, result_data
from mcp_support import UPLOAD_TOKEN
from pydantic_ai.exceptions import UsageLimitExceeded

pytestmark = pytest.mark.asyncio


def tools_for(url: str, *allowed: str) -> tuple[HandlerTools, list[dict[str, Any]], list[int]]:
    calls: list[dict[str, Any]] = []
    minted: list[int] = []

    async def mint() -> str:
        minted.append(1)
        return "run-token"

    return HandlerTools(url, mint, frozenset(allowed), calls, timeout_seconds=10), calls, minted


# --- the upload URL and the answers ---


@pytest.mark.parametrize(
    "mcp_url, expected",
    [
        ("http://web-api:8000/mcp", "http://web-api:8000/transform-uploads/"),
        ("http://web-api:8000/mcp/", "http://web-api:8000/transform-uploads/"),
        ("http://nemesis-web-api.nemesis.svc:8000/mcp", "http://nemesis-web-api.nemesis.svc:8000/transform-uploads/"),
    ],
)
def test_an_upload_url_goes_to_web_apis_own_route(mcp_url, expected):
    token = "A1_b-" * 8
    public = f"https://nemesis.example:7443/api/transform-uploads/{token}"
    assert internal_upload_url(public, mcp_url) == expected + token


@pytest.mark.parametrize(
    "bad",
    [
        "https://nemesis.example/api/files/" + "a" * 43,  # not the upload route
        "https://nemesis.example/api/transform-uploads/short",  # not a token
        "https://nemesis.example/api/transform-uploads/" + "a" * 43 + "/../x",
        "https://nemesis.example/api/transform-uploads/",
    ],
)
def test_an_answer_that_is_not_an_upload_url_is_refused(bad):
    with pytest.raises(ToolFailed, match="not web-api's upload route"):
        internal_upload_url(bad, "http://web-api:8000/mcp")


def test_the_answers_data_is_read_from_json_or_an_executed_block():
    assert result_data('{"status": "pending_approval", "action_id": 3}') == {
        "status": "pending_approval",
        "action_id": 3,
    }
    assert result_data('status: executed\naction_id: 4\n{"transform_id": "T", "x": [1]}') == {
        "transform_id": "T",
        "x": [1],
    }
    assert result_data("status: executed\naction_id: 4\nno data") == {}
    assert result_data("status: executed\n{not json") == {}
    assert result_data("[1, 2]") == {}


# --- calls ---


async def test_a_write_answers_its_status_id_and_data_and_is_recorded_as_the_handlers(server):
    tools, calls, minted = tools_for(server.url, "add_transform")
    await tools.check()
    answer = await tools.call(
        "add_transform", {"object_id": "OID", "type": "t", "title": "T", "file_name": "t.md", "text": "secret text"}
    )
    assert answer == ToolResult("executed", 45, {"transform_id": "T-45", "object_id": "OID"})
    assert len(minted) == 1  # one token for the attempt's handler
    assert set(server.authorizations) == {"Bearer run-token"}
    [record] = calls
    assert (record["tool"], record["by"], record["status"], record["action_id"]) == (
        "add_transform",
        "handler",
        "executed",
        45,
    )
    assert record["arguments"]["text"] == "<11 characters>"  # the text itself is not recorded
    assert tools.writes_made == ["add_transform"]


async def test_a_pending_write_answers_pending_approval(server):
    tools, calls, _ = tools_for(server.url, "tag_file")
    answer = await tools.call("tag_file", {"object_id": "OID", "add": ["x"]})
    assert (answer.status, answer.action_id) == ("pending_approval", 41)
    assert calls[0]["status"] == "pending_approval"


async def test_a_tool_that_is_not_the_handlers_is_not_called(server):
    tools, calls, minted = tools_for(server.url, "add_transform")
    with pytest.raises(ToolFailed, match="not one of its tools"):
        await tools.call("tag_file", {"object_id": "OID", "add": ["x"]})
    assert (calls, minted, server.tool_calls) == ([], [], [])


async def test_a_refused_write_is_a_tool_failure_with_its_action(server):
    tools, calls, _ = tools_for(server.url, "create_finding")
    arguments = {"object_id": "O", "finding_name": "f", "category": "credential", "severity": 8, "summary": "s"}
    with pytest.raises(ToolFailed, match="create_finding refused the handler's call"):
        await tools.call("create_finding", arguments)
    assert calls[0]["action_id"] == 43 and "write policy" in calls[0]["error"]


async def test_a_full_approval_queue_is_a_limit(server):
    server.queue_full = True
    tools, calls, _ = tools_for(server.url, "create_finding")
    arguments = {"object_id": "O", "finding_name": "f", "category": "credential", "severity": 8, "summary": "s"}
    with pytest.raises(UsageLimitExceeded, match="approval queue is full"):
        await tools.call("create_finding", arguments)
    assert "approval queue is full" in calls[0]["error"]


async def test_a_refused_token_is_tools_refused(server):
    server.refuse = (403, "assistants_switched_off")
    tools, calls, _ = tools_for(server.url, "triage_finding")
    with pytest.raises(ToolsRefused):
        await tools.call("triage_finding", {"finding_ids": [1], "value": "true_positive", "explanation": "e"})
    assert tools.refusal is not None and "assistants_switched_off" in tools.refusal.describe()
    assert "assistants_switched_off" in calls[0]["error"]


# --- the up-front check ---


async def test_the_check_names_the_tools_web_api_does_not_offer(server):
    tools, _, _ = tools_for(server.url, "add_transform", "no_such_write")
    with pytest.raises(ToolFailed, match=r"does not offer this run no_such_write.*lacks the tool's permission"):
        await tools.check()
    assert server.tool_calls == []  # nothing was called


async def test_the_check_of_a_refused_token_is_tools_refused(server):
    server.refuse = (401, "invalid_token")
    tools, _, _ = tools_for(server.url, "add_transform")
    with pytest.raises(ToolsRefused):
        await tools.check()


# --- an upload ---


UPLOAD_CALL = {"object_id": "OID", "type": "t", "title": "T", "file_name": "t.md", "upload": True}


async def test_an_upload_is_put_to_web_apis_own_route_with_no_bearer_token(server):
    tools, calls, _ = tools_for(server.url, "add_transform")
    answer = await tools.call("add_transform", UPLOAD_CALL)
    assert (answer.status, answer.action_id) == ("awaiting_upload", 46)
    done = await tools.upload(answer, b"the long text")
    assert done == ToolResult("executed", 46, {"transform_id": "T-46"})
    # The public URL's token, at the stand-in's own address; the URL's token is the authorization
    assert server.uploads == [(f"/transform-uploads/{UPLOAD_TOKEN}", "", b"the long text")]
    assert calls[0]["status"] == "executed"  # as the upload ended
    assert calls[0]["upload"] == {"bytes": 13, "status_code": 200}


async def test_a_refused_upload_is_a_tool_failure(server):
    server.upload_status = 413
    tools, calls, _ = tools_for(server.url, "add_transform")
    answer = await tools.call("add_transform", UPLOAD_CALL)
    with pytest.raises(ToolFailed, match="413: The upload is too large"):
        await tools.upload(answer, b"x")
    assert calls[0]["upload"]["error"] == "The upload is too large"


async def test_an_answer_without_an_upload_url_is_not_uploaded(server):
    tools, _, _ = tools_for(server.url, "add_transform")
    with pytest.raises(ToolFailed, match="did not answer with an upload URL"):
        await tools.upload(ToolResult("executed", 45, {}), b"x")
    assert server.uploads == []
