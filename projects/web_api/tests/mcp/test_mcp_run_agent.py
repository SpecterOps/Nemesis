"""run_agent without a database: how it calls the agents service (and what it says when that fails), what perform
sends, its annotations, and get_action's run section for a reference it can't follow. The whole flow against Postgres
is test_mcp_integration_run_agent.py."""

import asyncio
import uuid

import httpx
import pytest
import web_api.main as main
from auth_helpers import ALPHA_PROJECT_ID, make_principal
from common.auth.permissions import Permission
from fastapi.testclient import TestClient
from mcp.server.mcpserver.exceptions import ToolError
from mcp_helpers import BASE_URL, Tokens, build_app, headers, result, rpc
from web_api.mcp import reference
from web_api.mcp.actions import Execution
from web_api.mcp.tools import agents

PRINCIPAL = make_principal(Permission.ASSISTANTS_RUN_ANALYSIS, username="operator")


@pytest.fixture
def sent(monkeypatch):
    """The headers built for each call (no token is minted) and the requests made."""
    made: list[dict] = []

    def fake_headers(principal, project_id, agent_run_id, approved_action):
        made.append({"project_id": project_id, "agent_run_id": agent_run_id, "approved_action": approved_action})
        return {"Authorization": "Bearer t"}

    monkeypatch.setattr(agents, "_headers", fake_headers)
    return made


def answering(monkeypatch, answer):
    requests: list[dict] = []

    async def http(method, url, *, timeout, json_body=None, headers=None):  # noqa: ASYNC109
        requests.append({"method": method, "url": url, "timeout": timeout, "body": json_body})
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(main, "_http_request", http)
    return requests


@pytest.mark.parametrize(
    ("answer", "says"),
    [
        (httpx.ConnectError("refused"), agents.UNREACHABLE),
        (httpx.Response(500, text="ERR_DIRECT_INVOKE: app agents not found"), agents.UNREACHABLE),
        (httpx.ReadTimeout("slow"), agents.NO_ANSWER),
        (httpx.Response(200, text="<html>"), agents.UNREADABLE),
    ],
    ids=["refused", "dapr", "timeout", "not-json"],
)
def test_an_agents_service_that_fails_is_a_tool_error_saying_so(monkeypatch, sent, answer, says):
    answering(monkeypatch, answer)
    with pytest.raises(ToolError) as e:
        asyncio.run(agents.call_agents(PRINCIPAL, "GET", "/agents/available"))
    assert str(e.value) == says


def test_a_refusal_names_the_agents_services_reason_cut_short():
    assert agents._refused(403, {"detail": "Running X needs\nassistants:RunTriage"}) == (
        "The agents service refused the run (HTTP 403): Running X needs assistants:RunTriage"
    )
    assert agents._refused(422, {"detail": [{"loc": ["body"]}]}).endswith("it gave no reason")
    assert len(agents._detail({"detail": "x" * 5000})) == agents.DETAIL_MAX_CHARS
    assert "failed (HTTP 502)" in agents._refused(502, None)


def _execution(**kw) -> Execution:
    return Execution(action_id=7, principal=PRINCIPAL, project_id=ALPHA_PROJECT_ID, **kw)


def test_perform_waits_as_asked_and_an_approved_action_never_waits(monkeypatch, sent):
    run_id = str(uuid.uuid4())
    requests = answering(monkeypatch, httpx.Response(201, json={"run_id": run_id, "status": "queued", "done": False}))
    arguments = {"agent": "translator", "input": {"object_id": str(uuid.uuid4())}, "wait_seconds": 45}
    done = asyncio.run(agents.perform(_execution(), arguments))
    assert requests[0]["body"]["wait_seconds"] == 45 and requests[0]["timeout"] == 45 + agents.CALL_TIMEOUT_SECONDS
    assert requests[0]["url"].endswith("/v1.0/invoke/agents/method/agents/translator/runs")
    assert done.downstream_ref == {"run_id": run_id, "agent": "translator"}
    assert sent[0] == {"project_id": ALPHA_PROJECT_ID, "agent_run_id": None, "approved_action": None}
    run_by = uuid.uuid4()
    asyncio.run(agents.perform(_execution(approved=True, agent_run_id=run_by), arguments))
    assert "wait_seconds" not in requests[1]["body"] and requests[1]["timeout"] == agents.CALL_TIMEOUT_SECONDS
    assert sent[1] == {"project_id": ALPHA_PROJECT_ID, "agent_run_id": run_by, "approved_action": 7}


def test_perform_for_an_agent_run_never_waits(monkeypatch, sent):
    """A waiting parent holds its run slot, which its child may need: an agent run's wait_seconds is ignored."""
    requests = answering(monkeypatch, httpx.Response(201, json={"run_id": str(uuid.uuid4()), "status": "queued"}))
    run_by = uuid.uuid4()
    arguments = {"agent": "translator", "input": {"text": "hola"}, "wait_seconds": 40}
    done = asyncio.run(agents.perform(_execution(agent_run_id=run_by), arguments))
    assert "wait_seconds" not in requests[0]["body"] and requests[0]["timeout"] == agents.CALL_TIMEOUT_SECONDS
    assert done.result["done"] is False and "output" not in done.result
    assert sent[0] == {"project_id": ALPHA_PROJECT_ID, "agent_run_id": run_by, "approved_action": None}


def test_perform_without_a_run_id_in_the_answer_fails(monkeypatch, sent):
    answering(monkeypatch, httpx.Response(201, json={"status": "queued"}))
    with pytest.raises(ToolError, match="did not say which run"):
        asyncio.run(agents.perform(_execution(), {"agent": "translator", "input": {}}))


@pytest.mark.parametrize("ref", [{}, {"run_id": "nope"}, None])
def test_get_actions_run_section_for_a_reference_it_cannot_follow(ref):
    found = asyncio.run(agents.run_state(ref))
    assert found["run"] == "not_known"


def test_the_working_project_is_the_active_one_the_tokens_one_or_the_one_with_the_permission():
    other = uuid.uuid4()
    assert agents.working_project(make_principal(active_project_id=other)) == other
    assert agents.working_project(make_principal(token_project_ids=(other,))) == other
    one = make_principal(Permission.ASSISTANTS_RUN_ANALYSIS, projects=(ALPHA_PROJECT_ID,))
    assert agents.working_project(one) == ALPHA_PROJECT_ID  # the one project where it holds the permission
    with pytest.raises(ToolError, match="An agent runs in one project"):
        agents.working_project(PRINCIPAL)  # it holds the permission in three


def test_its_annotations_and_description(monkeypatch):
    monkeypatch.setattr(reference, "llm_configured", lambda: True)
    tokens = Tokens().install(monkeypatch)
    app, _server = build_app(write_tools=True)
    with TestClient(app, base_url=BASE_URL) as client:
        found = result(
            client.post("/mcp", json=rpc("tools/list"), headers=headers(tokens.issue(make_principal(*Permission))))
        )
    (tool,) = [t for t in found["tools"] if t["name"] == "run_agent"]
    assert tool["annotations"] == {
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": False,
        "openWorldHint": True,
    }
    assert "get_reference(topic='agents')" in tool["description"] and "pending_approval" in tool["description"]
    assert "An agent run's call never waits" in tool["description"]
    assert "agent run's call, which never waits" in tool["inputSchema"]["properties"]["wait_seconds"]["description"]
    assert set(tool["inputSchema"]["properties"]) == {"agent", "input", "wait_seconds"}
    assert tool["inputSchema"]["properties"]["wait_seconds"]["maximum"] == agents.MAX_WAIT_SECONDS == 45
