"""Every agents route acts for a user: who may call it, and which files it will work on."""

from contextlib import asynccontextmanager, contextmanager
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID

import agents.main as agents_main
import pytest
from common.auth.deps import route_permissions, unprotected_routes
from common.auth.permissions import Permission
from common.auth.principal import Principal
from common.auth.tokens import AGENTS_AUDIENCE, TokenKind
from fastapi import Request
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

OID = "00000000-0000-0000-0000-0000000000ab"
SUBSCRIPTION_ROUTES = [
    "/events/agents/finding_alert",
    "/events/agents/workflow_completed",
    "/events/mcp/mcp_action_decided",
]
FILE_ROUTES = [
    "/agents/text_summarizer",
    "/agents/llm_credential_analysis",
    "/agents/translate",
]


def principal(*permissions: Permission, **overrides) -> Principal:
    values = {
        "user_id": UUID("00000000-0000-0000-0000-0000000000aa"),
        "username": "tester",
        "kind": "user",
        "role": "Test",
        "permissions": frozenset(p.value for p in permissions),
        "credential": TokenKind.DELEGATED,
        "credential_id": "a" * 64,
    }
    return Principal(**{**values, **overrides})


@contextmanager
def calling_as(who: Principal | None):
    """A client whose requests are made as WHO (None: the real authenticator runs). The app's lifespan (workflow
    runtime, MCP server) is not started."""
    app = agents_main.app
    if who is not None:

        def fake_authenticator(request: Request) -> None:
            request.state.principal = who

        app.dependency_overrides[agents_main.authenticator] = fake_authenticator
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.clear()


@pytest.fixture
def spawned(monkeypatch):
    """Runs are recorded as queued (start_run), not written to a database: the mock's calls are (agent, principal) with
    the run's input, file and project as keywords."""
    queued = AsyncMock(return_value=UUID(int=5))
    monkeypatch.setattr(agents_main, "start_run", queued)
    return queued


def see_files(monkeypatch, visible: bool, project: str | None = "alpha") -> MagicMock:
    check = MagicMock(return_value=(visible, project if visible else None))
    monkeypatch.setattr(agents_main, "_visible_file_project", check)
    return check


# --- every route says who may call it ------------------------------------------------------------------------


def test_no_route_is_left_without_a_declared_caller():
    assert unprotected_routes(agents_main.app) == []


def test_routes_declare_the_expected_permissions():
    declared = {route.path: route_permissions(route) for route in agents_main.app.routes if isinstance(route, APIRoute)}
    assert declared.pop("/healthz") is None  # public
    # The sidecar's: the subscription list, and the events (only the sidecar's APP_API_TOKEN opens them)
    for path in ("/dapr/subscribe", *SUBSCRIPTION_ROUTES):
        assert declared.pop(path) is None
    assert declared == {
        "/agents/metadata": (Permission.AGENTS_RUN,),
        "/agents/spend-data": (Permission.SYSTEM_READ,),
        "/agents/text_summarizer": (Permission.AGENTS_RUN,),
        "/agents/llm_credential_analysis": (Permission.AGENTS_RUN,),
        "/agents/translate": (Permission.AGENTS_RUN,),
        "/agents/report_generator": (Permission.REPORTS_READ,),
        "/agents/chatbot/stream": (Permission.CHATBOT_USE,),
        "/agents/definitions": (Permission.SETTINGS_MANAGE,),  # POST; GET below
        "/agents/definitions/{name}": (Permission.SETTINGS_MANAGE,),  # PUT and DELETE; GET below
        "/agents/definitions/{name}/reset": (Permission.SETTINGS_MANAGE,),
        "/agents/definitions/{name}/resume": (Permission.SETTINGS_MANAGE,),
        "/agents/pause": (Permission.SETTINGS_MANAGE,),  # PUT; GET below
        "/agents/{name}/runs": (Permission.AGENTS_RUN,),
        "/agent-runs": (Permission.AGENTS_RUN,),
        "/agent-runs/{run_id}": (Permission.AGENTS_RUN,),
        "/agent-runs/{run_id}/cancel": (Permission.AGENTS_RUN,),
        "/agent-runs/{run_id}/rerun": (Permission.AGENTS_RUN,),
        "/agents/{name}/batches": (Permission.AGENTS_RUN,),
        "/agent-batches": (Permission.AGENTS_RUN,),
        "/agent-batches/{batch_id}": (Permission.AGENTS_RUN,),
        "/agent-batches/{batch_id}/cancel": (Permission.AGENTS_RUN,),
    }


def test_the_control_routes_declare_the_permissions_of_plan_11():
    """Reading needs agents:Run; changing a definition, resuming and the global pause need settings:Manage."""
    declared = {
        (method, route.path): route_permissions(route)
        for route in agents_main.app.routes
        if isinstance(route, APIRoute)
        for method in route.methods
    }
    reads = [("GET", "/agents/definitions"), ("GET", "/agents/definitions/{name}"), ("GET", "/agents/pause")]
    writes = [
        ("POST", "/agents/definitions"),
        ("PUT", "/agents/definitions/{name}"),
        ("DELETE", "/agents/definitions/{name}"),
        ("POST", "/agents/definitions/{name}/reset"),
        ("POST", "/agents/definitions/{name}/resume"),
        ("PUT", "/agents/pause"),
    ]
    for key in reads:
        assert declared[key] == (Permission.AGENTS_RUN,), key
    for key in writes:
        assert declared[key] == (Permission.SETTINGS_MANAGE,), key


def _calls(route: APIRoute):
    url = route.path.replace("{name}", "some-agent")
    url = url.replace("{run_id}", str(UUID(int=9))).replace("{batch_id}", str(UUID(int=10)))
    return [(method, url) for method in sorted(route.methods)]


def _guarded_routes():
    return [
        route
        for route in agents_main.app.routes
        if isinstance(route, APIRoute) and route_permissions(route) is not None
    ]


@pytest.mark.parametrize("route", _guarded_routes(), ids=lambda r: f"{','.join(sorted(r.methods))} {r.path}")
def test_every_route_refuses_an_anonymous_caller(monkeypatch, spawned, route):
    connect = MagicMock()
    monkeypatch.setattr(agents_main.psycopg, "connect", connect)
    opened = MagicMock()
    monkeypatch.setattr(agents_main, "_connect", opened)
    with calling_as(None) as client:
        for method, url in _calls(route):
            assert client.request(method, url, json={}).status_code == 401, (method, url)
    connect.assert_not_called()
    opened.assert_not_called()
    spawned.assert_not_awaited()


@pytest.mark.parametrize("route", _guarded_routes(), ids=lambda r: f"{','.join(sorted(r.methods))} {r.path}")
def test_every_route_refuses_a_caller_without_its_permission(monkeypatch, spawned, route):
    opened = MagicMock()
    monkeypatch.setattr(agents_main, "_connect", opened)
    for missing in route_permissions(route) or ():
        with calling_as(principal(*(set(Permission) - {missing}))) as client:
            for method, url in _calls(route):
                response = client.request(method, url, json={})
                assert response.status_code == 403, (method, url, missing)
                assert missing.value in response.json()["detail"]
    opened.assert_not_called()
    spawned.assert_not_awaited()


def test_the_service_accepts_tokens_minted_for_it():
    assert agents_main.authenticator._audience == AGENTS_AUDIENCE == "agents"


@pytest.mark.parametrize("path", [*FILE_ROUTES, "/agents/report_generator", "/agents/chatbot/stream"])
def test_a_call_without_a_token_is_refused_before_anything_runs(monkeypatch, spawned, path):
    connect = MagicMock()
    monkeypatch.setattr(agents_main.psycopg, "connect", connect)
    with calling_as(None) as client:
        assert client.post(path, json={"object_id": OID}).status_code == 401
    connect.assert_not_called()  # not even a lookup: there was no token to look up
    spawned.assert_not_awaited()


class FakeRuntime:
    def __init__(self, healthy: bool, error: str | None = None):
        self.answer = (healthy, error)
        self.dispatcher = MagicMock(
            on_finding_alert=AsyncMock(), on_workflow_completed=AsyncMock(), on_mcp_action_decided=AsyncMock()
        )

    async def health(self):
        return self.answer


def test_health_check_needs_no_token_and_is_200_while_runs_will_happen(monkeypatch):
    monkeypatch.setattr(agents_main, "runtime", FakeRuntime(True))
    with calling_as(None) as client:
        response = client.get("/healthz")
    assert response.status_code == 200 and response.json() == {"status": "healthy"}


@pytest.mark.parametrize(
    "runtime",
    [None, FakeRuntime(False, "The agent run worker is not running"), FakeRuntime(False, "Postgres is not reachable")],
)
def test_health_check_is_not_200_unless_runs_will_happen(monkeypatch, runtime):
    """Alerting reads a 200 as "LLM triage is on" and holds alerts for the triage row: a 200 with no worker would hold
    them for nothing."""
    monkeypatch.setattr(agents_main, "runtime", runtime)
    with calling_as(None) as client:
        response = client.get("/healthz")
    assert response.status_code == 503 and response.json()["status"] == "unhealthy"


# --- pub/sub events only wake the dispatcher, and only the sidecar may send them ------------------------------


@pytest.mark.parametrize(
    ("path", "handler"),
    list(zip(SUBSCRIPTION_ROUTES, ["on_finding_alert", "on_workflow_completed", "on_mcp_action_decided"], strict=True)),
)
def test_an_event_from_the_sidecar_wakes_the_dispatcher(monkeypatch, path, handler):
    runtime = FakeRuntime(True)
    monkeypatch.setattr(agents_main, "runtime", runtime)
    monkeypatch.setenv("APP_API_TOKEN", "sidecar-token")
    with calling_as(None) as client:
        response = client.post(path, json={"data": {}}, headers={"dapr-api-token": "sidecar-token"})
    assert response.status_code == 200
    getattr(runtime.dispatcher, handler).assert_awaited_once()


@pytest.mark.parametrize("headers", [{}, {"dapr-api-token": "wrong"}, {"Authorization": "Bearer user-token"}])
def test_an_event_from_anyone_but_the_sidecar_is_refused(monkeypatch, headers):
    runtime = FakeRuntime(True)
    monkeypatch.setattr(agents_main, "runtime", runtime)
    monkeypatch.setenv("APP_API_TOKEN", "sidecar-token")
    with calling_as(None) as client:
        assert client.post(SUBSCRIPTION_ROUTES[0], json={}, headers=headers).status_code == 401
    runtime.dispatcher.on_finding_alert.assert_not_awaited()


def test_the_subscriptions_use_agents_own_components(monkeypatch):
    """`agents` (consumerID agents: its own copy of each message, beside alerting's and web-api's) and `mcp`."""
    monkeypatch.setenv("APP_API_TOKEN", "t")
    with calling_as(None) as client:
        subscriptions = client.get("/dapr/subscribe", headers={"dapr-api-token": "t"}).json()
    assert sorted((s["pubsubname"], s["topic"]) for s in subscriptions) == [
        ("agents", "finding_alert"),
        ("agents", "workflow_completed"),
        ("mcp", "mcp_action_decided"),
    ]


# --- work on a file ------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "agent", "body", "run_input"),
    [
        ("/agents/text_summarizer", "text-summarizer", {}, {}),
        ("/agents/llm_credential_analysis", "credential-analyzer", {}, {}),
        ("/agents/translate", "translator", {}, {"target_language": "English"}),
        ("/agents/translate", "translator", {"target_language": "German"}, {"target_language": "German"}),
    ],
)
def test_work_on_a_file_in_the_callers_projects_is_queued_as_the_caller(
    monkeypatch, spawned, path, agent, body, run_input
):
    check = see_files(monkeypatch, True, "alpha")
    who = principal(Permission.AGENTS_RUN)
    with calling_as(who) as client:
        response = client.post(path, json={"object_id": OID, **body})
    assert response.status_code == 200
    answer = response.json()
    assert answer["success"] is True and answer["run_id"] == str(UUID(int=5)) and answer["message"]
    check.assert_called_once_with(who, UUID(OID))
    spawned.assert_awaited_once_with(agent, who, input=run_input, object_id=UUID(OID), project="alpha")


def test_a_target_language_must_be_a_name(monkeypatch, spawned):
    see_files(monkeypatch, True)
    with calling_as(principal(Permission.AGENTS_RUN)) as client:
        response = client.post("/agents/translate", json={"object_id": OID, "target_language": "x" * 101})
    assert response.status_code == 422
    spawned.assert_not_awaited()


@pytest.mark.parametrize("path", FILE_ROUTES)
def test_a_file_outside_the_callers_projects_is_not_found(monkeypatch, spawned, path):
    see_files(monkeypatch, False)
    with calling_as(principal(Permission.AGENTS_RUN)) as client:
        response = client.post(path, json={"object_id": OID})
    assert response.status_code == 404
    spawned.assert_not_awaited()


@pytest.mark.parametrize("path", FILE_ROUTES)
def test_the_permission_is_checked_here_too(monkeypatch, spawned, path):
    check = see_files(monkeypatch, True)
    with calling_as(principal(Permission.FILES_READ)) as client:
        assert client.post(path, json={"object_id": OID}).status_code == 403
    check.assert_not_called()
    spawned.assert_not_awaited()


@pytest.mark.parametrize("body", [{}, {"object_id": None}, {"object_id": "not-a-uuid"}])
def test_a_request_must_name_a_file(monkeypatch, spawned, body):
    check = see_files(monkeypatch, True)
    with calling_as(principal(Permission.AGENTS_RUN)) as client:
        assert client.post("/agents/text_summarizer", json=body).status_code == 422
    check.assert_not_called()
    spawned.assert_not_awaited()


def test_file_visible_asks_the_database_as_the_caller(monkeypatch):
    conn = MagicMock()
    conn.execute.return_value.fetchone.return_value = ("alpha",)
    connect = MagicMock()
    connect.return_value.__enter__.return_value = conn
    monkeypatch.setattr(agents_main.psycopg, "connect", connect)
    monkeypatch.setattr(agents_main, "get_postgres_connection_str", lambda: "postgresql://x")
    asked = MagicMock(return_value=True)
    monkeypatch.setattr(agents_main, "file_visible", asked)
    who = principal(Permission.AGENTS_RUN)

    assert agents_main._visible_file_project(who, UUID(OID)) == (True, "alpha")
    asked.assert_called_once_with(conn, who, UUID(OID))

    asked.return_value = False
    assert agents_main._visible_file_project(who, UUID(OID)) == (False, None)


# --- the report waits for its run ----------------------------------------------------------------------------

REPORT = {"report_data": {"summary": {"files": 3}}, "report_type": "source", "source_name": "host://A"}
SYNTHESIS = {
    "risk_level": "high",
    "executive_summary": "bad",
    "critical_findings": ["a"],
    "credential_exposure": "c",
    "sensitive_data_exposure": "s",
    "attack_surface": "x",
    "full_report_markdown": "# Report",
}


@pytest.fixture
def report_runs(monkeypatch, spawned):
    """The report run's states, in order, as runs.get_run returns them."""
    states: list[dict | None] = []

    @asynccontextmanager
    async def connect():
        yield MagicMock()

    async def get_run(_conn, _principal, run_id):
        return states.pop(0) if len(states) > 1 else states[0]

    monkeypatch.setattr(agents_main, "_connect", connect)
    monkeypatch.setattr(agents_main.runs, "get_run", get_run)
    monkeypatch.setattr(agents_main, "REPORT_POLL_SECONDS", 0)
    return states


def run_row(status, **extra):
    return {"id": UUID(int=5), "status": status, "output": None, "usage": {}, "error": None, **extra}


def test_the_report_route_waits_for_its_run_and_answers_as_before(report_runs, spawned):
    report_runs += [
        run_row("queued"),
        run_row("running"),
        run_row("succeeded", output=SYNTHESIS, usage={"total_tokens": 42}),
    ]
    who = principal(Permission.REPORTS_READ, active_project="alpha")
    with calling_as(who) as client:
        answer = client.post("/agents/report_generator", json=REPORT).json()
    assert answer == {"success": True, "run_id": str(UUID(int=5)), **SYNTHESIS, "token_usage": 42}
    spawned.assert_awaited_once_with(
        "report-synthesizer",
        who,
        input={**REPORT, "max_tokens": 150000},
        project="alpha",
    )


@pytest.mark.parametrize(
    ("row", "error"),
    [
        (run_row("failed", error="the model was unavailable"), "the model was unavailable"),
        (run_row("budget_exceeded"), "The report run ended budget_exceeded"),
        (run_row("cancelled"), "The report run ended cancelled"),
        (None, "The report run is gone"),
    ],
)
def test_a_report_run_that_does_not_succeed_answers_its_error(report_runs, row, error):
    report_runs.append(row)
    with calling_as(principal(Permission.REPORTS_READ)) as client:
        answer = client.post("/agents/report_generator", json=REPORT).json()
    assert answer["success"] is False and answer["error"] == error


def test_a_report_that_takes_too_long_answers_with_its_run(report_runs, monkeypatch):
    report_runs.append(run_row("running"))
    monkeypatch.setattr(agents_main, "REPORT_WAIT_SECONDS", 0)
    with calling_as(principal(Permission.REPORTS_READ)) as client:
        answer = client.post("/agents/report_generator", json=REPORT).json()
    assert answer["success"] is False and str(UUID(int=5)) in answer["error"]


@pytest.mark.parametrize("body", [{}, {"report_data": {}}, {"report_data": "text"}])
def test_a_report_needs_its_data(spawned, body):
    with calling_as(principal(Permission.REPORTS_READ)) as client:
        assert client.post("/agents/report_generator", json=body).json() == {
            "success": False,
            "error": "report_data is required",
        }
    spawned.assert_not_awaited()


# --- the chatbot reads every project -------------------------------------------------------------------------


def chatbot_stream(monkeypatch) -> MagicMock:
    import agents.tasks.chatbot as chatbot

    async def answer(_request):
        return {"success": True}

    stream = MagicMock(side_effect=answer)
    monkeypatch.setattr(chatbot, "chatbot_stream", stream)
    return stream


def test_the_chatbot_answers_a_caller_who_sees_every_project(monkeypatch):
    stream = chatbot_stream(monkeypatch)
    who = principal(Permission.CHATBOT_USE, Permission.PROJECTS_ACCESS_ALL)
    with calling_as(who) as client:
        assert client.post("/agents/chatbot/stream", json={"message": "hi"}).json() == {"success": True}
    stream.assert_called_once()


@pytest.mark.parametrize(
    "who",
    [
        principal(Permission.CHATBOT_USE),  # limited to assigned projects
        principal(Permission.CHATBOT_USE, Permission.PROJECTS_ACCESS_ALL, token_projects=("alpha",)),
    ],
)
def test_the_chatbot_refuses_a_caller_limited_to_some_projects(monkeypatch, who):
    stream = chatbot_stream(monkeypatch)
    with calling_as(who) as client:
        assert client.post("/agents/chatbot/stream", json={"message": "hi"}).status_code == 403
    stream.assert_not_called()


def test_the_chatbot_needs_its_permission(monkeypatch):
    stream = chatbot_stream(monkeypatch)
    with calling_as(principal(Permission.PROJECTS_ACCESS_ALL)) as client:
        assert client.post("/agents/chatbot/stream", json={"message": "hi"}).status_code == 403
    stream.assert_not_called()


# --- automated triage ----------------------------------------------------------------------------------------


def test_automated_triage_is_recorded_under_the_seeded_service_account():
    from pathlib import Path

    from agents.builtin import hooks as builtin_hooks
    from agents.definitions import load_seed_files

    schema = (Path(__file__).resolve().parents[3] / "infra/postgres/01-schema.sql").read_text()
    assert f"VALUES ('{builtin_hooks.TRIAGE_AGENT_USERNAME}', 'service'," in schema
    validator = next(d for d in load_seed_files() if d.name == agents_main.FINDING_VALIDATOR)
    assert validator.service_account == builtin_hooks.TRIAGE_AGENT_USERNAME
