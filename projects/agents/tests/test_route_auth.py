"""Every agents route acts for a user: who may call it, and which files it will work on."""

from contextlib import asynccontextmanager, contextmanager, suppress
from dataclasses import replace
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID

import agents.main as agents_main
import pytest
from agents.definitions import AgentDefinition, load_seed_files
from common.auth.deps import route_any_permissions, route_permissions, unprotected_routes
from common.auth.permissions import SYSTEM_PERMISSIONS, Permission
from common.auth.principal import Principal
from common.auth.tokens import AGENTS_AUDIENCE, TokenKind
from fastapi import Request
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

OID = "00000000-0000-0000-0000-0000000000ab"
ALPHA = UUID("00000000-0000-0000-0000-00000000a1fa")
BETA = UUID("00000000-0000-0000-0000-00000000be7a")
RUN = Permission.ASSISTANTS_RUN_ANALYSIS
TRIAGE = Permission.ASSISTANTS_RUN_TRIAGE
RUN_ANY = (RUN, TRIAGE)
SEE_ANY = (RUN, TRIAGE, Permission.SETTINGS_MANAGE)
EXPUNGE_ROUTE = "/internal/projects/expunge"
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


def principal(*permissions: Permission, projects=(ALPHA,), **overrides) -> Principal:
    """A caller holding PERMISSIONS: the system ones through their system role, the others through grants in
    PROJECTS."""
    held = frozenset(p.value for p in permissions)
    system = held & frozenset(p.value for p in SYSTEM_PERMISSIONS)
    values = {
        "user_id": UUID("00000000-0000-0000-0000-0000000000aa"),
        "username": "tester",
        "kind": "user",
        "roles": ("Test",),
        "permissions": system,
        "credential": TokenKind.DELEGATED,
        "credential_id": "a" * 64,
        "project_permissions": {project_id: held - system for project_id in projects if held - system},
    }
    return Principal(**{**values, **overrides})


@contextmanager
def calling_as(who: Principal | None):
    """A client whose requests are made as WHO (None: the real authenticator runs). The app's lifespan (workflow
    runtime) is not started."""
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


def see_files(monkeypatch, project_id: UUID | None = ALPHA) -> AsyncMock:
    """The file a request names is in PROJECT_ID and the caller may open it there (None: no such file for them)."""
    check = AsyncMock(return_value=project_id)
    monkeypatch.setattr(agents_main, "_file_project", check)
    return check


def seed(name: str) -> AgentDefinition:
    return next(d for d in load_seed_files() if d.name == name)


def define(monkeypatch, name: str) -> AgentDefinition:
    """The built-in agent NAME, as the definition every route loads."""
    defn = seed(name)
    monkeypatch.setattr(agents_main, "_definition", AsyncMock(return_value=defn))
    return defn


# --- every route says who may call it ------------------------------------------------------------------------


def test_no_route_is_left_without_a_declared_caller():
    assert unprotected_routes(agents_main.app) == []


def test_routes_declare_the_expected_permissions():
    """Every permission named: a route needs all of them; the routes that serve callers with different jobs (any one
    of a set admits) are in the next test."""
    declared = {
        (method, route.path): route_permissions(route)
        for route in agents_main.app.routes
        if isinstance(route, APIRoute)
        for method in route.methods
    }
    assert {key: needs for key, needs in declared.items() if needs is not None} == {
        ("GET", "/agents/spend-data"): (Permission.SYSTEM_READ,),
        ("POST", "/agents/report_generator"): (Permission.REPORTS_GENERATE,),
        ("POST", "/agents/chatbot/stream"): (Permission.ASSISTANTS_CHAT,),
        # the chat: the caller's own chats, in projects where they may chat (agents/chat_turn.py)
        ("POST", "/chat/sessions"): (Permission.ASSISTANTS_CHAT,),
        ("GET", "/chat/sessions"): (Permission.ASSISTANTS_CHAT,),
        ("GET", "/chat/sessions/{session_id}"): (Permission.ASSISTANTS_CHAT,),
        ("DELETE", "/chat/sessions/{session_id}"): (Permission.ASSISTANTS_CHAT,),
        ("POST", "/chat/sessions/{session_id}/messages"): (Permission.ASSISTANTS_CHAT,),
        ("POST", "/agents/definitions"): (Permission.SETTINGS_MANAGE,),
        ("PUT", "/agents/definitions/{name}"): (Permission.SETTINGS_MANAGE,),
        ("DELETE", "/agents/definitions/{name}"): (Permission.SETTINGS_MANAGE,),
        ("POST", "/agents/definitions/{name}/reset"): (Permission.SETTINGS_MANAGE,),
        ("POST", "/agents/definitions/{name}/resume"): (Permission.SETTINGS_MANAGE,),
        ("PUT", "/agents/pause"): (Permission.SETTINGS_MANAGE,),
        ("POST", "/agents/test-runs"): (Permission.SETTINGS_MANAGE,),
        ("POST", "/agents/file-trigger-preview"): (Permission.SETTINGS_MANAGE,),
    }


def test_the_run_routes_admit_whoever_may_run_some_agent_and_the_reads_also_who_edits_them():
    """The agent's own run_permission is checked per run, in the run's project: the route only asks for one of the
    permissions an agent can be run with. The definitions and the pause are also read by those who edit them."""
    declared = {
        (method, route.path): route_any_permissions(route)
        for route in agents_main.app.routes
        if isinstance(route, APIRoute)
        for method in route.methods
    }
    assert {key: needs for key, needs in declared.items() if needs is not None} == {
        ("GET", "/agents/metadata"): SEE_ANY,
        ("GET", "/agents/definitions"): SEE_ANY,
        ("GET", "/agents/definitions/{name}"): SEE_ANY,
        ("GET", "/agents/pause"): SEE_ANY,
        ("POST", "/agents/{name}/runs"): RUN_ANY,
        ("GET", "/agents/available"): RUN_ANY,
        ("GET", "/agent-runs"): RUN_ANY,
        ("GET", "/agent-runs/{run_id}"): RUN_ANY,
        ("POST", "/agent-runs/{run_id}/cancel"): RUN_ANY,
        ("POST", "/agent-runs/{run_id}/rerun"): RUN_ANY,
        ("POST", "/agents/{name}/batches"): RUN_ANY,
        ("GET", "/agent-batches"): RUN_ANY,
        ("GET", "/agent-batches/{batch_id}"): RUN_ANY,
        ("POST", "/agent-batches/{batch_id}/cancel"): RUN_ANY,
        ("POST", "/agents/text_summarizer"): RUN_ANY,
        ("POST", "/agents/llm_credential_analysis"): RUN_ANY,
        ("POST", "/agents/translate"): RUN_ANY,
    }


def test_the_other_routes_are_public_or_the_sidecars():
    """Health is public; the subscription list, the events and the project expunge are opened only by the sidecar's
    APP_API_TOKEN. No route is left for a user without a permission."""
    undeclared = sorted(
        route.path
        for route in agents_main.app.routes
        if isinstance(route, APIRoute) and route_permissions(route) is None and route_any_permissions(route) is None
    )
    assert undeclared == sorted(["/healthz", "/dapr/subscribe", EXPUNGE_ROUTE, *SUBSCRIPTION_ROUTES])


def test_there_is_no_dotnet_route():
    assert not [route.path for route in agents_main.app.routes if "dotnet" in getattr(route, "path", "")]


def _calls(route: APIRoute):
    url = route.path.replace("{name}", "some-agent")
    url = url.replace("{run_id}", str(UUID(int=9))).replace("{batch_id}", str(UUID(int=10)))
    return [(method, url) for method in sorted(route.methods)]


def _needs(route: APIRoute) -> tuple[Permission, ...]:
    return route_permissions(route) or route_any_permissions(route) or ()


def _guarded_routes():
    return [route for route in agents_main.app.routes if isinstance(route, APIRoute) and _needs(route)]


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
    # Every permission but one the route needs; where any one of a set admits, every permission but that set
    lacking = [{missing} for missing in route_permissions(route) or ()] or [set(_needs(route))]
    for missing in lacking:
        with calling_as(principal(*(set(Permission) - missing))) as client:
            for method, url in _calls(route):
                response = client.request(method, url, json={})
                assert response.status_code == 403, (method, url, missing)
                assert all(permission.value in response.json()["detail"] for permission in missing)
    opened.assert_not_called()
    spawned.assert_not_awaited()


@pytest.mark.parametrize("held", [RUN, TRIAGE], ids=lambda p: p.value)
@pytest.mark.parametrize(
    "route",
    [route for route in _guarded_routes() if route_any_permissions(route) and "GET" in route.methods],
    ids=lambda r: r.path,
)
def test_a_route_for_several_jobs_admits_a_caller_with_one_of_its_permissions(monkeypatch, route, held):
    """Past the permission check: the route goes on to its database (which the test does not have)."""

    class Opened(Exception):
        pass

    opened = MagicMock(side_effect=Opened)
    monkeypatch.setattr(agents_main, "_connect", opened)
    with calling_as(principal(held)) as client, suppress(Opened):
        assert client.get(_calls(route)[0][1]).status_code == 200  # the agents list answers with its error
    opened.assert_called_once()


@pytest.mark.parametrize(
    "route",
    [route for route in _guarded_routes() if not set(_needs(route)) & set(SYSTEM_PERMISSIONS)],
    ids=lambda r: f"{','.join(sorted(r.methods))} {r.path}",
)
def test_a_permission_held_in_another_project_does_not_open_a_route_in_the_active_one(monkeypatch, spawned, route):
    """Working in ALPHA with every project permission held in BETA only (a system permission is held everywhere)."""
    opened = MagicMock()
    monkeypatch.setattr(agents_main, "_connect", opened)
    who = principal(
        *set(Permission),
        project_permissions={ALPHA: frozenset({"files:View"}), BETA: frozenset(p.value for p in Permission)},
        active_project_id=ALPHA,
        permissions=frozenset(),
    )
    with calling_as(who) as client:
        for method, url in _calls(route):
            assert client.request(method, url, json={}).status_code == 403, (method, url)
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
    check = see_files(monkeypatch, ALPHA)
    who = principal(RUN)
    with calling_as(who) as client:
        response = client.post(path, json={"object_id": OID, **body})
    assert response.status_code == 200
    answer = response.json()
    assert answer["success"] is True and answer["run_id"] == str(UUID(int=5)) and answer["message"]
    check.assert_called_once_with(who, UUID(OID))
    spawned.assert_awaited_once_with(agent, who, input=run_input, project_id=ALPHA, object_id=UUID(OID))


def test_work_on_a_file_runs_in_the_files_project_not_the_only_one_the_caller_may_run_in(monkeypatch, spawned):
    see_files(monkeypatch, BETA)
    who = principal(RUN, Permission.FILES_VIEW, projects=(ALPHA, BETA))
    with calling_as(who) as client:
        assert client.post("/agents/text_summarizer", json={"object_id": OID}).status_code == 200
    assert spawned.await_args.kwargs["project_id"] == BETA


def test_a_target_language_must_be_a_name(monkeypatch, spawned):
    see_files(monkeypatch)
    with calling_as(principal(RUN)) as client:
        response = client.post("/agents/translate", json={"object_id": OID, "target_language": "x" * 101})
    assert response.status_code == 422
    spawned.assert_not_awaited()


@pytest.mark.parametrize(
    ("path", "agent"),
    list(zip(FILE_ROUTES, ["text-summarizer", "credential-analyzer", "translator"], strict=True)),
)
def test_a_file_the_caller_sees_but_may_not_analyse_there_is_refused(monkeypatch, path, agent):
    """The file is in ALPHA, where the caller only reads; they may run agents in BETA. Nothing is queued."""
    see_files(monkeypatch, ALPHA)
    define(monkeypatch, agent)
    opened = MagicMock()
    monkeypatch.setattr(agents_main, "_connect", opened)
    who = principal(
        project_permissions={
            ALPHA: frozenset({"files:View"}),
            BETA: frozenset({"files:View", "files:AddTransform", "findings:Create", RUN.value}),
        }
    )
    with calling_as(who) as client:
        response = client.post(path, json={"object_id": OID})
    assert response.status_code == 403 and "assistants:RunAnalysis" in response.json()["detail"]
    opened.assert_not_called()


def test_a_run_whose_writes_the_caller_may_not_make_in_the_files_project_is_refused(monkeypatch):
    """The summarizer stores a transform as the caller: files:AddTransform, held here only in BETA."""
    see_files(monkeypatch, ALPHA)
    define(monkeypatch, "text-summarizer")
    opened = MagicMock()
    monkeypatch.setattr(agents_main, "_connect", opened)
    who = principal(
        project_permissions={
            ALPHA: frozenset({"files:View", RUN.value}),
            BETA: frozenset({"files:AddTransform"}),
        }
    )
    with calling_as(who) as client:
        response = client.post("/agents/text_summarizer", json={"object_id": OID})
    assert response.status_code == 403 and "files:AddTransform" in response.json()["detail"]
    opened.assert_not_called()


@pytest.mark.parametrize("path", FILE_ROUTES)
def test_a_file_outside_the_callers_projects_is_not_found(monkeypatch, spawned, path):
    see_files(monkeypatch, None)
    with calling_as(principal(RUN)) as client:
        response = client.post(path, json={"object_id": OID})
    assert response.status_code == 404
    spawned.assert_not_awaited()


@pytest.mark.parametrize("path", FILE_ROUTES)
def test_the_permission_is_checked_here_too(monkeypatch, spawned, path):
    check = see_files(monkeypatch)
    with calling_as(principal(Permission.FILES_VIEW)) as client:
        assert client.post(path, json={"object_id": OID}).status_code == 403
    check.assert_not_awaited()
    spawned.assert_not_awaited()


@pytest.mark.parametrize("body", [{}, {"object_id": None}, {"object_id": "not-a-uuid"}])
def test_a_request_must_name_a_file(monkeypatch, spawned, body):
    check = see_files(monkeypatch)
    with calling_as(principal(RUN)) as client:
        assert client.post("/agents/text_summarizer", json=body).status_code == 422
    check.assert_not_awaited()
    spawned.assert_not_awaited()


@pytest.mark.parametrize(
    ("lookup", "opens", "key"),
    [("_file_project", Permission.FILES_VIEW, UUID(OID)), ("_finding_project", Permission.FINDINGS_VIEW, 7)],
)
@pytest.mark.asyncio
async def test_a_file_or_finding_is_the_callers_only_where_they_may_open_it(monkeypatch, lookup, opens, key):
    found = AsyncMock(return_value=ALPHA)
    monkeypatch.setattr(agents_main, "_project_of", found)
    project_of = getattr(agents_main, lookup)

    assert await project_of(principal(opens), key) == ALPHA
    assert found.await_args.args[1] == key
    # Held in another project, or not at all; outside the token's projects; outside the active project
    assert await project_of(principal(opens, projects=(BETA,)), key) is None
    assert await project_of(principal(RUN), key) is None
    assert await project_of(principal(opens, projects=(ALPHA, BETA), token_project_ids=(BETA,)), key) is None
    assert await project_of(principal(opens, projects=(ALPHA, BETA), active_project_id=BETA), key) is None

    found.return_value = None  # no such file or finding
    assert await project_of(principal(opens), key) is None


# --- a batch works in one project ----------------------------------------------------------------------------

FILE_WRITES = (Permission.FILES_ADD_TRANSFORM,)
TRIAGE_WRITES = (Permission.FINDINGS_TRIAGE,)


@pytest.fixture
def batch_previews(monkeypatch):
    """A dry run that reaches the database is answered by batches.preview (mocked): its calls say in which project."""

    @asynccontextmanager
    async def connect():
        yield MagicMock()

    plan = MagicMock(would_create=0)
    plan.as_dict.return_value = {"matched": 0}
    preview = AsyncMock(return_value=plan)
    monkeypatch.setattr(agents_main, "_connect", connect)
    monkeypatch.setattr(agents_main, "_runtime", lambda: MagicMock())
    monkeypatch.setattr(agents_main.batches, "preview", preview)
    monkeypatch.setattr(agents_main.batches, "worst_case", lambda *args: {})
    return preview


@pytest.mark.parametrize(
    ("agent", "held"),
    [
        ("text-summarizer", (RUN, *FILE_WRITES, Permission.FILES_VIEW)),
        ("finding-validator", (TRIAGE, *TRIAGE_WRITES, Permission.FINDINGS_VIEW)),
    ],
)
def test_a_batch_previews_in_the_callers_working_project(monkeypatch, batch_previews, agent, held):
    defn = define(monkeypatch, agent)
    with calling_as(principal(*held)) as client:
        response = client.post(f"/agents/{agent}/batches", json={"dry_run": True})
    assert response.status_code == 200, response.json()
    assert response.json()["project_id"] == str(ALPHA)
    assert batch_previews.await_args.args[1] is defn and batch_previews.await_args.args[3] == ALPHA


@pytest.mark.parametrize(
    ("agent", "held", "opens"),
    [
        ("text-summarizer", (RUN, *FILE_WRITES, Permission.FILES_LIST), "files:View"),
        ("finding-validator", (TRIAGE, *TRIAGE_WRITES, Permission.FILES_VIEW), "findings:View"),
    ],
)
def test_a_batch_needs_the_permission_that_opens_its_items(monkeypatch, batch_previews, agent, held, opens):
    define(monkeypatch, agent)
    with calling_as(principal(*held)) as client:
        response = client.post(f"/agents/{agent}/batches", json={"dry_run": True})
    assert response.status_code == 403 and response.json()["detail"] == f"Missing permission: {opens}"
    batch_previews.assert_not_awaited()


def test_a_batch_needs_the_items_permission_in_its_own_project(monkeypatch, batch_previews):
    """The batch works in ALPHA (the one project where the caller may run the agent): files:View in BETA is no use."""
    define(monkeypatch, "text-summarizer")
    who = principal(
        project_permissions={
            ALPHA: frozenset({RUN.value, "files:AddTransform"}),
            BETA: frozenset({"files:View"}),
        }
    )
    with calling_as(who) as client:
        response = client.post("/agents/text-summarizer/batches", json={"dry_run": True})
    assert response.status_code == 403 and response.json()["detail"] == "Missing permission: files:View"
    batch_previews.assert_not_awaited()


def test_a_batch_of_an_agent_the_caller_may_only_run_elsewhere_is_refused(monkeypatch, batch_previews):
    """The route admits the caller (assistants:RunTriage in ALPHA); the summarizer's permission they hold in BETA."""
    define(monkeypatch, "text-summarizer")
    who = principal(
        project_permissions={
            ALPHA: frozenset({TRIAGE.value, "files:View", "files:AddTransform"}),
            BETA: frozenset({RUN.value, "files:View", "files:AddTransform"}),
        },
        active_project_id=ALPHA,
    )
    with calling_as(who) as client:
        response = client.post("/agents/text-summarizer/batches", json={"dry_run": True})
    assert response.status_code == 403 and "assistants:RunAnalysis" in response.json()["detail"]
    batch_previews.assert_not_awaited()


def test_a_batch_without_one_project_to_work_in_is_refused(monkeypatch, batch_previews):
    define(monkeypatch, "text-summarizer")
    who = principal(RUN, *FILE_WRITES, Permission.FILES_VIEW, projects=(ALPHA, BETA))
    with calling_as(who) as client:
        response = client.post("/agents/text-summarizer/batches", json={"dry_run": True})
    assert response.status_code == 422 and "X-Nemesis-Project" in response.json()["detail"]
    with calling_as(replace(who, active_project_id=BETA)) as client:
        response = client.post("/agents/text-summarizer/batches", json={"dry_run": True})
    assert response.status_code == 200 and batch_previews.await_args.args[3] == BETA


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
    who = principal(Permission.REPORTS_GENERATE, projects=(ALPHA, BETA), active_project_id=BETA)
    with calling_as(who) as client:
        answer = client.post("/agents/report_generator", json=REPORT).json()
    assert answer == {"success": True, "run_id": str(UUID(int=5)), **SYNTHESIS, "token_usage": 42}
    spawned.assert_awaited_once_with(
        "report-synthesizer",
        who,
        input={**REPORT, "max_tokens": 150000},
        project_id=BETA,
    )


def test_a_report_without_an_active_project_is_written_in_the_callers_one_project(report_runs, spawned):
    report_runs.append(run_row("succeeded", output=SYNTHESIS))
    with calling_as(principal(Permission.REPORTS_GENERATE, Permission.REPORTS_VIEW, projects=(BETA,))) as client:
        assert client.post("/agents/report_generator", json=REPORT).json()["success"] is True
    assert spawned.await_args.kwargs["project_id"] == BETA


def test_a_report_needs_one_project_to_be_written_in(report_runs, spawned):
    with calling_as(principal(Permission.REPORTS_GENERATE, projects=(ALPHA, BETA))) as client:
        response = client.post("/agents/report_generator", json=REPORT)
    assert response.status_code == 422 and "X-Nemesis-Project" in response.json()["detail"]
    spawned.assert_not_awaited()


def test_reading_reports_does_not_write_one(report_runs, spawned):
    with calling_as(principal(Permission.REPORTS_VIEW)) as client:
        response = client.post("/agents/report_generator", json=REPORT)
    assert response.status_code == 403 and "reports:Generate" in response.json()["detail"]
    spawned.assert_not_awaited()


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
    with calling_as(principal(Permission.REPORTS_GENERATE)) as client:
        answer = client.post("/agents/report_generator", json=REPORT).json()
    assert answer["success"] is False and answer["error"] == error


def test_a_report_that_takes_too_long_answers_with_its_run(report_runs, monkeypatch):
    report_runs.append(run_row("running"))
    monkeypatch.setattr(agents_main, "REPORT_WAIT_SECONDS", 0)
    with calling_as(principal(Permission.REPORTS_GENERATE)) as client:
        answer = client.post("/agents/report_generator", json=REPORT).json()
    assert answer["success"] is False and str(UUID(int=5)) in answer["error"]


@pytest.mark.parametrize("body", [{}, {"report_data": {}}, {"report_data": "text"}])
def test_a_report_needs_its_data(spawned, body):
    with calling_as(principal(Permission.REPORTS_GENERATE)) as client:
        assert client.post("/agents/report_generator", json=body).json() == {
            "success": False,
            "error": "report_data is required",
        }
    spawned.assert_not_awaited()


# --- the chatbot reads as its caller ----------------------------------------------------------------------


def chatbot_stream(monkeypatch) -> MagicMock:
    import agents.tasks.chatbot as chatbot

    async def answer(_request, _principal):
        return {"success": True}

    stream = MagicMock(side_effect=answer)
    monkeypatch.setattr(chatbot, "chatbot_stream", stream)
    return stream


@pytest.mark.parametrize(
    "who",
    [
        principal(Permission.ASSISTANTS_CHAT),
        # A token limited to a project: the chatbot reads within that limit (row-level security), no refusal
        principal(Permission.ASSISTANTS_CHAT, token_project_ids=(ALPHA,)),
    ],
)
def test_the_chatbot_answers_a_caller_who_may_chat_and_reads_as_them(monkeypatch, who):
    stream = chatbot_stream(monkeypatch)
    with calling_as(who) as client:
        assert client.post("/agents/chatbot/stream", json={"message": "hi"}).json() == {"success": True}
    stream.assert_called_once()
    reader = stream.call_args.args[1]
    assert reader.user_id == who.user_id and reader.project_limit == (ALPHA,)


def test_the_chatbot_reads_the_active_project_only(monkeypatch):
    stream = chatbot_stream(monkeypatch)
    who = principal(Permission.ASSISTANTS_CHAT, projects=(ALPHA, BETA), active_project_id=BETA)
    with calling_as(who) as client:
        client.post("/agents/chatbot/stream", json={"message": "hi"})
    assert stream.call_args.args[1].project_limit == (BETA,)


def test_the_chatbot_is_refused_where_the_caller_may_not_chat(monkeypatch):
    stream = chatbot_stream(monkeypatch)
    who = principal(
        project_permissions={ALPHA: frozenset({"files:List"}), BETA: frozenset({"assistants:Chat"})},
        active_project_id=ALPHA,
    )
    with calling_as(who) as client:
        assert client.post("/agents/chatbot/stream", json={"message": "hi"}).status_code == 403
    stream.assert_not_called()


CONNECTION = {"name": "wiki", "url": "https://mcp.example.com/mcp", "token": "t"}


@pytest.mark.parametrize(("off", "kept"), [(False, 1), (True, 0)])
def test_the_chatbot_leaves_the_users_connectors_out_where_they_are_switched_off(monkeypatch, off, kept):
    stream = chatbot_stream(monkeypatch)
    asked = MagicMock(return_value=off)
    monkeypatch.setattr(agents_main, "_connectors_off", asked)
    with calling_as(principal(Permission.ASSISTANTS_CHAT)) as client:
        client.post("/agents/chatbot/stream", json={"message": "hi", "connections": [CONNECTION]})
    asked.assert_called_once_with([ALPHA])
    assert len(stream.call_args.args[0].connections) == kept


def test_connectors_are_off_unless_every_project_read_has_them_on(monkeypatch):
    connect = MagicMock()
    monkeypatch.setattr(agents_main.psycopg, "connect", connect)
    monkeypatch.setattr(agents_main, "agents_connection_str", lambda: "postgresql://x")
    off_in = MagicMock(return_value=[])
    monkeypatch.setattr(agents_main, "tool_off_in", off_in)

    assert agents_main._connectors_off([]) is True  # no project to read
    connect.assert_not_called()
    assert agents_main._connectors_off([ALPHA, BETA]) is False
    assert off_in.call_args.args[1:] == (agents_main.CONNECTORS.name, [ALPHA, BETA])
    off_in.return_value = [BETA]
    assert agents_main._connectors_off([ALPHA, BETA]) is True
    connect.side_effect = OSError("down")  # unknown counts as off
    assert agents_main._connectors_off([ALPHA]) is True


def test_the_chatbot_reads_only_the_projects_where_the_caller_may_chat(monkeypatch):
    """Without an active project a caller reaches all of their projects: the chatbot's tools read only those where
    they hold assistants:Chat, so a project with the AI assistants off (no assistants permission counts there) sends
    nothing to the LLM."""
    stream = chatbot_stream(monkeypatch)
    who = principal(
        Permission.ASSISTANTS_CHAT,
        project_permissions={
            ALPHA: frozenset({"assistants:Chat", "files:List"}),
            BETA: frozenset({"files:List", "findings:List"}),
        },
    )
    with calling_as(who) as client:
        client.post("/agents/chatbot/stream", json={"message": "hi"})
    assert stream.call_args.args[1].project_limit == (ALPHA,)


@pytest.mark.parametrize("permission", SEE_ANY, ids=lambda p: p.value)
def test_the_agents_list_is_for_those_who_run_them_and_those_who_edit_their_prompts(monkeypatch, permission):
    @asynccontextmanager
    async def connect():
        yield MagicMock()

    monkeypatch.setattr(agents_main, "_connect", connect)
    monkeypatch.setattr(agents_main.definitions, "list_definitions", AsyncMock(return_value=[seed("translator")]))
    with calling_as(principal(permission)) as client:
        listed = client.get("/agents/metadata").json()["agents"]
    assert [agent["agent_name"] for agent in listed] == ["translator", "chatbot"]
    with calling_as(principal(Permission.FILES_VIEW, Permission.SYSTEM_READ)) as client:
        assert client.get("/agents/metadata").status_code == 403


def test_the_chatbot_needs_its_permission(monkeypatch):
    stream = chatbot_stream(monkeypatch)
    with calling_as(principal(Permission.FILES_LIST, Permission.FINDINGS_LIST)) as client:
        assert client.post("/agents/chatbot/stream", json={"message": "hi"}).status_code == 403
    stream.assert_not_called()


# --- automated triage ----------------------------------------------------------------------------------------


def test_automated_triage_is_recorded_under_the_seeded_service_account():
    from pathlib import Path

    from agents.builtin import hooks as builtin_hooks

    schema = (Path(__file__).resolve().parents[3] / "infra/postgres/01-schema.sql").read_text()
    assert f"VALUES ('{builtin_hooks.TRIAGE_AGENT_USERNAME}', 'service'," in schema
    validator = seed(agents_main.FINDING_VALIDATOR)
    assert validator.service_account == builtin_hooks.TRIAGE_AGENT_USERNAME
