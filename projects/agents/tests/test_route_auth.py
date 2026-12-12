"""Every agents route acts for a user: who may call it, and which files it will work on."""

from contextlib import contextmanager
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID

import agents.main as agents_main
import pytest
from common.auth.deps import route_any_permissions, route_permissions, unprotected_routes
from common.auth.permissions import SYSTEM_PERMISSIONS, Permission
from common.auth.principal import Principal
from common.auth.tokens import AGENTS_AUDIENCE, TokenKind
from fastapi import Request
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

OID = "00000000-0000-0000-0000-0000000000ab"
ALPHA, BETA = UUID(int=0xA), UUID(int=0xB)
FILE_ROUTES = [
    "/agents/text_summarizer",
    "/agents/llm_credential_analysis",
    "/agents/dotnet_analysis",
    "/agents/translate",
]


def principal(*permissions: Permission, projects=(ALPHA,), **overrides) -> Principal:
    """A caller holding PERMISSIONS: the system ones through their system role, the others through grants in PROJECTS."""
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
    """Background work is recorded, not run."""
    spawn = MagicMock()

    def record(coro, name):
        coro.close()
        spawn(name)

    monkeypatch.setattr(agents_main, "_spawn_background", record)
    # The run's record (agent_runs) is written as the job starts: not to a database here
    monkeypatch.setattr(agents_main, "record_run", AsyncMock())
    return spawn


def see_files(monkeypatch, visible: bool) -> MagicMock:
    check = MagicMock(return_value=visible)
    monkeypatch.setattr(agents_main, "_file_visible", check)
    return check


# --- every route says who may call it ------------------------------------------------------------------------


def test_no_route_is_left_without_a_declared_caller():
    assert unprotected_routes(agents_main.app) == []


def test_routes_declare_the_expected_permissions():
    declared = {route.path: route_permissions(route) for route in agents_main.app.routes if isinstance(route, APIRoute)}
    assert declared.pop("/healthz") is None  # public
    assert declared.pop("/internal/projects/expunge") is None  # internal: agents' own sidecar only
    # Those who run the agents, and those who edit their prompts
    assert declared.pop("/agents/metadata") is None
    metadata = next(r for r in agents_main.app.routes if isinstance(r, APIRoute) and r.path == "/agents/metadata")
    assert route_any_permissions(metadata) == (Permission.ASSISTANTS_RUN_ANALYSIS, Permission.SETTINGS_MANAGE)
    assert declared == {
        "/agents/spend-data": (Permission.SYSTEM_READ,),
        "/agents/text_summarizer": (Permission.ASSISTANTS_RUN_ANALYSIS,),
        "/agents/llm_credential_analysis": (Permission.ASSISTANTS_RUN_ANALYSIS,),
        "/agents/dotnet_analysis": (Permission.ASSISTANTS_RUN_ANALYSIS,),
        "/agents/translate": (Permission.ASSISTANTS_RUN_ANALYSIS,),
        "/agents/report_generator": (Permission.REPORTS_GENERATE,),
        "/agents/chatbot/stream": (Permission.ASSISTANTS_CHAT,),
    }


def test_the_service_accepts_tokens_minted_for_it():
    assert agents_main.authenticator._audience == AGENTS_AUDIENCE == "agents"


@pytest.mark.parametrize("path", [*FILE_ROUTES, "/agents/report_generator", "/agents/chatbot/stream"])
def test_a_call_without_a_token_is_refused_before_anything_runs(monkeypatch, spawned, path):
    connect = MagicMock()
    monkeypatch.setattr(agents_main.psycopg, "connect", connect)
    with calling_as(None) as client:
        assert client.post(path, json={"object_id": OID}).status_code == 401
    connect.assert_not_called()  # not even a lookup: there was no token to look up
    spawned.assert_not_called()


def test_health_check_needs_no_token():
    with calling_as(None) as client:
        assert client.get("/healthz").status_code == 200


# --- work on a file ------------------------------------------------------------------------------------------


@pytest.mark.parametrize("path", FILE_ROUTES)
def test_work_starts_on_a_file_in_the_callers_projects(monkeypatch, spawned, path):
    check = see_files(monkeypatch, True)
    who = principal(Permission.ASSISTANTS_RUN_ANALYSIS)
    with calling_as(who) as client:
        response = client.post(path, json={"object_id": OID})
    assert response.status_code == 200 and response.json()["success"] is True
    # Visible to the caller, and they may run analyses in its project
    assert [c.args for c in check.call_args_list] == [
        (who, UUID(OID), Permission.FILES_VIEW),
        (who, UUID(OID), Permission.ASSISTANTS_RUN_ANALYSIS),
    ]
    spawned.assert_called_once()


@pytest.mark.parametrize("path", FILE_ROUTES)
def test_a_file_the_caller_sees_but_may_not_analyse_there_is_refused(monkeypatch, spawned, path):
    check = MagicMock(side_effect=lambda who, oid, permission: permission is Permission.FILES_VIEW)
    monkeypatch.setattr(agents_main, "_file_visible", check)
    with calling_as(principal(Permission.ASSISTANTS_RUN_ANALYSIS)) as client:
        response = client.post(path, json={"object_id": OID})
    assert response.status_code == 403 and "assistants:RunAnalysis" in response.json()["detail"]
    spawned.assert_not_called()


@pytest.mark.parametrize("path", FILE_ROUTES)
def test_a_file_outside_the_callers_projects_is_not_found(monkeypatch, spawned, path):
    see_files(monkeypatch, False)
    with calling_as(principal(Permission.ASSISTANTS_RUN_ANALYSIS)) as client:
        response = client.post(path, json={"object_id": OID})
    assert response.status_code == 404
    spawned.assert_not_called()


@pytest.mark.parametrize("path", FILE_ROUTES)
def test_the_permission_is_checked_here_too(monkeypatch, spawned, path):
    check = see_files(monkeypatch, True)
    with calling_as(principal(Permission.FILES_VIEW)) as client:
        assert client.post(path, json={"object_id": OID}).status_code == 403
    check.assert_not_called()
    spawned.assert_not_called()


@pytest.mark.parametrize("body", [{}, {"object_id": None}, {"object_id": "not-a-uuid"}])
def test_a_request_must_name_a_file(monkeypatch, spawned, body):
    check = see_files(monkeypatch, True)
    with calling_as(principal(Permission.ASSISTANTS_RUN_ANALYSIS)) as client:
        assert client.post("/agents/text_summarizer", json=body).status_code == 422
    check.assert_not_called()
    spawned.assert_not_called()


def test_file_visible_asks_the_database_as_the_caller(monkeypatch):
    conn = MagicMock()
    connect = MagicMock()
    connect.return_value.__enter__.return_value = conn
    monkeypatch.setattr(agents_main.psycopg, "connect", connect)
    monkeypatch.setattr(agents_main, "get_postgres_connection_str", lambda: "postgresql://x")
    asked = MagicMock(return_value=True)
    monkeypatch.setattr(agents_main, "file_visible", asked)
    who = principal(Permission.ASSISTANTS_RUN_ANALYSIS)

    assert agents_main._file_visible(who, UUID(OID), Permission.FILES_VIEW) is True
    asked.assert_called_once_with(conn, who, UUID(OID), Permission.FILES_VIEW)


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


@pytest.mark.parametrize("permission", [Permission.ASSISTANTS_RUN_ANALYSIS, Permission.SETTINGS_MANAGE])
def test_the_agents_list_is_for_those_who_run_them_and_those_who_edit_their_prompts(monkeypatch, permission):
    monkeypatch.setattr(agents_main.agent_manager, "get_agent_metadata", lambda: [{"name": "x"}])
    with calling_as(principal(permission)) as client:
        assert client.get("/agents/metadata").json()["agents"] == [{"name": "x"}]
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

    schema = (Path(__file__).resolve().parents[3] / "infra/postgres/01-schema.sql").read_text()
    assert f"VALUES ('{agents_main.TRIAGE_AGENT_USERNAME}', 'service'," in schema
