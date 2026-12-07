"""Every agents route acts for a user: who may call it, and which files it will work on."""

from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import UUID

import pytest
from common.auth.deps import route_permissions, unprotected_routes
from common.auth.permissions import Permission
from common.auth.principal import Principal
from common.auth.tokens import AGENTS_AUDIENCE, TokenKind
from fastapi import Request
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

# agents.main fetches a secret through DaprClient at import time
with patch("dapr.clients.DaprClient") as _client:
    _client.return_value.__enter__.return_value.get_secret.return_value = SimpleNamespace(
        secret={"HASURA_ADMIN_SECRET": "x"}
    )
    import agents.main as agents_main

OID = "00000000-0000-0000-0000-0000000000ab"
FILE_ROUTES = [
    "/agents/text_summarizer",
    "/agents/llm_credential_analysis",
    "/agents/dotnet_analysis",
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
    assert declared == {
        "/agents/metadata": (Permission.AGENTS_RUN,),
        "/agents/spend-data": (Permission.SYSTEM_READ,),
        "/agents/text_summarizer": (Permission.AGENTS_RUN,),
        "/agents/llm_credential_analysis": (Permission.AGENTS_RUN,),
        "/agents/dotnet_analysis": (Permission.AGENTS_RUN,),
        "/agents/translate": (Permission.AGENTS_RUN,),
        "/agents/report_generator": (Permission.REPORTS_READ,),
        "/agents/chatbot/stream": (Permission.CHATBOT_USE,),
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
    who = principal(Permission.AGENTS_RUN)
    with calling_as(who) as client:
        response = client.post(path, json={"object_id": OID})
    assert response.status_code == 200 and response.json()["success"] is True
    check.assert_called_once_with(who, UUID(OID))
    spawned.assert_called_once()


@pytest.mark.parametrize("path", FILE_ROUTES)
def test_a_file_outside_the_callers_projects_is_not_found(monkeypatch, spawned, path):
    see_files(monkeypatch, False)
    with calling_as(principal(Permission.AGENTS_RUN)) as client:
        response = client.post(path, json={"object_id": OID})
    assert response.status_code == 404
    spawned.assert_not_called()


@pytest.mark.parametrize("path", FILE_ROUTES)
def test_the_permission_is_checked_here_too(monkeypatch, spawned, path):
    check = see_files(monkeypatch, True)
    with calling_as(principal(Permission.FILES_READ)) as client:
        assert client.post(path, json={"object_id": OID}).status_code == 403
    check.assert_not_called()
    spawned.assert_not_called()


@pytest.mark.parametrize("body", [{}, {"object_id": None}, {"object_id": "not-a-uuid"}])
def test_a_request_must_name_a_file(monkeypatch, spawned, body):
    check = see_files(monkeypatch, True)
    with calling_as(principal(Permission.AGENTS_RUN)) as client:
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
    who = principal(Permission.AGENTS_RUN)

    assert agents_main._file_visible(who, UUID(OID)) is True
    asked.assert_called_once_with(conn, who, UUID(OID))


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

    schema = (Path(__file__).resolve().parents[3] / "infra/postgres/01-schema.sql").read_text()
    assert f"VALUES ('{agents_main.TRIAGE_AGENT_USERNAME}', 'service'," in schema
