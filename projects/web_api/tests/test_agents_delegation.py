"""web-api calls the agents service as the user whose request it is carrying out."""

import json
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID

import httpx
import pytest
import web_api.main as main
from auth_helpers import ALPHA_PROJECT_ID as ALPHA
from auth_helpers import make_principal, signed_in_as
from common.auth.permissions import Permission
from common.auth.tokens import TokenKind, token_hash, token_kind

OID = "00000000-0000-0000-0000-0000000000ab"


class RecordingPool:
    """Stands in for the owner pool: records the SQL the token is stored with."""

    def __init__(self):
        self.cursor = MagicMock()
        self.cursor.__enter__.return_value = self.cursor
        self.conn = MagicMock()
        self.conn.cursor.return_value = self.cursor
        self.conn.__enter__.return_value = self.conn

    def connection(self, timeout=None):
        return self.conn


@pytest.fixture
def pool(monkeypatch):
    pool = RecordingPool()
    monkeypatch.setattr(main, "get_db_pool", lambda: pool)
    return pool


@pytest.fixture
def upstream(monkeypatch):
    mock = AsyncMock(
        return_value=httpx.Response(200, json={"success": True}, request=httpx.Request("POST", "http://x"))
    )
    monkeypatch.setattr(main, "_http_request", mock)
    return mock


@pytest.fixture
def as_user(test_client, monkeypatch):
    """Signed in with the permissions a test names; the file checks pass."""

    async def allowed(*_args, **_kwargs):
        return None

    monkeypatch.setattr(main, "require_request_object", allowed)

    def sign_in(*permissions, **overrides):
        return signed_in_as(make_principal(*permissions, **overrides))

    test_client.sign_in = sign_in
    return test_client


def stored_token(pool):
    """(hash, user_id, audience, projects) of the delegated token the request stored."""
    inserts = [
        call.args for call in pool.cursor.execute.call_args_list if "INSERT INTO auth.delegated_tokens" in call.args[0]
    ]
    assert len(inserts) == 1
    hashed, user_id, audience, projects, _expires, agent_run_id = inserts[0][1]
    assert agent_run_id is None  # a person's request, not an agent run
    return hashed, user_id, audience, projects


def test_an_agent_call_carries_a_token_minted_for_the_caller(as_user, pool, upstream, monkeypatch):
    monkeypatch.setenv("DAPR_API_TOKEN", "sidecar-token")
    who = make_principal(Permission.ASSISTANTS_RUN_ANALYSIS)
    with signed_in_as(who):
        response = as_user.post("/agents/text_summarizer", json={"object_id": OID})
    assert response.status_code == 200

    call = upstream.call_args
    assert call.args == ("POST", f"{main.AGENTS_URL}/text_summarizer")
    headers = call.kwargs["headers"]
    assert headers["dapr-api-token"] == "sidecar-token"
    scheme, token = headers["Authorization"].split(" ")
    assert scheme == "Bearer" and token_kind(token) is TokenKind.DELEGATED

    hashed, user_id, audience, projects = stored_token(pool)
    assert (hashed, user_id, audience, projects) == (token_hash(token), who.user_id, "agents", None)


def test_the_token_keeps_the_project_limit_of_the_callers_own_token(as_user, pool, upstream):
    who = make_principal(
        Permission.ASSISTANTS_RUN_ANALYSIS, projects=(ALPHA,), credential=TokenKind.API, token_project_ids=(ALPHA,)
    )
    with signed_in_as(who):
        assert as_user.post("/agents/translate", json={"object_id": OID}).status_code == 200
    assert stored_token(pool)[3] == [ALPHA]


def test_the_callers_active_project_goes_with_the_call(as_user, pool, upstream):
    """The agents service narrows to it as web-api does (a run started from the web interface is in its project):
    the project's id, which is all the agents service takes in the header."""
    who = make_principal(Permission.ASSISTANTS_RUN_ANALYSIS, projects=(ALPHA,), active_project_id=ALPHA)
    with signed_in_as(who):
        assert as_user.post("/agents/text_summarizer", json={"object_id": OID}).status_code == 200
    assert upstream.call_args.kwargs["headers"]["X-Nemesis-Project"] == str(ALPHA)


def test_no_active_project_sends_no_project_header(as_user, pool, upstream):
    with signed_in_as(make_principal(Permission.ASSISTANTS_RUN_ANALYSIS)):
        as_user.post("/agents/text_summarizer", json={"object_id": OID})
    assert "X-Nemesis-Project" not in upstream.call_args.kwargs["headers"]


def test_each_call_gets_its_own_token(as_user, pool, upstream):
    with signed_in_as(make_principal(Permission.ASSISTANTS_RUN_ANALYSIS)):
        as_user.post("/agents/text_summarizer", json={"object_id": OID})
        as_user.post("/agents/text_summarizer", json={"object_id": OID})
    first, second = (call.kwargs["headers"]["Authorization"] for call in upstream.call_args_list)
    assert first != second


def test_no_token_is_minted_for_a_caller_without_the_permission(as_user, pool, upstream):
    with signed_in_as(make_principal(Permission.FILES_VIEW)):
        assert as_user.post("/agents/text_summarizer", json={"object_id": OID}).status_code == 403
    pool.cursor.execute.assert_not_called()
    upstream.assert_not_called()


@pytest.mark.parametrize(
    ("method", "path", "permission", "agents_path"),
    [
        ("GET", "/agents", Permission.ASSISTANTS_RUN_ANALYSIS, "metadata"),
        ("GET", "/agents/spend-data", Permission.SYSTEM_READ, "spend-data"),
        ("POST", "/agents/llm_credential_analysis", Permission.ASSISTANTS_RUN_ANALYSIS, "llm_credential_analysis"),
    ],
)
def test_every_agents_call_goes_out_as_the_caller(as_user, pool, upstream, method, path, permission, agents_path):
    with signed_in_as(make_principal(permission)):
        as_user.request(method, path, json={"object_id": OID} if method == "POST" else None)
    assert upstream.call_args.args[1] == f"{main.AGENTS_URL}/{agents_path}"
    assert upstream.call_args.kwargs["headers"]["Authorization"].startswith("Bearer nmd_")


def test_no_call_to_the_agents_service_bypasses_the_delegated_token():
    """Every use of the agents service's address in web-api goes through AGENTS_URL, whose users add the token."""
    from pathlib import Path

    source = Path(main.__file__).read_text()
    assert source.count("invoke/agents/") == 1  # the definition of AGENTS_APP_URL
    # ... which is used by AGENTS_URL and by _agents_call (which adds the token for _agents_request and the control
    # routes), and AGENTS_URL by the streaming chatbot (next to its own _agents_headers call); the chat's message
    # stream builds its URL from AGENTS_APP_URL, next to its own _agents_headers call
    assert source.count("AGENTS_APP_URL}") == 3
    assert source.count("AGENTS_URL}") == 1
    assert source.count("_http_request(") == 3  # its definition, _dapr_request and _agents_call


# --- the chatbot ---------------------------------------------------------------------------------------------


def test_the_chatbot_needs_assistants_chat_in_a_project_the_request_reaches(as_user, pool, upstream):
    """Its tools read as the caller, under the caller's grants: a token limited to a project where the assistants
    are not granted (or switched off) can't use it."""
    who = make_principal(
        Permission.ASSISTANTS_CHAT,
        credential=TokenKind.API,
        token_project_ids=(UUID("00000000-0000-0000-0000-0000000000ee"),),
    )
    with signed_in_as(who):
        response = as_user.post("/chatbot/stream", json={"message": "hi"})
    assert response.status_code == 403 and "assistants:Chat" in response.json()["detail"]
    pool.cursor.execute.assert_not_called()


def test_the_chatbot_stream_goes_out_as_the_caller(as_user, pool, monkeypatch):
    seen = {}

    class FakeStream:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        def raise_for_status(self):
            return None

        async def aiter_bytes(self):
            yield b"hello"

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        def stream(self, method, url, **kwargs):
            seen.update(url=url, headers=kwargs["headers"], body=kwargs["json"])
            return FakeStream()

    mine = [{"name": "graph", "url": "https://mcp.example.test/mcp", "token": "user-token"}]
    asked_for = []
    monkeypatch.setattr(main.httpx, "AsyncClient", FakeClient)
    monkeypatch.setattr(main, "connections_for", lambda principal: asked_for.append(principal) or mine)
    caller = make_principal(Permission.ASSISTANTS_CHAT)
    with signed_in_as(caller):
        # Connections named in the request are not used: only the caller's own, as stored, go to the agents
        theirs = [{"name": "x", "url": "https://attacker.example.test", "token": "t"}]
        response = as_user.post("/chatbot/stream", json={"message": "hi", "connections": theirs})
    assert asked_for == [caller] and seen["body"]["connections"] == mine
    assert response.status_code == 200 and response.text == "hello"
    assert seen["url"] == f"{main.AGENTS_URL}/chatbot/stream"
    assert token_hash(seen["headers"]["Authorization"].split(" ")[1]) == stored_token(pool)[0]


@pytest.mark.parametrize("active", [None, ALPHA])
def test_the_chatbot_answers_from_the_callers_active_project(as_user, pool, monkeypatch, active):
    """The agents get the project the web interface works in, never one named in the request body."""
    seen = {}

    class FakeStream:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        def raise_for_status(self):
            return None

        async def aiter_bytes(self):
            yield b"ok"

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        def stream(self, method, url, **kwargs):
            seen["body"] = kwargs["json"]
            return FakeStream()

    monkeypatch.setattr(main.httpx, "AsyncClient", FakeClient)
    monkeypatch.setattr(main, "connections_for", lambda principal: [])
    caller = make_principal(Permission.ASSISTANTS_CHAT, projects=(ALPHA,), active_project_id=active)
    with signed_in_as(caller):
        response = as_user.post("/chatbot/stream", json={"message": "hi", "project_id": str(UUID(int=0xBE7A))})
    assert response.status_code == 200
    assert seen["body"]["project_id"] == (str(active) if active else None)


# --- the control surface (plan §11) is forwarded as the caller, and its answers pass through ------------------


def answer(status: int, body=None, text: str | None = None) -> httpx.Response:
    request = httpx.Request("GET", "http://x")
    if text is not None:
        return httpx.Response(status, text=text, request=request)
    return httpx.Response(status, json=body if body is not None else {}, request=request)


RUN = "00000000-0000-0000-0000-0000000000cd"
EDITOR = (Permission.ASSISTANTS_RUN_ANALYSIS, Permission.SETTINGS_MANAGE)


@pytest.mark.parametrize(
    ("method", "path", "agents_path", "body"),
    [
        ("GET", "/agents/definitions", "/agents/definitions", None),
        ("POST", "/agents/definitions", "/agents/definitions", {"name": "notes"}),
        ("GET", "/agents/definitions/translator", "/agents/definitions/translator", None),
        ("PUT", "/agents/definitions/translator", "/agents/definitions/translator", {"system_prompt": "x"}),
        ("DELETE", "/agents/definitions/notes", "/agents/definitions/notes", None),
        ("POST", "/agents/definitions/translator/reset", "/agents/definitions/translator/reset", None),
        ("POST", "/agents/definitions/translator/resume", "/agents/definitions/translator/resume", None),
        ("GET", "/agents/pause", "/agents/pause", None),
        ("PUT", "/agents/pause", "/agents/pause", {"paused": True, "reason": "outage"}),
        ("POST", "/agents/translator/runs", "/agents/translator/runs", {"input": {"object_id": OID}}),
        (
            "POST",
            "/agents/test-runs",
            "/agents/test-runs",
            {"definition": {"name": "notes"}, "input": {"object_id": OID}},
        ),
        ("GET", f"/agent-runs/{RUN}", f"/agent-runs/{RUN}", None),
        ("POST", f"/agent-runs/{RUN}/cancel", f"/agent-runs/{RUN}/cancel", None),
        ("POST", f"/agent-runs/{RUN}/rerun", f"/agent-runs/{RUN}/rerun", None),
        (
            "POST",
            "/agents/translator/batches",
            "/agents/translator/batches",
            {"selection": {"extensions": ["docx"]}, "dry_run": True},
        ),
        ("GET", f"/agent-batches/{RUN}", f"/agent-batches/{RUN}", None),
        ("POST", f"/agent-batches/{RUN}/cancel", f"/agent-batches/{RUN}/cancel", None),
    ],
)
def test_each_control_route_goes_out_as_the_caller_with_the_active_project(
    as_user, pool, upstream, method, path, agents_path, body
):
    who = make_principal(*EDITOR, projects=(ALPHA,), active_project_id=ALPHA)
    upstream.return_value = answer(200, {"ok": True})
    with signed_in_as(who):
        response = as_user.request(method, path, json=body)
    assert response.status_code == 200 and response.json() == {"ok": True}
    call = upstream.call_args
    assert call.args == (method, f"{main.AGENTS_APP_URL}{agents_path}")
    assert call.kwargs["json_body"] == body
    headers = call.kwargs["headers"]
    assert headers["X-Nemesis-Project"] == str(ALPHA)
    token = headers["Authorization"].split(" ")[1]
    assert token_kind(token) is TokenKind.DELEGATED
    # The token is limited to the active project too, so the agents service reaches no other with it
    assert stored_token(pool) == (token_hash(token), who.user_id, "agents", [ALPHA])


def test_the_file_trigger_preview_goes_out_as_the_caller_within_the_requests_reach(as_user, pool, upstream):
    """The editor's preview counts files in the projects the request reaches: with an active project, that one (the
    token is limited to it, as for every call to the agents service)."""
    who = make_principal(*EDITOR, projects=(ALPHA,), active_project_id=ALPHA)
    upstream.return_value = answer(200, {"last_24h": 1, "last_7d": 2})
    body = {"trigger": {"extensions": ["docx"]}}
    with signed_in_as(who):
        response = as_user.post("/agents/file-trigger-preview", json=body)
    assert response.status_code == 200 and response.json() == {"last_24h": 1, "last_7d": 2}
    call = upstream.call_args
    assert call.args == ("POST", f"{main.AGENTS_APP_URL}/agents/file-trigger-preview")
    assert call.kwargs["json_body"] == body
    assert call.kwargs["headers"]["X-Nemesis-Project"] == str(ALPHA)
    assert stored_token(pool)[3] == [ALPHA]


def test_a_test_run_may_wait_for_its_run(as_user, pool, upstream):
    with signed_in_as(make_principal(Permission.SETTINGS_MANAGE, active_project_id=ALPHA, projects=(ALPHA,))):
        as_user.post("/agents/test-runs", json={"definition": {}, "wait_seconds": 60})
    assert upstream.call_args.kwargs["timeout"] == main.AGENT_START_TIMEOUT > 60


def test_a_start_may_wait_for_its_run(as_user, pool, upstream):
    with signed_in_as(make_principal(Permission.ASSISTANTS_RUN_ANALYSIS)):
        as_user.post("/agents/translator/runs", json={"input": {"object_id": OID}, "wait_seconds": 60})
    assert upstream.call_args.kwargs["timeout"] == main.AGENT_START_TIMEOUT > 60


def test_the_batches_list_forwards_its_filters_and_checks_them(as_user, pool, upstream):
    with signed_in_as(make_principal(Permission.ASSISTANTS_RUN_ANALYSIS, projects=(ALPHA,), active_project_id=ALPHA)):
        response = as_user.get("/agent-batches", params={"agent": "translator", "status": "stopped"})
        assert response.status_code == 200
        assert upstream.call_args.args[1] == (
            f"{main.AGENTS_APP_URL}/agent-batches?agent=translator&status=stopped&limit=50&offset=0"
        )
        assert upstream.call_args.kwargs["headers"]["X-Nemesis-Project"] == str(ALPHA)
        assert as_user.get("/agent-batches", params={"limit": 500}).status_code == 422
        assert as_user.get("/agent-batches/not-a-uuid").status_code == 422
        assert as_user.post("/agent-batches/not-a-uuid/cancel").status_code == 422
    assert upstream.call_count == 1


@pytest.mark.parametrize(
    ("status", "body"),
    [
        (200, {"dry_run": True, "matched": 3, "would_create": 3, "worst_case": {"price": None}}),
        (201, {"batch_id": RUN, "total": 3, "status": "running"}),
        (403, {"detail": "You have no access to that project"}),
        (409, {"detail": "Text Translator is paused: Budget spent"}),
        (422, {"detail": "The selection would start 1200 runs", "would_create": 1200, "over_limit": True}),
    ],
)
def test_a_batchs_answer_passes_through(as_user, pool, upstream, status, body):
    upstream.return_value = answer(status, body)
    with signed_in_as(make_principal(Permission.ASSISTANTS_RUN_ANALYSIS, projects=(ALPHA,), active_project_id=ALPHA)):
        response = as_user.post("/agents/translator/batches", json={"selection": {}})
    assert response.status_code == status and response.json() == body


def test_the_runs_list_forwards_its_filters(as_user, pool, upstream):
    with signed_in_as(make_principal(Permission.ASSISTANTS_RUN_ANALYSIS)):
        response = as_user.get("/agent-runs", params={"agent": "translator", "status": "failed", "object_id": OID})
        assert response.status_code == 200
        url = upstream.call_args.args[1]
        assert (
            url == f"{main.AGENTS_APP_URL}/agent-runs?agent=translator&status=failed&object_id={OID}&limit=50&offset=0"
        )
        assert as_user.get("/agent-runs", params={"limit": 500}).status_code == 422
        assert as_user.get("/agent-runs", params={"object_id": "nope"}).status_code == 422
    assert upstream.call_count == 1


@pytest.mark.parametrize(
    ("status", "body"),
    [
        (403, {"detail": "Credential Analyzer writes its results as you. Missing permission: findings:Create"}),
        (404, {"detail": "File x not found"}),
        (409, {"detail": "Text Translator is paused: Budget spent"}),
        (422, {"detail": "The definition can't be saved: a; b", "problems": ["a", "b"]}),
        (201, {"run_id": RUN, "status": "queued", "done": False}),
        (503, {"detail": "The agent runtime is not running"}),
    ],
)
def test_the_agents_services_answer_passes_through(as_user, pool, upstream, status, body):
    upstream.return_value = answer(status, body)
    with signed_in_as(make_principal(*EDITOR)):
        response = as_user.post("/agents/credential-analyzer/runs", json={"input": {"object_id": OID}})
    assert response.status_code == status and response.json() == body


def test_an_unreachable_agents_service_is_503_and_garbage_is_502(as_user, pool, upstream):
    with signed_in_as(make_principal(*EDITOR)):
        upstream.return_value = answer(500, text="ERR_DIRECT_INVOKE: app not found")
        assert as_user.get("/agents/definitions").status_code == 503
        upstream.return_value = answer(200, text="<html>")
        assert as_user.get("/agents/definitions").status_code == 502
        upstream.side_effect = httpx.ConnectError("refused")
        assert as_user.get("/agents/definitions").status_code == 503
        upstream.side_effect = httpx.ReadTimeout("slow")
        assert as_user.get("/agents/definitions").status_code == 504


@pytest.mark.parametrize("name", ["UPPER", "has space", "-leading", "x" * 65, "a.b"])
def test_a_name_that_is_not_an_agents_never_reaches_the_agents_service(as_user, pool, upstream, name):
    with signed_in_as(make_principal(*EDITOR)):
        assert as_user.get(f"/agents/definitions/{name}").status_code == 404
        assert as_user.post(f"/agents/{name}/runs", json={"input": {}}).status_code == 404
        assert as_user.post(f"/agents/{name}/batches", json={"selection": {}}).status_code == 404
    upstream.assert_not_called()


@pytest.mark.parametrize(
    ("method", "path", "held"),
    [
        ("PUT", "/agents/definitions/translator", Permission.ASSISTANTS_RUN_ANALYSIS),
        ("PUT", "/agents/pause", Permission.ASSISTANTS_RUN_ANALYSIS),
        ("POST", "/agents/translator/runs", Permission.SETTINGS_MANAGE),
        ("POST", "/agents/test-runs", Permission.ASSISTANTS_RUN_ANALYSIS),
        ("POST", "/agents/file-trigger-preview", Permission.ASSISTANTS_RUN_ANALYSIS),
        ("GET", "/agent-runs", Permission.SETTINGS_MANAGE),
        ("POST", "/agents/translator/batches", Permission.SETTINGS_MANAGE),
        ("GET", "/agent-batches", Permission.SETTINGS_MANAGE),
    ],
)
def test_a_control_route_mints_no_token_without_its_permission(as_user, pool, upstream, method, path, held):
    with signed_in_as(make_principal(held)):
        assert as_user.request(method, path, json={}).status_code == 403
    pool.cursor.execute.assert_not_called()
    upstream.assert_not_called()


def test_the_control_routes_are_refused_without_the_llm_services(as_user, pool, upstream, monkeypatch):
    monkeypatch.setattr(main, "llm_enabled", lambda: False)
    with signed_in_as(make_principal(*EDITOR)):
        assert as_user.get("/agents/definitions").status_code == 404
        assert as_user.get("/agent-runs").status_code == 404
        assert as_user.get("/agent-batches").status_code == 404
    upstream.assert_not_called()


# --- the chat (plan §10): forwarded as the caller; the turn's stream relayed; refusals passed through -----------

SESSION = "00000000-0000-0000-0000-00000000c4a7"
REAL_ASYNC_CLIENT = httpx.AsyncClient


@pytest.mark.parametrize(
    ("method", "path", "agents_path", "body"),
    [
        ("POST", "/chat/sessions", "/chat/sessions", {"context": None, "from_session": None}),
        (
            "POST",
            "/chat/sessions",
            "/chat/sessions",
            {"context": {"kind": "file", "id": OID}, "from_session": None},
        ),
        (
            "POST",
            "/chat/sessions",
            "/chat/sessions",
            {"context": {"kind": "finding", "id": 7}, "from_session": SESSION},
        ),
        ("GET", "/chat/sessions", "/chat/sessions?limit=50&offset=0", None),
        ("GET", f"/chat/sessions/{SESSION}", f"/chat/sessions/{SESSION}", None),
        ("DELETE", f"/chat/sessions/{SESSION}", f"/chat/sessions/{SESSION}", None),
    ],
)
def test_each_chat_route_goes_out_as_the_caller_with_the_active_project(
    as_user, pool, upstream, method, path, agents_path, body
):
    who = make_principal(Permission.ASSISTANTS_CHAT, projects=(ALPHA,), active_project_id=ALPHA)
    upstream.return_value = answer(200, {"ok": True})
    with signed_in_as(who):
        response = as_user.request(method, path, json=body)
    assert response.status_code == 200 and response.json() == {"ok": True}
    call = upstream.call_args
    assert call.args == (method, f"{main.AGENTS_APP_URL}{agents_path}")
    assert call.kwargs["json_body"] == body
    headers = call.kwargs["headers"]
    assert headers["X-Nemesis-Project"] == str(ALPHA)
    token = headers["Authorization"].split(" ")[1]
    assert token_kind(token) is TokenKind.DELEGATED
    assert stored_token(pool) == (token_hash(token), who.user_id, "agents", [ALPHA])


@pytest.mark.parametrize("path", ["/chat/sessions", f"/chat/sessions/{SESSION}", f"/chat/sessions/{SESSION}/messages"])
def test_the_chat_needs_assistants_chat(as_user, pool, upstream, path):
    who = make_principal(Permission.FILES_VIEW, projects=(ALPHA,), active_project_id=ALPHA)
    with signed_in_as(who):
        response = as_user.post(path, json={"message": "hi"}) if path.endswith("messages") else as_user.get(path)
    assert response.status_code == 403 and "assistants:Chat" in response.json()["detail"]
    upstream.assert_not_called()


@pytest.mark.parametrize(
    "body",
    [
        {"context": {"kind": "file", "id": OID, "text": "the file's content"}},
        {"context": {"kind": "project", "id": 1}},
        {"other": 1},
    ],
)
def test_a_new_chat_takes_a_context_of_kind_and_id_only(as_user, pool, upstream, body):
    with signed_in_as(make_principal(Permission.ASSISTANTS_CHAT, projects=(ALPHA,), active_project_id=ALPHA)):
        assert as_user.post("/chat/sessions", json=body).status_code == 422
    upstream.assert_not_called()


def stream_from(monkeypatch, handler):
    """The agents service's answer to a chat message: HANDLER(request) -> httpx.Response."""
    monkeypatch.setattr(
        main.httpx, "AsyncClient", lambda **kwargs: REAL_ASYNC_CLIENT(transport=httpx.MockTransport(handler))
    )


def test_a_chat_message_streams_as_the_caller_with_only_their_own_connections(as_user, pool, monkeypatch):
    seen = {}
    events = b'event: start\ndata: {"run_id":"r"}\n\nevent: text\ndata: {"delta":"hi"}\n\nevent: done\ndata: {}\n\n'

    def handler(request: httpx.Request) -> httpx.Response:
        seen.update(url=str(request.url), headers=request.headers, body=json.loads(request.content))
        return httpx.Response(200, content=events, headers={"content-type": "text/event-stream"})

    stream_from(monkeypatch, handler)
    mine = [{"name": "graph", "url": "https://mcp.example.test/mcp", "token": "user-token"}]
    monkeypatch.setattr(main, "connections_for", lambda principal: mine)
    who = make_principal(Permission.ASSISTANTS_CHAT, projects=(ALPHA,), active_project_id=ALPHA)
    with signed_in_as(who):
        response = as_user.post(f"/chat/sessions/{SESSION}/messages", json={"message": "hi"})
        refused = as_user.post(
            f"/chat/sessions/{SESSION}/messages", json={"message": "hi", "connections": [{"name": "x"}]}
        )
    assert response.status_code == 200 and response.headers["content-type"].startswith("text/event-stream")
    assert response.content == events
    assert seen["url"] == f"{main.AGENTS_APP_URL}/chat/sessions/{SESSION}/messages"
    assert seen["body"] == {"message": "hi", "connections": mine}
    assert seen["headers"]["X-Nemesis-Project"] == str(ALPHA)
    assert token_hash(seen["headers"]["Authorization"].split(" ")[1]) == stored_token(pool)[0]
    assert refused.status_code == 422  # connections are never taken from the request


def test_a_chat_message_without_connectors_switched_on_sends_none(as_user, pool, monkeypatch):
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, content=b"event: done\ndata: {}\n\n", headers={"content-type": "text/event-stream"})

    stream_from(monkeypatch, handler)
    monkeypatch.setattr(main, "_chat_connections", lambda principal: [])
    with signed_in_as(make_principal(Permission.ASSISTANTS_CHAT, projects=(ALPHA,), active_project_id=ALPHA)):
        assert as_user.post(f"/chat/sessions/{SESSION}/messages", json={"message": "hi"}).status_code == 200
    assert seen["body"]["connections"] == []


@pytest.mark.parametrize(
    ("status", "code"), [(404, "not_found"), (409, "context_full"), (409, "turn_in_progress"), (429, "busy")]
)
def test_a_refused_chat_message_passes_through_with_its_code(as_user, pool, monkeypatch, status, code):
    stream_from(monkeypatch, lambda request: httpx.Response(status, json={"detail": "no", "code": code}))
    monkeypatch.setattr(main, "_chat_connections", lambda principal: [])
    with signed_in_as(make_principal(Permission.ASSISTANTS_CHAT, projects=(ALPHA,), active_project_id=ALPHA)):
        response = as_user.post(f"/chat/sessions/{SESSION}/messages", json={"message": "hi"})
    assert response.status_code == status and response.json() == {"detail": "no", "code": code}


@pytest.mark.parametrize(
    ("answer_with", "status"),
    [
        (lambda request: httpx.Response(500, text="ERR_DIRECT_INVOKE: no agents"), 503),
        (lambda request: httpx.Response(200, text="not an event stream"), 502),
    ],
)
def test_a_chat_message_the_agents_service_cant_take(as_user, pool, monkeypatch, answer_with, status):
    stream_from(monkeypatch, answer_with)
    monkeypatch.setattr(main, "_chat_connections", lambda principal: [])
    with signed_in_as(make_principal(Permission.ASSISTANTS_CHAT, projects=(ALPHA,), active_project_id=ALPHA)):
        response = as_user.post(f"/chat/sessions/{SESSION}/messages", json={"message": "hi"})
    assert response.status_code == status


def test_an_empty_or_huge_chat_message_is_refused_here(as_user, pool, monkeypatch):
    stream_from(monkeypatch, lambda request: pytest.fail("sent to the agents service"))
    with signed_in_as(make_principal(Permission.ASSISTANTS_CHAT, projects=(ALPHA,), active_project_id=ALPHA)):
        assert as_user.post(f"/chat/sessions/{SESSION}/messages", json={"message": ""}).status_code == 422
        assert as_user.post(f"/chat/sessions/{SESSION}/messages", json={"message": "x" * 32_001}).status_code == 422
