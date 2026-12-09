"""web-api calls the agents service as the user whose request it is carrying out."""

from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
import web_api.main as main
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
    hashed, user_id, audience, projects, _expires = inserts[0][1]
    return hashed, user_id, audience, projects


def test_an_agent_call_carries_a_token_minted_for_the_caller(as_user, pool, upstream, monkeypatch):
    monkeypatch.setenv("DAPR_API_TOKEN", "sidecar-token")
    who = make_principal(Permission.AGENTS_RUN)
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
    who = make_principal(Permission.AGENTS_RUN, credential=TokenKind.API, token_projects=("alpha",))
    with signed_in_as(who):
        assert as_user.post("/agents/translate", json={"object_id": OID}).status_code == 200
    assert stored_token(pool)[3] == ["alpha"]


@pytest.mark.parametrize(("active", "sent"), [("alpha", "alpha"), ("Équipe rouge/2", "%C3%89quipe%20rouge%2F2")])
def test_the_callers_active_project_goes_with_the_call(as_user, pool, upstream, active, sent):
    """The agents service narrows to it as web-api does (a run started from the web interface is in its project)."""
    with signed_in_as(make_principal(Permission.AGENTS_RUN, active_project=active)):
        assert as_user.post("/agents/text_summarizer", json={"object_id": OID}).status_code == 200
    assert upstream.call_args.kwargs["headers"]["X-Nemesis-Project"] == sent


def test_no_active_project_sends_no_project_header(as_user, pool, upstream):
    with signed_in_as(make_principal(Permission.AGENTS_RUN)):
        as_user.post("/agents/text_summarizer", json={"object_id": OID})
    assert "X-Nemesis-Project" not in upstream.call_args.kwargs["headers"]


def test_each_call_gets_its_own_token(as_user, pool, upstream):
    with signed_in_as(make_principal(Permission.AGENTS_RUN)):
        as_user.post("/agents/text_summarizer", json={"object_id": OID})
        as_user.post("/agents/text_summarizer", json={"object_id": OID})
    first, second = (call.kwargs["headers"]["Authorization"] for call in upstream.call_args_list)
    assert first != second


def test_no_token_is_minted_for_a_caller_without_the_permission(as_user, pool, upstream):
    with signed_in_as(make_principal(Permission.FILES_READ)):
        assert as_user.post("/agents/text_summarizer", json={"object_id": OID}).status_code == 403
    pool.cursor.execute.assert_not_called()
    upstream.assert_not_called()


@pytest.mark.parametrize(
    ("method", "path", "permission", "agents_path"),
    [
        ("GET", "/agents", Permission.AGENTS_RUN, "metadata"),
        ("GET", "/agents/spend-data", Permission.SYSTEM_READ, "spend-data"),
        ("POST", "/agents/llm_credential_analysis", Permission.AGENTS_RUN, "llm_credential_analysis"),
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
    assert source.count("invoke/agents/") == 1  # the definition of AGENTS_URL
    # ... which is used by _agents_request and by the streaming chatbot (next to its own _agents_headers call)
    assert source.count("AGENTS_URL}") == 2


# --- the chatbot ---------------------------------------------------------------------------------------------


def test_the_chatbot_refuses_a_token_limited_to_projects(as_user, pool, upstream):
    who = make_principal(
        Permission.CHATBOT_USE, Permission.PROJECTS_ACCESS_ALL, credential=TokenKind.API, token_projects=("alpha",)
    )
    with signed_in_as(who):
        response = as_user.post("/chatbot/stream", json={"message": "hi"})
    assert response.status_code == 403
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
    caller = make_principal(Permission.CHATBOT_USE, Permission.PROJECTS_ACCESS_ALL)
    with signed_in_as(caller):
        # Connections named in the request are not used: only the caller's own, as stored, go to the agents
        theirs = [{"name": "x", "url": "https://attacker.example.test", "token": "t"}]
        response = as_user.post("/chatbot/stream", json={"message": "hi", "connections": theirs})
    assert asked_for == [caller] and seen["body"]["connections"] == mine
    assert response.status_code == 200 and response.text == "hello"
    assert seen["url"] == f"{main.AGENTS_URL}/chatbot/stream"
    assert token_hash(seen["headers"]["Authorization"].split(" ")[1]) == stored_token(pool)[0]


@pytest.mark.parametrize("active", [None, "alpha"])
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
    caller = make_principal(Permission.CHATBOT_USE, Permission.PROJECTS_ACCESS_ALL, active_project=active)
    with signed_in_as(caller):
        response = as_user.post("/chatbot/stream", json={"message": "hi", "project": "beta"})
    assert response.status_code == 200
    assert seen["body"]["project"] == active
