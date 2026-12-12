"""McpAuth, the ASGI wrapper that authenticates every MCP request, called directly (no MCP SDK behind it)."""

import asyncio

import pytest
from auth_helpers import make_principal
from common.auth.deps import caller
from common.auth.permissions import Permission
from fastapi import HTTPException
from starlette.requests import Request
from web_api.mcp.caller import CLIENT_LABEL_HEADER, Caller, McpAuth, client_label, current_caller

ALICE = make_principal(Permission.FILES_LIST, Permission.FILES_VIEW, username="alice")


def scope(headers: dict[str, str] | None = None, kind: str = "http") -> dict:
    return {
        "type": kind,
        "method": "POST",
        "path": "/mcp",
        "root_path": "/api",
        "headers": [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()],
        "query_string": b"",
    }


async def receive():
    return {"type": "http.request", "body": b"", "more_body": False}


class Sent:
    def __init__(self):
        self.messages: list[dict] = []

    async def __call__(self, message):
        self.messages.append(message)

    @property
    def status(self) -> int:
        return self.messages[0]["status"]

    @property
    def headers(self) -> dict[str, str]:
        return {k.decode(): v.decode() for k, v in self.messages[0]["headers"]}


def accept(request: Request):
    if request.headers.get("authorization") != "Bearer good":
        raise HTTPException(status_code=401, detail="Authentication required", headers={"WWW-Authenticate": "Bearer"})
    return ALICE


class Inner:
    """The app behind the wrapper: records what it saw, answers 200 (or raises)."""

    def __init__(self, fail: bool = False):
        self.seen: list[dict] = []
        self.fail = fail

    async def __call__(self, scope, receive, send):
        request = Request(scope)
        self.seen.append(
            {
                "caller": caller(),
                "thread": await asyncio.to_thread(caller),
                "state": request.state.principal,
                "mcp": current_caller(),
            }
        )
        if self.fail:
            raise RuntimeError("inner failed")
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})


def run(app, request_scope) -> Sent:
    sent = Sent()
    asyncio.run(app(request_scope, receive, sent))
    return sent


def test_an_unauthenticated_request_gets_401_and_never_reaches_the_app():
    inner = Inner()
    sent = run(McpAuth(inner, accept), scope())
    assert sent.status == 401
    assert sent.headers["www-authenticate"] == "Bearer"
    assert inner.seen == []


def test_a_bad_token_gets_401():
    inner = Inner()
    sent = run(McpAuth(inner, accept), scope({"Authorization": "Bearer bad"}))
    assert sent.status == 401
    assert inner.seen == []


def test_the_caller_is_bound_for_the_app_its_threads_and_the_request_state():
    inner = Inner()
    sent = run(McpAuth(inner, accept), scope({"Authorization": "Bearer good", CLIENT_LABEL_HEADER: "my-agent_1.0"}))
    assert sent.status == 200
    (seen,) = inner.seen
    assert seen["caller"] is ALICE and seen["thread"] is ALICE and seen["state"] is ALICE
    assert seen["mcp"] == Caller(principal=ALICE, client_label="my-agent_1.0")
    assert not seen["mcp"].is_agent_run


def test_the_binding_ends_with_the_request():
    async def scenario():
        await McpAuth(Inner(), accept)(scope({"Authorization": "Bearer good"}), receive, Sent())
        # Same task, after the request: nothing left behind
        with pytest.raises(LookupError):
            caller()
        with pytest.raises(LookupError):
            current_caller()

    asyncio.run(scenario())


def test_the_binding_ends_when_the_app_raises():
    async def scenario():
        with pytest.raises(RuntimeError):
            await McpAuth(Inner(fail=True), accept)(scope({"Authorization": "Bearer good"}), receive, Sent())
        with pytest.raises(LookupError):
            caller()
        with pytest.raises(LookupError):
            current_caller()

    asyncio.run(scenario())


def test_a_non_http_scope_is_not_passed_on():
    inner = Inner()
    sent = run(McpAuth(inner, accept), scope({"Authorization": "Bearer good"}, kind="websocket"))
    assert inner.seen == [] and sent.messages == []


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, None),
        ("", None),
        ("claude-code", "claude-code"),
        ("A.b_c-9", "A.b_c-9"),
        ("x" * 64, "x" * 64),
        ("x" * 65, None),
        ("has space", None),
        ("ünïcode", None),
        ("bad\nnewline", None),
    ],
)
def test_client_label_accepts_only_plain_labels(value, expected):
    assert client_label(value) == expected
