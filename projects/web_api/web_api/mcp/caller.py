"""Who is calling the MCP server, and the ASGI wrapper that authenticates every request.

The MCP endpoint is an ASGI app attached as a plain route, not a FastAPI route: the app-level dependencies
(the Authenticator and bind_caller) never run for it. McpAuth does their work for each request itself, with the
same Authenticator, so the MCP route accepts exactly the credentials the REST API does:

- no valid bearer token: 401 with `WWW-Authenticate: Bearer`, before the MCP SDK sees the request;
- an active project (X-Nemesis-Project) the caller no longer reaches: 403 `project_access_ended`, as the REST API;
- otherwise the principal is bound for the request (common.auth.deps.caller(), so web_api.db.user_db() works in
  tool handlers and their worker threads), stored on `request.state.principal`, and the request's Caller is
  available through current_caller().

Phase 1: external callers only. Agent runs (a delegated token naming the run) arrive in Phase 4.
"""

import asyncio
import re
from collections.abc import Callable, Generator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from uuid import UUID

from common.auth.deps import PROJECT_ACCESS_ENDED, bound_caller
from common.auth.principal import Principal
from fastapi import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

# An optional label the client gives itself, for the record (never an input to a decision)
CLIENT_LABEL_HEADER = "X-Nemesis-Client"
_CLIENT_LABEL = re.compile(r"[A-Za-z0-9._-]{1,64}")


@dataclass(frozen=True)
class Caller:
    """One MCP request's caller: the authenticated principal, plus what the record says about the client."""

    principal: Principal
    client_label: str | None = None
    # The active project's id (projects.id), for log lines, which never carry its name
    project_id: str | None = None
    # Phase 4: set for an agent run, from the delegated token's run. Always None for external callers.
    agent_name: str | None = None
    agent_run_id: UUID | None = None

    @property
    def is_agent_run(self) -> bool:
        return self.agent_run_id is not None


def client_label(value: str | None) -> str | None:
    """The X-Nemesis-Client header if it is a plain label, else None (it is the client's own claim)."""
    return value if value is not None and _CLIENT_LABEL.fullmatch(value) else None


_current: ContextVar[Caller | None] = ContextVar("nemesis_mcp_caller", default=None)


def current_caller() -> Caller:
    """The Caller of the MCP request being handled. Raises outside one."""
    found = _current.get()
    if found is None:
        raise LookupError("No MCP caller: this code only runs for an authenticated MCP request")
    return found


@contextmanager
def _bound(found: Caller) -> Generator[None]:
    token = _current.set(found)
    try:
        yield
    finally:
        _current.reset(token)


class McpAuth:
    """ASGI wrapper: authenticate the request with RESOLVE (the app's Authenticator.resolve), then hand it to APP
    with the caller bound. RESOLVE is blocking (a database lookup) and runs in a worker thread; it raises an
    HTTPException (401) for a request without a valid credential."""

    def __init__(
        self,
        app: ASGIApp,
        resolve: Callable[[Request], Principal],
        project_id: Callable[[str], str | None] = lambda _project: None,
    ):
        self.app = app
        self._resolve = resolve
        self._project_id = project_id

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            # A route only matches HTTP requests. Anything else is never passed on unauthenticated: returning without
            # a response closes it.
            return
        request = Request(scope)
        try:
            principal = await asyncio.to_thread(self._resolve, request)
        except HTTPException as e:
            response = JSONResponse({"detail": e.detail}, status_code=e.status_code, headers=e.headers)
            await response(scope, receive, send)
            return
        project = principal.active_project
        if project is not None and not principal.reaches(project):
            # As the REST API answers it (common.auth.deps.Authenticator): the active project is no longer theirs
            response = JSONResponse({"detail": PROJECT_ACCESS_ENDED}, status_code=403)
            await response(scope, receive, send)
            return
        project_id = await asyncio.to_thread(self._project_id, project) if project is not None else None
        found = Caller(
            principal=principal,
            client_label=client_label(request.headers.get(CLIENT_LABEL_HEADER)),
            project_id=project_id,
        )
        # The request's state is the scope's: the SDK's own Request for this scope (ctx.request) sees both
        request.state.principal = principal
        request.state.mcp_caller = found
        with bound_caller(principal), _bound(found):
            await self.app(scope, receive, send)
