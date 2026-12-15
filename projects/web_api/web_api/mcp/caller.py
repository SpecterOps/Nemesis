"""Who is calling the MCP server, and the ASGI wrapper that authenticates every request.

The MCP endpoint is an ASGI app attached as a plain route, not a FastAPI route: the app-level dependencies
(the Authenticator and bind_caller) never run for it. McpAuth does their work for each request itself, with the
Authenticator the REST API uses plus one credential more (web_api.auth.deps.mcp_authenticator):

- External callers: the credentials the REST API accepts (API tokens, browser sessions, the CLI's sign-ins, the
  identity provider's access tokens).
- Agent runs: a delegated token the agents service minted for one attempt of a run (audience `web-api`, limited to the
  run's project, naming the run in `agent_run_id`; agents/toolsets.py). The REST API's Authenticator has no audience,
  so it refuses every delegated token: this one is good for MCP only.

For each request:

- no valid bearer token: 401 with `WWW-Authenticate: Bearer`, before the MCP SDK sees the request;
- a delegated token: 403 unless it names an agent run that may still call tools (check_agent_run: the run exists and
  is `running`, its agent is defined, enabled and not paused, agents are not paused globally, the token's user is
  the run's principal and its project limit exactly the run's project, and the AI assistants are on in that
  project), with the reason as `detail`. Read on every request through the owner's pool (the agent tables are closed
  to nemesis_api), so a run that ends, is cancelled or paused, or whose project switches the assistants off, stops
  its token at the next call: tokens are never revoked. A test run (trigger_type `test`, an editor's draft) is
  checked against its own snapshot instead of the stored definition of its name (enabled and paused don't apply;
  the global pause does), and its writes are the draft's policy with `auto` made `approve` (`deny` stays);
- an active project (X-Nemesis-Project) the caller no longer reaches: 403 `project_access_ended`, as the REST API;
- otherwise the principal is bound for the request (common.auth.deps.caller(), so web_api.db.user_db() works in
  tool handlers and their worker threads), stored on `request.state.principal`, and the request's Caller is
  available through current_caller(). An agent run's Caller carries the agent's name and the run's id, read from
  agent_runs (never from a header), and the agent's policy (Caller.agent_policy: its allowlist on this server, which
  includes the tools its output handler writes with, and the effective write policy of each write tool in it,
  common.agent_policy), read from its definition in the same query,
  so an edit to the definition applies from the run's next request (a test run's comes from its snapshot, no write
  `auto`, so no stored definition can let it write without a person's approval).
"""

import asyncio
import re
from collections.abc import Callable, Generator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from common.agent_policy import NO_TOOLS, TEST_TRIGGER, AgentPolicy, agent_policy, policy_of_test_run
from common.auth.access import switched_on_sync
from common.auth.deps import PROJECT_ACCESS_ENDED, bound_caller
from common.auth.principal import Principal
from common.auth.tokens import TokenKind
from common.logger import get_logger
from common.workspaces import ASSISTANTS
from fastapi import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send
from web_api import db as web_db

logger = get_logger(__name__)

# An optional label the client gives itself, for the record (never an input to a decision)
CLIENT_LABEL_HEADER = "X-Nemesis-Client"
_CLIENT_LABEL = re.compile(r"[A-Za-z0-9._-]{1,64}")


@dataclass(frozen=True)
class Caller:
    """One MCP request's caller: the authenticated principal, plus what the record says about the client."""

    principal: Principal
    client_label: str | None = None
    # Set for an agent run, from the agent_runs row its delegated token names. Always None for external callers.
    agent_name: str | None = None
    agent_run_id: UUID | None = None
    # An agent run's allowlist and effective write policies on this server, from its definition (policy.py applies
    # them). None for external callers; an agent run without one may call nothing.
    agent_policy: AgentPolicy | None = None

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


# --- agent runs -----------------------------------------------------------------------------------------------------

# Why a delegated token is refused (403, {"detail": <reason>}). Only agent runs call this server with one
DELEGATED_WITHOUT_RUN = "delegated_token_without_agent_run"
AGENT_RUN_NOT_FOUND = "agent_run_not_found"
AGENT_RUN_NOT_RUNNING = "agent_run_not_running"
AGENT_NOT_FOUND = "agent_not_found"
AGENT_DISABLED = "agent_disabled"
AGENT_PAUSED = "agent_paused"
AGENTS_PAUSED = "agents_paused"
AGENT_RUN_PRINCIPAL_MISMATCH = "agent_run_principal_mismatch"
AGENT_RUN_PROJECT_MISMATCH = "agent_run_project_mismatch"
ASSISTANTS_SWITCHED_OFF = "assistants_switched_off"


class AgentRunRefused(Exception):  # noqa: N818  (a refusal, answered as a 403)
    """A delegated token whose run may not call tools now; REASON is one of the constants above."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class AgentRun:
    """The run an accepted delegated token names: what the Caller records, and its agent's POLICY on this server."""

    id: UUID
    agent_name: str
    policy: AgentPolicy = NO_TOOLS


# The run, its agent's switches and the definition's policy columns (common.agent_policy), and the global pause switch
# (agent_global_pause; no row: off). The agent tables are the owner's only (REVOKE ALL from nemesis_api in the
# schema), so this runs on the owner's pool, as the token lookup does. The global pause's other half, the agents
# service's AGENTS_PAUSED setting, is not visible here: while it is set no run is claimed, so no run is `running` to
# ask for one. The policy is the definition's as it is now, not the run's snapshot: an edit (a tool taken out, a
# write set to approve) applies from the run's next request. A test run (trigger_type `test`) is the exception: its
# policy is its snapshot's, the editor's draft, no write `auto` (check_agent_run)
_AGENT_RUN_SQL = """
    SELECT r.agent_name, r.status, r.principal_user_id, r.project_id,
           d.name IS NOT NULL, COALESCE(d.enabled, FALSE), d.paused_reason,
           COALESCE((SELECT g.paused FROM agent_global_pause g WHERE g.id = 1), FALSE),
           d.toolsets, d.write_policy, d.input_builder, d.allow_auto_after_untrusted_read, d.output_handler,
           r.trigger_type, CASE WHEN r.trigger_type = 'test' THEN r.definition_snapshot END
    FROM agent_runs r
    LEFT JOIN agent_definitions d ON d.name = r.agent_name
    WHERE r.id = %s
"""


def check_agent_run(conn: Any, principal: Principal) -> AgentRun:
    """The agent run PRINCIPAL's delegated token names, if that run may call tools now; else AgentRunRefused.

    The run exists and is `running`; its agent's definition exists, is enabled and not paused; agents are not paused
    globally; the token's user is the run's principal, and the token reaches exactly the run's project; the AI
    assistants are switched on in that project (and it still holds its data). A delegated token that names no run
    is refused: no other service calls this server with one. CONN: a connection as the database owner.

    The run it returns carries the agent's policy on this server (common.agent_policy.agent_policy over the
    definition's toolsets, write_policy, input_builder, allow_auto_after_untrusted_read and output_handler: the tools
    its output handler writes with are allowed for its token, though the agents service never offers them to the
    model).

    A test run (trigger_type `test`: an editor's draft, which may have no stored definition, or a stored one of the
    same name that says something else) is checked against its own snapshot instead: the stored definition's
    existence, enabled and pause don't apply (the global pause does), and its policy is the snapshot's allowlist and
    handler tools with the snapshot's write policy, `auto` made `approve` and `deny` (or none) kept
    (common.agent_policy.policy_of_test_run), whatever the stored definition says."""
    if principal.credential is not TokenKind.DELEGATED or principal.agent_run_id is None:
        raise AgentRunRefused(DELEGATED_WITHOUT_RUN)
    with conn.cursor() as cur:
        cur.execute(_AGENT_RUN_SQL, (principal.agent_run_id,))
        row = cur.fetchone()
    if row is None:
        raise AgentRunRefused(AGENT_RUN_NOT_FOUND)
    (
        agent_name,
        status,
        principal_user_id,
        project_id,
        defined,
        enabled,
        paused_reason,
        globally_paused,
        toolsets,
        write_policy,
        input_builder,
        allow_auto,
        output_handler,
        trigger_type,
        test_snapshot,
    ) = row
    test_run = trigger_type == TEST_TRIGGER
    if status != "running":
        raise AgentRunRefused(AGENT_RUN_NOT_RUNNING)
    if not test_run:
        if not defined:
            raise AgentRunRefused(AGENT_NOT_FOUND)
        if not enabled:
            raise AgentRunRefused(AGENT_DISABLED)
        if paused_reason is not None:
            raise AgentRunRefused(AGENT_PAUSED)
    if globally_paused:
        raise AgentRunRefused(AGENTS_PAUSED)
    if principal.user_id != principal_user_id:
        raise AgentRunRefused(AGENT_RUN_PRINCIPAL_MISMATCH)
    if principal.token_project_ids != (project_id,):
        raise AgentRunRefused(AGENT_RUN_PROJECT_MISMATCH)
    if not switched_on_sync(conn, ASSISTANTS.name, project_id):
        raise AgentRunRefused(ASSISTANTS_SWITCHED_OFF)
    if test_run:
        return AgentRun(id=principal.agent_run_id, agent_name=agent_name, policy=policy_of_test_run(test_snapshot))
    policy = agent_policy(
        toolsets=toolsets,
        write_policy=write_policy,
        input_builder=input_builder,
        allow_auto_after_untrusted_read=allow_auto,
        output_handler=output_handler,
    )
    return AgentRun(id=principal.agent_run_id, agent_name=agent_name, policy=policy)


def _owner_pool() -> Any:
    """The database owner's pool (web_api.db.get_db_pool): the only role that may read the agent tables."""
    return web_db.get_db_pool()


_AGENT_POLICY_SQL = """
    SELECT toolsets, write_policy, input_builder, allow_auto_after_untrusted_read, output_handler
    FROM agent_definitions WHERE name = %s AND enabled AND paused_reason IS NULL
"""


def agent_policy_now(agent_name: str) -> AgentPolicy:
    """The policy of the agent AGENT_NAME as its definition stands now: NO_TOOLS when it is gone, disabled or paused.
    For an agent's write that runs after its request (an upload, actions.receive_upload). Blocking."""
    with _owner_pool().connection() as conn, conn.cursor() as cur:
        cur.execute(_AGENT_POLICY_SQL, (agent_name,))
        row = cur.fetchone()
    if row is None:
        return NO_TOOLS
    toolsets, write_policy, input_builder, allow_auto, output_handler = row
    return agent_policy(
        toolsets=toolsets,
        write_policy=write_policy,
        input_builder=input_builder,
        allow_auto_after_untrusted_read=allow_auto,
        output_handler=output_handler,
    )


def agent_run_of(principal: Principal) -> AgentRun:
    """check_agent_run on a connection of the owner's pool. Blocking: run it in a worker thread."""
    with _owner_pool().connection() as conn:
        return check_agent_run(conn, principal)


class McpAuth:
    """ASGI wrapper: authenticate the request with RESOLVE (the MCP route's Authenticator.resolve), then hand it to
    APP with the caller bound. RESOLVE is blocking (a database lookup) and runs in a worker thread; it raises an
    HTTPException (401) for a request without a valid credential. A delegated token is then checked against its agent
    run by AGENT_RUN (blocking too; agent_run_of unless a test gives another)."""

    def __init__(
        self,
        app: ASGIApp,
        resolve: Callable[[Request], Principal],
        agent_run: Callable[[Principal], AgentRun] | None = None,
    ):
        self.app = app
        self._resolve = resolve
        self._agent_run = agent_run or agent_run_of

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
        run: AgentRun | None = None
        if principal.credential is TokenKind.DELEGATED:
            # Only an agent run's token gets here (the route's Authenticator accepts delegated tokens of audience
            # web-api only), and only while its run may still call tools
            try:
                run = await asyncio.to_thread(self._agent_run, principal)
            except AgentRunRefused as e:
                logger.info(
                    "MCP request refused for an agent run's token",
                    reason=e.reason,
                    agent_run_id=str(principal.agent_run_id) if principal.agent_run_id else None,
                    user_id=str(principal.user_id),
                )
                response = JSONResponse({"detail": e.reason}, status_code=403)
                await response(scope, receive, send)
                return
        project_id = principal.active_project_id
        if project_id is not None and not principal.reaches(project_id):
            # As the REST API answers it (common.auth.deps.Authenticator): the active project is no longer theirs
            response = JSONResponse({"detail": PROJECT_ACCESS_ENDED}, status_code=403)
            await response(scope, receive, send)
            return
        found = Caller(
            principal=principal,
            client_label=client_label(request.headers.get(CLIENT_LABEL_HEADER)),
            agent_name=run.agent_name if run is not None else None,
            agent_run_id=run.id if run is not None else None,
            agent_policy=run.policy if run is not None else None,
        )
        # The request's state is the scope's: the SDK's own Request for this scope (ctx.request) sees both
        request.state.principal = principal
        request.state.mcp_caller = found
        with bound_caller(principal), _bound(found):
            await self.app(scope, receive, send)
