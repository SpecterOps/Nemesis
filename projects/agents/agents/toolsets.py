"""An agent run's tools (plan §5, `mcp_rewrite.md` §6): what the runner connects an attempt to web-api's MCP server
(the `nemesis` server, NEMESIS_MCP_URL) with, and what it records about each call.

- `mint_run_token`: the delegated token one attempt of a run calls the server with, as its bearer token.
- `RunTools`: one attempt's connection. An MCPToolset (FastMCP's streamable-HTTP client) with the token, offering the
  model only the tools in the definition's allowlist (web-api offers an agent run nothing else either: this is a
  second line). It records every call the model makes, in order, into the run's `tool_calls` (`call_record`), notes
  the allowlisted tools the server did not offer, and remembers a refusal of the token (401, or 403 with web-api's
  reason: the run ended or was cancelled, its agent was disabled or paused, agents were paused, the assistants were
  switched off in the run's project, ...), which stops the run (runner.py).
- `HandlerTools`: what an attempt's output handler (and the triage builder) writes with: the write tools its output
  handler names (common.agent_policy.HANDLER_TOOLS), called directly, never offered to the model. A token is minted
  for it at the first use. Each call is recorded in `tool_calls` like the model's, marked `"by": "handler"`; an
  add_transform upload's bytes go to web-api's internal upload route (`internal_upload_url`).
- `mask_arguments`: what of a call's arguments is recorded.
"""

import json
import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, LiteralString
from urllib.parse import urlsplit

import httpx
from agents.hooks import ToolResult
from agents.limits import ToolFailed
from agents.run_access import RunRefused, project_limit
from agents.worker import ClaimedRun
from common.agent_policy import NEMESIS_SERVER, tool_kind
from common.auth.principal import Principal
from common.auth.store import mint_delegated_token_async
from common.auth.tokens import WEB_API_AUDIENCE, TokenKind
from fastmcp.client.transports import StreamableHttpTransport
from psycopg import AsyncConnection
from pydantic_ai import ModelRetry, RunContext
from pydantic_ai.exceptions import UsageLimitExceeded
from pydantic_ai.mcp import CallToolFunc, MCPToolset

# How much longer than the run's timeout its token lives: the last tool call may start just before the timeout, and
# the clocks of the runtime and the database differ a little
RUN_TOKEN_MARGIN = timedelta(seconds=120)

# The run's principal as it is now; a disabled account is not found
_PRINCIPAL: LiteralString = "SELECT username, kind FROM auth.users WHERE id = %s AND NOT disabled"


async def mint_run_token(conn: AsyncConnection, run: ClaimedRun, timeout_seconds: float) -> str:
    """The bearer token for one attempt of RUN at web-api's MCP server: a delegated token (audience `web-api`) for
    the run's principal (the person who started it, or the agent's service account for a triggered run), limited to
    exactly the run's project, naming the run (`agent_run_id`), and living TIMEOUT_SECONDS (the run's effective
    timeout) plus RUN_TOKEN_MARGIN.

    The token acts with the principal's permissions as they are at each call, not as they are now; web-api accepts it
    only on its MCP route, and only while the run is `running`, the agent enabled and not paused, the principal the
    run's, and the AI assistants on in the run's project (web_api/mcp/caller.py). So it is never revoked: a run that
    ends, is cancelled or is paused leaves a token web-api refuses, and deleting the run deletes it.

    RunRefused (the runner's access-failure outcome: `internal`, not retried) when the principal no longer exists or
    is disabled, or the run's project is outside the project limit of the credential that started it."""
    cur = await conn.execute(_PRINCIPAL, (run.principal_user_id,))
    row = await cur.fetchone()
    if row is None:
        raise RunRefused("The run's principal no longer exists or is disabled")
    if not project_limit(run.token_project_ids, run.project_id):
        raise RunRefused("The run's project is outside the project limit of the credential that started it")
    username, kind = row
    principal = Principal(
        user_id=run.principal_user_id,
        username=username,
        kind=kind,
        # Roles and permissions are not part of the token: they are read each time it is used
        roles=(),
        permissions=frozenset(),
        credential=TokenKind.DELEGATED,
        credential_id="",
        token_project_ids=(run.project_id,),
    )
    ttl = timedelta(seconds=timeout_seconds) + RUN_TOKEN_MARGIN
    async with conn.transaction():
        return await mint_delegated_token_async(conn, principal, WEB_API_AUDIENCE, ttl, agent_run_id=run.id)


# --- what a call's record keeps of its arguments ---

MASKED = "***"
ARGUMENT_TEXT_CHARS = 200  # a longer string argument is cut to this many characters
ARGUMENT_LIST_ITEMS = 20  # a longer list keeps this many items
ARGUMENT_KEYS = 50  # a larger object keeps this many keys
ARGUMENT_DEPTH = 3  # objects and lists nested deeper are left out
ERROR_CHARS = 300  # of a failed call's error message

# Arguments that are a secret by the tool's own definition (web-api's WriteTool.secret_arguments)
SECRET_ARGUMENTS: dict[str, frozenset[str]] = {"submit_dpapi_credential": frozenset({"value"})}
# Arguments whose value is content written somewhere (a transform's text): only their size is recorded
CONTENT_ARGUMENTS: dict[str, frozenset[str]] = {"add_transform": frozenset({"text"})}
# Argument names that say their value is a secret, wherever they appear
_SECRET_NAME = re.compile(
    r"passw(or)?d|passphrase|secret|credential|master_?key|private_?key|api_?key|token|cookie_value|pvk",
    re.IGNORECASE,
)
# String values that look like a credential whatever their name: Nemesis API tokens, sk- keys, JWTs, PEM keys
_SECRET_VALUE = re.compile(r"^(nem_|sk-)|^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|-----BEGIN [A-Z ]*PRIVATE KEY-----")


def _masked_value(value: Any, depth: int) -> Any:
    if isinstance(value, str):
        if _SECRET_VALUE.search(value):
            return MASKED
        if len(value) > ARGUMENT_TEXT_CHARS:
            return value[:ARGUMENT_TEXT_CHARS] + f"... ({len(value)} characters)"
        return value
    if isinstance(value, Mapping):
        if depth >= ARGUMENT_DEPTH:
            return f"<object of {len(value)} keys>"
        return _masked_mapping(value, depth + 1, frozenset())
    if isinstance(value, list | tuple):
        if depth >= ARGUMENT_DEPTH:
            return f"<list of {len(value)} items>"
        items = [_masked_value(v, depth + 1) for v in value[:ARGUMENT_LIST_ITEMS]]
        if len(value) > ARGUMENT_LIST_ITEMS:
            items.append(f"... ({len(value)} items)")
        return items
    if value is None or isinstance(value, bool | int | float):
        return value
    return f"<{type(value).__name__}>"


def _masked_mapping(arguments: Mapping[str, Any], depth: int, secret: frozenset[str]) -> dict[str, Any]:
    masked: dict[str, Any] = {}
    for i, (key, value) in enumerate(arguments.items()):
        if i >= ARGUMENT_KEYS:
            masked["..."] = f"{len(arguments)} keys"
            break
        name = str(key)
        if name in secret or _SECRET_NAME.search(name):
            masked[name] = MASKED
        else:
            masked[name] = _masked_value(value, depth)
    return masked


def mask_arguments(tool: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
    """What a call's record keeps of its ARGUMENTS: every key, with
    - the tool's secret arguments (SECRET_ARGUMENTS), any argument whose name says it is a secret (password, secret,
      credential, masterkey, private key, API key, token, ...) and any string that looks like a credential (a Nemesis
      API token, an sk- key, a JWT, a PEM private key) replaced by MASKED, at any depth;
    - content the call writes (CONTENT_ARGUMENTS: a transform's text) replaced by its size;
    - other strings cut to ARGUMENT_TEXT_CHARS, lists to ARGUMENT_LIST_ITEMS items, objects to ARGUMENT_KEYS keys, and
      nothing kept below ARGUMENT_DEPTH levels."""
    content = CONTENT_ARGUMENTS.get(tool, frozenset())
    masked = _masked_mapping(
        {k: v for k, v in arguments.items() if k not in content}, 0, SECRET_ARGUMENTS.get(tool, frozenset())
    )
    for key in content:
        value = arguments.get(key)
        if value is not None:
            masked[key] = f"<{len(value) if isinstance(value, str | bytes) else 0} characters>"
    return masked


# --- what a call touched and how a write ended ---

# The arguments that name what a call touches (one id, or a list of them: triage_finding's finding_ids), and the key
# of the record's list of them. A write's own action is its record's `action_id`; an action a call names (get_action)
# is listed in `action_ids`
_ID_ARGUMENTS = {
    "object_id": "object_ids",
    "object_ids": "object_ids",
    "finding_id": "finding_ids",
    "finding_ids": "finding_ids",
    "action_id": "action_ids",
}
MAX_IDS = 100  # of each kind in one record
_ACTION_LINE = re.compile(r"^(status|action_id): (\S+)$")
_ACTION_IN_ERROR = re.compile(r"action_id[ =(]+(\d+)")
# web-api's answer when the caller already has as many writes waiting as it allows (actions.py): a `limit` (§6)
QUEUE_FULL = "The approval queue is full"


def _is_id(value: Any) -> bool:
    return (isinstance(value, int) and not isinstance(value, bool)) or (isinstance(value, str) and len(value) <= 64)


def _ids(arguments: Mapping[str, Any]) -> dict[str, list[Any]]:
    found: dict[str, list[Any]] = {}
    for argument, key in _ID_ARGUMENTS.items():
        value = arguments.get(argument)
        values = value if isinstance(value, list) else [value]
        for item in values:
            if _is_id(item) and item not in found.get(key, []) and len(found.get(key, [])) < MAX_IDS:
                found.setdefault(key, []).append(item)
    return found


def write_outcome(result: str) -> tuple[str | None, int | None]:
    """(status, action_id) of a write tool's RESULT: `pending_approval` or `awaiting_upload` (a JSON object), or
    `executed` (the `status:` and `action_id:` lines web-api writes before the result's data). Only the lines before
    the data are read: the data may be text from files."""
    try:
        data = json.loads(result)
    except ValueError:
        data = None
    if isinstance(data, dict):
        status, action_id = data.get("status"), data.get("action_id")
        return (
            status if isinstance(status, str) else None,
            action_id if isinstance(action_id, int) and not isinstance(action_id, bool) else None,
        )
    meta: dict[str, str] = {}
    for line in result.splitlines():
        match = _ACTION_LINE.match(line)
        if match is None:
            if line.startswith(("<", "{")):
                break  # the data begins
            continue
        meta.setdefault(match.group(1), match.group(2))
    action_id = meta.get("action_id")
    return meta.get("status"), int(action_id) if action_id and action_id.isdigit() else None


def _size(result: Any) -> int:
    if isinstance(result, str):
        return len(result)
    try:
        return len(json.dumps(result, default=str))
    except (TypeError, ValueError):
        return 0


def call_record(tool: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
    """The start of a call's record: the server, the tool, its masked arguments and the ids it names
    (`object_ids`, `finding_ids`, `action_ids`). The call fills in the rest as it ends: `result_size`, a write's
    `status` and `action_id`, or `error`."""
    return {"server": NEMESIS_SERVER, "tool": tool, "arguments": mask_arguments(tool, arguments), **_ids(arguments)}


# --- one attempt's connection ---


@dataclass(frozen=True)
class Refusal:
    """web-api refused the run's token: STATUS 401 (no valid token: expired, or its run deleted) or 403 with REASON
    (caller.py's reason codes: agent_run_not_running, agent_disabled, assistants_switched_off, ...)."""

    status: int
    reason: str

    def describe(self) -> str:
        return f"web-api's MCP server refused the run's token ({self.status} {self.reason})"


class ToolsRefused(Exception):  # noqa: N818  (a refusal: the runner ends the run as `tool`, or LostRun)
    """The MCP server refused the run's token in the middle of a call."""


# How long to wait for web-api to accept the connection (each request's read is bounded by the run's timeout)
CONNECT_TIMEOUT_SECONDS = 10.0
_REASON = re.compile(r"[a-z0-9_]{1,64}")


class RunTools:
    """One attempt's tools: web-api's MCP server at URL with TOKEN as the bearer, offering only ALLOWED (the
    definition's allowlist on the `nemesis` server), recording each call into CALLS (the attempt's tool_calls).

    `toolset` is what the Agent gets. Enter it (async with) for the attempt; `missing()` then names the allowlisted
    tools the server did not offer. `refusal` is set once the server answers 401 or 403; `writes_made` names the write
    calls that may have changed something. TRANSPORT replaces the HTTP transport (tests)."""

    def __init__(
        self,
        url: str,
        token: str,
        allowed: frozenset[str],
        calls: list[dict[str, Any]],
        *,
        timeout_seconds: float,
        transport: httpx.AsyncBaseTransport | None = None,
    ):
        self.allowed = allowed
        self.calls = calls
        self.refusal: Refusal | None = None
        # The write calls of this attempt that may have changed something: answered executed, pending_approval or
        # awaiting_upload, or with no answer (the connection dropped). The runner then doesn't retry the attempt
        self.writes_made: list[str] = []
        self._timeout = timeout_seconds
        self._transport = transport
        # The transport is built here, as the chatbot's are: the way to choose the HTTP client
        mcp_transport = StreamableHttpTransport(url, auth=token, httpx_client_factory=self._http_client)
        self.mcp = MCPToolset(
            mcp_transport,
            id=NEMESIS_SERVER,
            process_tool_call=self._process,
            init_timeout=CONNECT_TIMEOUT_SECONDS,
            read_timeout=timeout_seconds,
        )
        self.toolset = self.mcp.filtered(lambda _ctx, tool_def: tool_def.name in allowed)

    def _http_client(
        self,
        headers: dict[str, str] | None = None,
        timeout: httpx.Timeout | None = None,  # noqa: ARG002  (the run's own timeout is used)
        auth: httpx.Auth | None = None,
        **_kwargs: Any,  # follow_redirects: never
    ) -> httpx.AsyncClient:
        """The client of the MCP session's requests: straight to web-api (an internal service: no proxy, whatever
        this process's environment says), never following a redirect (the token stays with web-api), and noting a
        refusal of the token."""
        return httpx.AsyncClient(
            headers=headers,
            auth=auth,
            timeout=httpx.Timeout(CONNECT_TIMEOUT_SECONDS, read=self._timeout),
            trust_env=False,
            follow_redirects=False,
            transport=self._transport,
            event_hooks={"response": [self._on_response]},
        )

    async def _on_response(self, response: httpx.Response) -> None:
        if response.status_code not in (401, 403):
            return
        await response.aread()
        reason = "unauthorized" if response.status_code == 401 else "forbidden"
        try:
            detail = response.json().get("detail")
        except (ValueError, AttributeError):
            detail = None
        if isinstance(detail, str) and _REASON.fullmatch(detail):
            reason = detail  # one of web-api's reason codes; anything else is not repeated
        if self.refusal is None:
            self.refusal = Refusal(response.status_code, reason)

    async def missing(self) -> list[str]:
        """The allowlisted tools the server does not offer this run (the deployment's write tools are off, the
        principal lacks the tool's permission, the policy denies it, ...), by name."""
        offered = {tool.name for tool in await self.mcp.list_tools()}
        return sorted(self.allowed - offered)

    async def _process(self, ctx: RunContext[Any], call_tool: CallToolFunc, name: str, args: dict[str, Any]) -> Any:
        """Every call the model makes: recorded in order (the record is added before the call, so calls in flight
        keep the model's order), then made."""
        record = call_record(name, args)
        self.calls.append(record)
        write = tool_kind(NEMESIS_SERVER, name) == "W"
        try:
            result = await call_tool(name, args)
        except ModelRetry as e:
            # A tool error (bad arguments, an unknown id, a write the policy denies): the model is told and may try
            # again. It counts as a call (Pydantic AI counts only those that succeed) toward max_tool_calls
            message = str(e.message)
            record["error"] = message[:ERROR_CHARS]
            if write and (match := _ACTION_IN_ERROR.search(message)):
                record["action_id"] = int(match.group(1))  # a write recorded, then denied or failed
            ctx.usage.tool_calls += 1
            if QUEUE_FULL in message:  # web-api's message, after the MCP SDK's "Error executing tool <name>: "
                raise UsageLimitExceeded(f"{name}: {message}") from e
            raise
        except Exception as e:
            if self.refusal is not None:
                record["error"] = self.refusal.describe()
                raise ToolsRefused(self.refusal.describe()) from e
            record["error"] = f"{type(e).__name__}: the call did not complete"
            if write:  # sent, with no answer: it may have been made
                self.writes_made.append(name)
            raise
        record["result_size"] = _size(result)
        if write:
            # A write: queued for approval (`pending_approval`, a success), waiting for its upload, or executed.
            # Whichever it is (or an answer this can't read), it is not to be made again by a retry
            self.writes_made.append(name)
        if write and isinstance(result, str):
            status, action_id = write_outcome(result)
            if status is not None:
                record["status"] = status
            if action_id is not None:
                record["action_id"] = action_id
        return result


# --- an output handler's writes ---

# web-api's upload route for an add_transform call made with upload=true (web_api/mcp/routes.py), beside the MCP route
UPLOAD_PATH = "/transform-uploads/"
_UPLOAD_TOKEN = re.compile(r"[A-Za-z0-9_-]{20,128}")  # web-api's single-use upload tokens (actions._TOKEN_CHARS)
UPLOAD_TIMEOUT_SECONDS = 300.0  # web-api gives an upload 600 s


def internal_upload_url(upload_url: str, mcp_url: str) -> str:
    """Where to PUT the bytes of an add_transform upload: web-api answers with UPLOAD_URL on its public address
    (NEMESIS_URL, `<Nemesis URL>/api/transform-uploads/<token>`), which the agents service does not reach. The token
    (its last path segment) goes to the same route on web-api itself, next to MCP_URL (NEMESIS_MCP_URL with its
    `/mcp` taken off: `http://web-api:8000/transform-uploads/<token>`). The URL holds the authorization (the
    single-use token): no bearer token is sent. ToolFailed when UPLOAD_URL is not an upload URL."""
    path = urlsplit(upload_url).path
    _, sep, token = path.rpartition(UPLOAD_PATH)
    if not sep or not _UPLOAD_TOKEN.fullmatch(token):
        raise ToolFailed("add_transform answered with an upload_url that is not web-api's upload route")
    base = mcp_url.rstrip("/")
    base = base.removesuffix("/mcp")
    return f"{base}{UPLOAD_PATH}{token}"


def result_data(text: str) -> dict[str, Any]:
    """The JSON object a write tool's answer TEXT carries: the whole answer for `pending_approval` and
    `awaiting_upload`, the data block of an `executed` one (after its `status:` and `action_id:` lines). {} when there
    is none."""
    try:
        data = json.loads(text)
    except ValueError:
        start = text.find("{")
        if start < 0:
            return {}
        try:
            data, _end = json.JSONDecoder().raw_decode(text, start)
        except ValueError:
            return {}
    return data if isinstance(data, dict) else {}


class HandlerTools:
    """An attempt's output handler's write tools (hooks.HandlerTools): web-api's MCP server at URL, with a token MINT
    gives at the first use, allowing only ALLOWED (the tools the definition's output handler names). Each call is
    recorded into CALLS (the attempt's tool_calls) as the model's are, with `"by": "handler"`.

    A call answers a hooks.ToolResult. A tool error (the call refused: bad arguments, an unknown id, the policy
    `deny`) is ToolFailed (the run ends `tool`); the approval queue full is UsageLimitExceeded (`limit`); web-api
    refusing the token is ToolsRefused (`refusal` says why; the runner ends the run as `tool`, or writes nothing when
    it was cancelled); a write sent with no answer is ToolFailed (it may have been made, so the run is not retried).
    TRANSPORT replaces the HTTP transport, for the MCP session and the upload (tests)."""

    def __init__(
        self,
        url: str,
        mint: Callable[[], Awaitable[str]],
        allowed: frozenset[str],
        calls: list[dict[str, Any]],
        *,
        timeout_seconds: float,
        transport: httpx.AsyncBaseTransport | None = None,
    ):
        self.url = url
        self.allowed = allowed
        self.calls = calls
        self._mint = mint
        self._timeout = timeout_seconds
        self._transport = transport
        self._tools: RunTools | None = None
        # The writes that may have changed something (as RunTools.writes_made)
        self.writes_made: list[str] = []

    @property
    def refusal(self) -> Refusal | None:
        return self._tools.refusal if self._tools is not None else None

    async def _session(self) -> RunTools:
        if self._tools is None:
            token = await self._mint()
            # RunTools for its MCP client: the same HTTP client rules and token refusals (its toolset, the model's
            # side, is never used: nothing here is offered to a model)
            self._tools = RunTools(
                self.url, token, frozenset(), [], timeout_seconds=self._timeout, transport=self._transport
            )
        return self._tools

    async def check(self) -> None:
        """Before any model call: ToolFailed naming the ALLOWED tools web-api does not offer this run (the principal
        lacks a tool's permission in the run's project, or the definition's write_policy denies it; agent runs get
        their write tools whatever MCP_ENABLE_WRITE_TOOLS says), so a run whose output could not be written spends
        nothing."""
        tools = await self._session()
        try:
            offered = {tool.name for tool in await tools.mcp.list_tools()}
        except Exception as e:
            if tools.refusal is not None:
                raise ToolsRefused(tools.refusal.describe()) from e
            raise
        missing = sorted(self.allowed - offered)
        if missing:
            raise ToolFailed(
                f"web-api's MCP server does not offer this run {', '.join(missing)}, which its output handler writes "
                "with: the run's principal lacks the tool's permission in the run's project, or the agent's "
                "write_policy denies it. Nothing was sent to a model"
            )

    async def call(self, tool: str, arguments: dict[str, Any]) -> ToolResult:
        if tool not in self.allowed:
            raise ToolFailed(f"The output handler may not call {tool} (not one of its tools)")
        tools = await self._session()
        record = {**call_record(tool, arguments), "by": "handler"}
        self.calls.append(record)
        write = tool_kind(NEMESIS_SERVER, tool) == "W"
        try:
            answer = await tools.mcp.direct_call_tool(tool, arguments)
        except ModelRetry as e:
            message = str(e.message)
            record["error"] = message[:ERROR_CHARS]
            if write and (match := _ACTION_IN_ERROR.search(message)):
                record["action_id"] = int(match.group(1))
            if QUEUE_FULL in message:
                raise UsageLimitExceeded(f"{tool}: {message}") from e
            raise ToolFailed(f"{tool} refused the handler's call: {message[:ERROR_CHARS]}") from e
        except Exception as e:
            if tools.refusal is not None:
                record["error"] = tools.refusal.describe()
                raise ToolsRefused(tools.refusal.describe()) from e
            record["error"] = f"{type(e).__name__}: the call did not complete"
            if write:
                self.writes_made.append(tool)
                raise ToolFailed(
                    f"{tool}: the call did not complete ({type(e).__name__}); it may have been made"
                ) from e
            raise
        text = answer if isinstance(answer, str) else json.dumps(answer, default=str)
        record["result_size"] = len(text)
        if write:
            self.writes_made.append(tool)
        status, action_id = write_outcome(text)
        if status is not None:
            record["status"] = status
        if action_id is not None:
            record["action_id"] = action_id
        return ToolResult(status=status, action_id=action_id, data=result_data(text))

    async def upload(self, answer: ToolResult, data: bytes) -> ToolResult:
        """The bytes of the add_transform call ANSWER asked for (`awaiting_upload`, with its upload_url), PUT once to
        web-api's upload route (internal_upload_url). Answers the action as it ended (`executed`, with its result).
        ToolFailed when the call did not ask for an upload, or web-api refused or failed it; it is recorded on the
        add_transform call's record (`upload`)."""
        url = answer.data.get("upload_url")
        if answer.status != "awaiting_upload" or not isinstance(url, str):
            raise ToolFailed(f"add_transform did not answer with an upload URL (status {answer.status})")
        target = internal_upload_url(url, self.url)
        record = next(
            (
                r
                for r in reversed(self.calls)
                if r.get("tool") == "add_transform" and r.get("action_id") == answer.action_id
            ),
            None,
        )
        upload: dict[str, Any] = {"bytes": len(data)}
        if record is not None:
            record["upload"] = upload
        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(
                    CONNECT_TIMEOUT_SECONDS, read=UPLOAD_TIMEOUT_SECONDS, write=UPLOAD_TIMEOUT_SECONDS
                ),
                trust_env=False,
                follow_redirects=False,
                transport=self._transport,
            ) as client:
                response = await client.put(target, content=data, headers={"Content-Type": "application/octet-stream"})
        except httpx.HTTPError as e:
            upload["error"] = f"{type(e).__name__}: the upload did not complete"
            raise ToolFailed(f"add_transform's upload did not complete ({type(e).__name__})") from e
        upload["status_code"] = response.status_code
        try:
            body = response.json()
        except ValueError:
            body = {}
        body = body if isinstance(body, dict) else {}
        if response.status_code != 200:
            detail = body.get("detail")
            reason = detail if isinstance(detail, str) else "no detail"
            upload["error"] = reason[:ERROR_CHARS]
            raise ToolFailed(f"web-api refused add_transform's upload ({response.status_code}: {reason[:ERROR_CHARS]})")
        status = body.get("status") if isinstance(body.get("status"), str) else None
        if record is not None and status is not None:
            record["status"] = status
        result = body.get("result")
        return ToolResult(status=status, action_id=answer.action_id, data=result if isinstance(result, dict) else {})
