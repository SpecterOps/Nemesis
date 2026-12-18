"""The action record (`mcp_actions`) and the one path every MCP write goes through (docs/mcp.md, "Write tools and
approval").

A write tool is a WriteTool, registered with NemesisMcp.add_write_tool (server.py); no write tool performs its effect
any other way. For every call, `submit` does exactly this:

1. Permission and validation. server.py let the call through because the caller holds the tool's permission in at
   least one project. The tool's `prepare` then validates the arguments as a direct call would and looks up what they
   name as the caller (`read_connection()`, row-level security), so an object in a project the caller can't see is an
   unknown id; it names the one project everything it touches is in (a call naming two projects is refused) and a
   one-line summary. The caller must hold the tool's permission in that project, and the project must still take
   data (it hasn't ended, and its data isn't being deleted): check_project.
2. The policy (policy.resolve): auto, approve or deny; the tool's, made stricter by the call's own floor
   (Prepared.floor) when it has one. This one policy is stored on the action and governs the rest.
3. A row in mcp_actions, whatever the policy, with the whole Caller and the project.
4. auto: the tool's `perform` (the shared function) runs now and its result is stored (executed, or failed with its
   error). approve: the row stays pending until a person decides it (decide, through the REST routes in routes.py),
   and the call answers `pending_approval` with the action's id. deny: the row is denied and the call is a tool error.

An approved action runs the same `perform` with the stored arguments, as the caller who asked: a principal rebuilt
for their user now (common.auth.store.resolve_user: their grants as they are at approval, within the project limit of
the credential they used), narrowed to the action's project. A user who has since been disabled or lost the tool's
permission in the project, or a project that has ended meanwhile, gets a failed action, and nothing runs. `perform` reads
and writes through the scoped pool as that principal (it is bound as the request's caller while it runs:
web_api.db.user_db()), so row-level security still applies.

The table: only this module in web-api reads and writes it, through web-api's own pool (web_api.db.get_db_pool),
because nemesis_api has no grant on it (the agents read it; housekeeping clears a decided action's content
DEFAULT_EXPIRATION_DAYS after the decision and sets content_expired_at; the REST routes and get_action then say its
details expired). Every query here carries its caller filter (the caller's own actions) and project filter
(auth.current_projects() for that caller) written out, except the system's own work on an action already in hand
(finishing it, expiring overdue ones).

Secret arguments (WriteTool.secret_arguments) are stored while the action waits, shown masked everywhere (REST,
get_action, the call log), and removed from the row once the action is over (executed, failed, rejected, expired or
denied).

When an action is over (executed, failed, rejected or expired) an `mcp_action_decided` event is published on Dapr
pub/sub (common.queues: MCP_PUBSUB, MCP_ACTION_DECIDED_TOPIC; common.models.McpActionDecided) with its action_id,
project_id, status and agent_run_id. A publish
that fails is logged and changes nothing about the action. A denied call is not published: it was never queued.

Expiry: expire_due() ends the pending actions whose time is up (MCP_ACTION_TTL_HOURS): `expired` for one nobody
decided, `failed` for one that was running when web-api stopped. The approval routes and get_action call it before
they read, and while write tools are on web-api also runs it every few minutes (expiry.py). Actions of a project
whose data is being deleted are left alone: the database refuses any change to them (the fence), and housekeeping
deletes them with the project's other data (common.data_registry).

Logs name actions, users and projects by id only, never usernames, project names or arguments.

Uploads: a call whose content comes later by one PUT (add_transform with upload=true; Prepared.upload) is recorded
`awaiting_upload` with the hash of a single-use token, only under the `auto` policy, and runs when the bytes arrive
(receive_upload, from the route in routes.py). An upload that never comes expires with its deadline.
"""

import asyncio
import hashlib
import json
import re
import secrets
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

from common.auth.deps import bound_caller
from common.auth.permissions import Permission
from common.auth.principal import Principal
from common.auth.scoped import set_caller
from common.auth.store import resolve_user
from common.auth.tokens import TokenKind
from common.logger import get_logger
from common.models import McpActionDecided
from common.object_keys import ProjectClosedError
from common.project_gate import is_closed_project_error
from common.queues import MCP_ACTION_DECIDED_TOPIC, MCP_PUBSUB
from psycopg.types.json import Jsonb
from web_api import db as web_db
from web_api import settings as web_settings
from web_api.mcp.caller import Caller, agent_policy_now, current_caller
from web_api.mcp.formatting import note_action
from web_api.mcp.policy import TOOLS, Policy, resolve

from mcp.server.mcpserver.exceptions import ToolError

logger = get_logger(__name__)


class ActionStatus(StrEnum):
    PENDING = (
        "pending"  # waiting for a decision; or, with decided_at set, approved and running; or (policy auto) running
    )
    AWAITING_UPLOAD = "awaiting_upload"  # waiting for the bytes of an upload (add_transform)
    EXECUTED = "executed"
    FAILED = "failed"
    REJECTED = "rejected"
    EXPIRED = "expired"
    DENIED = "denied"


# The statuses an action ends in: an event is published for each but DENIED
FINAL = frozenset({ActionStatus.EXECUTED, ActionStatus.FAILED, ActionStatus.REJECTED, ActionStatus.EXPIRED})

QUEUED_MESSAGE = "Queued for operator approval; not yet applied."
SECRET_MASK = "********"
SUMMARY_MAX_CHARS = 300
NOTE_MAX_CHARS = 2000
ERROR_MAX_CHARS = 2000
INTERRUPTED = "Interrupted: web-api stopped before the action finished, so it may or may not have taken effect."
UNEXPECTED = "The action failed unexpectedly; web-api's log has the details."
CLOSED = "The project has closed: its data is being deleted, and it takes no new data. Nothing was done."
PUBLISH_TIMEOUT_SECONDS = 5.0
# The advisory lock that serialises one caller's queued writes (the pending cap): its first key, 'MCPA'
_PENDING_LOCK_KEY = 0x4D435041


# --- the caller's namespace ----------------------------------------------------------------------------------------

# A username's part of the namespace: these characters are kept, every other is percent-encoded (so never `:`)
_USERNAME_UNSAFE = re.compile(r"[^A-Za-z0-9._@-]")
# A longer encoded username is cut and given a hash of the whole name (`~` never occurs in an encoded one). The longest
# namespace is `mcp:` plus 80 + 1 + 16 = 97 characters, 101 in all: well inside findings.origin_name and
# transforms.module_name (255 each, the latter with `:<type>:<variant>` after it, 199 at the most).
_USERNAME_MAX_CHARS = 97
NAMESPACE_MAX_CHARS = 4 + _USERNAME_MAX_CHARS


def _encoded(name: str) -> str:
    encoded = _USERNAME_UNSAFE.sub(lambda m: "".join(f"%{b:02X}" for b in m.group().encode("utf-8")), name)
    if len(encoded) > _USERNAME_MAX_CHARS:
        digest = hashlib.sha256(name.encode("utf-8")).hexdigest()[:16]
        encoded = f"{encoded[:80]}~{digest}"
    return encoded


def namespace(username: str, agent_name: str | None = None) -> str:
    """The namespace a caller's work is written under (findings.origin_name, the start of a transform's module_name;
    mcp_rewrite.md §6): `agent:<agent_name>` for an agent run (AGENT_NAME, from its run's row), so an agent's output is
    its own whoever started the run (the agents service's dispatcher skips findings of `agent:<its name>`), and
    `mcp:<username>` for an outside caller. The name is percent-encoded so it never holds `:` (no username can forge
    another caller's namespace or a module's; an agent's name is a slug, kept as it is) and a long one cut and
    hashed."""
    if agent_name is not None:
        return f"agent:{_encoded(agent_name)}"
    return f"mcp:{_encoded(username)}"


# --- what a write tool is ------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Upload:
    """A call whose content comes later, by one PUT to a single-use URL (add_transform with upload=true): URL is the
    upload route's address without the token, MAX_BYTES the most it may hold, TTL_SECONDS how long the URL lasts."""

    url: str
    max_bytes: int
    ttl_seconds: int


@dataclass(frozen=True)
class Prepared:
    """What a write tool's `prepare` returns for a valid call: the ARGUMENTS as validated (stored on the action, as
    JSON, and handed back to `perform` exactly so, whether it runs now or after approval), the id of the one project
    everything the call touches is in (PROJECT_ID), and a one-line SUMMARY for the approval page. UPLOAD, for a call
    whose content comes by an upload: the action then waits for it (awaiting_upload) instead of running (see submit and receive_upload).

    FLOOR: this call's own minimum policy, decided from its arguments (tag_file: APPROVE for a call that removes
    tags). policy.resolve combines it with the tool's policy and keeps the stricter (under the `default` setting
    only), so it can make one call wait or be refused, never run where the tool's policy would not. A call with an
    UPLOAD can't have a floor stricter than AUTO (an upload runs only under auto, and receive_upload's re-check could
    not see it)."""

    arguments: Mapping[str, Any]
    project_id: UUID
    summary: str
    upload: Upload | None = None
    floor: Policy | None = None


@dataclass(frozen=True)
class Execution:
    """Who `perform` acts for. PRINCIPAL is the original caller, as of now (rebuilt at approval), narrowed to the
    action's project (PROJECT_ID); it is also bound as the request's caller while `perform` runs, so
    web_api.db.user_db() and mcp.db.read_connection() connect as it. `perform` must not read current_caller(): at approval there is none, and
    the approver is never the one acting. APPROVED: it runs because a person approved it, later than it was asked for,
    so nobody waits on its answer (run_agent then starts its run without waiting for the output)."""

    action_id: int
    principal: Principal
    project_id: UUID
    client_label: str | None = None
    agent_name: str | None = None
    agent_run_id: UUID | None = None
    approved: bool = False


@dataclass(frozen=True)
class Performed:
    """What `perform` did: RESULT (stored, and returned to the caller) and, for work it started, DOWNSTREAM_REF
    (what get_action follows: a workflow id, a run id)."""

    result: Mapping[str, Any]
    downstream_ref: Mapping[str, Any] | None = None


@dataclass(frozen=True)
class WriteTool:
    """A write tool (registered with NemesisMcp.add_write_tool).

    - NAME: its entry in policy.TOOLS (one permission) and policy.EXTERNAL_DEFAULTS.
    - PREPARE: async, with the tool's MCP parameters (its signature is the tool's input schema). Validates as a direct
      call would and looks up what the arguments name as the caller (read_connection(): one in another project is an
      unknown id), raising ToolError with a message that names the parameter and never repeats file-derived text.
      Returns Prepared. It changes nothing.
    - PERFORM: async (Execution, the stored arguments) -> Performed. The effect, the same function for `auto` now and
      for an approval later. Writes through user_db() / ScopedPool as Execution.principal; a ToolError's message
      becomes the action's error.
    - SECRET_ARGUMENTS: argument names whose values are masked in every output and the log, and removed from the row
      once the action is over.
    """

    name: str
    prepare: Callable[..., Awaitable[Prepared]]
    perform: Callable[[Execution, dict[str, Any]], Awaitable[Performed]]
    secret_arguments: frozenset[str] = frozenset()


# Every write tool built and registered (for agent runs always, so stored secrets are always masked and cleared), and
# the names of those outside clients may use (MCP_ENABLE_WRITE_TOOLS on): an outside client's action of another tool
# can't be approved or uploaded to; an agent run's always can.
_TOOLS: dict[str, WriteTool] = {}
_ENABLED: set[str] = set()


def register(tool: WriteTool, *, enabled: bool) -> None:
    """Make TOOL known here (server.py, when the tool is added). ENABLED: outside clients may use it
    (MCP_ENABLE_WRITE_TOOLS); agent runs always may."""
    _TOOLS[tool.name] = tool
    if enabled:
        _ENABLED.add(tool.name)
    else:
        _ENABLED.discard(tool.name)


def _spec(name: str) -> WriteTool | None:
    return _TOOLS.get(name)


def shown_arguments(tool_name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
    """ARGUMENTS as they may be shown (REST, get_action, the log): the tool's secret ones masked. For a tool this
    server doesn't know, every value is masked (it can't tell which are secret)."""
    spec = _spec(tool_name)
    secret = None if spec is None else spec.secret_arguments
    return {k: SECRET_MASK if secret is None or k in secret else v for k, v in arguments.items()}


def _cleared_arguments(tool_name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
    """ARGUMENTS with the tool's secret ones removed, for an action that is over (an unknown tool: all of them)."""
    spec = _spec(tool_name)
    if spec is None:
        return {}
    return {k: v for k, v in arguments.items() if k not in spec.secret_arguments}


# --- the row --------------------------------------------------------------------------------------------------------

_COLUMNS = (
    "id, created_at, tool_name, arguments, summary, user_id, username, principal_kind, credential_kind, "
    "token_project_ids, client_label, agent_name, agent_run_id, project_id, policy, status, decided_by_user_id, "
    "decided_by, decided_at, decision_note, executed_at, result, error, downstream_ref, expires_at, "
    "content_expired_at, "
    # The names, for display only: the project's now, and the token's projects in the order of their ids
    "(SELECT p.name FROM projects p WHERE p.id = mcp_actions.project_id), "
    "CASE WHEN mcp_actions.token_project_ids IS NOT NULL THEN ARRAY(SELECT p.name FROM "
    "unnest(mcp_actions.token_project_ids) WITH ORDINALITY u(id, n) JOIN projects p ON p.id = u.id ORDER BY u.n) END"
)


@dataclass(frozen=True)
class Action:
    """One mcp_actions row (upload_token_hash is never read out), with the project names for display."""

    id: int
    created_at: datetime
    tool_name: str
    arguments: dict[str, Any]
    summary: str
    user_id: UUID
    username: str
    principal_kind: str
    credential_kind: str
    token_project_ids: tuple[UUID, ...] | None
    client_label: str | None
    agent_name: str | None
    agent_run_id: UUID | None
    project_id: UUID
    policy: str
    status: str
    decided_by_user_id: UUID | None
    decided_by: str | None
    decided_at: datetime | None
    decision_note: str | None
    executed_at: datetime | None
    result: Any
    error: str | None
    downstream_ref: Any
    expires_at: datetime | None
    # When housekeeping cleared its content (arguments, summary, note, result, error, downstream_ref), long after it
    # was decided; None while it still has it
    content_expired_at: datetime | None = None
    project_name: str | None = None
    token_project_names: tuple[str, ...] | None = None

    @classmethod
    def of(cls, row: Sequence[Any]) -> "Action":
        values = list(row)
        values[3] = dict(values[3] or {})
        values[9] = tuple(values[9]) if values[9] is not None else None
        if len(values) > 27 and values[27] is not None:
            values[27] = tuple(values[27])
        return cls(*values)

    @property
    def running(self) -> bool:
        """Approved (or auto) and not finished yet."""
        return self.status == ActionStatus.PENDING and (self.decided_at is not None or self.policy != Policy.APPROVE)

    @property
    def content_expired(self) -> bool:
        """Its content was cleared by housekeeping: only the record of who, what tool, when and how it ended is left."""
        return self.content_expired_at is not None

    @property
    def waiting(self) -> bool:
        """Waiting for a decision (pending, policy approve, not yet claimed). It may be overdue: see decide."""
        return self.status == ActionStatus.PENDING and self.policy == Policy.APPROVE and self.decided_at is None


def _credential_name(kind: TokenKind) -> str:
    return kind.name.lower()  # session, api, delegated, cli, external (the table's check)


def _one_line(text: str, limit: int) -> str:
    flat = re.sub(r"\s+", " ", str(text)).strip()
    return flat if len(flat) <= limit else flat[: limit - 1] + "…"


def _owner_pool() -> Any:
    """web-api's own pool (nemesis_web): nemesis_api may not touch mcp_actions."""
    return web_db.get_db_pool()


def _settings() -> Any:
    return web_settings.get_settings()


def _json(value: Any) -> Any:
    """VALUE as it comes back from a JSON column (so the stored and the returned forms are the same). TypeError or
    ValueError when it isn't JSON."""
    return json.loads(json.dumps(value, ensure_ascii=False, allow_nan=False))


# --- recording a call -----------------------------------------------------------------------------------------------


class QueueFull(Exception):
    def __init__(self, waiting: int):
        super().__init__(waiting)
        self.waiting = waiting


# Writes one caller has waiting, against the cap: those waiting for a decision (not yet claimed, not yet overdue) and
# those waiting for an upload's bytes (not yet overdue). One count serves both paths. An outside caller's are counted
# per user, an agent run's per agent (whoever its runs act as; mcp_rewrite.md §4.6)
_WAITING = """expires_at > now()
      AND ((status = 'pending' AND policy = 'approve' AND decided_at IS NULL) OR status = 'awaiting_upload')"""
_PENDING_COUNT = f"SELECT count(*) FROM mcp_actions WHERE user_id = %s AND agent_name IS NULL AND {_WAITING}"  # noqa: S608
_AGENT_PENDING_COUNT = f"SELECT count(*) FROM mcp_actions WHERE agent_name = %s AND {_WAITING}"  # noqa: S608

# Inserted only when the project is one of the caller's (the tool looked its objects up as the caller; this holds
# even if a tool got that wrong)
_INSERT = """
    INSERT INTO mcp_actions (tool_name, arguments, summary, user_id, username, principal_kind, credential_kind,
        token_project_ids, client_label, agent_name, agent_run_id, project_id, policy, status, expires_at)
    SELECT %(tool)s, %(arguments)s, %(summary)s, %(user_id)s, %(username)s, %(principal_kind)s, %(credential_kind)s,
        %(token_project_ids)s, %(client_label)s, %(agent_name)s, %(agent_run_id)s, %(project_id)s, %(policy)s,
        %(status)s,
        CASE WHEN %(ttl_hours)s::int IS NULL THEN NULL ELSE now() + make_interval(hours => %(ttl_hours)s::int) END
    WHERE %(project_check)s::uuid = ANY (auth.current_projects())
    RETURNING id
"""

# The project's phase (project_lifecycle), read with web-api's own pool: whether it still takes data
_PROJECT = "SELECT phase FROM project_lifecycle WHERE id = %s"


def project_phase(project_id: UUID) -> str | None:
    """The phase of the project PROJECT_ID, or None when it doesn't exist (blocking)."""
    with _owner_pool().connection() as conn, conn.cursor() as cur:
        cur.execute(_PROJECT, (project_id,))
        row = cur.fetchone()
    return row[0] if row is not None else None


def project_problem(principal: Principal, tool: str, project_id: UUID) -> str | None:
    """Why PRINCIPAL may not make TOOL's write in the project PROJECT_ID now, or None: they must hold every
    permission of the tool in that project (their grants there, the tool switched on), and the project must still take
    data (it hasn't ended, and its data isn't being deleted). Blocking. One answer for a project that doesn't exist and
    one they can't reach."""
    entry = TOOLS.get(tool)
    if entry is None or not principal.reaches(project_id):
        return "The objects named are not in a project you can reach."
    missing = sorted(p.value for p in entry.permissions if not principal.has_in(project_id, p))
    if missing:
        return f"You don't hold {', '.join(missing)} in the project these objects are in."
    phase = project_phase(project_id)
    if phase is None:
        return "The objects named are not in a project you can reach."
    if phase != "active":
        return "The project these objects are in has ended and takes no new data."
    return None


async def check_project(principal: Principal, tool: str, project_id: UUID) -> None:
    """project_problem as a ToolError."""
    problem = await asyncio.to_thread(project_problem, principal, tool, project_id)
    if problem is not None:
        raise ToolError(problem)


def _check_cap(cur: Any, caller: Caller, cap: int) -> None:
    """Count CALLER's waiting writes (its user's, or for an agent run its agent's) under the lock every waiting write
    of that caller takes until its transaction ends, so concurrent calls can't pass the cap: QueueFull when CAP are
    already waiting."""
    if caller.agent_name is not None:
        key, query, value = f"agent:{caller.agent_name}", _AGENT_PENDING_COUNT, caller.agent_name
    else:
        key, query, value = str(caller.principal.user_id), _PENDING_COUNT, caller.principal.user_id
    cur.execute("SELECT pg_advisory_xact_lock(%s, hashtext(%s))", (_PENDING_LOCK_KEY, key))
    cur.execute(query, (value,))
    row = cur.fetchone()
    waiting = int(row[0]) if row else 0
    if waiting >= cap:
        raise QueueFull(waiting)


def _token_project_ids(principal: Principal) -> list[UUID] | None:
    return list(principal.token_project_ids) if principal.token_project_ids is not None else None


def _record(caller: Caller, tool: str, prepared: Prepared, policy: Policy, ttl_hours: int, cap: int) -> int:
    """Insert the action of CALLER's call (blocking). For a queued write, first counts the caller's pending actions
    under a lock held by every queued write of that caller until its transaction ends, so concurrent calls can't
    pass the cap: QueueFull, and nothing is inserted."""
    principal = caller.principal
    status = ActionStatus.DENIED if policy is Policy.DENY else ActionStatus.PENDING
    with _owner_pool().connection() as conn:
        # Names the caller for auth.current_projects() in this transaction only
        set_caller(conn, principal)
        with conn.cursor() as cur:
            if policy is Policy.APPROVE:
                _check_cap(cur, caller, cap)
            cur.execute(
                _INSERT,
                {
                    "tool": tool,
                    # A denied action is over at once: its secret arguments are never stored
                    "arguments": Jsonb(
                        _cleared_arguments(tool, prepared.arguments)
                        if policy is Policy.DENY
                        else dict(prepared.arguments)
                    ),
                    "summary": prepared.summary,
                    "user_id": principal.user_id,
                    "username": principal.username,
                    "principal_kind": principal.kind,
                    "credential_kind": _credential_name(principal.credential),
                    "token_project_ids": _token_project_ids(principal),
                    "client_label": caller.client_label,
                    "agent_name": caller.agent_name,
                    "agent_run_id": caller.agent_run_id,
                    "project_id": prepared.project_id,
                    "project_check": prepared.project_id,
                    "policy": policy.value,
                    "status": status.value,
                    "ttl_hours": None if policy is Policy.DENY else ttl_hours,
                },
            )
            row = cur.fetchone()
    if row is None:
        raise ToolError("The objects named are not in a project you can reach.")
    return int(row[0])


def _check_prepared(tool: str, prepared: Any) -> Prepared:
    """PREPARED as the tool returned it, made safe to store: JSON arguments, one project, a one-line summary. A tool
    that gets this wrong is a bug: it fails closed (an error, nothing recorded)."""
    if not isinstance(prepared, Prepared):
        raise TypeError(f"{tool}'s prepare must return Prepared")
    if not isinstance(prepared.project_id, UUID):
        raise ValueError(f"{tool}'s prepare must name the one project the call touches")
    if prepared.upload is not None and not isinstance(prepared.upload, Upload):
        raise TypeError(f"{tool}'s prepare must give Upload or None as upload")
    if prepared.floor is not None and not isinstance(prepared.floor, Policy):
        raise TypeError(f"{tool}'s prepare must give a Policy or None as floor")
    if prepared.upload is not None and prepared.floor not in (None, Policy.AUTO):
        raise ValueError(f"{tool}'s prepare can't give an upload call a floor stricter than auto")
    arguments = _json(dict(prepared.arguments))
    return Prepared(
        arguments,
        prepared.project_id,
        _one_line(prepared.summary, SUMMARY_MAX_CHARS) or tool,
        prepared.upload,
        prepared.floor,
    )


def _queue_full_message(waiting: int) -> str:
    return (
        f"The approval queue is full: you already have {waiting} writes waiting for a decision or an upload, the most "
        "this server allows. Nothing was queued. Ask an operator to approve or reject them, or wait for them to expire."
    )


async def submit(tool: WriteTool, arguments: dict[str, Any]) -> str:
    """Run one write tool call through the action flow (the module docstring). ARGUMENTS are the call's, as the MCP
    SDK validated them against PREPARE's signature. Returns the tool's text result; raises ToolError for a refused
    or failed call (the action id in the message when one was recorded)."""
    caller = current_caller()
    prepared = _check_prepared(tool.name, await tool.prepare(**arguments))
    # Writes name one project: the tool's permission there, and the project still taking data
    await check_project(caller.principal, tool.name, prepared.project_id)
    # The one policy of this call (the tool's, made stricter by the call's floor): recorded on the action, and what
    # the cap, the upload path and a later approval all go by
    policy = resolve(caller, tool.name, floor=prepared.floor)
    if prepared.upload is not None and policy is not Policy.DENY:
        return await _await_upload(caller, tool, prepared, policy)
    settings = _settings()
    try:
        action_id = await asyncio.to_thread(
            _record,
            caller,
            tool.name,
            prepared,
            policy,
            settings.mcp_action_ttl_hours,
            settings.mcp_max_pending_actions,
        )
    except QueueFull as e:
        note_action(policy.value, None)
        raise ToolError(_queue_full_message(e.waiting)) from None
    note_action(policy.value, action_id)
    logger.info(
        "mcp_action_recorded",
        tool=tool.name,
        action_id=action_id,
        policy=policy.value,
        project_id=str(prepared.project_id),
    )

    if policy is Policy.DENY:
        raise ToolError(
            f"This server's write policy does not allow {tool.name} for you. Nothing was done (action_id {action_id})."
        )
    if policy is Policy.APPROVE:
        return json.dumps(
            {"status": "pending_approval", "action_id": action_id, "message": QUEUED_MESSAGE}, separators=(",", ":")
        )
    run_as = replace(caller.principal, active_project_id=prepared.project_id)
    execution = Execution(
        action_id=action_id,
        principal=run_as,
        project_id=prepared.project_id,
        client_label=caller.client_label,
        agent_name=caller.agent_name,
        agent_run_id=caller.agent_run_id,
    )
    action = await _execute(tool, execution, dict(prepared.arguments))
    return action_result_text(action)


# --- uploads (add_transform with upload=true) ------------------------------------------------------------------------
#
# A call whose content comes by upload is recorded `awaiting_upload` with the SHA-256 of a single-use random token and
# a deadline (the Upload's ttl_seconds); the caller gets the URL with the token. Only under the `auto` policy: a write
# that waits for a person keeps its content in its arguments, and an upload would store bytes ahead of the decision.
# The PUT (routes.py) hands the token to receive_upload, which claims the action with one UPDATE (the token works once,
# only before the deadline), then runs the tool as its caller rebuilt as at approval.

UPLOAD_NEEDS_AUTO = (
    "upload=true needs this server's write policy for {tool} to be auto, and for you it is approve: an upload would "
    "store the bytes before anyone decided. Nothing was recorded. Send the content inline with text instead (it waits "
    "for approval like any write), or ask an operator to change the policy."
)
# How long a claimed upload may take before expiry treats it as interrupted (the route's own time limit is shorter)
UPLOAD_RUNNING_SECONDS = 900
_TOKEN_CHARS = re.compile(r"[A-Za-z0-9_-]{20,128}")


def upload_token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


_INSERT_UPLOAD = """
    INSERT INTO mcp_actions (tool_name, arguments, summary, user_id, username, principal_kind, credential_kind,
        token_project_ids, client_label, agent_name, agent_run_id, project_id, policy, status, expires_at,
        upload_token_hash)
    SELECT %(tool)s, %(arguments)s, %(summary)s, %(user_id)s, %(username)s, %(principal_kind)s, %(credential_kind)s,
        %(token_project_ids)s, %(client_label)s, %(agent_name)s, %(agent_run_id)s, %(project_id)s, 'auto',
        'awaiting_upload', now() + make_interval(secs => %(ttl_seconds)s::int), %(token_hash)s
    WHERE %(project_check)s::uuid = ANY (auth.current_projects())
    RETURNING id
"""


def _record_upload(caller: Caller, tool: str, prepared: Prepared, ttl_seconds: int, token_hash: str, cap: int) -> int:
    """Insert CALLER's upload call as awaiting_upload (blocking), in one of the caller's projects only, counted
    against the cap with the writes waiting for a decision (QueueFull, nothing inserted)."""
    principal = caller.principal
    with _owner_pool().connection() as conn:
        set_caller(conn, principal)
        with conn.cursor() as cur:
            _check_cap(cur, caller, cap)
            cur.execute(
                _INSERT_UPLOAD,
                {
                    "tool": tool,
                    "arguments": Jsonb(dict(prepared.arguments)),
                    "summary": prepared.summary,
                    "user_id": principal.user_id,
                    "username": principal.username,
                    "principal_kind": principal.kind,
                    "credential_kind": _credential_name(principal.credential),
                    "token_project_ids": _token_project_ids(principal),
                    "client_label": caller.client_label,
                    "agent_name": caller.agent_name,
                    "agent_run_id": caller.agent_run_id,
                    "project_id": prepared.project_id,
                    "project_check": prepared.project_id,
                    "ttl_seconds": ttl_seconds,
                    "token_hash": token_hash,
                },
            )
            row = cur.fetchone()
    if row is None:
        raise ToolError("The objects named are not in a project you can reach.")
    return int(row[0])


async def _await_upload(caller: Caller, tool: WriteTool, prepared: Prepared, policy: Policy) -> str:
    """The upload path of submit: refused unless POLICY is auto, else recorded awaiting_upload with a new token."""
    upload = prepared.upload
    if upload is None or policy is not Policy.AUTO:
        note_action(policy.value, None)
        raise ToolError(UPLOAD_NEEDS_AUTO.format(tool=tool.name))
    token = secrets.token_urlsafe(32)
    try:
        action_id = await asyncio.to_thread(
            _record_upload,
            caller,
            tool.name,
            prepared,
            upload.ttl_seconds,
            upload_token_hash(token),
            _settings().mcp_max_pending_actions,
        )
    except QueueFull as e:
        note_action(policy.value, None)
        raise ToolError(_queue_full_message(e.waiting)) from None
    note_action(policy.value, action_id)
    logger.info("mcp_action_recorded", tool=tool.name, action_id=action_id, policy=policy.value, upload=True)
    return json.dumps(
        {
            "status": "awaiting_upload",
            "action_id": action_id,
            "upload_url": upload.url + token,
            "expires_in": upload.ttl_seconds,
            "max_bytes": upload.max_bytes,
            "message": (
                "Send the content with one HTTP PUT of the raw bytes to upload_url (no Authorization header; the URL "
                "works once, until it expires). get_action(action_id) then shows the result."
            ),
        },
        separators=(",", ":"),
    )


_CLAIM_UPLOAD = f"""
    UPDATE mcp_actions
    SET status = 'pending', upload_token_hash = NULL, expires_at = now() + make_interval(secs => %(running)s::int)
    WHERE upload_token_hash = %(hash)s AND status = 'awaiting_upload' AND expires_at > now()
      AND project_id IN (SELECT id FROM projects WHERE state = 'active')
    RETURNING {_COLUMNS}
"""  # noqa: S608  # constant column list


def _claim_upload(token_hash: str) -> Action | None:
    """Claim the upload whose token has TOKEN_HASH (blocking): the one UPDATE that finds it still awaiting its upload,
    before its deadline, wins and turns it into a running auto action; the token is cleared, so it works once."""
    with _owner_pool().connection() as conn, conn.cursor() as cur:
        cur.execute(_CLAIM_UPLOAD, {"hash": token_hash, "running": UPLOAD_RUNNING_SECONDS})
        row = cur.fetchone()
    return Action.of(row) if row is not None else None


async def receive_upload(
    token: str, perform: Callable[[Execution, dict[str, Any]], Awaitable[Performed]]
) -> Action | None:
    """The upload for TOKEN has arrived (routes.py): claim its action, then run PERFORM (the tool's upload effect,
    which reads the body) as the action's caller rebuilt as at approval, and store the outcome like any action's.
    None when no action awaits an upload with this token (unknown, used or expired: the same). An action whose caller
    has since been disabled, lost the permission or the project, whose tool this server no longer runs, or whose
    policy is no longer auto, ends `failed` without PERFORM running."""
    if not _TOKEN_CHARS.fullmatch(token):
        return None
    claimed = await asyncio.to_thread(_claim_upload, upload_token_hash(token))
    if claimed is None:
        return None
    logger.info("mcp_upload_claimed", tool=claimed.tool_name, action_id=claimed.id)
    tool = _spec(claimed.tool_name)
    problem: str | None = None
    run_as: Principal | None = None
    if tool is None or not runs_here(claimed.tool_name, claimed.agent_name):
        problem = "This server does not run this tool now (write tools are off)."
    else:
        run_as, problem = await asyncio.to_thread(_original_caller, claimed)
        if run_as is not None:
            # An agent's upload goes by its definition's policy as it is now (the run's token is not part of the PUT)
            policy_now = (
                await asyncio.to_thread(agent_policy_now, claimed.agent_name)
                if claimed.agent_name is not None
                else None
            )
            now = Caller(
                principal=run_as,
                client_label=claimed.client_label,
                agent_name=claimed.agent_name,
                agent_run_id=claimed.agent_run_id,
                agent_policy=policy_now,
            )
            # No floor to add: an upload call never has one stricter than auto (_check_prepared)
            if resolve(now, claimed.tool_name) is not Policy.AUTO:
                problem = (
                    "The write policy for this tool is no longer auto for the user who asked: the upload is refused."
                )
    if tool is None or run_as is None or problem is not None:
        ended = await asyncio.to_thread(_finish, claimed.id, ActionStatus.FAILED, ran=False, error=problem)
        final = ended or await asyncio.to_thread(_get, claimed.id) or claimed
        await publish_decided(final)
        return final
    execution = Execution(
        action_id=claimed.id,
        principal=run_as,
        project_id=claimed.project_id,
        client_label=claimed.client_label,
        agent_name=claimed.agent_name,
        agent_run_id=claimed.agent_run_id,
    )
    return await _execute(replace(tool, perform=perform), execution, dict(claimed.arguments))


def action_result_text(action: Action) -> str:
    """The text a write tool returns for an action that ran: executed (with its result), or a ToolError."""
    from web_api.mcp.formatting import render  # noqa: PLC0415

    if action.status != ActionStatus.EXECUTED:
        raise ToolError(f"The write failed (action_id {action.id}). get_action(action_id={action.id}) shows the error.")
    data = json.dumps(action.result, ensure_ascii=False, separators=(",", ":"), default=str)
    return render({"status": "executed", "action_id": action.id}, data)


# --- running an action ----------------------------------------------------------------------------------------------

_FINISH = f"""
    UPDATE mcp_actions
    SET status = %(status)s, executed_at = CASE WHEN %(ran)s THEN now() END, result = %(result)s,
        downstream_ref = %(downstream_ref)s, error = %(error)s, arguments = %(arguments)s, upload_token_hash = NULL
    WHERE id = %(id)s AND status IN ('pending', 'awaiting_upload')
      AND project_id IN (SELECT id FROM projects WHERE state = 'active')
    RETURNING {_COLUMNS}
"""  # noqa: S608  # constant column list


def _finish(
    action_id: int,
    status: ActionStatus,
    *,
    ran: bool,
    result: Any = None,
    downstream_ref: Any = None,
    error: str | None = None,
) -> Action | None:
    """End the action (blocking): its outcome stored and its secret arguments removed. None when it was no longer
    pending (expired meanwhile)."""
    with _owner_pool().connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT tool_name, arguments FROM mcp_actions WHERE id = %s FOR UPDATE", (action_id,))
        row = cur.fetchone()
        if row is None:
            return None
        cur.execute(
            _FINISH,
            {
                "id": action_id,
                "status": status.value,
                "ran": ran,
                "result": Jsonb(result) if result is not None else None,
                "downstream_ref": Jsonb(downstream_ref) if downstream_ref is not None else None,
                "error": _one_line(error, ERROR_MAX_CHARS) if error is not None else None,
                "arguments": Jsonb(_cleared_arguments(row[0], row[1] or {})),
            },
        )
        found = cur.fetchone()
    return Action.of(found) if found is not None else None


async def _execute(tool: WriteTool, execution: Execution, arguments: dict[str, Any]) -> Action:
    """Run TOOL's perform for the action and store its outcome; publish the event. The same for auto and approval."""
    status, result, downstream, error = ActionStatus.FAILED, None, None, None
    try:
        with bound_caller(execution.principal):
            performed = await tool.perform(execution, arguments)
        if not isinstance(performed, Performed):
            raise TypeError(f"{tool.name}'s perform must return Performed")
        result = _json(dict(performed.result))
        downstream = _json(dict(performed.downstream_ref)) if performed.downstream_ref is not None else None
        status = ActionStatus.EXECUTED
    except ToolError as e:
        error = str(e)
    except Exception as e:
        if is_closed_project_error(e) or isinstance(e, ProjectClosedError):
            # The fence (01-schema.sql reject_closed_project) or object storage refused it: housekeeping claimed
            # the project after the checks
            error = CLOSED
        else:
            # The type only above debug: an exception's text can carry the values it was handed
            logger.warning("MCP action failed", tool=tool.name, action_id=execution.action_id, error=type(e).__name__)
            logger.debug("MCP action failure", action_id=execution.action_id, exc_info=True)
            error = UNEXPECTED
    action = await asyncio.to_thread(
        _finish, execution.action_id, status, ran=True, result=result, downstream_ref=downstream, error=error
    )
    if action is None:
        # Ended meanwhile (expired as interrupted): report what the row says
        action = await asyncio.to_thread(_get, execution.action_id)
        if action is None:
            raise ToolError(f"Action {execution.action_id} is gone.")
        return action
    logger.info("mcp_action_finished", tool=tool.name, action_id=action.id, status=action.status)
    await publish_decided(action)
    return action


# --- events ---------------------------------------------------------------------------------------------------------


async def _send(event: dict[str, Any]) -> None:
    from dapr.aio.clients import DaprClient  # noqa: PLC0415  (patched in tests; a sidecar only in a deployment)

    async with DaprClient() as client:
        await client.publish_event(
            pubsub_name=MCP_PUBSUB,
            topic_name=MCP_ACTION_DECIDED_TOPIC,
            data=json.dumps(event),
            data_content_type="application/json",
        )


async def publish_decided(action: Action) -> None:
    """Publish mcp_action_decided for an action that is over. Never raises: a failed publish is logged and leaves
    the action as it is."""
    if action.status not in FINAL:
        return
    event = McpActionDecided(
        action_id=action.id,
        project_id=action.project_id,
        status=action.status,  # ty: ignore[invalid-argument-type]  # one of FINAL, checked above
        agent_run_id=action.agent_run_id,
    ).model_dump(mode="json")
    try:
        await asyncio.wait_for(_send(event), timeout=PUBLISH_TIMEOUT_SECONDS)
    except Exception:
        logger.warning("Could not publish mcp_action_decided", action_id=action.id, status=action.status, exc_info=True)


# --- expiry ---------------------------------------------------------------------------------------------------------

_DUE = """
    SELECT id, status, tool_name, arguments, policy, decided_at FROM mcp_actions
    WHERE status IN ('pending', 'awaiting_upload') AND expires_at <= now()
      -- A project whose data is being deleted takes no change (the fence): its actions go with it
      AND project_id IN (SELECT id FROM projects WHERE state = 'active')
    ORDER BY id
    LIMIT 500
    FOR UPDATE SKIP LOCKED
"""

_END = f"""
    UPDATE mcp_actions SET status = %(status)s, error = COALESCE(%(error)s, error), arguments = %(arguments)s,
        upload_token_hash = NULL
    WHERE id = %(id)s
    RETURNING {_COLUMNS}
"""  # noqa: S608  # constant column list


def expire_due() -> list[Action]:
    """End the actions whose time is up (blocking; the system's own work, for every caller): a pending action nobody
    decided, or an upload that never came, is `expired`; one that was running (approved, or auto) when web-api
    stopped is `failed`, since it may or may not have taken effect. Secrets are removed. Returns what it ended (at
    most 500 a call), for publish_decided."""
    ended: list[Action] = []
    with _owner_pool().connection() as conn, conn.cursor() as cur:
        cur.execute(_DUE)
        for action_id, status, tool_name, arguments, policy, decided_at in cur.fetchall():
            interrupted = status == ActionStatus.PENDING and (policy != Policy.APPROVE or decided_at is not None)
            cur.execute(
                _END,
                {
                    "id": action_id,
                    "status": (ActionStatus.FAILED if interrupted else ActionStatus.EXPIRED).value,
                    "error": INTERRUPTED if interrupted else None,
                    "arguments": Jsonb(_cleared_arguments(tool_name, arguments or {})),
                },
            )
            row = cur.fetchone()
            if row is not None:
                ended.append(Action.of(row))
    return ended


async def expire_and_publish() -> list[Action]:
    """expire_due, then the event for each. Never raises (logged): the reads it comes before go on regardless."""
    try:
        ended = await asyncio.to_thread(expire_due)
    except Exception:
        logger.warning("Could not expire overdue MCP actions", exc_info=True)
        return []
    for action in ended:
        await publish_decided(action)
    return ended


# --- reading actions ------------------------------------------------------------------------------------------------


def _get(action_id: int) -> Action | None:
    with _owner_pool().connection() as conn, conn.cursor() as cur:
        cur.execute(f"SELECT {_COLUMNS} FROM mcp_actions WHERE id = %s", (action_id,))  # noqa: S608  # constant columns
        row = cur.fetchone()
    return Action.of(row) if row is not None else None


# A caller's own action: same user, and for an agent run the same agent; in a project the caller can reach now
_OWN = f"""
    SELECT {_COLUMNS} FROM mcp_actions
    WHERE id = %(id)s AND user_id = %(user_id)s AND (NOT %(agent_run)s OR agent_name = %(agent_name)s)
      AND project_id = ANY (auth.current_projects())
"""  # noqa: S608  # constant column list


def own_action(caller: Caller, action_id: int) -> Action | None:
    """CALLER's own action ACTION_ID (get_action), or None: someone else's, another agent's, one in a project the
    caller can't reach (now, through this credential and active project), or none at all look the same."""
    principal = caller.principal
    with _owner_pool().connection() as conn:
        set_caller(conn, principal)
        with conn.cursor() as cur:
            cur.execute(
                _OWN,
                {
                    "id": action_id,
                    "user_id": principal.user_id,
                    "agent_run": caller.is_agent_run,
                    "agent_name": caller.agent_name,
                },
            )
            row = cur.fetchone()
    return Action.of(row) if row is not None else None


# The actions an agent run made (get_action on a run_agent action): those of the run RUN_ID that act as the caller's user,
# in a project the caller can reach now. Only asked once the caller has been shown the run (the agents service's rule)
_OF_RUN = f"""
    SELECT {_COLUMNS} FROM mcp_actions
    WHERE agent_run_id = %(run_id)s AND user_id = %(user_id)s AND project_id = ANY (auth.current_projects())
    ORDER BY id
    LIMIT %(limit)s
"""  # noqa: S608  # constant column list

RUN_ACTIONS_SHOWN = 50


def run_actions(principal: Principal, run_id: UUID, limit: int = RUN_ACTIONS_SHOWN) -> list[Action]:
    """The actions the agent run RUN_ID made that PRINCIPAL may be shown: acting as PRINCIPAL's user, in a project they
    reach now (blocking), oldest first, at most LIMIT."""
    with _owner_pool().connection() as conn:
        set_caller(conn, principal)
        with conn.cursor() as cur:
            cur.execute(_OF_RUN, {"run_id": run_id, "user_id": principal.user_id, "limit": limit})
            rows = cur.fetchall()
    return [Action.of(r) for r in rows]


# What a REST caller sees: actions in their projects (as auth.current_projects() gives them for this request: the
# credential's limit and the active project), their own, or anyone's in a project where they hold mcp:ApproveActions
_VISIBLE = (
    "project_id = ANY (auth.current_projects()) "
    "AND (user_id = %(me)s OR project_id = ANY (auth.current_projects('mcp:ApproveActions')))"
)


def _visibility(principal: Principal) -> dict[str, Any]:
    return {"me": principal.user_id}


def visible_action(principal: Principal, action_id: int) -> Action | None:
    """ACTION_ID if PRINCIPAL may see it (the routes' rule), else None."""
    with _owner_pool().connection() as conn:
        set_caller(conn, principal)
        with conn.cursor() as cur:
            cur.execute(
                f"SELECT {_COLUMNS} FROM mcp_actions WHERE id = %(id)s AND {_VISIBLE}",  # noqa: S608  # constant text
                {"id": action_id, **_visibility(principal)},
            )
            row = cur.fetchone()
    return Action.of(row) if row is not None else None


@dataclass(frozen=True)
class ActionFilter:
    status: str | None = None
    user: str | None = None  # a user id, or a username (case-insensitive)
    agent: str | None = None
    tool: str | None = None


def list_actions(
    principal: Principal, filters: ActionFilter, limit: int, before: int | None
) -> tuple[list[Action], int, int | None]:
    """The actions PRINCIPAL may see that match FILTERS, newest first, LIMIT at a time below the id BEFORE.
    Returns (actions, how many match in all, the BEFORE for the next page or None)."""
    where = [_VISIBLE]
    params: dict[str, Any] = _visibility(principal)
    if filters.status is not None:
        where.append("status = %(status)s")
        params["status"] = filters.status
    if filters.user is not None:
        try:
            params["user_id"] = UUID(filters.user)
            where.append("user_id = %(user_id)s")
        except ValueError:
            params["username"] = filters.user
            where.append("lower(username) = lower(%(username)s)")
    if filters.agent is not None:
        where.append("agent_name = %(agent)s")
        params["agent"] = filters.agent
    if filters.tool is not None:
        where.append("tool_name = %(tool)s")
        params["tool"] = filters.tool
    condition = " AND ".join(where)
    page_condition = condition + (" AND id < %(before)s" if before is not None else "")
    with _owner_pool().connection() as conn:
        set_caller(conn, principal)
        with conn.cursor() as cur:
            cur.execute(f"SELECT count(*) FROM mcp_actions WHERE {condition}", params)  # noqa: S608  # constant text
            counted = cur.fetchone()
            total = int(counted[0]) if counted else 0
            cur.execute(
                f"SELECT {_COLUMNS} FROM mcp_actions WHERE {page_condition} ORDER BY id DESC LIMIT %(limit)s",  # noqa: S608  # constant text
                {**params, "before": before, "limit": limit + 1},
            )
            rows = cur.fetchall()
    found = [Action.of(r) for r in rows[:limit]]
    return found, total, found[-1].id if len(rows) > limit and found else None


# --- deciding -------------------------------------------------------------------------------------------------------


class DecisionError(Exception):
    """A decision that can't be made: STATUS_CODE (403, 404, 409) and a message written here (never caller text)."""

    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


NOT_FOUND = "No such action"
SESSION_ONLY = "Sign in to do this: API tokens can't approve or reject MCP actions"


def _holds_tool_permissions(principal: Principal, tool: str, project_id: UUID) -> bool:
    entry = TOOLS.get(tool)
    return entry is not None and all(principal.has_in(project_id, p) for p in entry.permissions)


def may_decide(principal: Principal, action: Action) -> bool:
    """Whether PRINCIPAL may approve or reject ACTION now, assuming they can see it: from a browser sign-in, holding
    the permission its tool needs in the action's project, their own action or mcp:ApproveActions in that project,
    and the action waiting for a decision."""
    return (
        principal.credential is TokenKind.SESSION
        and _holds_tool_permissions(principal, action.tool_name, action.project_id)
        and (action.user_id == principal.user_id or principal.has_in(action.project_id, Permission.MCP_APPROVE_ACTIONS))
        and action.waiting
        and action.expires_at is not None
        and action.expires_at > datetime.now(action.expires_at.tzinfo)
    )


def runs_here(tool_name: str, agent_name: str | None) -> bool:
    """Whether this server runs the write tool TOOL_NAME for an action now: always an agent run's (AGENT_NAME set: its
    definition decides), an outside client's only while write tools are on for outside clients
    (MCP_ENABLE_WRITE_TOOLS). An action of a tool that doesn't run can only be rejected."""
    return tool_name in _TOOLS and (agent_name is not None or tool_name in _ENABLED)


def may_approve(principal: Principal, action: Action) -> bool:
    """Whether PRINCIPAL may approve ACTION now: they may decide it (may_decide) and this server runs its tool."""
    return may_decide(principal, action) and runs_here(action.tool_name, action.agent_name)


_CLAIM = f"""
    UPDATE mcp_actions
    SET decided_by_user_id = %(by_id)s, decided_by = %(by)s, decided_at = now(), decision_note = %(note)s
    WHERE id = %(id)s AND status = 'pending' AND policy = 'approve' AND decided_at IS NULL AND expires_at > now()
      AND project_id IN (SELECT id FROM projects WHERE state = 'active')
    RETURNING {_COLUMNS}
"""  # noqa: S608  # constant column list

_REJECT = f"""
    UPDATE mcp_actions
    SET status = 'rejected', decided_by_user_id = %(by_id)s, decided_by = %(by)s, decided_at = now(),
        decision_note = %(note)s, arguments = %(arguments)s, upload_token_hash = NULL
    WHERE id = %(id)s AND status = 'pending' AND policy = 'approve' AND decided_at IS NULL AND expires_at > now()
      AND project_id IN (SELECT id FROM projects WHERE state = 'active')
    RETURNING {_COLUMNS}
"""  # noqa: S608  # constant column list


def _claim(action: Action, approver: Principal, approve: bool, note: str | None) -> Action | None:
    """Approve (claim it for running) or reject ACTION, atomically: the one UPDATE that finds it still waiting wins;
    any other gets None."""
    params = {"id": action.id, "by_id": approver.user_id, "by": approver.username, "note": note}
    with _owner_pool().connection() as conn, conn.cursor() as cur:
        if approve:
            cur.execute(_CLAIM, params)
        else:
            cur.execute(_REJECT, {**params, "arguments": Jsonb(_cleared_arguments(action.tool_name, action.arguments))})
        row = cur.fetchone()
    return Action.of(row) if row is not None else None


def _original_caller(action: Action) -> tuple[Principal | None, str | None]:
    """The caller who asked for ACTION, as they are now, narrowed to its project: (principal, None), or (None, why
    it must not run): disabled, no longer holding the tool's permission in the project, or the project has ended."""
    try:
        credential = TokenKind[action.credential_kind.upper()]
    except KeyError:
        return None, "The credential the action was asked with is not one this server knows."
    with _owner_pool().connection() as conn:
        principal = resolve_user(
            conn,
            action.user_id,
            credential=credential,
            credential_id=f"mcp-action:{action.id}",
            token_project_ids=action.token_project_ids,
        )
    if principal is None:
        return None, "The user who asked for it is disabled or no longer exists."
    if not principal.reaches(action.project_id):
        return None, "The user who asked for it can no longer reach the action's project."
    if not _holds_tool_permissions(principal, action.tool_name, action.project_id):
        needs = ", ".join(sorted(p.value for p in TOOLS[action.tool_name].permissions))
        return (
            None,
            f"The user who asked for it no longer holds the permission this tool needs in the project ({needs}).",
        )
    if project_phase(action.project_id) != "active":
        return None, "The action's project has ended and takes no new data."
    return replace(principal, active_project_id=action.project_id), None


async def decide(action_id: int, approver: Principal, *, approve: bool, note: str | None) -> Action:
    """Approve (run it) or reject ACTION_ID as APPROVER. DecisionError for a decision that can't be made: 403 not a
    browser sign-in, 404 not visible to the approver, 403 without the tool's permission or (someone else's action)
    without mcp:ApproveActions in its project, 409 no longer waiting (decided, running, expired, or not a queued action) or a tool this
    server doesn't run. Returns the action as it ended (executed, failed or rejected)."""
    if approver.credential is not TokenKind.SESSION:
        raise DecisionError(403, SESSION_ONLY)
    note = note.strip() if note else None
    if note and len(note) > NOTE_MAX_CHARS:
        raise DecisionError(422, f"The note is longer than {NOTE_MAX_CHARS} characters")
    await expire_and_publish()
    action = await asyncio.to_thread(visible_action, approver, action_id)
    if action is None:
        raise DecisionError(404, NOT_FOUND)
    if not _holds_tool_permissions(approver, action.tool_name, action.project_id):
        entry = TOOLS.get(action.tool_name)
        needs = ", ".join(sorted(p.value for p in entry.permissions)) if entry else "a permission of a tool"
        raise DecisionError(403, f"Deciding this action takes the permission its tool needs, in its project: {needs}")
    if action.user_id != approver.user_id and not approver.has_in(action.project_id, Permission.MCP_APPROVE_ACTIONS):
        raise DecisionError(403, f"Missing permission in the action's project: {Permission.MCP_APPROVE_ACTIONS.value}")
    tool = _spec(action.tool_name)
    if approve and (tool is None or not runs_here(action.tool_name, action.agent_name)):
        raise DecisionError(
            409, "This server does not run this tool now (write tools are off): it can only be rejected"
        )
    claimed = await asyncio.to_thread(_claim, action, approver, approve, note)
    if claimed is None:
        current = await asyncio.to_thread(_get, action_id)
        state = current.status if current is not None else "gone"
        if current is not None and current.running:
            state = "already approved and running"
        raise DecisionError(409, f"The action is no longer waiting for a decision ({state})")
    logger.info(
        "mcp_action_decided",
        action_id=claimed.id,
        tool=claimed.tool_name,
        decision="approve" if approve else "reject",
        decided_by_user_id=str(approver.user_id),
    )
    if not approve:
        await publish_decided(claimed)
        return claimed
    if tool is None:  # checked above for an approval; here for the type checker
        raise DecisionError(409, "This server does not run this tool now")
    run_as, problem = await asyncio.to_thread(_original_caller, claimed)
    if run_as is None:
        ended = await asyncio.to_thread(_finish, claimed.id, ActionStatus.FAILED, ran=False, error=problem)
        final = ended or await asyncio.to_thread(_get, claimed.id) or claimed
        await publish_decided(final)
        return final
    execution = Execution(
        action_id=claimed.id,
        principal=run_as,
        project_id=claimed.project_id,
        client_label=claimed.client_label,
        agent_name=claimed.agent_name,
        agent_run_id=claimed.agent_run_id,
        approved=True,
    )
    return await _execute(tool, execution, dict(claimed.arguments))
