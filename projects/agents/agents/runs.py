"""Agent runs: the records in `agent_runs` (plan §4.2), which are also the run queue (worker.py).

- `create_run` stores a queued run, acting as a principal (D14) in a project (D15), with the definition's snapshot
  and attempt limit; a trigger key it has already seen returns the existing run (dedupe, layer 4 of §6).
- `finish_run` and `requeue_for_retry` write a run's end only while the worker still holds it (status `running`
  and `locked_by` = that worker), and write its spend to the ledger (`agent_spend`) in the same transaction.
- `cancel_run`, `still_mine`, `rerun`.
- `list_runs` and `get_run` require the recorded run permission and read access to the run's file or finding
  in its project (within the caller's token limit and active project).

Connections are nemesis_agents' (agents/database.py), in autocommit mode: each function runs its own transaction (a
savepoint inside the caller's). Call create_run outside a transaction, so the worker it wakes can see the row.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, LiteralString
from uuid import UUID

from agents import metrics, wakeup
from agents.definitions import AgentDefinition, DefinitionNotFound, effective_limits, load
from agents.settings import RuntimeSettings
from common.agent_policy import TEST_TRIGGER
from common.auth.principal import Principal
from psycopg import AsyncConnection
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

QUEUED, RUNNING = "queued", "running"
SUCCEEDED, FAILED, CANCELLED, BUDGET_EXCEEDED, SKIPPED = (
    "succeeded",
    "failed",
    "cancelled",
    "budget_exceeded",
    "skipped",
)
FINAL_STATUSES = frozenset({SUCCEEDED, FAILED, BUDGET_EXCEEDED, SKIPPED})
STATUSES = frozenset({QUEUED, RUNNING, CANCELLED}) | FINAL_STATUSES
ERROR_KINDS = frozenset({"transient", "model", "limit", "tool", "internal"})

# Who is waiting: 0 a person (manual, run_agent, chat), 1 a trigger, 2 a batch
PRIORITY_PERSON, PRIORITY_TRIGGER, PRIORITY_BATCH = 0, 1, 2
_PRIORITY = {"manual": PRIORITY_PERSON, "batch": PRIORITY_BATCH}


class DepthExceeded(ValueError):
    """A run this deep can't launch another (AGENT_MAX_DEPTH)."""


class NotRerunnable(ValueError):
    """A test run is not re-run: it ran an editor's draft, which a re-run (with the stored definition) is not (409)."""


# A chat turn (agents/chat.py): created already running by the request that streams it, one attempt, never queued.
# Seen only by its principal, the person chatting (VISIBLE_RUN): a chat is theirs alone
CHAT = "chat"

# An editor's draft run once with no write running without approval (`auto` made `approve`, `deny` kept) (common.agent_policy.TEST_TRIGGER, main.py's
# /agents/test-runs): it counts toward no trigger's dedupe, no hourly allowance and no breaker
TEST = TEST_TRIGGER


@dataclass(frozen=True)
class CreatedRun:
    run_id: UUID
    created: bool  # False: a run with this agent and trigger key existed, and this is it


def default_priority(trigger_type: str) -> int:
    return _PRIORITY.get(trigger_type, PRIORITY_TRIGGER)


_INSERT_RUN: LiteralString = """
    INSERT INTO agent_runs (
        agent_name, definition_snapshot, trigger_type, trigger_key, parent_run_id, depth, batch_id, started_by,
        principal_user_id, token_project_ids, project_id, object_id, finding_id, input, max_attempts, priority
    ) VALUES (
        %(agent_name)s, %(snapshot)s, %(trigger_type)s, %(trigger_key)s, %(parent_run_id)s, %(depth)s, %(batch_id)s,
        %(started_by)s, %(principal_user_id)s, %(token_project_ids)s, %(project_id)s, %(object_id)s, %(finding_id)s,
        %(input)s, %(max_attempts)s, %(priority)s
    )
    ON CONFLICT (agent_name, trigger_key) WHERE trigger_key IS NOT NULL DO NOTHING
    RETURNING id
"""


async def create_run(
    conn: AsyncConnection,
    defn: AgentDefinition,
    settings: RuntimeSettings,
    *,
    started_by: str,
    principal_user_id: UUID,
    token_project_ids: Sequence[UUID] | None,
    project_id: UUID,
    input: dict[str, Any],  # noqa: A002  (the column's name)
    object_id: UUID | None = None,
    finding_id: int | None = None,
    trigger_type: str = "manual",
    trigger_key: str | None = None,
    priority: int | None = None,
    parent_run_id: UUID | None = None,
    depth: int = 0,
    batch_id: UUID | None = None,
    max_attempts: int | None = None,
) -> CreatedRun:
    """Queue a run of DEFN acting as PRINCIPAL_USER_ID within TOKEN_PROJECT_IDS (STARTED_BY: `trigger` or the
    starter's username), in project PROJECT_ID. It keeps DEFN as it is now and the attempt limit DEFN's limits give
    (or MAX_ATTEMPTS: a test run's 1). A TRIGGER_KEY already used for this agent creates nothing and returns that run
    (created False). Wakes this process's worker."""
    if depth > settings.agent_max_depth:
        raise DepthExceeded(
            f"A run at depth {depth - 1} can't launch another (AGENT_MAX_DEPTH {settings.agent_max_depth})"
        )
    params = {
        "agent_name": defn.name,
        "snapshot": Jsonb(defn.model_dump(mode="json")),
        "trigger_type": trigger_type,
        "trigger_key": trigger_key,
        "parent_run_id": parent_run_id,
        "depth": depth,
        "batch_id": batch_id,
        "started_by": started_by,
        "principal_user_id": principal_user_id,
        "token_project_ids": list(token_project_ids) if token_project_ids is not None else None,
        "project_id": project_id,
        "object_id": object_id,
        "finding_id": finding_id,
        "input": Jsonb(input),
        "max_attempts": max_attempts if max_attempts is not None else effective_limits(defn, settings).max_attempts,
        "priority": default_priority(trigger_type) if priority is None else priority,
    }
    async with conn.transaction():
        cur = await conn.execute(_INSERT_RUN, params)
        row = await cur.fetchone()
        if row is None:
            cur = await conn.execute(
                "SELECT id FROM agent_runs WHERE agent_name = %s AND trigger_key = %s", (defn.name, trigger_key)
            )
            existing = await cur.fetchone()
            if existing is None:  # deleted in between: a key is used once, whatever happened to its run
                raise LookupError(f"The run for {defn.name} {trigger_key} is gone")
            return CreatedRun(existing[0], created=False)
    wakeup.notify()
    return CreatedRun(row[0], created=True)


def _cost(usage: dict[str, Any] | None) -> Decimal | None:
    cost = (usage or {}).get("cost")
    if isinstance(cost, bool) or not isinstance(cost, int | float | str | Decimal):
        return None
    try:
        value = Decimal(str(cost))
    except ArithmeticError:
        return None
    return value if value.is_finite() and value > 0 else None


async def _record_spend(conn: AsyncConnection, agent_name: str, run_id: UUID, usage: dict[str, Any] | None) -> None:
    cost = _cost(usage)
    if cost is not None:
        await conn.execute(
            "INSERT INTO agent_spend (agent_name, run_id, cost) VALUES (%s, %s, %s)", (agent_name, run_id, cost)
        )


# An attempt's tool calls, added after the earlier attempts' (a retry keeps them), each object marked with the attempt
# that made it (the row's `attempt`: the claim counts it before the attempt runs)
_ADD_TOOL_CALLS: LiteralString = """agent_runs.tool_calls || COALESCE((
        SELECT jsonb_agg(
            CASE WHEN jsonb_typeof(e) = 'object' THEN e || jsonb_build_object('attempt', agent_runs.attempt) ELSE e END
            ORDER BY i)
        FROM jsonb_array_elements(%(tool_calls)s::jsonb) WITH ORDINALITY AS t(e, i)), '[]'::jsonb)"""

_FINISH: LiteralString = (
    """
    UPDATE agent_runs SET
        status = %(status)s, output = %(output)s, usage = %(usage)s, tool_calls = """
    + _ADD_TOOL_CALLS
    + """,
        error_kind = %(error_kind)s, error = %(error)s, finished_at = CURRENT_TIMESTAMP,
        locked_by = NULL, locked_until = NULL
    WHERE id = %(id)s AND status = 'running' AND locked_by = %(worker)s
    RETURNING id
"""
)

_REQUEUE: LiteralString = (
    """
    UPDATE agent_runs SET
        status = 'queued', usage = %(usage)s, tool_calls = """
    + _ADD_TOOL_CALLS
    + """, error_kind = %(error_kind)s,
        error = %(error)s, locked_by = NULL, locked_until = NULL,
        next_attempt_at = CURRENT_TIMESTAMP + make_interval(secs => %(delay)s)
    WHERE id = %(id)s AND status = 'running' AND locked_by = %(worker)s AND attempt < max_attempts
    RETURNING id
"""
)


async def _agent_of(conn: AsyncConnection, run_id: UUID) -> tuple[str, str] | None:
    """The run's agent and trigger type (the metrics' labels)."""
    cur = await conn.execute("SELECT agent_name, trigger_type FROM agent_runs WHERE id = %s", (run_id,))
    row = await cur.fetchone()
    return (row[0], row[1]) if row else None


async def finish_run(
    conn: AsyncConnection,
    run_id: UUID,
    worker_id: str,
    status: str,
    *,
    output: Any = None,
    usage: dict[str, Any] | None = None,
    tool_calls: list[Any] | None = None,
    error_kind: str | None = None,
    error: str | None = None,
) -> bool:
    """End the run RUN_ID as STATUS (succeeded, failed, budget_exceeded or skipped), if WORKER_ID still holds it.
    Returns whether it wrote: a worker that lost its lease (or whose run was cancelled) writes nothing. TOOL_CALLS
    (this attempt's) are added after the earlier attempts' calls, each object marked with its `attempt`. The cost in
    USAGE goes to the spend ledger either way: it was spent."""
    if status not in FINAL_STATUSES:
        raise ValueError(f"Not a final status: {status!r}")
    if error_kind is not None and error_kind not in ERROR_KINDS:
        raise ValueError(f"Not an error kind: {error_kind!r}")
    params = {
        "id": run_id,
        "worker": worker_id,
        "status": status,
        "output": Jsonb(output) if output is not None else None,
        "usage": Jsonb(usage or {}),
        "tool_calls": Jsonb(tool_calls or []),
        "error_kind": error_kind,
        "error": error,
    }
    async with conn.transaction():
        cur = await conn.execute(_FINISH, params)
        wrote = await cur.fetchone() is not None
        found = await _agent_of(conn, run_id)
        if found is not None:
            await _record_spend(conn, found[0], run_id, usage)
    if wrote and found is not None:
        metrics.record_finished(found[0], status, found[1], error_kind)
    return wrote


async def requeue_for_retry(
    conn: AsyncConnection,
    run_id: UUID,
    worker_id: str,
    delay_seconds: float,
    *,
    usage: dict[str, Any] | None = None,
    tool_calls: list[Any] | None = None,
    error_kind: str = "transient",
    error: str | None = None,
) -> bool:
    """Send the run back to the queue, not to be claimed for DELAY_SECONDS, if WORKER_ID still holds it and it has
    attempts left. Returns whether it did (when not, the caller ends the run instead). Spend as in finish_run."""
    params = {
        "id": run_id,
        "worker": worker_id,
        "delay": delay_seconds,
        "usage": Jsonb(usage or {}),
        "tool_calls": Jsonb(tool_calls or []),
        "error_kind": error_kind,
        "error": error,
    }
    async with conn.transaction():
        cur = await conn.execute(_REQUEUE, params)
        wrote = await cur.fetchone() is not None
        found = await _agent_of(conn, run_id)
        if found is not None:
            await _record_spend(conn, found[0], run_id, usage)
    return wrote


async def still_mine(conn: AsyncConnection, run_id: UUID, worker_id: str) -> bool:
    """Whether WORKER_ID still holds RUN_ID: running, locked by it, lease not lapsed. The runner asks between steps
    and stops when not (cancelled, or the lease was lost and the run recovered by another worker)."""
    cur = await conn.execute(
        "SELECT 1 FROM agent_runs WHERE id = %s AND status = 'running' AND locked_by = %s "
        "AND locked_until > CURRENT_TIMESTAMP",
        (run_id, worker_id),
    )
    return await cur.fetchone() is not None


# --- what a caller may see ---


def held_pairs(principal: Principal) -> dict[str, Any]:
    """What PRINCIPAL holds, as two arrays of the same length (project, permission) for a query: every permission of
    every project the request may reach (within its token's limit and its active project); and who PRINCIPAL is
    (`viewer`: a chat turn's run is seen by its principal only)."""
    projects: list[UUID] = []
    permissions: list[str] = []
    for project_id, held in principal.project_permissions.items():
        if principal.may_reach(project_id):
            for permission in sorted(held):
                projects.append(project_id)
                permissions.append(permission)
    return {"held_projects": projects, "held_permissions": permissions, "viewer": principal.user_id}


# Resolve both the recorded run permission and access to its inputs from the caller's current project permissions. A
# chat turn's run is its principal's alone, as the chat is (its tool calls show what they asked about)
VISIBLE_RUN: LiteralString = """
    (r.trigger_type <> 'chat' OR r.principal_user_id = %(viewer)s::uuid)
    AND EXISTS (SELECT 1 FROM unnest(%(held_projects)s::uuid[], %(held_permissions)s::text[]) AS held(project_id, permission)
            WHERE held.project_id = r.project_id
            GROUP BY held.project_id
            HAVING bool_or(held.permission = r.definition_snapshot ->> 'run_permission')
               AND (r.object_id IS NULL OR bool_or(held.permission = 'files:View'))
               AND (r.finding_id IS NULL OR bool_or(held.permission = 'findings:View')))
"""

_NOBODY: dict[str, Any] = {"held_projects": [], "held_permissions": [], "viewer": None}


_RUN_COLUMNS: LiteralString = """
    r.id, r.agent_name, r.definition_snapshot, r.trigger_type, r.trigger_key, r.parent_run_id, r.depth, r.batch_id,
    r.started_by, r.principal_user_id, r.token_project_ids, r.project_id, r.object_id, r.finding_id, r.input, r.output,
    r.status, r.attempt, r.max_attempts, r.priority, r.next_attempt_at, r.locked_by, r.locked_until, r.error_kind,
    r.error, r.usage, r.tool_calls, r.created_at, r.started_at, r.finished_at
"""

_LIST: LiteralString = (
    "SELECT "  # noqa: S608  # LiteralString parts; values are parameters
    + _RUN_COLUMNS
    + """
    FROM agent_runs r
    WHERE """
    + VISIBLE_RUN
    + """
      AND (%(agent)s::text IS NULL OR r.agent_name = %(agent)s)
      AND (%(status)s::text IS NULL OR r.status = %(status)s)
      AND (%(object_id)s::uuid IS NULL OR r.object_id = %(object_id)s)
      AND (%(finding_id)s::bigint IS NULL OR r.finding_id = %(finding_id)s)
      AND (%(batch_id)s::uuid IS NULL OR r.batch_id = %(batch_id)s)
    ORDER BY r.created_at DESC, r.id
    LIMIT %(limit)s OFFSET %(offset)s
"""
)

_GET: LiteralString = (
    "SELECT " + _RUN_COLUMNS + " FROM agent_runs r WHERE r.id = %(id)s AND " + VISIBLE_RUN  # noqa: S608
)


async def list_runs(
    conn: AsyncConnection,
    principal: Principal,
    *,
    agent: str | None = None,
    status: str | None = None,
    object_id: UUID | None = None,
    finding_id: int | None = None,
    batch_id: UUID | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """The runs PRINCIPAL may see, newest first, filtered by the arguments given."""
    params = {
        **held_pairs(principal),
        "agent": agent,
        "status": status,
        "object_id": object_id,
        "finding_id": finding_id,
        "batch_id": batch_id,
        "limit": max(1, min(limit, 500)),
        "offset": max(0, offset),
    }
    async with conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(_LIST, params)
        return await cur.fetchall()


async def get_run(conn: AsyncConnection, principal: Principal, run_id: UUID) -> dict[str, Any] | None:
    """The run RUN_ID, or None when there is none or PRINCIPAL may not see it (the same answer)."""
    async with conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(_GET, {**held_pairs(principal), "id": run_id})
        return await cur.fetchone()


_PARENT: LiteralString = "SELECT id, status, principal_user_id, project_id, depth FROM agent_runs WHERE id = %s"


async def parent_of(conn: AsyncConnection, run_id: UUID) -> dict[str, Any] | None:
    """The run RUN_ID as a parent is checked (control.parent_refusal): its status, principal, project and depth.
    Not filtered by who may see it: RUN_ID comes from the caller's own delegated token, never from a request."""
    async with conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(_PARENT, (run_id,))
        return await cur.fetchone()


_APPROVED_RUN_AGENT: LiteralString = "SELECT agents.approved_run_agent_action(%s, %s, %s, %s, %s)"


async def approved_run_agent_action(
    conn: AsyncConnection, action_id: int, *, parent_run_id: UUID, requester: UUID, project_id: UUID, agent: str
) -> bool:
    """Whether web-api's MCP action ACTION_ID is a run_agent write a person approved and web-api is running now, asked
    for by REQUESTER through the agent run PARENT_RUN_ID, in PROJECT_ID, for AGENT (the schema's function: this role
    reads nothing else of mcp_actions)."""
    cur = await conn.execute(_APPROVED_RUN_AGENT, (action_id, parent_run_id, requester, project_id, agent))
    row = await cur.fetchone()
    return bool(row and row[0])


_CANCEL: LiteralString = (
    """
    UPDATE agent_runs r SET status = 'cancelled', finished_at = CURRENT_TIMESTAMP
    FROM (SELECT id, status FROM agent_runs WHERE id = %(id)s FOR UPDATE) old
    WHERE r.id = old.id AND r.status IN ('queued', 'running')
      AND (NOT %(scoped)s OR """  # noqa: S608  # LiteralString parts; values are parameters
    + VISIBLE_RUN
    + """)
    RETURNING old.status, r.agent_name, r.trigger_type
"""
)


async def cancel_run(conn: AsyncConnection, run_id: UUID, principal: Principal | None = None) -> str | None:
    """Cancel RUN_ID: a queued run is never started; a running one is marked cancelled, and its runner stops at its
    next step (still_mine). Returns the status it had (queued or running), or None when it had already ended, or
    doesn't exist, or PRINCIPAL (when given) may not see it. A cancelled run is never claimed again."""
    visibility = held_pairs(principal) if principal is not None else _NOBODY
    params: dict[str, Any] = {"id": run_id, "scoped": principal is not None, **visibility}
    async with conn.transaction():
        cur = await conn.execute(_CANCEL, params)
        row = await cur.fetchone()
    if row is None:
        return None
    metrics.record_finished(row[1], CANCELLED, row[2])
    return row[0]


async def rerun(
    conn: AsyncConnection, run_id: UUID, principal: Principal, settings: RuntimeSettings
) -> CreatedRun | None:
    """Start RUN_ID again as a new manual run with the same input, file, finding and project, acting as PRINCIPAL
    (the person re-running it) with the agent's current definition. None when PRINCIPAL may not see the run;
    DefinitionNotFound when its agent is gone; NotRerunnable for a test run."""
    original = await get_run(conn, principal, run_id)
    if original is None:
        return None
    if original["trigger_type"] == TEST:
        raise NotRerunnable("A test run is not re-run: start a new test run from the agent's editor")
    if original["trigger_type"] == CHAT:
        raise NotRerunnable("A chat turn is not re-run: send the message again in its chat")
    defn = await load(conn, original["agent_name"])
    if defn is None:
        raise DefinitionNotFound(original["agent_name"])
    return await create_run(
        conn,
        defn,
        settings,
        started_by=principal.username,
        principal_user_id=principal.user_id,
        token_project_ids=principal.token_project_ids,
        project_id=original["project_id"],
        input=original["input"],
        object_id=original["object_id"],
        finding_id=original["finding_id"],
        trigger_type="manual",
    )
