"""The run queue's worker (plan §6.1): `agent_runs` is the queue; this claims queued runs, runs them, holds them
through leases, and recovers runs whose worker went away. There is no Dapr workflow for agent runs (D13).

Each pass:
1. recovery: `running` rows whose lease lapsed go back to `queued` while they have attempts left, else to `failed`
   (`internal`, "worker lost");
2. in single-key mode, agents whose recorded spend reached their budget are paused;
3. the claim fills this worker's free slots, in one statement (after an advisory lock that makes concurrent claims
   from several replicas take turns, so the concurrency counts they read are current). It matches queued runs whose
   `next_attempt_at` has passed and that have attempts left, of enabled, unpaused agents under their
   `max_concurrent_runs` (and, in single-key mode, their budget) and whose approval queue is below
   MCP_MAX_PENDING_ACTIONS (agents.waiting_action_counts(): an agent at the cap keeps its runs queued, not failed, and
   gets them claimed once decisions or expiry bring the queue under it), within AGENTS_MAX_CONCURRENT_RUNS across every
   replica, by priority then age, FOR UPDATE SKIP LOCKED; and sets them running, spends an attempt, and takes the
   lease. A test run (an editor's draft, trigger_type `test`) is not held by the stored definition of its name
   (enabled, paused, max_concurrent_runs): only by the global pause, the global cap and, in single-key mode, the
   ledger spend under its name against the draft's budget, nor by the approval queue (below). Nothing is claimed while the global pause is on: the AGENTS_PAUSED setting, or the switch every replica
   shares (agent_global_pause, read in the claim's own statement).

Each claimed run is an asyncio task calling the injected `execute(run)` (the runner, step 3b), which returns a
`RunOutcome` or raises (classified by limits.classify). A transient failure with attempts left is queued again after
a backoff; anything else ends the run. A failed run may trip the breaker; a budget refusal pauses the agent.

Passes run when a run is created in this process (wakeup.notify), when `wake()` is called (pub/sub, step 3b), when a
run ends, and every 30 seconds. A separate task renews the leases of the runs this worker holds every 30 seconds; a
run whose row no longer names this worker (cancelled, or recovered elsewhere) is dropped from them, and its runner
stops at its next step (runs.still_mine). On stop the worker claims nothing more, gives its runs a grace period, then
cancels them and lets their leases lapse at once, so the next pass of any worker recovers them.
"""

import asyncio
from collections.abc import Awaitable, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, LiteralString
from uuid import UUID

import structlog
from agents import limits, metrics, runs, wakeup
from agents.definitions import AgentDefinition
from agents.settings import RuntimeSettings
from common.db import aconnect as pg_aconnect
from psycopg import AsyncConnection
from psycopg.rows import dict_row

logger = structlog.get_logger(module=__name__)

TICK_SECONDS = 30.0
RENEW_SECONDS = 30.0

# Claims from every replica take turns: the claim's concurrency counts are read in its statement's snapshot, so two
# claims at once could each see a free slot and fill it twice
_CLAIM_LOCK: LiteralString = "SELECT pg_advisory_xact_lock(hashtext('nemesis_agent_runs_claim'))"

# A budget period ("30d") of the definition `d` as an interval
_BUDGET_INTERVAL: LiteralString = """make_interval(secs =>
    substring(COALESCE(d.budget ->> 'budget_duration', %(default_duration)s) FROM '^[0-9]+')::numeric
    * CASE right(COALESCE(d.budget ->> 'budget_duration', %(default_duration)s), 1)
        WHEN 's' THEN 1 WHEN 'm' THEN 60 WHEN 'h' THEN 3600 ELSE 86400 END)"""

# The same for a test run `q`'s draft (its snapshot's budget)
_TEST_BUDGET_INTERVAL: LiteralString = _BUDGET_INTERVAL.replace("d.budget", "q.definition_snapshot -> 'budget'")

_CLAIM: LiteralString = (
    """
    WITH running AS (
        SELECT agent_name, count(*) AS n FROM agent_runs WHERE status = 'running' GROUP BY agent_name
    ),
    -- Agents whose approval queue is at web-api's cap (MCP_MAX_PENDING_ACTIONS): their queued runs wait. One grouped
    -- count through a SECURITY DEFINER function (nemesis_agents reads no column of mcp_actions but two)
    held AS MATERIALIZED (
        SELECT agent_name FROM agents.waiting_action_counts() WHERE waiting >= %(pending_cap)s
    ),
    eligible AS (
        SELECT d.name,
               COALESCE((d.limits ->> 'max_concurrent_runs')::int, %(default_concurrency)s) - COALESCE(r.n, 0) AS free
        FROM agent_definitions d LEFT JOIN running r ON r.agent_name = d.name
        WHERE d.enabled AND d.paused_reason IS NULL
          AND d.name NOT IN (SELECT agent_name FROM held)
          AND NOT EXISTS (SELECT 1 FROM agent_global_pause g WHERE g.paused)
          AND (NOT %(enforce_budget)s OR COALESCE((
                SELECT sum(s.cost) FROM agent_spend s
                WHERE s.agent_name = d.name AND s.created_at > CURRENT_TIMESTAMP - """  # noqa: S608  # LiteralString parts
    + _BUDGET_INTERVAL
    + """
              ), 0) < COALESCE((d.budget ->> 'max_budget')::numeric, %(default_budget)s))
    ),
    ranked AS (
        SELECT q.id, q.priority, q.created_at, e.free,
               row_number() OVER (PARTITION BY q.agent_name ORDER BY q.priority, q.created_at, q.id) AS rn
        FROM agent_runs q JOIN eligible e ON e.name = q.agent_name
        WHERE q.status = 'queued' AND q.next_attempt_at <= CURRENT_TIMESTAMP AND q.attempt < q.max_attempts
          AND e.free > 0 AND q.trigger_type <> 'test'
        UNION ALL
        -- A test run (an editor's draft, which may have no stored definition): not held by the stored definition of
        -- its name (disabled, paused, its concurrency); by the global pause, the global cap and its budget
        SELECT q.id, q.priority, q.created_at, 1, 1
        FROM agent_runs q
        WHERE q.trigger_type = 'test' AND q.status = 'queued' AND q.next_attempt_at <= CURRENT_TIMESTAMP
          AND q.attempt < q.max_attempts
          AND NOT EXISTS (SELECT 1 FROM agent_global_pause g WHERE g.paused)
          AND (NOT %(enforce_budget)s OR COALESCE((
                SELECT sum(s.cost) FROM agent_spend s
                WHERE s.agent_name = q.agent_name AND s.created_at > CURRENT_TIMESTAMP - """
    + _TEST_BUDGET_INTERVAL
    + """
              ), 0) < COALESCE((q.definition_snapshot -> 'budget' ->> 'max_budget')::numeric, %(default_budget)s))
    ),
    picked AS (
        SELECT id, priority, created_at FROM ranked WHERE rn <= free
        ORDER BY priority, created_at, id
        LIMIT GREATEST(0, LEAST(
            %(slots)s::bigint,
            %(global_cap)s::bigint - (SELECT count(*) FROM agent_runs WHERE status = 'running')))
    ),
    locked AS (
        SELECT id FROM agent_runs
        WHERE id IN (SELECT id FROM picked) AND status = 'queued' AND attempt < max_attempts
        FOR UPDATE SKIP LOCKED
    )
    UPDATE agent_runs a SET
        status = 'running', attempt = a.attempt + 1, started_at = COALESCE(a.started_at, CURRENT_TIMESTAMP),
        locked_by = %(worker)s, locked_until = CURRENT_TIMESTAMP + make_interval(secs => %(lease)s)
    FROM locked WHERE a.id = locked.id
    RETURNING a.id, a.agent_name, a.definition_snapshot, a.input, a.attempt, a.max_attempts, a.priority,
              a.created_at, a.trigger_type, a.trigger_key, a.started_by, a.principal_user_id, a.token_project_ids,
              a.project_id, (SELECT p.name FROM projects p WHERE p.id = a.project_id) AS project_name,
              a.object_id, a.finding_id, a.parent_run_id, a.depth, a.batch_id
"""
)

# Lapsed leases: back to the queue with attempts left (the claim spends the next one), else failed
_RECOVER: LiteralString = """
    UPDATE agent_runs SET
        status = CASE WHEN attempt < max_attempts THEN 'queued' ELSE 'failed' END,
        error_kind = CASE WHEN attempt < max_attempts THEN error_kind ELSE 'internal' END,
        error = CASE WHEN attempt < max_attempts THEN error ELSE 'worker lost' END,
        finished_at = CASE WHEN attempt < max_attempts THEN NULL ELSE CURRENT_TIMESTAMP END,
        next_attempt_at = CURRENT_TIMESTAMP, locked_by = NULL, locked_until = NULL
    WHERE status = 'running' AND locked_until <= CURRENT_TIMESTAMP
    RETURNING id, agent_name, status, error, definition_snapshot, input, attempt, max_attempts, priority, created_at,
              trigger_type, trigger_key, started_by, principal_user_id, token_project_ids, project_id,
              (SELECT p.name FROM projects p WHERE p.id = agent_runs.project_id) AS project_name, object_id,
              finding_id, parent_run_id, depth, batch_id
"""

_RENEW: LiteralString = """
    UPDATE agent_runs SET locked_until = CURRENT_TIMESTAMP + make_interval(secs => %(lease)s)
    WHERE id = ANY(%(ids)s) AND status = 'running' AND locked_by = %(worker)s
    RETURNING id
"""

_RELEASE: LiteralString = """
    UPDATE agent_runs SET locked_until = CURRENT_TIMESTAMP
    WHERE id = ANY(%(ids)s) AND status = 'running' AND locked_by = %(worker)s
"""


@dataclass(frozen=True)
class ClaimedRun:
    """A run this worker holds, as the runner needs it."""

    id: UUID
    agent_name: str
    definition: AgentDefinition  # the snapshot the run was created with
    input: dict[str, Any]
    attempt: int  # this attempt (1 = the first)
    max_attempts: int
    priority: int
    trigger_type: str
    trigger_key: str | None
    started_by: str
    principal_user_id: UUID
    token_project_ids: tuple[UUID, ...] | None  # the starter's credential's project limit (None: none)
    project_id: UUID  # the project the run works in
    object_id: UUID | None
    finding_id: int | None
    parent_run_id: UUID | None
    depth: int
    batch_id: UUID | None
    worker_id: str
    project_name: str | None = None  # the project's name, for the prompt's {project}


@dataclass
class RunOutcome:
    """How an attempt ended. STATUS: succeeded, skipped, failed (with ERROR_KIND) or budget_exceeded."""

    status: str
    output: Any = None
    usage: dict[str, Any] = field(default_factory=dict)
    tool_calls: list[Any] = field(default_factory=list)
    error_kind: str | None = None
    error: str | None = None
    refused: bool = False  # the access check refused the run (runner.py): no failure handler runs for it

    @classmethod
    def from_failure(cls, failure: limits.Failure, **kwargs: Any) -> "RunOutcome":
        if failure.kind == limits.BUDGET_EXCEEDED:
            return cls(runs.BUDGET_EXCEEDED, error_kind=limits.LIMIT, error=failure.message, **kwargs)
        return cls(runs.FAILED, error_kind=failure.kind, error=failure.message, **kwargs)


Execute = Callable[[ClaimedRun], Awaitable[RunOutcome]]
# Called once a run has ended for good (not when it is queued again): the runner's on_final
OnFinal = Callable[[ClaimedRun, RunOutcome], Awaitable[None]]
Connect = Callable[[], AbstractAsyncContextManager[AsyncConnection]]


def connect_with(conninfo: str) -> Connect:
    """A Connect for CONNINFO: a new autocommit connection each time (step 4 may pass a pool's instead)."""

    @asynccontextmanager
    async def connect():
        async with await pg_aconnect(conninfo, autocommit=True) as conn:
            yield conn

    return connect


def _claimed(row: dict[str, Any], worker_id: str) -> ClaimedRun:
    return ClaimedRun(
        id=row["id"],
        agent_name=row["agent_name"],
        definition=AgentDefinition.model_validate(row["definition_snapshot"]),
        input=row["input"],
        attempt=row["attempt"],
        max_attempts=row["max_attempts"],
        priority=row["priority"],
        trigger_type=row["trigger_type"],
        trigger_key=row["trigger_key"],
        started_by=row["started_by"],
        principal_user_id=row["principal_user_id"],
        token_project_ids=tuple(row["token_project_ids"]) if row["token_project_ids"] is not None else None,
        project_id=row["project_id"],
        project_name=row.get("project_name"),
        object_id=row["object_id"],
        finding_id=row["finding_id"],
        parent_run_id=row["parent_run_id"],
        depth=row["depth"],
        batch_id=row["batch_id"],
        worker_id=worker_id,
    )


class Worker:
    """One replica's worker. `start()` and `stop()` from the service's lifespan (step 4)."""

    def __init__(
        self,
        connect: Connect,
        execute: Execute,
        settings: RuntimeSettings,
        *,
        enforce_budget: bool = False,
        slots: int | None = None,
        tick_seconds: float = TICK_SECONDS,
        renew_seconds: float = RENEW_SECONDS,
        on_final: OnFinal | None = None,
    ):
        """ENFORCE_BUDGET: single-key mode (keys.KeyMode.SINGLE), where the runtime enforces each agent's budget from
        the spend ledger. SLOTS: runs this replica holds at once (default AGENTS_MAX_CONCURRENT_RUNS). ON_FINAL: called
        once a run this worker settled, or a run recovery ended as failed, has ended for good."""
        self.connect = connect
        self.execute = execute
        self.on_final = on_final
        self.settings = settings
        self.id = settings.agent_worker_id
        self.enforce_budget = enforce_budget
        self.slots = slots if slots is not None else settings.agents_max_concurrent_runs
        self.tick_seconds = tick_seconds
        self.renew_seconds = renew_seconds
        self.tasks: dict[UUID, asyncio.Task[None]] = {}
        self.held: set[UUID] = set()  # runs whose lease this worker renews
        self._event: asyncio.Event | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._main: asyncio.Task[None] | None = None
        self._renewer: asyncio.Task[None] | None = None
        self._stopping = False

    # --- lifecycle ---

    @property
    def running(self) -> bool:
        return self._main is not None and not self._main.done()

    async def start(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._event = asyncio.Event()
        self._stopping = False
        wakeup.subscribe(self.wake)
        self._main = asyncio.create_task(self._run_loop(), name="agents-worker")
        self._renewer = asyncio.create_task(self._renew_loop(), name="agents-worker-leases")
        logger.info("Agent run worker started", worker=self.id, slots=self.slots)

    def wake(self) -> None:
        """Run a pass now (safe to call from any thread)."""
        if self._event is None or self._loop is None or self._loop.is_closed():
            return
        try:
            running_loop = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None
        if running_loop is self._loop:
            self._event.set()
        else:
            self._loop.call_soon_threadsafe(self._event.set)

    async def stop(self, grace_seconds: float | None = None) -> None:
        """Claim nothing more, give running runs GRACE_SECONDS (AGENT_SHUTDOWN_GRACE_SECONDS) to end, then cancel
        them. Their rows stay `running` with a lapsed lease, so the next pass of any worker recovers them."""
        grace = self.settings.agent_shutdown_grace_seconds if grace_seconds is None else grace_seconds
        self._stopping = True
        wakeup.unsubscribe(self.wake)
        for task in (self._main,):
            if task is not None:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        pending = set(self.tasks.values())
        if pending:
            _, pending = await asyncio.wait(pending, timeout=grace)
        left = [run_id for run_id, task in self.tasks.items() if task in pending]
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        if self._renewer is not None:
            self._renewer.cancel()
            await asyncio.gather(self._renewer, return_exceptions=True)
        if left:
            try:
                async with self.connect() as conn:
                    await conn.execute(_RELEASE, {"ids": left, "worker": self.id})
            except Exception:
                logger.exception("Could not release the leases of cancelled runs", worker=self.id)
        logger.info("Agent run worker stopped", worker=self.id, cancelled=len(left))

    async def _run_loop(self) -> None:
        assert self._event is not None
        while not self._stopping:
            self._event.clear()
            try:
                await self.run_pass()
            except Exception:
                logger.exception("Agent run worker pass failed", worker=self.id)
            try:
                await asyncio.wait_for(self._event.wait(), timeout=self.tick_seconds)
            except TimeoutError:
                pass

    async def _renew_loop(self) -> None:
        while True:
            await asyncio.sleep(self.renew_seconds)
            try:
                await self.renew_leases()
            except Exception:
                logger.exception("Could not renew agent run leases", worker=self.id)

    # --- one pass ---

    async def run_pass(self) -> list[ClaimedRun]:
        """Recover lapsed leases, pause spent agents (single-key mode), and claim and start what fits."""
        async with self.connect() as conn:
            recovered = await self.recover(conn)
            for agent in sorted({agent for _, agent, status in recovered if status == runs.FAILED}):
                await limits.trip_breaker_if_failing(conn, agent, self.settings.agent_breaker_threshold)
            if self.enforce_budget:
                for agent in await limits.pause_spent_agents(conn, self.settings):
                    logger.warning("Agent paused: its budget is spent", agent=agent)
            if self._stopping or limits.globally_paused(self.settings):
                return []
            claimed = await self.claim(conn, self.slots - len(self.tasks))
        for run in claimed:
            self.held.add(run.id)
            self.tasks[run.id] = asyncio.create_task(self._attempt(run), name=f"agent-run:{run.id}")
        return claimed

    async def recover(self, conn: AsyncConnection) -> list[tuple[UUID, str, str]]:
        """Send running rows whose lease lapsed back to the queue (attempts left) or to failed. Returns (run, agent,
        new status) for each. A run that ends failed here goes to ON_FINAL, as one the worker settled would."""
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(_RECOVER)
            found = await cur.fetchall()
        rows = [(row["id"], row["agent_name"], row["status"]) for row in found]
        for row in found:
            if row["status"] == runs.FAILED:
                metrics.record_finished(row["agent_name"], runs.FAILED, row["trigger_type"], limits.INTERNAL)
        for run_id, agent, status in rows:
            logger.warning("Recovered an agent run whose worker went away", run_id=run_id, agent=agent, status=status)
        if self.on_final is not None:
            for row in found:
                if row["status"] != runs.FAILED:
                    continue
                try:
                    run = _claimed(row, self.id)
                except ValueError:
                    continue
                outcome = RunOutcome(runs.FAILED, error_kind=limits.INTERNAL, error=row["error"])
                await self._final(run, outcome)
        return rows

    async def _final(self, run: ClaimedRun, outcome: RunOutcome) -> None:
        if self.on_final is None:
            return
        try:
            await self.on_final(run, outcome)
        except Exception:
            logger.exception("An agent run's final hook failed", run_id=run.id, agent=run.agent_name)

    async def claim(self, conn: AsyncConnection, free: int) -> list[ClaimedRun]:
        """Claim up to FREE runs (the claim statement above). Runs whose snapshot no longer parses end at once."""
        if free <= 0 or limits.globally_paused(self.settings):
            return []
        params = {
            "default_concurrency": self.settings.agent_max_concurrent_runs,
            "enforce_budget": self.enforce_budget,
            "default_budget": self.settings.agent_max_budget,
            "default_duration": self.settings.agent_budget_duration,
            "pending_cap": self.settings.mcp_max_pending_actions,
            "slots": free,
            "global_cap": self.settings.agents_max_concurrent_runs,
            "worker": self.id,
            "lease": self.settings.agent_lease_seconds,
        }
        async with conn.transaction():
            await conn.execute(_CLAIM_LOCK)
            async with conn.cursor(row_factory=dict_row) as cur:
                await cur.execute(_CLAIM, params)
                rows = await cur.fetchall()
        claimed = []
        for row in sorted(rows, key=lambda r: (r["priority"], r["created_at"], r["id"])):
            try:
                claimed.append(_claimed(row, self.id))
            except ValueError as e:
                logger.warning(
                    "An agent run's definition snapshot is not valid", run_id=row["id"], error=type(e).__name__
                )
                await runs.finish_run(
                    conn, row["id"], self.id, runs.FAILED, error_kind=limits.INTERNAL, error=f"Bad definition: {e}"
                )
        return claimed

    async def renew_leases(self) -> set[UUID]:
        """Extend the lease of every run this worker holds, in one update; drop those whose row no longer names it.
        Returns the runs still held."""
        if not self.held:
            return set()
        async with self.connect() as conn:
            cur = await conn.execute(
                _RENEW, {"ids": list(self.held), "worker": self.id, "lease": self.settings.agent_lease_seconds}
            )
            kept = {row[0] for row in await cur.fetchall()}
        for run_id in self.held - kept:
            logger.info("No longer holds an agent run (cancelled or recovered elsewhere)", run_id=run_id)
        self.held &= kept
        return set(self.held)

    # --- one attempt ---

    async def _attempt(self, run: ClaimedRun) -> None:
        try:
            try:
                outcome = await self.execute(run)
            except Exception as e:  # CancelledError (shutdown) is not an Exception: it propagates
                outcome = RunOutcome.from_failure(limits.classify(e))
            await self.settle(run, outcome)
        except Exception:
            logger.exception("Could not record how an agent run ended", run_id=run.id, agent=run.agent_name)
        finally:
            self.tasks.pop(run.id, None)
            self.held.discard(run.id)
            if not self._stopping:
                wakeup.notify()  # the worker (a slot is free) and the dispatcher (it may queue the next run)

    async def settle(self, run: ClaimedRun, outcome: RunOutcome) -> bool:
        """Write OUTCOME for RUN: a transient failure with attempts left is queued again after the backoff; anything
        else ends the run. A failed run may trip the breaker; a budget refusal pauses the agent. Returns whether it
        wrote (not when this worker lost the run)."""
        async with self.connect() as conn:
            if (
                outcome.status == runs.FAILED
                and outcome.error_kind == limits.TRANSIENT
                and run.attempt < run.max_attempts
            ):
                if await runs.requeue_for_retry(
                    conn,
                    run.id,
                    self.id,
                    limits.retry_delay(run.attempt),
                    usage=outcome.usage,
                    tool_calls=outcome.tool_calls,
                    error=outcome.error,
                ):
                    return True
            wrote = await runs.finish_run(
                conn,
                run.id,
                self.id,
                outcome.status,
                output=outcome.output,
                usage=outcome.usage,
                tool_calls=outcome.tool_calls,
                error_kind=outcome.error_kind,
                error=outcome.error,
            )
            if not wrote:
                return False
            await self._final(run, outcome)
            if outcome.status == runs.BUDGET_EXCEEDED:
                if await limits.pause(conn, run.agent_name, "Budget spent: LiteLLM refused a request"):
                    logger.warning("Agent paused: LiteLLM refused it for budget", agent=run.agent_name)
            elif (
                outcome.status == runs.FAILED
                and run.trigger_type != runs.TEST  # a draft failing says nothing of the stored agent
                and await limits.trip_breaker_if_failing(conn, run.agent_name, self.settings.agent_breaker_threshold)
            ):
                logger.warning("Agent paused by its breaker", agent=run.agent_name)
            return True
