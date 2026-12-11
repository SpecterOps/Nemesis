"""The dispatcher (plan §7): triggers -> queued runs. Postgres state is the source of truth; pub/sub events and a 30 second
timer only decide when to look.

`dispatch_once()` makes one pass. For each enabled, unpaused definition with a `finding` trigger, one SQL statement
selects the findings that match the trigger and have no run of this agent yet, and a run is queued for each (priority
1, `started_by = 'trigger'`, acting as the definition's service account, in the finding's project):

- the trigger's `categories`, `min_severity` and `untriaged_only` (never triaged: no `triage_id` and no triage history
  entry, the rule of the Hasura subscription it replaces), oldest finding first;
- no `agent_runs` row of this agent for the finding (its `finding_id`: a run of any trigger type, a manual, rerun or
  batch run too) and none with `trigger_key = 'finding:<id>'`, whatever became of it (layer 4 of §6: a failed or
  cancelled run stays so until a person re-runs it); the unique index on the trigger key backs this when two replicas
  pass at once;
- not a finding this agent created (`origin_name = 'agent:<name>'`);
- only findings in projects the service account can access: `auth.project_access`, the view that holds a member's
  projects, and every project for an account whose role has projects:AccessAll, and nothing for a disabled account;
- at most as many as the agent has free slots under `max_concurrent_runs` (its queued and running runs count) and as
  its hourly allowance under `max_runs_per_hour` (limits.hourly_allowance). A run that ends wakes the dispatcher, so
  the next ones follow at once.

An agent whose service account is missing, disabled, not a service account or without a role starts nothing; so does a
disabled or paused agent and the global pause (the AGENTS_PAUSED setting or the switch, read at each pass). `dispatch_status(name)` says why, for the agents page (step 4).

Wake-ups: `Dispatcher.wake()` runs a pass now (thread-safe); the loop also passes every TICK_SECONDS. The handlers for
the pub/sub topics (`on_finding_alert`, `on_workflow_completed`, `on_mcp_action_decided`, `on_run_request`) only call
`wake()`: a lost event delays a run and never loses it. main.py registers them with Dapr.

Only the `manual` and `finding` triggers are handled here; `file` and `action_decided` come with their phases.
"""

import asyncio
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, LiteralString
from uuid import UUID

import structlog
from agents import limits, runs, wakeup
from agents.definitions import AgentDefinition, DefinitionError, FindingTrigger, effective_limits, load
from agents.settings import RuntimeSettings
from agents.worker import Connect
from psycopg import AsyncConnection
from psycopg.rows import dict_row

logger = structlog.get_logger(module=__name__)

TICK_SECONDS = 30.0

# The Dapr pub/sub topics that wake a pass (common.queues has their names; the events' contents are not used)
TOPIC_FINDING_ALERT = "finding_alert"
TOPIC_WORKFLOW_COMPLETED = "workflow_completed"
TOPIC_MCP_ACTION_DECIDED = "mcp_action_decided"

TRIGGER_USER = "trigger"

_ACCOUNT: LiteralString = "SELECT id, kind, disabled, role_id FROM auth.users WHERE lower(username) = lower(%s)"

_SLOTS: LiteralString = "SELECT count(*) FROM agent_runs WHERE agent_name = %s AND status IN ('queued', 'running')"

# What a finding trigger's `categories`, `min_severity` and `untriaged_only` mean, for the finding `f` (batches.py
# selects findings with the same words)
FINDING_FILTER: LiteralString = """
      (cardinality(%(categories)s::text[]) = 0 OR f.category = ANY (%(categories)s::text[]))
      AND (%(min_severity)s::int IS NULL OR f.severity >= %(min_severity)s::int)
      AND (NOT %(untriaged_only)s OR (
          f.triage_id IS NULL
          AND NOT EXISTS (SELECT 1 FROM findings_triage_history h WHERE h.finding_id = f.finding_id)))
"""

# The findings a finding trigger matches that have no run yet (see the module docs); the caller limits and orders them
_MATCHING_FINDINGS: LiteralString = (
    """
    SELECT f.finding_id, e.project
    FROM findings f
    JOIN files_enriched e ON e.object_id = f.object_id
    WHERE e.project IN (SELECT pa.project FROM auth.project_access pa WHERE pa.user_id = %(account)s)
      AND """  # noqa: S608  # LiteralString parts; values are parameters
    + FINDING_FILTER
    + """
      AND f.origin_name <> 'agent:' || %(agent)s
      AND NOT EXISTS (
          SELECT 1 FROM agent_runs r
          WHERE r.agent_name = %(agent)s
            AND (r.finding_id = f.finding_id OR r.trigger_key = 'finding:' || f.finding_id)
      )
    ORDER BY f.finding_id
    LIMIT %(limit)s
"""
)


@dataclass
class DispatchStatus:
    """Whether an agent's triggers can start runs, and if not why (for the agents page)."""

    agent: str
    can_dispatch: bool
    reason: str | None = None  # why it can't
    created: int = 0  # runs this agent's last pass created
    checked_at: datetime = field(default_factory=lambda: datetime.now(UTC))


async def service_account_problem(conn: AsyncConnection, username: str | None) -> tuple[UUID | None, str | None]:
    """The service account USERNAME's id, or why it can't start runs: (id, None) or (None, reason)."""
    if not username:
        return None, "The agent has a trigger but no service account to act as"
    cur = await conn.execute(_ACCOUNT, (username,))
    row = await cur.fetchone()
    if row is None:
        return None, f"The service account {username!r} does not exist"
    account_id, kind, disabled, role_id = row
    if kind != "service":
        return None, f"{username!r} is not a service account"
    if disabled:
        return None, f"The service account {username!r} is disabled"
    if role_id is None:
        return None, f"The service account {username!r} has no role"
    return account_id, None


class Dispatcher:
    """Passes over the definitions' triggers. `start()` and `stop()` from the service's lifespan (step 4)."""

    def __init__(self, connect: Connect, settings: RuntimeSettings, *, tick_seconds: float = TICK_SECONDS):
        self.connect = connect
        self.settings = settings
        self.tick_seconds = tick_seconds
        self.statuses: dict[str, DispatchStatus] = {}
        self._event: asyncio.Event | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._task: asyncio.Task[None] | None = None
        self._stopping = False

    # --- lifecycle and wake-ups ---

    @property
    def running(self) -> bool:
        return self._task is not None and not self._task.done()

    async def start(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._event = asyncio.Event()
        self._stopping = False
        wakeup.subscribe(self.wake)  # a run created or ended in this process
        self._task = asyncio.create_task(self._run_loop(), name="agents-dispatcher")
        logger.info("Agent dispatcher started", tick_seconds=self.tick_seconds)

    async def stop(self) -> None:
        self._stopping = True
        wakeup.unsubscribe(self.wake)
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
        logger.info("Agent dispatcher stopped")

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

    async def on_finding_alert(self, _event: Any = None) -> None:
        """A finding from the enrichment pipeline (pub/sub `finding_alert`): look now."""
        self.wake()

    async def on_workflow_completed(self, _event: Any = None) -> None:
        """A file's enrichment finished (pub/sub `workflow_completed`): look now."""
        self.wake()

    async def on_mcp_action_decided(self, _event: Any = None) -> None:
        """An MCP action was decided (pub/sub `mcp_action_decided`): look now."""
        self.wake()

    async def on_run_request(self, _event: Any = None) -> None:
        """A run was requested (by another replica or a route): look now."""
        self.wake()

    async def _run_loop(self) -> None:
        assert self._event is not None
        while not self._stopping:
            self._event.clear()
            try:
                await self.dispatch_once()
            except Exception:
                logger.exception("Agent dispatcher pass failed")
            try:
                await asyncio.wait_for(self._event.wait(), timeout=self.tick_seconds)
            except TimeoutError:
                pass

    # --- one pass ---

    def dispatch_status(self, name: str) -> DispatchStatus | None:
        """Whether agent NAME's triggers could start runs at the last pass, and why not; None when it has no trigger
        the dispatcher handles, or no pass has seen it yet."""
        return self.statuses.get(name)

    async def dispatch_once(self) -> dict[str, int]:
        """One pass: queue the runs the triggers call for. Returns the runs created per agent (agents with none left
        out)."""
        created: dict[str, int] = {}
        seen: set[str] = set()
        async with self.connect() as conn:
            paused = (await limits.global_pause(conn, self.settings)).describe()
            cur = await conn.execute("SELECT name FROM agent_definitions ORDER BY name")
            names = [row[0] for row in await cur.fetchall()]
            for name in names:
                try:
                    defn = await load(conn, name)
                except DefinitionError as e:
                    logger.warning(
                        "An agent definition is not valid; its triggers are skipped", agent=name, error=str(e)
                    )
                    self._record(name, False, f"The definition is not valid: {e}")
                    seen.add(name)
                    continue
                if defn is None or not any(isinstance(t, FindingTrigger) for t in defn.triggers):
                    continue
                seen.add(name)
                count = await self._dispatch_agent(conn, defn, paused)
                if count:
                    created[name] = count
        for stale in set(self.statuses) - seen:
            del self.statuses[stale]
        return created

    def _record(self, agent: str, can_dispatch: bool, reason: str | None = None, created: int = 0) -> None:
        status = DispatchStatus(agent, can_dispatch, reason, created)
        previous = self.statuses.get(agent)
        self.statuses[agent] = status
        if not can_dispatch and (previous is None or previous.reason != reason):
            logger.warning("An agent's triggers start nothing", agent=agent, reason=reason)

    async def _dispatch_agent(self, conn: AsyncConnection, defn: AgentDefinition, paused: str | None) -> int:
        if paused is not None:  # the global pause (the setting or the switch)
            self._record(defn.name, False, paused)
            return 0
        if not defn.enabled:
            self._record(defn.name, False, "The agent is disabled")
            return 0
        if defn.paused_reason is not None:
            self._record(defn.name, False, f"The agent is paused: {defn.paused_reason}")
            return 0
        account_id, problem = await service_account_problem(conn, defn.service_account)
        if account_id is None:
            self._record(defn.name, False, problem)
            return 0

        created = 0
        for trigger in (t for t in defn.triggers if isinstance(t, FindingTrigger)):
            created += await self._dispatch_findings(conn, defn, trigger, account_id, defn.service_account or "")
        self._record(defn.name, True, None, created)
        return created

    async def _dispatch_findings(
        self, conn: AsyncConnection, defn: AgentDefinition, trigger: FindingTrigger, account_id: UUID, username: str
    ) -> int:
        cur = await conn.execute(_SLOTS, (defn.name,))
        row = await cur.fetchone()
        room = effective_limits(defn, self.settings).max_concurrent_runs - (row[0] if row else 0)
        allowance = await limits.hourly_allowance(conn, defn, self.settings, "finding")
        room = max(0, room if allowance is None else min(room, allowance))
        if room == 0:
            return 0
        params = {
            "account": account_id,
            "agent": defn.name,
            "categories": list(trigger.categories),
            "min_severity": trigger.min_severity,
            "untriaged_only": trigger.untriaged_only,
            "limit": room,
        }
        async with conn.cursor(row_factory=dict_row) as cur2:
            await cur2.execute(_MATCHING_FINDINGS, params)
            findings = await cur2.fetchall()
        created = 0
        for finding in findings:
            result = await runs.create_run(
                conn,
                defn,
                self.settings,
                started_by=TRIGGER_USER,
                principal_user_id=account_id,
                token_projects=None,
                project=finding["project"],
                input={"finding_id": finding["finding_id"]},
                finding_id=finding["finding_id"],
                trigger_type="finding",
                trigger_key=f"finding:{finding['finding_id']}",
                priority=runs.PRIORITY_TRIGGER,
            )
            created += result.created
        if created:
            logger.info("Queued agent runs for findings", agent=defn.name, runs=created, service_account=username)
        return created
