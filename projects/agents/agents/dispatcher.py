"""The dispatcher (plan §7): triggers -> queued runs. Postgres state is the source of truth; pub/sub events and a 30 second
timer only decide when to look.

`dispatch_once()` makes one pass. For each enabled, unpaused definition with a `finding` or `file` trigger, one SQL statement
selects the findings that match the trigger and have no run of this agent yet, and a run is queued for each (priority
1, `started_by = 'trigger'`, acting as the definition's service account, in the finding's project):

- the trigger's `categories`, `min_severity` and `untriaged_only` (never triaged: no `triage_id` and no triage history
  entry, the rule of the Hasura subscription it replaces), oldest finding first;
- no `agent_runs` row of this agent for the finding (its `finding_id`: a run of any trigger type, a manual, rerun or
  batch run too, but not a test run of an editor's draft) and none with `trigger_key = 'finding:<id>'`, whatever
  became of it (layer 4 of §6: a failed or cancelled run stays so until a person re-runs it); the unique index on the
  trigger key backs this when two replicas pass at once;
- not a finding this agent created (`origin_name = 'agent:<name>'`);
- only findings in projects where the run would pass its access check (run_access): the AI assistants are switched
  on for the deployment and in the project, and the service account holds there, now, the definition's
  `run_permission`, the permissions its output handler writes with and findings:View (`auth.project_access`: its
  grants in force, in a project or in every project, each permission while its tool is switched on; nothing for a
  disabled account or a closed project). The built-in finding-validator needs assistants:RunTriage;
- at most as many as the agent has free slots under `max_concurrent_runs` (its queued and running runs count) and as
  its hourly allowance under `max_runs_per_hour` (limits.hourly_allowance). A run that ends wakes the dispatcher, so
  the next ones follow at once.

For a definition with a `file` trigger, likewise one run per file (`trigger_key = 'file:<object_id>'`, input
`{"object_id": ...}`, priority 1, as the service account, in the file's project), for each file that:

- matches the trigger's `mime_types` (any case), `extensions` (with or without the dot, any case) and `tags` (any of
  them), each list given, and `has_findings` (findings this agent made itself don't count);
- arrived (`files_enriched.created_at`) at or after the definition's `file_trigger_since`, which the schema sets when
  the trigger is added, its filters change or the agent is enabled again: no backlog;
- has finished its enrichment: a workflow `COMPLETED`, none scheduled or running, the last one ended at least
  FILE_SETTLE_SECONDS ago (a file whose enrichment failed or timed out takes no run);
- has no run of this agent yet (its `object_id`, of any trigger type but `test`, or the trigger key);
- is in a project where the run would pass its access check, as above with files:View for findings:View.

An agent's own outputs can't start it: its transforms and findings are not files, and has_findings skips its own
findings.

An agent whose service account is missing, disabled or not a service account starts nothing; so does a
disabled or paused agent and the global pause (the AGENTS_PAUSED setting or the switch, read at each pass). `dispatch_status(name)` says why, for the agents page (step 4).

Wake-ups: `Dispatcher.wake()` runs a pass now (thread-safe); the loop also passes every TICK_SECONDS. The handlers for
the pub/sub topics (`on_finding_alert`, `on_workflow_completed`, `on_mcp_action_decided`, `on_run_request`) only call
`wake()`: a lost event delays a run and never loses it. main.py registers them with Dapr.

The `manual`, `finding` and `file` triggers are handled here; `action_decided` is not built yet (no definition with it
can be saved: definitions.NOT_BUILT_TRIGGERS).
"""

import asyncio
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, LiteralString
from uuid import UUID

import structlog
from agents import limits, runs, wakeup
from agents.definitions import AgentDefinition, DefinitionError, FileTrigger, FindingTrigger, effective_limits, load
from agents.run_access import required_permissions
from agents.settings import RuntimeSettings
from agents.worker import Connect
from common.workspaces import ASSISTANTS
from psycopg import AsyncConnection
from psycopg.rows import dict_row

logger = structlog.get_logger(module=__name__)

TICK_SECONDS = 30.0

# The Dapr pub/sub topics that wake a pass (common.queues has their names; the events' contents are not used)
TOPIC_FINDING_ALERT = "finding_alert"
TOPIC_WORKFLOW_COMPLETED = "workflow_completed"
TOPIC_MCP_ACTION_DECIDED = "mcp_action_decided"

TRIGGER_USER = "trigger"

_ACCOUNT: LiteralString = "SELECT id, kind, disabled FROM auth.users WHERE lower(username) = lower(%s)"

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

# The projects where a triggered run acting as %(account)s passes the access check (run_access): the account holds
# every permission of %(needed)s there now, and the AI assistants (%(assistants)s) are switched on
_ACCOUNT_PROJECTS: LiteralString = """
    SELECT pa.project_id FROM auth.project_access pa
    WHERE pa.user_id = %(account)s AND pa.permission = ANY (%(needed)s::text[])
      AND EXISTS (SELECT 1 FROM auth.tool_settings ts WHERE ts.tool = %(assistants)s AND ts.enabled)
      AND EXISTS (SELECT 1 FROM auth.project_tools pt
                  WHERE pt.project_id = pa.project_id AND pt.tool = %(assistants)s AND pt.enabled)
    GROUP BY pa.project_id
    HAVING count(DISTINCT pa.permission) = cardinality(%(needed)s::text[])
"""

# The findings a finding trigger matches that have no run yet (see the module docs); the caller limits and orders them
_MATCHING_FINDINGS: LiteralString = (
    """
    SELECT f.finding_id, f.project_id
    FROM findings f
    WHERE f.project_id IN ("""  # noqa: S608  # LiteralString parts; values are parameters
    + _ACCOUNT_PROJECTS
    + """)
      AND """
    + FINDING_FILTER
    + """
      AND f.origin_name <> 'agent:' || %(agent)s
      AND NOT EXISTS (
          SELECT 1 FROM agent_runs r
          WHERE r.agent_name = %(agent)s AND r.trigger_type <> 'test'
            AND (r.finding_id = f.finding_id OR r.trigger_key = 'finding:' || f.finding_id)
      )
    ORDER BY f.finding_id
    LIMIT %(limit)s
"""
)

# A file's enrichment counts as finished once none of its workflows is scheduled or running and one completed, at
# least this long ago: document conversion registers its own workflow shortly after the enrichment workflow ends, and
# the file's text comes from it
FILE_SETTLE_SECONDS = 30

# What a file trigger's `mime_types`, `extensions`, `tags` and `has_findings` mean, for the file `e` (batches.py selects
# files with the same words). has_findings counts no finding the agent %(agent)s made itself (NULL: any finding)
FILE_FILTER: LiteralString = """
      (cardinality(%(extensions)s::text[]) = 0 OR lower(ltrim(e.extension, '.')) = ANY (%(extensions)s::text[]))
      AND (cardinality(%(mime_types)s::text[]) = 0 OR lower(e.mime_type) = ANY (%(mime_types)s::text[]))
      AND (cardinality(%(tags)s::text[]) = 0 OR e.file_tags && %(tags)s::text[])
      AND (%(has_findings)s::boolean IS NULL OR EXISTS (
          SELECT 1 FROM findings hf
          WHERE hf.object_id = e.object_id AND (%(agent)s::text IS NULL OR hf.origin_name <> 'agent:' || %(agent)s)
      ) = %(has_findings)s)
"""

# When the file `e`'s enrichment finished (NULL: not yet, or it failed or timed out): the end of its last completed
# workflow while none is scheduled or running
ENRICHED_AT: LiteralString = """(
      SELECT CASE WHEN bool_or(w.status IN ('SCHEDULED', 'RUNNING')) THEN NULL
                  ELSE max(w.start_time + make_interval(secs => COALESCE(w.runtime_seconds, 0)))
                           FILTER (WHERE w.status = 'COMPLETED') END
      FROM workflows w WHERE w.object_id = e.object_id)"""

# The files a file trigger matches that have no run yet; the caller limits them. Only files that arrived
# (files_enriched.created_at) since the trigger was added, changed or the agent enabled (%(since)s): no backlog
_MATCHING_FILES: LiteralString = (
    """
    SELECT e.object_id, e.project_id
    FROM files_enriched e
    WHERE e.project_id IN ("""  # noqa: S608  # LiteralString parts; values are parameters
    + _ACCOUNT_PROJECTS
    + """)
      AND e.created_at >= %(since)s
      AND """
    + FILE_FILTER
    + """
      AND """
    + ENRICHED_AT
    + """ <= CURRENT_TIMESTAMP - make_interval(secs => %(settle)s)
      AND NOT EXISTS (
          SELECT 1 FROM agent_runs r
          WHERE r.agent_name = %(agent)s AND r.trigger_type <> 'test'
            AND (r.object_id = e.object_id OR r.trigger_key = 'file:' || e.object_id::text)
      )
    ORDER BY e.created_at, e.object_id
    LIMIT %(limit)s
"""
)


def file_filter_params(trigger: FileTrigger, agent: str | None) -> dict[str, Any]:
    """FILE_FILTER's parameters for TRIGGER, its values normalized as batches.py does (any case, with or without the
    dot), and the agent whose own findings has_findings doesn't count (None: none)."""
    return {
        "extensions": sorted({x.lower().lstrip(".") for x in trigger.extensions}),
        "mime_types": sorted({x.lower() for x in trigger.mime_types}),
        "tags": sorted(set(trigger.tags)),
        "has_findings": trigger.has_findings,
        "agent": agent,
    }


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
    account_id, kind, disabled = row
    if kind != "service":
        return None, f"{username!r} is not a service account"
    if disabled:
        return None, f"The service account {username!r} is disabled"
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
                        "An agent definition is not valid; its triggers are skipped",
                        agent=name,
                        problems=len(e.problems),
                    )
                    self._record(name, False, f"The definition is not valid: {e}")
                    seen.add(name)
                    continue
                if defn is None or not any(isinstance(t, FindingTrigger | FileTrigger) for t in defn.triggers):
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

        created, usable, problems = 0, 0, []
        for trigger in defn.triggers:
            if not isinstance(trigger, FindingTrigger | FileTrigger):
                continue
            on_file = isinstance(trigger, FileTrigger)
            needed = [p.value for p in required_permissions(defn, on_finding=not on_file, on_file=on_file)]
            cur = await conn.execute(
                "SELECT EXISTS (" + _ACCOUNT_PROJECTS + ")",  # noqa: S608  # LiteralString parts; values are parameters
                {"account": account_id, "needed": needed, "assistants": ASSISTANTS.name},
            )
            row = await cur.fetchone()
            if not (row and row[0]):
                problems.append(
                    f"The service account {defn.service_account!r} holds {', '.join(needed)} together in no project "
                    "where the AI assistants are switched on"
                )
                continue
            if isinstance(trigger, FileTrigger):
                if defn.file_trigger_since is None:  # the schema's trigger sets it with the file trigger
                    problems.append("The file trigger has no start time yet (file_trigger_since): save the agent")
                    continue
                usable += 1
                created += await self._dispatch_files(conn, defn, trigger, account_id, needed)
            else:
                usable += 1
                created += await self._dispatch_findings(
                    conn, defn, trigger, account_id, defn.service_account or "", needed
                )
        if not usable:
            self._record(defn.name, False, "; ".join(dict.fromkeys(problems)))
            return 0
        self._record(defn.name, True, "; ".join(dict.fromkeys(problems)) or None, created)
        return created

    async def _room(self, conn: AsyncConnection, defn: AgentDefinition, trigger_type: str) -> int:
        """How many runs DEFN's TRIGGER_TYPE trigger may queue now: its free slots under max_concurrent_runs (queued and
        running runs count) and its hourly allowance."""
        cur = await conn.execute(_SLOTS, (defn.name,))
        row = await cur.fetchone()
        room = effective_limits(defn, self.settings).max_concurrent_runs - (row[0] if row else 0)
        allowance = await limits.hourly_allowance(conn, defn, self.settings, trigger_type)
        return max(0, room if allowance is None else min(room, allowance))

    async def _dispatch_files(
        self,
        conn: AsyncConnection,
        defn: AgentDefinition,
        trigger: FileTrigger,
        account_id: UUID,
        needed: list[str],
    ) -> int:
        room = await self._room(conn, defn, "file")
        if room == 0:
            return 0
        params = {
            "account": account_id,
            "needed": needed,
            "assistants": ASSISTANTS.name,
            **file_filter_params(trigger, defn.name),
            "since": defn.file_trigger_since,
            "settle": FILE_SETTLE_SECONDS,
            "limit": room,
        }
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(_MATCHING_FILES, params)
            files = await cur.fetchall()
        created = 0
        for file in files:
            result = await runs.create_run(
                conn,
                defn,
                self.settings,
                started_by=TRIGGER_USER,
                principal_user_id=account_id,
                token_project_ids=None,
                project_id=file["project_id"],
                input={"object_id": str(file["object_id"])},
                object_id=file["object_id"],
                trigger_type="file",
                trigger_key=f"file:{file['object_id']}",
                priority=runs.PRIORITY_TRIGGER,
            )
            created += result.created
        if created:
            logger.info("Queued agent runs for files", agent=defn.name, runs=created, account_id=account_id)
        return created

    async def _dispatch_findings(
        self,
        conn: AsyncConnection,
        defn: AgentDefinition,
        trigger: FindingTrigger,
        account_id: UUID,
        username: str,
        needed: list[str],
    ) -> int:
        room = await self._room(conn, defn, "finding")
        if room == 0:
            return 0
        params = {
            "account": account_id,
            "needed": needed,
            "assistants": ASSISTANTS.name,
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
                token_project_ids=None,
                project_id=finding["project_id"],
                input={"finding_id": finding["finding_id"]},
                finding_id=finding["finding_id"],
                trigger_type="finding",
                trigger_key=f"finding:{finding['finding_id']}",
                priority=runs.PRIORITY_TRIGGER,
            )
            created += result.created
        if created:
            logger.info("Queued agent runs for findings", agent=defn.name, runs=created, account_id=account_id)
        return created


# --- the editor's preview of a file trigger ---

PREVIEW_DAYS = 7
PREVIEW_HOURS = 24

_PREVIEW_FILES: LiteralString = (
    """
    SELECT count(*) FILTER (WHERE e.created_at > CURRENT_TIMESTAMP - make_interval(hours => %(hours)s)),
           count(*)
    FROM files_enriched e
    WHERE e.project_id = ANY (%(projects)s::uuid[])
      AND e.created_at > CURRENT_TIMESTAMP - make_interval(days => %(days)s)
      AND """  # noqa: S608  # LiteralString parts; values are parameters
    + FILE_FILTER
    + """
      AND """
    + ENRICHED_AT
    + """ IS NOT NULL
"""
)


async def preview_file_trigger(
    conn: AsyncConnection, trigger: FileTrigger, project_ids: list[UUID], agent: str | None = None
) -> tuple[int, int]:
    """How many files of PROJECT_IDS TRIGGER would have matched: (in the last PREVIEW_HOURS, in the last PREVIEW_DAYS),
    counting the files that arrived then and whose enrichment has finished (the trigger's own rule, without the
    settling delay and without dedupe). AGENT: whose own findings has_findings leaves out (None: none)."""
    if not project_ids:
        return 0, 0
    params = {
        **file_filter_params(trigger, agent),
        "projects": project_ids,
        "hours": PREVIEW_HOURS,
        "days": PREVIEW_DAYS,
    }
    cur = await conn.execute(_PREVIEW_FILES, params)
    row = await cur.fetchone()
    return (row[0], row[1]) if row else (0, 0)
