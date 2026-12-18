"""Batch runs (plan §7.1): "run this agent on everything in this source that matches". One request creates one
`agent_batches` row and one ordinary queued run per item; everything in §6 applies to each run.

- **Selection** (`parse_selection`), in the words of the `file` and `finding` triggers (definitions.FileTrigger,
  FindingTrigger; the finding words are matched by dispatcher.FINDING_FILTER, the same SQL the trigger uses):
  - a file agent (input kind `object_id`): `source`, `path_prefix`, `extensions`, `mime_types`, `tags`,
    `has_findings`, or an explicit `object_ids` list;
  - a finding agent (`finding_id`): `source`, `categories`, `min_severity`, `untriaged_only`, `triage_values`, or
    an explicit `finding_ids` list.
  A list matches any of its values; the fields given must all match. An explicit list takes no filter beside it.
  Agents with other input kinds can't be batched (SelectionError).
- **As the starter, in one project.** The route names the batch's project (the project the caller works in: main.working_project) and checks
  that the starter may run the agent and open its items there (files:View or findings:View); the selection is one
  query over that project's items only. Explicit ids outside it, or that don't exist, are left out and only counted
  (`not_visible`).
- **Preview and create** count with the same statement: items with a `succeeded` run of this agent (not a test run) are skipped
  unless `rerun`. Create refuses above AGENT_MAX_BATCH_SIZE (BatchTooLarge) and with nothing to run (NothingToRun),
  and otherwise writes the batch and its runs in one transaction: `trigger_type` batch, `trigger_key`
  `batch:<batch id>:<item id>` (unique per agent by the schema's index, so an item appears once in a batch), batch
  priority, acting as the starter with their token's project limit, in the batch's project.
- **Status**, computed on read (`batch_status`): `cancelled` is stored; otherwise `completed` once no run is queued
  or running, `stopped` while runs are queued and the agent can't run them (paused, disabled, deleted, or the global
  pause), else `running`. Progress is counted from `agent_runs` by `batch_id`.
- **Cancel** cancels the queued runs and lets running ones finish; the cancelled runs' cancel handlers then run
  (hooks.on_cancelled: a triage run hands its finding's alert back to alerting).
- **Worst-case spend** (`model_price`): the items times the agent's per-run token limit, priced from LiteLLM's
  `/model/info` when its admin key is configured; otherwise the price is unknown, with the reason.

Connections are nemesis_agents' (agents/database.py), in autocommit mode, as everywhere in this service.
"""

import json
from collections.abc import Callable
from dataclasses import asdict, dataclass
from typing import Annotated, Any, ClassVar, Literal, LiteralString
from uuid import UUID

import httpx
from agents import metrics, wakeup
from agents.definitions import AgentDefinition, InputKind, effective_limits
from agents.dispatcher import FINDING_FILTER
from agents.hooks import CancelledRun
from agents.litellm_startup import litellm_auth_headers
from agents.runs import PRIORITY_BATCH, VISIBLE_RUN, held_pairs
from agents.settings import LlmSettings, RuntimeSettings
from common.auth.permissions import Permission
from common.auth.principal import Principal
from psycopg import AsyncConnection
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

RUNNING, COMPLETED, CANCELLED, STOPPED = "running", "completed", "cancelled", "stopped"
STATUSES = frozenset({RUNNING, COMPLETED, CANCELLED, STOPPED})
RUN_STATUSES = ("queued", "running", "succeeded", "failed", "cancelled", "budget_exceeded", "skipped")

# The most ids a request may name, and values a filter list may hold
MAX_EXPLICIT_IDS = 10_000
MAX_FILTER_VALUES = 100
# The failed runs a batch's detail lists, and how much of each error
MAX_FAILURES_SHOWN = 20
MAX_ERROR_CHARS = 1000
PRICE_TIMEOUT_SECONDS = 10.0

TriageValue = Literal["true_positive", "false_positive", "needs_review", "not_triaged", "error"]
_Text = Annotated[str, Field(min_length=1, max_length=1000)]
_Values = Annotated[list[_Text], Field(max_length=MAX_FILTER_VALUES)]


class SelectionError(ValueError):
    """A selection the agent can't take (422)."""


class _Selection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    _ids_field: ClassVar[str] = ""  # the explicit-list field

    @model_validator(mode="after")
    def _ids_alone(self):
        ids = getattr(self, self._ids_field)
        if ids is not None:
            given = sorted(k for k in self.model_fields_set if k != self._ids_field)
            if given:
                raise ValueError(f"{self._ids_field} selects items by id: leave out {', '.join(given)}")
        return self

    def stored(self) -> dict[str, Any]:
        """What the batch records as its selection: the fields the request gave."""
        return self.model_dump(mode="json", exclude_unset=True)


class FileSelection(_Selection):
    """Files of the batch's project, as a `file` trigger names them (plus source and path prefix), or by id."""

    _ids_field: ClassVar[str] = "object_ids"

    source: _Text | None = None
    path_prefix: Annotated[str, Field(min_length=1, max_length=32767)] | None = None
    extensions: _Values = Field(default_factory=list)  # with or without the dot, any case
    mime_types: _Values = Field(default_factory=list)  # any case
    tags: _Values = Field(default_factory=list)  # a file with any of them
    has_findings: bool | None = None  # None: either
    object_ids: Annotated[list[UUID], Field(min_length=1, max_length=MAX_EXPLICIT_IDS)] | None = None


class FindingSelection(_Selection):
    """Findings of the batch's project, as a `finding` trigger names them (plus source and triage values), or by id."""

    _ids_field: ClassVar[str] = "finding_ids"

    source: _Text | None = None
    categories: _Values = Field(default_factory=list)
    min_severity: Annotated[int, Field(ge=0, le=10)] | None = None
    untriaged_only: bool = False  # never triaged, as the trigger's rule
    triage_values: Annotated[list[TriageValue], Field(max_length=5)] = Field(default_factory=list)  # latest triage
    finding_ids: (
        Annotated[list[Annotated[int, Field(ge=1)]], Field(min_length=1, max_length=MAX_EXPLICIT_IDS)] | None
    ) = None


Selection = FileSelection | FindingSelection


def parse_selection(defn: AgentDefinition, raw: Any) -> Selection:
    """RAW as the selection DEFN's input kind takes; SelectionError naming every problem, or that DEFN can't be
    batched (only file and finding agents can)."""
    if defn.input_kind is InputKind.OBJECT_ID:
        model: type[_Selection] = FileSelection
    elif defn.input_kind is InputKind.FINDING_ID:
        model = FindingSelection
    else:
        raise SelectionError(
            f"{defn.display_name} takes {defn.input_kind.value} input: only agents that take a file (object_id) or a "
            "finding (finding_id) can run as a batch"
        )
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise SelectionError("selection must be an object")
    try:
        selection = model.model_validate(raw)
    except ValidationError as e:
        problems = []
        for error in e.errors():
            where = ".".join(str(part) for part in error["loc"])
            problems.append(f"selection.{where}: {error['msg']}" if where else f"selection: {error['msg']}")
        raise SelectionError("; ".join(problems)) from None
    assert isinstance(selection, FileSelection | FindingSelection)
    return selection


# --- the selection as SQL: the items of the batch's project (the route checked the caller may open them there) ---

_FILES: LiteralString = """
    FROM files_enriched e
    WHERE e.project_id = %(project_id)s
      AND (%(ids)s::uuid[] IS NULL OR e.object_id = ANY (%(ids)s::uuid[]))
      AND (%(source)s::text IS NULL OR e.source = %(source)s)
      AND (%(path_prefix)s::text IS NULL OR starts_with(e.path, %(path_prefix)s))
      AND (cardinality(%(extensions)s::text[]) = 0
           OR lower(ltrim(e.extension, '.')) = ANY (%(extensions)s::text[]))
      AND (cardinality(%(mime_types)s::text[]) = 0 OR lower(e.mime_type) = ANY (%(mime_types)s::text[]))
      AND (cardinality(%(tags)s::text[]) = 0 OR e.file_tags && %(tags)s::text[])
      AND (%(has_findings)s::boolean IS NULL OR (e.findings_total > 0) = %(has_findings)s)
"""
_FILE_DONE: LiteralString = """EXISTS (
    SELECT 1 FROM agent_runs d WHERE d.agent_name = %(agent)s AND d.object_id = e.object_id AND d.status = 'succeeded'
      AND d.trigger_type <> 'test')"""

_FINDINGS: LiteralString = (
    """
    FROM findings f JOIN files_enriched e ON e.object_id = f.object_id
    WHERE e.project_id = %(project_id)s
      AND (%(ids)s::bigint[] IS NULL OR f.finding_id = ANY (%(ids)s::bigint[]))
      AND (%(source)s::text IS NULL OR e.source = %(source)s)
      AND (cardinality(%(triage_values)s::text[]) = 0 OR f.triage_value = ANY (%(triage_values)s::text[]))
      AND """
    + FINDING_FILTER
)
_FINDING_DONE: LiteralString = """EXISTS (
    SELECT 1 FROM agent_runs d WHERE d.agent_name = %(agent)s AND d.finding_id = f.finding_id AND d.status = 'succeeded'
      AND d.trigger_type <> 'test')"""

_COUNT_FILES: LiteralString = (
    "SELECT count(*), count(*) FILTER (WHERE done) FROM (SELECT "  # noqa: S608  # LiteralString parts
    + _FILE_DONE
    + " AS done "
    + _FILES
    + ") m"
)
_COUNT_FINDINGS: LiteralString = (
    "SELECT count(*), count(*) FILTER (WHERE done) FROM (SELECT "  # noqa: S608  # LiteralString parts
    + _FINDING_DONE
    + " AS done "
    + _FINDINGS
    + ") m"
)

_INSERT_COLUMNS: LiteralString = """
    INSERT INTO agent_runs (
        agent_name, definition_snapshot, trigger_type, trigger_key, batch_id, started_by, principal_user_id,
        token_project_ids, project_id, object_id, finding_id, input, max_attempts, priority
    )
"""
_ON_CONFLICT: LiteralString = """
    ON CONFLICT (agent_name, trigger_key) WHERE trigger_key IS NOT NULL DO NOTHING
    RETURNING id
"""
_INSERT_FILES: LiteralString = (
    _INSERT_COLUMNS
    + """
    SELECT %(agent)s::text, %(snapshot)s::jsonb, 'batch', 'batch:' || %(batch_id)s::text || ':' || e.object_id::text,
           %(batch_id)s::uuid, %(started_by)s::text, %(principal_user_id)s::uuid, %(token_project_ids)s::uuid[],
           e.project_id,
           e.object_id, NULL::bigint, %(input)s::jsonb, %(max_attempts)s::int, %(priority)s::smallint
    """  # noqa: S608  # LiteralString parts; values are parameters
    + _FILES
    + " AND (%(rerun)s OR NOT "
    + _FILE_DONE
    + ") ORDER BY e.created_at, e.object_id LIMIT %(limit)s"
    + _ON_CONFLICT
)
_INSERT_FINDINGS: LiteralString = (
    _INSERT_COLUMNS
    + """
    SELECT %(agent)s::text, %(snapshot)s::jsonb, 'batch', 'batch:' || %(batch_id)s::text || ':' || f.finding_id::text,
           %(batch_id)s::uuid, %(started_by)s::text, %(principal_user_id)s::uuid, %(token_project_ids)s::uuid[],
           e.project_id,
           NULL::uuid, f.finding_id, %(input)s::jsonb || jsonb_build_object('finding_id', f.finding_id),
           %(max_attempts)s::int, %(priority)s::smallint
    """  # noqa: S608  # LiteralString parts; values are parameters
    + _FINDINGS
    + " AND (%(rerun)s OR NOT "
    + _FINDING_DONE
    + ") ORDER BY f.finding_id LIMIT %(limit)s"
    + _ON_CONFLICT
)

_INSERT_BATCH: LiteralString = """
    INSERT INTO agent_batches (agent_name, started_by, principal_user_id, token_project_ids, project_id, selection)
    VALUES (%(agent)s, %(started_by)s, %(principal_user_id)s, %(token_project_ids)s::uuid[], %(project_id)s,
            %(selection)s)
    RETURNING id
"""


def _unique(values: list[Any] | None) -> list[Any] | None:
    return sorted(set(values)) if values is not None else None


def _params(defn: AgentDefinition, project_id: UUID, selection: Selection) -> dict[str, Any]:
    if isinstance(selection, FileSelection):
        return {
            "agent": defn.name,
            "project_id": project_id,
            "ids": _unique(selection.object_ids),
            "source": selection.source,
            "path_prefix": selection.path_prefix,
            "extensions": sorted({x.lower().lstrip(".") for x in selection.extensions}),
            "mime_types": sorted({x.lower() for x in selection.mime_types}),
            "tags": sorted(set(selection.tags)),
            "has_findings": selection.has_findings,
        }
    return {
        "agent": defn.name,
        "project_id": project_id,
        "ids": _unique(selection.finding_ids),
        "source": selection.source,
        "categories": sorted(set(selection.categories)),
        "min_severity": selection.min_severity,
        "untriaged_only": selection.untriaged_only,
        "triage_values": sorted(set(selection.triage_values)),
    }


def _explicit(selection: Selection) -> int | None:
    ids = selection.object_ids if isinstance(selection, FileSelection) else selection.finding_ids
    return len(set(ids)) if ids is not None else None


@dataclass(frozen=True)
class Plan:
    """What a request selects: the items it matched, those skipped because this agent already succeeded on them, the
    explicit ids left out (not in the batch's project, not visible to the starter, or not there), the runs it would
    create, and whether that is over AGENT_MAX_BATCH_SIZE."""

    matched: int
    skipped_done: int
    not_visible: int
    would_create: int
    max_batch_size: int
    over_limit: bool

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


class BatchRefused(ValueError):
    """A batch create refused, with what the request selected (422)."""

    def __init__(self, message: str, plan: Plan):
        super().__init__(message)
        self.plan = plan


class BatchTooLarge(BatchRefused):
    pass


class NothingToRun(BatchRefused):
    pass


async def _plan(
    conn: AsyncConnection,
    defn: AgentDefinition,
    project_id: UUID,
    selection: Selection,
    *,
    rerun: bool,
    max_batch_size: int,
) -> Plan:
    """Count what SELECTION matches in project PROJECT_ID."""
    query = _COUNT_FILES if isinstance(selection, FileSelection) else _COUNT_FINDINGS
    cur = await conn.execute(query, _params(defn, project_id, selection))
    row = await cur.fetchone()
    matched, done = (row[0], row[1]) if row else (0, 0)
    skipped = 0 if rerun else done
    explicit = _explicit(selection)
    would_create = matched - skipped
    return Plan(
        matched=matched,
        skipped_done=skipped,
        not_visible=(explicit - matched) if explicit is not None else 0,
        would_create=would_create,
        max_batch_size=max_batch_size,
        over_limit=would_create > max_batch_size,
    )


async def preview(
    conn: AsyncConnection,
    defn: AgentDefinition,
    settings: RuntimeSettings,
    project_id: UUID,
    selection: Selection,
    *,
    rerun: bool = False,
) -> Plan:
    """What creating this batch would do in project PROJECT_ID: nothing is written."""
    return await _plan(conn, defn, project_id, selection, rerun=rerun, max_batch_size=settings.agent_max_batch_size)


@dataclass(frozen=True)
class Created:
    batch_id: UUID
    total: int
    plan: Plan


async def create(
    conn: AsyncConnection,
    defn: AgentDefinition,
    settings: RuntimeSettings,
    principal: Principal,
    project_id: UUID,
    selection: Selection,
    *,
    input: dict[str, Any],  # noqa: A002  (what every run's input holds besides its item)
    rerun: bool = False,
) -> Created:
    """Create the batch and its queued runs in one transaction, acting as PRINCIPAL in project PROJECT_ID; wake the
    worker.
    BatchTooLarge above AGENT_MAX_BATCH_SIZE and NothingToRun with no run to create, both before anything is written."""
    cap = settings.agent_max_batch_size
    params = _params(defn, project_id, selection)
    async with conn.transaction():  # a refusal raised inside rolls it back
        plan = await _plan(conn, defn, project_id, selection, rerun=rerun, max_batch_size=cap)
        if plan.over_limit:
            raise BatchTooLarge(
                f"The selection would start {plan.would_create} runs, more than one batch may "
                f"(AGENT_MAX_BATCH_SIZE {cap}): narrow it",
                plan,
            )
        if plan.would_create == 0:
            raise NothingToRun("Nothing to run: no item the selection matches needs a run", plan)
        token_project_ids = list(principal.token_project_ids) if principal.token_project_ids is not None else None
        cur = await conn.execute(
            _INSERT_BATCH,
            {
                "agent": defn.name,
                "started_by": principal.username,
                "principal_user_id": principal.user_id,
                "token_project_ids": token_project_ids,
                "project_id": project_id,
                "selection": Jsonb({**selection.stored(), "rerun": rerun}),
            },
        )
        row = await cur.fetchone()
        assert row is not None
        batch_id = row[0]
        insert = _INSERT_FILES if isinstance(selection, FileSelection) else _INSERT_FINDINGS
        cur = await conn.execute(
            insert,
            {
                **params,
                "snapshot": Jsonb(defn.model_dump(mode="json")),
                "batch_id": batch_id,
                "started_by": principal.username,
                "principal_user_id": principal.user_id,
                "token_project_ids": token_project_ids,
                "input": Jsonb(input),
                "max_attempts": effective_limits(defn, settings).max_attempts,
                "priority": PRIORITY_BATCH,
                "rerun": rerun,
                "limit": cap + 1,
            },
        )
        total = len(await cur.fetchall())
        if total > cap:  # more matched since the count: refused all the same
            raise BatchTooLarge(f"The selection grew past AGENT_MAX_BATCH_SIZE ({cap})", plan)
        await conn.execute("UPDATE agent_batches SET total = %s WHERE id = %s", (total, batch_id))
    wakeup.notify()
    return Created(batch_id, total, plan)


# --- reading batches: who sees one, its status and progress ---

# One count per RUN_STATUSES entry, named after it
_COUNTS: LiteralString = """
    count(*) FILTER (WHERE r.status = 'queued') AS queued,
    count(*) FILTER (WHERE r.status = 'running') AS running,
    count(*) FILTER (WHERE r.status = 'succeeded') AS succeeded,
    count(*) FILTER (WHERE r.status = 'failed') AS failed,
    count(*) FILTER (WHERE r.status = 'cancelled') AS cancelled,
    count(*) FILTER (WHERE r.status = 'budget_exceeded') AS budget_exceeded,
    count(*) FILTER (WHERE r.status = 'skipped') AS skipped
"""

# The permissions that start an agent's runs: a batch (its status and counts, none of its runs' content) is visible to
# those who hold one of them in its project
RUN_PERMISSIONS: tuple[Permission, ...] = (Permission.ASSISTANTS_RUN_ANALYSIS, Permission.ASSISTANTS_RUN_TRIAGE)


def run_projects(principal: Principal) -> list[UUID]:
    """The projects PRINCIPAL's request may reach where they may run agents (any of RUN_PERMISSIONS)."""
    return sorted({project_id for permission in RUN_PERMISSIONS for project_id in principal.projects_with(permission)})


# A batch the caller may see: its project is one where they may run agents (%(projects)s: run_projects)
_BATCHES: LiteralString = (
    """
    SELECT b.id, b.agent_name, b.started_by, b.principal_user_id, b.token_project_ids, b.project_id, b.selection,
           b.total,
           b.status AS stored_status, b.created_at, d.name IS NOT NULL AS agent_exists, d.enabled AS agent_enabled,
           d.paused_reason AS agent_paused_reason, c.*
    FROM agent_batches b
    LEFT JOIN agent_definitions d ON d.name = b.agent_name
    CROSS JOIN LATERAL (SELECT """  # noqa: S608  # LiteralString parts; values are parameters
    + _COUNTS
    + """ FROM agent_runs r WHERE r.batch_id = b.id) c
    WHERE b.project_id = ANY (%(projects)s::uuid[])
"""
)

_STATUS: LiteralString = """
    CASE WHEN v.stored_status = 'cancelled' THEN 'cancelled'
         WHEN v.queued + v.running = 0 THEN 'completed'
         WHEN v.queued > 0 AND (%(globally_paused)s OR NOT v.agent_exists OR NOT v.agent_enabled
                                OR v.agent_paused_reason IS NOT NULL) THEN 'stopped'
         ELSE 'running' END
"""

_LIST: LiteralString = (
    "SELECT * FROM (SELECT v.*, "  # noqa: S608  # LiteralString parts; values are parameters
    + _STATUS
    + " AS status FROM ("
    + _BATCHES
    + """) v) s
    WHERE (%(agent)s::text IS NULL OR s.agent_name = %(agent)s)
      AND (%(status)s::text IS NULL OR s.status = %(status)s)
      AND (%(id)s::uuid IS NULL OR s.id = %(id)s)
    ORDER BY s.created_at DESC, s.id
    LIMIT %(limit)s OFFSET %(offset)s
"""
)

_FAILURES: LiteralString = (
    """
    SELECT id AS run_id, status, error_kind, left(error, %(chars)s) AS error, object_id, finding_id, finished_at
    FROM agent_runs r WHERE batch_id = %(id)s AND status IN ('failed', 'budget_exceeded') AND """  # noqa: S608
    + VISIBLE_RUN
    + """
    ORDER BY finished_at, id
    LIMIT %(limit)s
"""
)


def _view(row: dict[str, Any], global_pause: str | None) -> dict[str, Any]:
    """A batch's row as the routes answer it: its status, why it is stopped, and its runs counted by status."""
    exists, enabled, paused = row.pop("agent_exists"), row.pop("agent_enabled"), row.pop("agent_paused_reason")
    row.pop("stored_status")
    counts = {status: row.pop(status) for status in RUN_STATUSES}
    reason = None
    if row["status"] == STOPPED:
        if global_pause:
            reason = global_pause
        elif not exists:
            reason = "The agent was deleted"
        elif not enabled:
            reason = "The agent is disabled"
        else:
            reason = f"The agent is paused: {paused}"
    return {**row, "stopped_reason": reason, "runs": counts}


async def list_batches(
    conn: AsyncConnection,
    principal: Principal,
    *,
    global_pause: str | None,
    agent: str | None = None,
    status: str | None = None,
    batch_id: UUID | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """The batches PRINCIPAL may see, newest first, with their status (GLOBAL_PAUSE: why every agent is paused, or
    None) and their runs counted by status."""
    params = {
        "projects": run_projects(principal),
        "globally_paused": global_pause is not None,
        "agent": agent,
        "status": status,
        "id": batch_id,
        "limit": max(1, min(limit, 500)),
        "offset": max(0, offset),
    }
    async with conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(_LIST, params)
        rows = await cur.fetchall()
    return [_view(row, global_pause) for row in rows]


async def get_batch(
    conn: AsyncConnection, principal: Principal, batch_id: UUID, *, global_pause: str | None
) -> dict[str, Any] | None:
    """The batch BATCH_ID with its first failures, or None when there is none or PRINCIPAL may not see it."""
    found = await list_batches(conn, principal, global_pause=global_pause, batch_id=batch_id, limit=1)
    if not found:
        return None
    batch = found[0]
    async with conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(
            _FAILURES, {**held_pairs(principal), "id": batch_id, "chars": MAX_ERROR_CHARS, "limit": MAX_FAILURES_SHOWN}
        )
        batch["failures"] = await cur.fetchall()
    return batch


async def run_permission(conn: AsyncConnection, batch_id: UUID) -> str | None:
    """The run_permission BATCH_ID's runs were created with (their snapshot's), for an agent whose definition is gone."""
    cur = await conn.execute(
        "SELECT definition_snapshot ->> 'run_permission' FROM agent_runs WHERE batch_id = %s LIMIT 1", (batch_id,)
    )
    row = await cur.fetchone()
    return row[0] if row else None


class AlreadyEnded(ValueError):
    """The batch was cancelled, or has no queued or running run left (409)."""


_LOCK_BATCH: LiteralString = """
    SELECT b.status FROM agent_batches b
    WHERE b.id = %(id)s AND b.project_id = ANY (%(projects)s::uuid[])
    FOR UPDATE
"""

_CANCEL_QUEUED: LiteralString = """
    UPDATE agent_runs SET status = 'cancelled', finished_at = CURRENT_TIMESTAMP
    WHERE batch_id = %(id)s AND status = 'queued'
    RETURNING id, agent_name, definition_snapshot, project_id, finding_id, object_id, trigger_type
"""


@dataclass(frozen=True)
class Cancelled:
    """What cancelling a batch did: the queued runs it cancelled (for their cancel handlers, hooks.on_cancelled) and
    how many runs it left running."""

    cancelled: list[CancelledRun]
    still_running: int


async def cancel(conn: AsyncConnection, principal: Principal, batch_id: UUID) -> Cancelled | None:
    """Cancel BATCH_ID: its queued runs are cancelled, its running ones finish, and it is `cancelled`. None when
    PRINCIPAL may not see it; AlreadyEnded when it was cancelled or has nothing queued or running."""
    async with conn.transaction():
        cur = await conn.execute(_LOCK_BATCH, {"id": batch_id, "projects": run_projects(principal)})
        row = await cur.fetchone()
        if row is None:
            return None
        if row[0] == CANCELLED:
            raise AlreadyEnded(f"Batch {batch_id} was already cancelled")
        cur = await conn.execute(
            "SELECT count(*) FILTER (WHERE status = 'queued'), count(*) FILTER (WHERE status = 'running') "
            "FROM agent_runs WHERE batch_id = %s",
            (batch_id,),
        )
        counts = await cur.fetchone()
        queued, running = (counts[0], counts[1]) if counts else (0, 0)
        if queued + running == 0:
            raise AlreadyEnded(f"Batch {batch_id} has completed")
        await conn.execute("UPDATE agent_batches SET status = 'cancelled' WHERE id = %s", (batch_id,))
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(_CANCEL_QUEUED, {"id": batch_id})
            rows = await cur.fetchall()
            cancelled = [CancelledRun.from_row(row) for row in rows]
    for row in rows:
        metrics.record_finished(row["agent_name"], "cancelled", row["trigger_type"])
    return Cancelled(cancelled=cancelled, still_running=running)


# --- worst-case spend ---


@dataclass(frozen=True)
class Price:
    """The most one token of a model costs (USD), or why it isn't known."""

    per_token: float | None
    unavailable: str | None = None


HttpFactory = Callable[[], httpx.AsyncClient]


def _cost(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value) if value >= 0 else None


async def model_price(model: str, llm: LlmSettings, http: HttpFactory | None = None) -> Price:
    """The most a token of MODEL (a LiteLLM alias) costs, input or output, from LiteLLM's /model/info (every
    deployment of the alias; the dearest). It needs LiteLLM's admin key: without one (single-key mode with
    LITELLM_API_KEY only) the price is unknown, and so it is when LiteLLM can't be read or has no price. Never raises."""
    if not llm.litellm_admin_key:
        return Price(None, "LiteLLM's model prices need its admin key (LITELLM_ADMIN_KEY), which is not configured")
    make = http or (lambda: httpx.AsyncClient(timeout=PRICE_TIMEOUT_SECONDS))
    try:
        async with make() as client:
            response = await client.get(
                llm.litellm_api_url.rstrip("/") + "/model/info", headers=litellm_auth_headers(llm.litellm_admin_key)
            )
        if response.status_code != 200:
            return Price(None, f"LiteLLM's /model/info answered {response.status_code}")
        data = response.json()
    except (httpx.HTTPError, json.JSONDecodeError, ValueError) as e:
        return Price(None, f"Could not read LiteLLM's model prices: {type(e).__name__}")
    costs = []
    for entry in data.get("data", []) if isinstance(data, dict) else []:
        if not isinstance(entry, dict) or entry.get("model_name") != model:
            continue
        info = entry.get("model_info") or {}
        if isinstance(info, dict):
            costs.extend(
                c
                for c in (_cost(info.get("input_cost_per_token")), _cost(info.get("output_cost_per_token")))
                if c is not None
            )
    if not costs:
        return Price(None, f"LiteLLM has no price for the model {model!r}")
    return Price(max(costs))


def worst_case(defn: AgentDefinition, settings: RuntimeSettings, plan: Plan, price: Price) -> dict[str, Any]:
    """The batch's worst-case spend: every run using its whole token limit (per attempt), at the dearest token
    price. Retries after transient errors could add to it."""
    tokens_per_run = effective_limits(defn, settings).max_total_tokens
    tokens = plan.would_create * tokens_per_run
    return {
        "model": defn.model,
        "tokens_per_run": tokens_per_run,
        "tokens": tokens,
        "price_per_token": price.per_token,
        "price": round(tokens * price.per_token, 6) if price.per_token is not None else None,
        "currency": "USD",
        "price_unavailable": price.unavailable,
    }
