"""Prometheus metrics of the agent runtime, served at GET /metrics (main.py) beside Phoenix's traces.

- **Counter** `nemesis_agent_runs_finished_total{agent,outcome,trigger_type,failure_class}`: bumped where a run ends
  (runs.finish_run, runs.cancel_run, a batch's cancel, a project's expunge, the worker's recovery of a lost run), once
  per run that this replica ended. A run sent back to the queue for a retry is not an end. Chat turns are the same
  counter with trigger_type `chat` (one counter, one set of dashboards; filter by trigger_type), and test runs
  (an editor's draft) are labelled `test` rather than left out, so the dashboards can drop them with one matcher.
- **Gauges**, read from Postgres at a scrape (at most once per REFRESH_SECONDS, whichever replica is scraped): runs
  queued and running per agent (test runs excluded), whether an agent is paused (and why, as breaker, budget or
  manual) or held for a full approval queue (reason approval_queue), and the global pause. Every replica reports the
  same database-wide numbers: aggregate them with max, not sum.

Labels are bounded: agent names are definitions (a handful), outcome, trigger_type, failure_class and the pause reason
come from fixed sets. Never a run, user, project or file ID.
"""

import time
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from typing import LiteralString

import structlog
from agents import limits
from agents.settings import RuntimeSettings
from prometheus_client import Counter, Gauge
from psycopg import AsyncConnection

logger = structlog.get_logger(module=__name__)

# How long a scrape's answer is reused: Prometheus scrapes every 15 s, and a second scraper must not double the queries
REFRESH_SECONDS = 5.0

# The values a label may take: anything else is counted as "other", so a stray value can't grow the series
OUTCOMES = frozenset({"succeeded", "failed", "cancelled", "budget_exceeded", "skipped"})
TRIGGER_TYPES = frozenset({"manual", "finding", "file", "action_decided", "batch", "chat", "test"})
FAILURE_CLASSES = frozenset({"transient", "model", "limit", "tool", "internal"})
NO_FAILURE = "none"

PAUSE_BREAKER, PAUSE_BUDGET, PAUSE_MANUAL = "breaker", "budget", "manual"
# Not a pause: the agent's approval queue is full, so its queued runs are held (worker.py). Reported in
# nemesis_agent_paused_info only, not in nemesis_agent_paused
HELD_APPROVAL_QUEUE = "approval_queue"

RUNS_FINISHED = Counter(
    "nemesis_agent_runs_finished_total",
    "Agent runs that ended, by agent, outcome, what started them and, for a failed run, the class of its error",
    ["agent", "outcome", "trigger_type", "failure_class"],
)
RUNS_QUEUED = Gauge("nemesis_agent_runs_queued", "Agent runs waiting to be claimed (test runs excluded)", ["agent"])
RUNS_RUNNING = Gauge("nemesis_agent_runs_running", "Agent runs being worked on (test runs excluded)", ["agent"])
AGENT_PAUSED = Gauge(
    "nemesis_agent_paused", "1 while the agent is paused (breaker, budget or by hand), else 0", ["agent"]
)
AGENT_PAUSE_REASON = Gauge(
    "nemesis_agent_paused_info",
    "1 for each paused or held agent, with why: breaker, budget, manual, or approval_queue (its approval queue is full)",
    ["agent", "reason"],
)
GLOBALLY_PAUSED = Gauge("nemesis_agents_globally_paused", "1 while every agent is paused (AGENTS_PAUSED or the switch)")
LAST_REFRESH = Gauge(
    "nemesis_agent_metrics_refreshed_timestamp_seconds", "When the gauges above were last read from the database"
)

_REFRESHED_AT = 0.0

# One grouped query: an agent with no queued or running run reports 0 rather than no series. The join is on
# idx_agent_runs_agent_status
_SNAPSHOT: LiteralString = """
    SELECT d.name, d.paused_reason,
           count(r.id) FILTER (WHERE r.status = 'queued'),
           count(r.id) FILTER (WHERE r.status = 'running')
    FROM agent_definitions d
    LEFT JOIN agent_runs r ON r.agent_name = d.name AND r.status IN ('queued', 'running') AND r.trigger_type <> 'test'
    GROUP BY d.name, d.paused_reason
"""


def pause_reason_class(paused_reason: str) -> str:
    """Why an agent is paused, as one of breaker, budget, manual (limits.py writes the first two texts)."""
    if paused_reason.startswith("Paused after"):
        return PAUSE_BREAKER
    if paused_reason.startswith("Budget spent"):
        return PAUSE_BUDGET
    return PAUSE_MANUAL


def record_finished(agent: str, status: str, trigger_type: str, error_kind: str | None = None) -> None:
    """Count one run of AGENT that ended with STATUS. Never raises: a metric must not fail a run."""
    try:
        outcome = status if status in OUTCOMES else "other"
        trigger = trigger_type if trigger_type in TRIGGER_TYPES else "other"
        failure = (error_kind if error_kind in FAILURE_CLASSES else "other") if error_kind else NO_FAILURE
        RUNS_FINISHED.labels(agent, outcome, trigger, failure).inc()
    except Exception:
        logger.debug("Could not count a finished agent run")


async def refresh(
    connect: Callable[[], AbstractAsyncContextManager[AsyncConnection]],
    settings: RuntimeSettings,
    *,
    force: bool = False,
) -> None:
    """Read the gauges from the database, unless it was done within REFRESH_SECONDS. A failed read keeps the last
    values (LAST_REFRESH shows how old they are)."""
    global _REFRESHED_AT
    now = time.monotonic()
    if not force and now - _REFRESHED_AT < REFRESH_SECONDS:
        return
    try:
        async with connect() as conn:
            cur = await conn.execute(_SNAPSHOT)
            rows = await cur.fetchall()
            pause = await limits.global_pause(conn, settings)
            held = await limits.approval_queue_holds(conn, settings)
    except Exception as e:
        logger.warning("Could not read the agent run gauges", error=type(e).__name__)
        return
    _REFRESHED_AT = now
    for gauge in (RUNS_QUEUED, RUNS_RUNNING, AGENT_PAUSED, AGENT_PAUSE_REASON):
        gauge.clear()
    for name, paused_reason, queued, running in rows:
        RUNS_QUEUED.labels(name).set(queued)
        RUNS_RUNNING.labels(name).set(running)
        AGENT_PAUSED.labels(name).set(1 if paused_reason else 0)
        if paused_reason:
            AGENT_PAUSE_REASON.labels(name, pause_reason_class(paused_reason)).set(1)
    for name in held.keys() & {row[0] for row in rows}:  # defined agents only: the labels stay bounded
        AGENT_PAUSE_REASON.labels(name, HELD_APPROVAL_QUEUE).set(1)
    GLOBALLY_PAUSED.set(1 if pause.paused else 0)
    LAST_REFRESH.set_to_current_time()
