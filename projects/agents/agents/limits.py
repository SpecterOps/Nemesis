"""Safeguards that bound what a failing or misbehaving agent can spend (plan §6).

- `classify`: an exception from a run -> its error class. Only `transient` is retried (layer 2); a LiteLLM budget
  refusal is `budget_exceeded`, which ends the run and pauses the agent.
- `usage_limits` and `run_with_timeout`: an attempt's limits (layer 3) as Pydantic AI's UsageLimits and an asyncio
  timeout.
- `retry_delay`: the backoff before a transient failure's retry.
- The breaker (layer 5): `trip_breaker_if_failing` pauses an agent after N consecutive failed runs, `pause` and
  `resume` set and clear `paused_reason`, `pause_spent_agents` pauses agents over budget in single-key mode, and
  `hourly_allowance` is what the dispatcher may still create this hour under `max_runs_per_hour`.
- The global pause: the AGENTS_PAUSED setting (`globally_paused`) or the switch in `agent_global_pause`, shared by
  every replica (`global_pause`, `set_global_pause`). Either one pauses every agent.

Exception types are those of the locked versions: pydantic-ai 1.107.10, openai 3.55.1, httpx 0.28.1.
"""

import asyncio
import json
import re
from collections.abc import Awaitable, Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import LiteralString

import httpx
import openai
from agents.definitions import AgentDefinition, EffectiveLimits, effective_limits
from agents.errors import TransientError
from agents.settings import RuntimeSettings
from psycopg import AsyncConnection
from pydantic_ai.exceptions import (
    ConcurrencyLimitExceeded,
    ModelAPIError,
    ModelHTTPError,
    UnexpectedModelBehavior,
    UsageLimitExceeded,
    UserError,
)
from pydantic_ai.usage import UsageLimits

TRANSIENT, MODEL, LIMIT, TOOL, INTERNAL = "transient", "model", "limit", "tool", "internal"
BUDGET_EXCEEDED = "budget_exceeded"  # not an error kind: the run's status, and the agent is paused

# Retry backoff: 30 s doubling per attempt spent, at most 10 minutes
RETRY_BASE_SECONDS = 30
RETRY_MAX_SECONDS = 600

# HTTP statuses waiting can fix (as helpers._RETRYABLE_STATUSES) and those that are the deployment's configuration
_TRANSIENT_STATUSES = {408, 409, 425, 429}
_CONFIG_STATUSES = {401, 403, 404}

# LiteLLM refuses a spent key, user or team with error type "budget_exceeded" (status 400 or 429 depending on what ran
# out), and older versions with "ExceededBudget"/"ExceededTokenBudget" or "Budget has been exceeded" in the message
_BUDGET_TEXT = re.compile(r"budget_exceeded|exceeded ?(token ?)?budget|budget has been exceeded", re.IGNORECASE)


class RunTimedOut(Exception):
    """The attempt ran longer than its timeout_seconds: a limit, not a transient error."""


class ToolFailed(Exception):
    """A tool call failed in a way the run can't continue from (the runner raises it, step 3b): `tool`."""


@dataclass(frozen=True)
class Failure:
    kind: str  # transient, model, limit, tool, internal, or budget_exceeded
    message: str

    @property
    def retryable(self) -> bool:
        return self.kind == TRANSIENT


def _causes(error: BaseException) -> Iterator[BaseException]:
    """ERROR and what it was raised from, and the members of any exception group among them (the MCP client's task
    groups raise a transport error inside one)."""
    seen: set[int] = set()
    pending: list[BaseException] = [error]
    while pending:
        current: BaseException | None = pending.pop(0)
        while current is not None and id(current) not in seen:
            seen.add(id(current))
            yield current
            if isinstance(current, BaseExceptionGroup):
                pending.extend(current.exceptions)
            current = current.__cause__ or current.__context__


def _body_text(body: object) -> str:
    if body is None:
        return ""
    if isinstance(body, str | bytes):
        return body.decode(errors="replace") if isinstance(body, bytes) else body
    try:
        return json.dumps(body)
    except (TypeError, ValueError):
        return str(body)


def _response_text(response: httpx.Response) -> str:
    try:
        return response.text
    except httpx.ResponseNotRead:
        return ""


def is_budget_text(text: str) -> bool:
    """Whether TEXT (an error response's body or message) is LiteLLM refusing a spent budget."""
    return bool(_BUDGET_TEXT.search(text))


def _is_budget_refusal(error: BaseException) -> bool:
    if isinstance(error, ModelHTTPError):
        return bool(_BUDGET_TEXT.search(_body_text(error.body)) or _BUDGET_TEXT.search(error.message))
    if isinstance(error, openai.APIStatusError):
        return bool(_BUDGET_TEXT.search(_body_text(error.body)) or _BUDGET_TEXT.search(error.message))
    if isinstance(error, httpx.HTTPStatusError):
        return bool(_BUDGET_TEXT.search(_response_text(error.response)))
    return False


def _status_kind(status: int) -> str:
    if status in _TRANSIENT_STATUSES or status >= 500:
        return TRANSIENT
    if status in _CONFIG_STATUSES:
        return INTERNAL  # a bad key or a missing model: retrying won't help, and it isn't the model's doing
    return MODEL  # the model's provider refused the request as made (too long, bad parameters)


def classify(error: BaseException) -> Failure:
    """The error class of ERROR, read along its causes (the LLM client wraps transport errors)."""
    message = f"{type(error).__name__}: {error}"
    chain = list(_causes(error))
    if any(_is_budget_refusal(cause) for cause in chain):
        return Failure(BUDGET_EXCEEDED, message)
    # What a cause says about itself wins over the wrapping it travelled in (a 401 inside a connection error)
    for cause in chain:
        if isinstance(cause, RunTimedOut | UsageLimitExceeded):
            return Failure(LIMIT, message)
        if isinstance(cause, ToolFailed):
            return Failure(TOOL, message)
        if isinstance(cause, TransientError):
            return Failure(TRANSIENT, message)
        if isinstance(cause, UnexpectedModelBehavior):  # bad output after the framework's own retries, and the like
            return Failure(MODEL, message)
        if isinstance(cause, ModelHTTPError):
            return Failure(_status_kind(cause.status_code), message)
        if isinstance(cause, openai.APIStatusError):
            return Failure(_status_kind(cause.status_code), message)
        if isinstance(cause, httpx.HTTPStatusError):
            return Failure(_status_kind(cause.response.status_code), message)
        if isinstance(cause, ConcurrencyLimitExceeded):
            return Failure(TRANSIENT, message)
        if isinstance(cause, UserError):
            return Failure(INTERNAL, message)
    # No status: the request never got an answer (connection refused or reset, a timeout on the way)
    if any(
        isinstance(c, ModelAPIError | openai.APIConnectionError | httpx.TransportError | TimeoutError) for c in chain
    ):
        return Failure(TRANSIENT, message)
    return Failure(INTERNAL, message)


def retry_delay(attempt: int) -> int:
    """Seconds before the retry of a run whose ATTEMPT (1 = the first) failed transiently."""
    return min(RETRY_MAX_SECONDS, RETRY_BASE_SECONDS * 2 ** max(0, attempt - 1))


def usage_limits(limits: EffectiveLimits) -> UsageLimits:
    """One attempt's limits as Pydantic AI checks them: requests (before each request), tool calls and total tokens
    (input plus output, after each response)."""
    return UsageLimits(
        request_limit=limits.max_requests,
        tool_calls_limit=limits.max_tool_calls,
        total_tokens_limit=limits.max_total_tokens,
    )


async def run_with_timeout[T](awaitable: Awaitable[T], seconds: float) -> T:
    """Await AWAITABLE for at most SECONDS; RunTimedOut (a `limit`) after that."""
    try:
        async with asyncio.timeout(seconds):
            return await awaitable
    except TimeoutError as e:
        raise RunTimedOut(f"The run took longer than its {seconds:g} s limit") from e


def globally_paused(settings: RuntimeSettings) -> bool:
    """The AGENTS_PAUSED setting (the switch is read with global_pause)."""
    return settings.agents_paused


@dataclass(frozen=True)
class GlobalPause:
    """The global pause: on when the AGENTS_PAUSED setting or the switch is (either one pauses every agent)."""

    setting: bool  # AGENTS_PAUSED
    switch: bool  # agent_global_pause, set through PUT /agents/pause
    reason: str | None = None  # the switch's
    updated_by: str | None = None
    updated_at: datetime | None = None

    @property
    def paused(self) -> bool:
        return self.setting or self.switch

    def describe(self) -> str | None:
        """Why every agent is paused, or None."""
        if self.setting:
            return "All agents are paused (AGENTS_PAUSED)"
        if self.switch:
            return "All agents are paused" + (f": {self.reason}" if self.reason else "")
        return None


# The switch's row, when it has one (no row: off). The claim reads the same row in its own statement (worker.py).
GLOBAL_PAUSE_SWITCH: LiteralString = (
    "SELECT paused, reason, updated_by, updated_at FROM agent_global_pause WHERE id = 1"
)

_SET_GLOBAL_PAUSE: LiteralString = """
    INSERT INTO agent_global_pause (id, paused, reason, updated_by, updated_at)
    VALUES (1, %(paused)s, %(reason)s, %(updated_by)s, CURRENT_TIMESTAMP)
    ON CONFLICT (id) DO UPDATE SET paused = EXCLUDED.paused, reason = EXCLUDED.reason,
        updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at
"""


async def global_pause(conn: AsyncConnection, settings: RuntimeSettings) -> GlobalPause:
    """The global pause as it is now: the setting, and the switch every replica shares."""
    cur = await conn.execute(GLOBAL_PAUSE_SWITCH)
    row = await cur.fetchone()
    if row is None:
        return GlobalPause(setting=settings.agents_paused, switch=False)
    paused, reason, updated_by, updated_at = row
    return GlobalPause(settings.agents_paused, bool(paused), reason, updated_by, updated_at)


async def set_global_pause(
    conn: AsyncConnection, settings: RuntimeSettings, *, paused: bool, reason: str | None, username: str
) -> GlobalPause:
    """Switch the global pause on or off (with REASON), as USERNAME. The AGENTS_PAUSED setting is not changed: while
    it is set, every agent stays paused whatever the switch says."""
    await conn.execute(
        _SET_GLOBAL_PAUSE, {"paused": paused, "reason": reason if paused else None, "updated_by": username}
    )
    return await global_pause(conn, settings)


# --- the breaker and the agent's pause (paused_reason) ---


async def pause(conn: AsyncConnection, agent: str, reason: str) -> bool:
    """Pause AGENT with REASON unless it is paused already; whether this paused it."""
    cur = await conn.execute(
        "UPDATE agent_definitions SET paused_reason = %s WHERE name = %s AND paused_reason IS NULL", (reason, agent)
    )
    return cur.rowcount > 0


async def resume(conn: AsyncConnection, agent: str) -> bool:
    """Clear AGENT's pause; whether it was paused. Its count of consecutive failures starts again from here."""
    cur = await conn.execute(
        "UPDATE agent_definitions SET paused_reason = NULL WHERE name = %s AND paused_reason IS NOT NULL", (agent,)
    )
    return cur.rowcount > 0


# The agent's last THRESHOLD runs that ended since its definition last changed (an edit or a resume: updated_at),
# not counting cancelled ones, test runs (an editor's draft, not the stored agent) or chat turns (a person's question
# that failed says little about the agent, and one person's failing turns must not pause the chat for everyone), all
# failed
_FAILING: LiteralString = """
    SELECT count(*) FILTER (WHERE status = 'failed'), count(*)
    FROM (
        SELECT r.status FROM agent_runs r JOIN agent_definitions d ON d.name = r.agent_name
        WHERE r.agent_name = %(agent)s AND r.finished_at IS NOT NULL AND r.finished_at >= d.updated_at
          AND r.trigger_type NOT IN ('test', 'chat')
          AND r.status IN ('succeeded', 'failed', 'skipped', 'budget_exceeded')
        ORDER BY r.finished_at DESC
        LIMIT %(threshold)s
    ) last
"""


async def trip_breaker_if_failing(conn: AsyncConnection, agent: str, threshold: int) -> bool:
    """Pause AGENT when its last THRESHOLD ended runs all failed; whether this paused it."""
    cur = await conn.execute(_FAILING, {"agent": agent, "threshold": threshold})
    row = await cur.fetchone()
    if row is None or row[1] < threshold or row[0] < threshold:
        return False
    return await pause(conn, agent, f"Paused after {threshold} failed runs in a row")


def budget_reason(spent: float, max_budget: float, duration: str) -> str:
    return f"Budget spent: ${spent:.2f} of ${max_budget:.2f} per {duration}"


# The agents whose ledger spend over their budget period has reached their budget (single-key mode)
_OVER_BUDGET: LiteralString = """
    WITH budgets AS (
        SELECT d.name,
               COALESCE((d.budget ->> 'max_budget')::numeric, %(default_budget)s) AS max_budget,
               COALESCE(d.budget ->> 'budget_duration', %(default_duration)s) AS duration
        FROM agent_definitions d
        WHERE d.paused_reason IS NULL
    )
    SELECT b.name, b.max_budget, b.duration, s.spent
    FROM budgets b
    CROSS JOIN LATERAL (
        SELECT COALESCE(sum(cost), 0) AS spent FROM agent_spend
        WHERE agent_name = b.name AND created_at > CURRENT_TIMESTAMP - make_interval(
            secs => substring(b.duration FROM '^[0-9]+')::numeric
                    * CASE right(b.duration, 1) WHEN 's' THEN 1 WHEN 'm' THEN 60 WHEN 'h' THEN 3600 ELSE 86400 END)
    ) s
    WHERE s.spent >= b.max_budget
"""


async def pause_spent_agents(conn: AsyncConnection, settings: RuntimeSettings) -> list[str]:
    """Single-key mode: pause every agent whose recorded spend over its budget period has reached its budget, with
    a reason saying so. Returns the agents it paused. (The claim skips them anyway, paused or not.)"""
    params = {"default_budget": settings.agent_max_budget, "default_duration": settings.agent_budget_duration}
    cur = await conn.execute(_OVER_BUDGET, params)
    paused = []
    for name, max_budget, duration, spent in await cur.fetchall():
        if await pause(conn, name, budget_reason(float(spent), float(max_budget), duration)):
            paused.append(name)
    return paused


async def hourly_allowance(
    conn: AsyncConnection, defn: AgentDefinition, settings: RuntimeSettings, trigger_type: str
) -> int | None:
    """How many more runs of DEFN the dispatcher may create for TRIGGER_TYPE in this hour under max_runs_per_hour
    (0: none). None: no cap (manual, batch and test runs; the cap is for trigger storms). Counts the agent's
    trigger-made runs (finding and file) created in the last hour, whatever their outcome."""
    if trigger_type in ("manual", "batch", "test", "chat"):
        return None
    cap = effective_limits(defn, settings).max_runs_per_hour
    cur = await conn.execute(
        "SELECT count(*) FROM agent_runs WHERE agent_name = %s "
        "AND trigger_type NOT IN ('manual', 'batch', 'test', 'chat') "
        "AND created_at > CURRENT_TIMESTAMP - interval '1 hour'",
        (defn.name,),
    )
    row = await cur.fetchone()
    return max(0, cap - (row[0] if row else 0))


_WAITING_COUNTS: LiteralString = "SELECT agent_name, waiting FROM agents.waiting_action_counts()"


async def approval_queue_holds(conn: AsyncConnection, settings: RuntimeSettings) -> dict[str, int]:
    """The agents whose approval queue is at web-api's cap (MCP_MAX_PENDING_ACTIONS), with how many writes each has
    waiting. The worker's claim keeps their queued runs queued (worker.py); one grouped query."""
    cur = await conn.execute(_WAITING_COUNTS)
    return {name: int(n) for name, n in await cur.fetchall() if n >= settings.mcp_max_pending_actions}
