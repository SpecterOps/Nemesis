"""The chat's records (plan §4.4, §10; D5.3, D5.4, D5.6): `chat_sessions` and `chat_messages`, a user's own.

- Every query runs in a transaction that names the user it acts for (`as_user`: SET LOCAL nemesis.chat_user_id). The
  schema's policies (infra/postgres/01-schema.sql, CHAT and THE AGENTS SERVICE) show nemesis_agents only that user's
  chats, and a chat's turns only with it; a transaction that names nobody sees no chat. The queries below also name
  the user, so a policy and a query would both have to be wrong for one user to see another's chat.
- A chat belongs to one project, as every run does: the project the user works in when it is created. Its turns run
  in that project only, and it is deleted with the project's data.
- `context`: the page a chat was opened from (a file or a finding), by kind and id; only that is told to the model.
- Each turn is stored with the turn's messages as Pydantic AI keeps them (ModelMessagesTypeAdapter), which later
  turns are given as the history. A failed turn is kept for display only.
- The totals (input and output tokens, cost) and the size of the last model request (`last_context_tokens`), which
  the chatbot's max_context_tokens is checked against before a turn (`context_limit`).
- `connectors_withheld`: set once a turn read untrusted content (D5.2, chat_turn.py), never cleared.
"""

import json
import time
from collections.abc import AsyncGenerator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from typing import Any, Literal, LiteralString
from uuid import UUID

import httpx
from agents.definitions import AgentDefinition
from agents.litellm_startup import litellm_auth_headers
from agents.settings import DEFAULT_CHAT_CONTEXT_TOKENS, LlmSettings
from psycopg import AsyncConnection
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic_ai.messages import ModelMessage, ModelMessagesTypeAdapter, ModelResponse, TextPart

CONTEXT_KINDS = ("file", "finding")
# The chat's limit when the chatbot's definition sets none and LiteLLM reports no input limit for its model (D5.6); the
# deployment's CHAT_DEFAULT_CONTEXT_TOKENS (ChatbotSettings) sets it
DEFAULT_MAX_CONTEXT_TOKENS = DEFAULT_CHAT_CONTEXT_TOKENS
MAX_MESSAGE_CHARS = 32_000  # one message a user sends
TITLE_CHARS = 80  # a chat's title: the start of its first message
MAX_SESSIONS_LISTED = 200


@asynccontextmanager
async def as_user(conn: AsyncConnection, user_id: UUID) -> AsyncGenerator[AsyncConnection]:
    """A transaction on CONN that acts for USER_ID: the chat tables show it that user's rows only."""
    async with conn.transaction():
        await conn.execute("SELECT set_config('nemesis.chat_user_id', %s, true)", (str(user_id),))
        yield conn


@dataclass(frozen=True)
class Session:
    id: UUID
    user_id: UUID
    project_id: UUID
    agent_name: str
    title: str
    context: dict[str, Any] | None
    from_session_id: UUID | None
    summary: str | None
    input_tokens: int
    output_tokens: int
    cost: Decimal
    cost_estimated: bool
    cost_incomplete: bool
    last_context_tokens: int
    connectors_withheld: bool
    connectors_withheld_at: datetime | None
    connectors_withheld_reason: str | None
    created_at: datetime
    updated_at: datetime

    def view(self) -> dict[str, Any]:
        """The chat as the routes answer it (no summary text: it is the model's, and the first turn's prompt)."""
        return {
            "id": str(self.id),
            "project_id": str(self.project_id),
            "title": self.title,
            "context": self.context,
            "from_session_id": str(self.from_session_id) if self.from_session_id else None,
            "from_summary": self.summary is not None,
            "totals": totals_view(self.input_tokens, self.output_tokens, self.cost, self),
            "last_context_tokens": self.last_context_tokens,
            "connectors_withheld": withheld_view(self),
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        }


def totals_view(input_tokens: int, output_tokens: int, cost: Decimal | float, flags: Any) -> dict[str, Any]:
    return {
        "input_tokens": int(input_tokens),
        "output_tokens": int(output_tokens),
        "cost": float(cost),
        "cost_estimated": bool(flags.cost_estimated),
        "cost_incomplete": bool(flags.cost_incomplete),
    }


def withheld_view(session: Session) -> dict[str, Any] | None:
    if not session.connectors_withheld:
        return None
    at = session.connectors_withheld_at
    return {"at": at.isoformat() if at else None, "reason": session.connectors_withheld_reason}


_SESSION_COLUMNS: LiteralString = """
    id, user_id, project_id, agent_name, title, context, from_session_id, summary, input_tokens, output_tokens, cost,
    cost_estimated, cost_incomplete, last_context_tokens, connectors_withheld, connectors_withheld_at,
    connectors_withheld_reason, created_at, updated_at
"""


def _session(row: dict[str, Any]) -> Session:
    return Session(**row)


def check_context(raw: Any) -> dict[str, Any] | None:
    """A chat's page context as stored: {"kind": "file", "id": <object_id>} or {"kind": "finding", "id": <number>};
    None for none. ValueError naming what is wrong."""
    if raw is None:
        return None
    if not isinstance(raw, dict) or set(raw) != {"kind", "id"}:
        raise ValueError('context must be {"kind": "file" | "finding", "id": ...}')
    kind, value = raw["kind"], raw["id"]
    if kind == "file":
        try:
            return {"kind": "file", "id": str(UUID(str(value)))}
        except ValueError as e:
            raise ValueError("a file context's id is the file's object_id") from e
    if kind == "finding":
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError("a finding context's id is the finding's number")
        return {"kind": "finding", "id": value}
    raise ValueError(f"context kind must be one of {', '.join(CONTEXT_KINDS)}")


MAX_LABEL_CHARS = 120


def context_label(name: Any) -> str | None:
    """A short label for a chat's page context (a file's or finding's name): one line, at most MAX_LABEL_CHARS;
    None when there is none."""
    if not isinstance(name, str):
        return None
    label = " ".join(name.split())
    if len(label) > MAX_LABEL_CHARS:
        label = label[: MAX_LABEL_CHARS - 1] + "…"
    return label or None


_INSERT_SESSION: LiteralString = (
    """
    INSERT INTO chat_sessions (user_id, project_id, agent_name, title, context, from_session_id, summary,
                               connectors_withheld, connectors_withheld_at, connectors_withheld_reason)
    VALUES (%(user_id)s, %(project_id)s, %(agent_name)s, %(title)s, %(context)s, %(from_session_id)s, %(summary)s,
            %(withheld)s, CASE WHEN %(withheld)s THEN CURRENT_TIMESTAMP END, %(withheld_reason)s)
    RETURNING """  # noqa: S608  # literal parts
    + _SESSION_COLUMNS
)


async def create_session(
    conn: AsyncConnection,
    user_id: UUID,
    project_id: UUID,
    *,
    agent_name: str,
    context: dict[str, Any] | None = None,
    title: str = "",
    from_session_id: UUID | None = None,
    summary: str | None = None,
    withheld_reason: str | None = None,
) -> Session:
    """A new chat of USER_ID in PROJECT_ID. WITHHELD_REASON: it starts with its connectors withheld (a chat started
    from a summary of one whose connectors were withheld: the summary carries what that chat read)."""
    params = {
        "user_id": user_id,
        "project_id": project_id,
        "agent_name": agent_name,
        "title": title[:TITLE_CHARS],
        "context": Jsonb(context) if context is not None else None,
        "from_session_id": from_session_id,
        "summary": summary,
        "withheld": withheld_reason is not None,
        "withheld_reason": withheld_reason,
    }
    async with as_user(conn, user_id), conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(_INSERT_SESSION, params)
        row = await cur.fetchone()
    assert row is not None
    return _session(row)


async def get_session(conn: AsyncConnection, user_id: UUID, session_id: UUID) -> Session | None:
    """USER_ID's chat SESSION_ID, or None (another user's chat is not found either)."""
    async with as_user(conn, user_id), conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(
            "SELECT " + _SESSION_COLUMNS + " FROM chat_sessions WHERE id = %s AND user_id = %s",  # noqa: S608
            (session_id, user_id),
        )
        row = await cur.fetchone()
    return _session(row) if row else None


async def list_sessions(
    conn: AsyncConnection, user_id: UUID, project_ids: list[UUID], *, limit: int = 50, offset: int = 0
) -> list[Session]:
    """USER_ID's chats in PROJECT_IDS, the most recently used first."""
    async with as_user(conn, user_id), conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(
            "SELECT "  # noqa: S608  # literal parts
            + _SESSION_COLUMNS
            + " FROM chat_sessions WHERE user_id = %s AND project_id = ANY(%s) "
            "ORDER BY updated_at DESC, id LIMIT %s OFFSET %s",
            (user_id, project_ids, max(1, min(limit, MAX_SESSIONS_LISTED)), max(0, offset)),
        )
        rows = await cur.fetchall()
    return [_session(row) for row in rows]


# A turn of the chat SESSION waiting or running (a chat's turn is created running; queued is for completeness)
TURN_IN_FLIGHT: LiteralString = """
    EXISTS (SELECT 1 FROM agent_runs r WHERE r.trigger_type = 'chat' AND r.status IN ('queued', 'running')
            AND r.input ->> 'session_id' = %(session)s)
"""


async def turn_running(conn: AsyncConnection, user_id: UUID, session_id: UUID) -> bool:
    """Whether a turn of USER_ID's chat SESSION_ID is queued or running."""
    async with as_user(conn, user_id):
        cur = await conn.execute("SELECT id FROM chat_sessions WHERE id = %s AND user_id = %s", (session_id, user_id))
        if await cur.fetchone() is None:  # not this user's chat
            return False
        cur = await conn.execute("SELECT " + TURN_IN_FLIGHT, {"session": str(session_id)})  # noqa: S608
        row = await cur.fetchone()
    return bool(row and row[0])


# A turn of the chat SESSION in flight: its run, running (the turn's input names its chat)
TURN_RUNNING: LiteralString = """
    EXISTS (SELECT 1 FROM agent_runs r WHERE r.trigger_type = 'chat' AND r.status = 'running'
            AND r.input ->> 'session_id' = %(session)s)
"""


async def delete_session(conn: AsyncConnection, user_id: UUID, session_id: UUID) -> bool | None:
    """Delete USER_ID's chat SESSION_ID, and the runs of its turns (their tool calls record what was asked). None
    while a turn of it is running; False when there is no such chat."""
    async with as_user(conn, user_id):
        cur = await conn.execute(
            "SELECT id FROM chat_sessions WHERE id = %s AND user_id = %s FOR UPDATE", (session_id, user_id)
        )
        if await cur.fetchone() is None:
            return False
        cur = await conn.execute("SELECT " + TURN_RUNNING, {"session": str(session_id)})  # noqa: S608
        row = await cur.fetchone()
        if row and row[0]:
            return None
        await conn.execute(
            "DELETE FROM agent_runs WHERE trigger_type = 'chat' AND status <> 'running' AND (id IN "
            "(SELECT run_id FROM chat_messages WHERE session_id = %(session)s AND run_id IS NOT NULL) "
            "OR input ->> 'session_id' = %(session_text)s)",
            {"session": session_id, "session_text": str(session_id)},
        )
        await conn.execute("DELETE FROM chat_sessions WHERE id = %s AND user_id = %s", (session_id, user_id))
    return True


_MESSAGES: LiteralString = """
    SELECT sequence, status, message, reply, model_messages, tools, usage, error_code, error, run_id, created_at
    FROM chat_messages WHERE session_id = %s ORDER BY sequence
"""


async def messages(
    conn: AsyncConnection,
    user_id: UUID,
    session_id: UUID,
    steps: Callable[[Any, Any, str, str], tuple[list[dict[str, Any]], str]] | None = None,
) -> list[dict[str, Any]]:
    """The turns of USER_ID's chat SESSION_ID, in order, as they are shown: what was asked, the answer, the tools
    called (name and a short summary of the arguments), the turn's usage, and a failed turn's error. `reply` is all the
    text of the turn. With STEPS (chat_steps.turn_steps) each turn also has `steps` (its tool calls and working notes in
    order) and `answer` (the text after the last tool call)."""
    async with as_user(conn, user_id), conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(_MESSAGES, (session_id,))
        rows = await cur.fetchall()
    turns = []
    for row in rows:
        turn = {
            **{k: v for k, v in row.items() if k != "model_messages"},
            "reply": reply_text(row["model_messages"], row["reply"]),
            "run_id": str(row["run_id"]) if row["run_id"] else None,
            "created_at": row["created_at"].isoformat(),
        }
        if steps is not None:
            turn["steps"], turn["answer"] = steps(row["model_messages"], row["tools"], row["reply"], row["status"])
        turns.append(turn)
    return turns


async def history(conn: AsyncConnection, user_id: UUID, session_id: UUID) -> tuple[list[ModelMessage], int]:
    """The model messages of the succeeded turns of USER_ID's chat SESSION_ID, in order (the next turn's history), and
    how many turns it has (failed ones included)."""
    async with as_user(conn, user_id):
        cur = await conn.execute(
            "SELECT status, model_messages FROM chat_messages WHERE session_id = %s ORDER BY sequence", (session_id,)
        )
        rows = await cur.fetchall()
    stored: list[Any] = []
    for status, model_messages in rows:
        if status == "succeeded":
            stored.extend(model_messages)
    return ModelMessagesTypeAdapter.validate_python(stored), len(rows)


def reply_segments(messages: list[ModelMessage]) -> str:
    """All the text the model wrote in MESSAGES, as the live stream shows it: one segment per model response (its text
    parts as they are), the segments joined by a blank line, empty ones left out. Tool calls, tool results and the
    prompts are not text the model wrote, and are never in it."""
    segments = [
        "".join(p.content for p in m.parts if isinstance(p, TextPart)) for m in messages if isinstance(m, ModelResponse)
    ]
    return "\n\n".join(s for s in segments if s.strip())


def reply_text(stored: Any, fallback: str) -> str:
    """The reply to show for a turn: all the text of its STORED model messages (reply_segments), or FALLBACK (the
    stored reply) when they cannot be read or hold no text (a failed turn keeps none)."""
    try:
        text = reply_segments(ModelMessagesTypeAdapter.validate_python(stored or []))
    except Exception:  # an unreadable history: show what was stored with the turn
        return fallback
    return text or fallback


def dump_messages(new_messages: list[ModelMessage]) -> list[Any]:
    """A turn's new messages as stored (JSON)."""
    return json.loads(ModelMessagesTypeAdapter.dump_json(new_messages))


_WITHHOLD: LiteralString = """
    UPDATE chat_sessions SET connectors_withheld = TRUE, connectors_withheld_at = CURRENT_TIMESTAMP,
        connectors_withheld_reason = %s
    WHERE id = %s AND user_id = %s AND NOT connectors_withheld
"""


async def withhold_connectors(conn: AsyncConnection, user_id: UUID, session_id: UUID, reason: str) -> bool:
    """Withhold the connector tools of USER_ID's chat SESSION_ID for the rest of it (D5.2), saying why; whether this
    did (False: already withheld)."""
    async with as_user(conn, user_id):
        cur = await conn.execute(_WITHHOLD, (reason, session_id, user_id))
        return cur.rowcount > 0


@dataclass
class TurnRecord:
    """A finished turn, as record_turn stores it."""

    message: str
    status: str  # succeeded or failed
    reply: str
    tools: list[dict[str, Any]]
    model_messages: list[Any]
    usage: dict[str, Any]
    run_id: UUID | None
    input_tokens: int
    output_tokens: int
    cost: float
    cost_estimated: bool
    cost_incomplete: bool
    last_context_tokens: int | None  # None: no model request was made
    error_code: str | None = None
    error: str | None = None


_RECORD_TURN: LiteralString = """
    WITH s AS (
        UPDATE chat_sessions SET
            input_tokens = input_tokens + %(input_tokens)s,
            output_tokens = output_tokens + %(output_tokens)s,
            cost = cost + %(cost)s,
            cost_estimated = cost_estimated OR %(cost_estimated)s,
            cost_incomplete = cost_incomplete OR %(cost_incomplete)s,
            last_context_tokens = COALESCE(%(last_context_tokens)s, last_context_tokens),
            title = CASE WHEN title = '' THEN %(title)s ELSE title END,
            updated_at = CURRENT_TIMESTAMP
        WHERE id = %(session)s AND user_id = %(user)s
        RETURNING id, project_id
    )
    INSERT INTO chat_messages (session_id, project_id, sequence, status, message, reply, tools, model_messages,
                               usage, error_code, error, run_id)
    SELECT s.id, s.project_id,
           COALESCE((SELECT max(sequence) FROM chat_messages WHERE session_id = %(session)s), 0) + 1,
           %(status)s, %(message)s, %(reply)s, %(tools)s, %(model_messages)s, %(usage)s, %(error_code)s, %(error)s,
           %(run_id)s
    FROM s
    RETURNING sequence
"""


async def record_turn(conn: AsyncConnection, user_id: UUID, session_id: UUID, turn: TurnRecord) -> int | None:
    """Store TURN as the next turn of USER_ID's chat SESSION_ID and add what it spent to the chat's totals. Returns its
    sequence number, or None when the chat is gone (deleted meanwhile)."""
    params = {
        "session": session_id,
        "user": user_id,
        "input_tokens": turn.input_tokens,
        "output_tokens": turn.output_tokens,
        "cost": Decimal(str(turn.cost)),
        "cost_estimated": turn.cost_estimated,
        "cost_incomplete": turn.cost_incomplete,
        "last_context_tokens": turn.last_context_tokens,
        "title": " ".join(turn.message.split())[:TITLE_CHARS],
        "status": turn.status,
        "message": turn.message,
        "reply": turn.reply,
        "tools": Jsonb(turn.tools),
        "model_messages": Jsonb(turn.model_messages),
        "usage": Jsonb(turn.usage),
        "error_code": turn.error_code,
        "error": turn.error,
        "run_id": turn.run_id,
    }
    async with as_user(conn, user_id):
        cur = await conn.execute(_RECORD_TURN, params)
        row = await cur.fetchone()
    return row[0] if row else None


# --- the model: its input limit and price, as LiteLLM reports them ---


@dataclass(frozen=True)
class ModelInfo:
    """What LiteLLM's /model/info says of a model alias (None: not known): the most input tokens a request may have
    (the smallest of its deployments), and the price of an input and an output token (the dearest)."""

    max_input_tokens: int | None = None
    input_cost_per_token: float | None = None
    output_cost_per_token: float | None = None


MODEL_INFO_TTL_SECONDS = 300.0
MODEL_INFO_TIMEOUT_SECONDS = 5.0
_model_info_cache: dict[str, tuple[float, ModelInfo]] = {}

HttpFactory = Callable[[], httpx.AsyncClient]


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float) or value < 0:
        return None
    return float(value)


def parse_model_info(model: str, data: Any) -> ModelInfo:
    """MODEL's ModelInfo from /model/info's answer DATA."""
    limits: list[int] = []
    inputs: list[float] = []
    outputs: list[float] = []
    for entry in data.get("data", []) if isinstance(data, dict) else []:
        if not isinstance(entry, dict) or entry.get("model_name") != model:
            continue
        info = entry.get("model_info")
        if not isinstance(info, dict):
            continue
        limit = _number(info.get("max_input_tokens"))
        if limit is not None and limit >= 1:
            limits.append(int(limit))
        for key, found in (("input_cost_per_token", inputs), ("output_cost_per_token", outputs)):
            cost = _number(info.get(key))
            if cost is not None:
                found.append(cost)
    return ModelInfo(
        max_input_tokens=min(limits) if limits else None,
        input_cost_per_token=max(inputs) if inputs else None,
        output_cost_per_token=max(outputs) if outputs else None,
    )


async def model_info(model: str, llm: LlmSettings, http: HttpFactory | None = None) -> ModelInfo:
    """MODEL's ModelInfo from LiteLLM, kept for MODEL_INFO_TTL_SECONDS. It needs LiteLLM's admin key (as the batch
    preview's prices do); without one, or when LiteLLM can't be read, nothing is known. Never raises."""
    now = time.monotonic()
    cached = _model_info_cache.get(model)
    if cached is not None and now - cached[0] < MODEL_INFO_TTL_SECONDS:
        return cached[1]
    info = ModelInfo()
    if llm.litellm_admin_key:
        make = http or (lambda: httpx.AsyncClient(timeout=MODEL_INFO_TIMEOUT_SECONDS, trust_env=False))
        try:
            async with make() as client:
                response = await client.get(
                    llm.litellm_api_url.rstrip("/") + "/model/info",
                    headers=litellm_auth_headers(llm.litellm_admin_key),
                )
            if response.status_code == 200:
                info = parse_model_info(model, response.json())
        except (TimeoutError, httpx.HTTPError, ValueError):
            info = ModelInfo()
    _model_info_cache[model] = (now, info)
    return info


def context_limit_source(
    defn: AgentDefinition, info: ModelInfo, default: int = DEFAULT_MAX_CONTEXT_TOKENS
) -> tuple[int, Literal["definition", "gateway", "setting"]]:
    """The chat's limit on the size of one model request (D5.6) and where it comes from: the chatbot's
    max_context_tokens ("definition"), else the model's input limit as LiteLLM reports it ("gateway"), else DEFAULT
    (the CHAT_DEFAULT_CONTEXT_TOKENS setting: "setting")."""
    if defn.limits.max_context_tokens is not None:
        return defn.limits.max_context_tokens, "definition"
    if info.max_input_tokens:
        return info.max_input_tokens, "gateway"
    return default, "setting"


def context_limit(defn: AgentDefinition, info: ModelInfo, default: int = DEFAULT_MAX_CONTEXT_TOKENS) -> int:
    """The chat's limit on the size of one model request (context_limit_source's number)."""
    return context_limit_source(defn, info, default)[0]
