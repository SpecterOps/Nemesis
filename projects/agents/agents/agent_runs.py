"""A file's AI jobs (summarize, extract credentials, analyze .NET, translate), recorded while they run.

Each job is started from the file page and runs in the background here; its result arrives as a transform. So that
the page can also show a job that is still running or that failed (and why), each run is recorded as an `agent_run`
transform of the file the page shows: status `running` from the request, then `failed` with what went wrong, or
deleted once the job stored its result. One record per file and agent: a new run replaces the last one's.
"""

import asyncio
from collections.abc import Awaitable, Iterator
from datetime import UTC, datetime
from typing import Any, LiteralString, cast
from uuid import NAMESPACE_URL, UUID, uuid4, uuid5

import httpx
import psycopg
import structlog
from common.db import get_postgres_connection_str
from common.helpers import jsonb_dumps
from pydantic_ai.exceptions import ModelAPIError, ModelHTTPError, UsageLimitExceeded

logger = structlog.get_logger(__name__)

AGENT_RUN_TYPE = "agent_run"

# What each job is called in messages to the user
AGENT_JOBS = {
    "text_summarizer": "summarization",
    "llm_credential_analysis": "credential extraction",
    "dotnet_analysis": ".NET analysis",
    "translate": "translation",
}

_NAMESPACE = uuid5(NAMESPACE_URL, "nemesis:agent_run")


def agent_run_id(object_id: UUID, agent: str) -> UUID:
    """The transform object ID of a file's record of AGENT's last run."""
    return uuid5(_NAMESPACE, f"{object_id}:{agent}")


# A job reads a file's text: the file itself, or its extracted_text transform. Record the run on the file (the page
# shows that file's transforms as they change, not those of its extracted text)
_SHOWN_FILE: LiteralString = """
    SELECT object_id FROM transforms WHERE transform_object_id = %s AND type = 'extracted_text' LIMIT 1
"""

_UPSERT_RUN: LiteralString = """
    INSERT INTO transforms (object_id, type, transform_object_id, metadata, module_name)
    VALUES (%s, %s, %s, %s, %s)
    ON CONFLICT (object_id, transform_object_id) DO UPDATE
        SET type = EXCLUDED.type, metadata = EXCLUDED.metadata, updated_at = CURRENT_TIMESTAMP
"""

_DELETE_RUN: LiteralString = "DELETE FROM transforms WHERE object_id = %s AND transform_object_id = %s"


async def _execute(query: LiteralString, params: tuple[Any, ...], object_id: UUID) -> None:
    conninfo = await asyncio.to_thread(get_postgres_connection_str)
    async with await psycopg.AsyncConnection.connect(conninfo) as conn:
        cur = await conn.execute(_SHOWN_FILE, (object_id,))
        row = await cur.fetchone()
        shown = cast(UUID, row[0]) if row else object_id
        await conn.execute(query, (shown, *params))


async def record_run(object_id: UUID, agent: str, run_id: str, status: str, **fields: str | None) -> None:
    """Record AGENT's run RUN_ID on OBJECT_ID's file as STATUS (running, failed), with FIELDS (message, details)."""
    metadata = {
        "agent": agent,
        "run_id": run_id,
        "status": status,
        "updated_at": datetime.now(UTC).isoformat(),
        **{k: v for k, v in fields.items() if v},
    }
    await _execute(
        _UPSERT_RUN,
        (
            AGENT_RUN_TYPE,
            agent_run_id(object_id, agent),
            jsonb_dumps(metadata, column="transforms.metadata", object_id=object_id),
            f"agents:{agent}",
        ),
        object_id,
    )


async def clear_run(object_id: UUID, agent: str) -> None:
    """Remove the record of AGENT's run on OBJECT_ID's file: its result is there now."""
    await _execute(_DELETE_RUN, (agent_run_id(object_id, agent),), object_id)


def _causes(error: BaseException) -> Iterator[BaseException]:
    seen: set[int] = set()
    current: BaseException | None = error
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        yield current
        current = current.__cause__ or current.__context__


def failure_result(agent: str, error: BaseException) -> dict:
    """A task's result for ERROR: what went wrong in plain words (`error`) and the exception (`details`)."""
    job = AGENT_JOBS.get(agent, "AI job")
    details = f"{type(error).__name__}: {error}"
    for cause in _causes(error):
        if isinstance(cause, UsageLimitExceeded):
            return _failed(f"The {job} stopped: it used up its token limit.", details)
        # pydantic-ai's error for an HTTP refusal, or the LLM client's own (it raises those it stopped retrying)
        status = (
            cause.status_code
            if isinstance(cause, ModelHTTPError)
            else cause.response.status_code
            if isinstance(cause, httpx.HTTPStatusError)
            else None
        )
        if status is not None:
            if status in (401, 403):
                message = (
                    f"The {job} failed: the LLM provider refused the request's credentials. Check that an LLM "
                    "provider and its API key are configured."
                )
            elif status == 429:
                message = (
                    f"The {job} failed: the LLM provider is rate limiting requests or out of quota. Try again later."
                )
            elif status >= 500:
                message = f"The {job} failed: the LLM provider had an error (HTTP {status}). Try again later."
            else:
                message = f"The {job} failed: the LLM provider rejected the request (HTTP {status})."
            return _failed(message, details)
        if isinstance(cause, ModelAPIError | httpx.TransportError):
            return _failed(f"The {job} failed: the LLM service couldn't be reached. Try again later.", details)
    return _failed(f"The {job} failed.", details)


def _failed(message: str, details: str) -> dict:
    return {"success": False, "error": message, "details": details}


def new_run_id() -> str:
    return str(uuid4())


async def run_agent_job(agent: str, object_id: UUID, run_id: str, job: Awaitable[dict]) -> None:
    """Run JOB (a task returning {success, error?, details?}) and record how it ended: its record goes once it
    succeeded, else it shows as failed. Every failure is logged."""
    try:
        result = await job
    except Exception as e:
        logger.exception("AI job raised", agent=agent, object_id=object_id, run_id=run_id)
        result = failure_result(agent, e)
    try:
        if result.get("success"):
            logger.info("AI job completed", agent=agent, object_id=object_id, run_id=run_id)
            await clear_run(object_id, agent)
            return
        message = str(result.get("error") or f"The {AGENT_JOBS.get(agent, 'AI job')} failed.")
        details = result.get("details")
        logger.error("AI job failed", agent=agent, object_id=object_id, run_id=run_id, error=message, details=details)
        await record_run(object_id, agent, run_id, "failed", message=message, details=str(details) if details else None)
    except Exception:
        logger.exception("Could not record how an AI job ended", agent=agent, object_id=object_id, run_id=run_id)
