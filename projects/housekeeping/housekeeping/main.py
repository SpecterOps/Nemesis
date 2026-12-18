import asyncio
import re
import time
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from uuid import UUID

import asyncpg
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger
from common.auth.deps import require_sidecar
from common.data_registry import STORES, StoreKind, project_tables
from common.db import create_pool, get_postgres_connection_str
from common.db_auth import dapr_state_table
from common.env_hints import warn_unknown_env
from common.logger import get_logger
from common.project_expunge import (
    FAILING_AFTER_ATTEMPTS,
    OVERDUE_AFTER,
    ExpungeCallError,
    ExpungeResult,
    invoke_expunge,
)
from common.rabbitmq import ManagementError, RabbitMQManagement, get_rabbitmq_auth_header
from common.storage import StorageS3
from fastapi import Depends, FastAPI
from fastapi.responses import JSONResponse, PlainTextResponse
from housekeeping.settings import Settings, get_settings
from prometheus_client import Gauge, generate_latest
from pydantic import BaseModel

logger = get_logger(__name__)

# Data has no expiration of its own: it lives as long as its project. A project's raw data is expunged once its
# retention has run out (ends_at + raw_retention_days), and whatever was classed as retained after the longer
# retained_retention_days. projects.state records the steps that can't be undone:
#   active -> expunging_raw -> raw_expunged -> expunging_retained -> expunged

# The tables that hold project data come from common.data_registry, which a test keeps complete against the schema.
# Rows are deleted by their project_id column, in the registry's order; project_keys has a step of its own.
PROJECT_TABLES = project_tables()
KEY_TABLES = project_tables(own_step=True)
ALL_PROJECT_TABLES = PROJECT_TABLES + KEY_TABLES

# Rows deleted per statement, so a large project never holds one long transaction
DELETE_BATCH_ROWS = 10_000

# The steps of an expunge, in order. Each can be run again safely; the one reached is stored in
# project_expunge_runs.step, so a run that stops (a restart, a failure) resumes there.
EXPUNGE_STEPS = ("cancel_workflows", "queues", "rows", "objects", "key", "scratch", "verify")
# What a finished and verified stage's row holds instead of a step
STEP_DONE = "done"

# The services that run a project's workflows or keep its temporary files: each serves common.project_expunge's route
EXPUNGE_SERVICES = ("web-api", "file-enrichment", "document-conversion", "decompiler-service")
LLM_EXPUNGE_SERVICES = ("agents",)  # deployed only with the LLM services
MOUNTED_EXPUNGE_SERVICES = ("folder-watcher",)  # deployed only with the mounted container folder

# A queue that is consumed must be seen empty after the project was claimed: everything queued for the project before
# then has been delivered (and dropped by its consumer). Checked every QUEUE_POLL_SECONDS for up to QUEUE_WAIT_SECONDS.
QUEUE_WAIT_SECONDS = 300
QUEUE_POLL_SECONDS = 5

# Objects are deleted until two listings of the project's prefix, OBJECT_SETTLE_SECONDS apart, find nothing (an
# upload that was in flight when the project was claimed lands in between). At most OBJECT_ROUNDS listings per run.
OBJECT_SETTLE_SECONDS = 60
OBJECT_ROUNDS = 5

# A project whose expunge has failed this many runs, or is a day overdue, is reported as an error (and shown to
# holders of system:Read in the web interface)
ALERT_ATTEMPTS = FAILING_AFTER_ATTEMPTS
ALERT_OVERDUE = OVERDUE_AFTER

# Global variables
scheduler = AsyncIOScheduler()
is_initialized = False
# Created at startup (lifespan): StorageS3 reads its credentials from Dapr, which isn't available at import time.
storage: StorageS3 | None = None
background_tasks = set()
db_pool = None
# One cleanup at a time: the scheduled run and a triggered one must not expunge the same project concurrently
_cleanup_lock = asyncio.Lock()
# ...and one across every replica (and the overlap of a rolling update): a session advisory lock. Its key is two
# integers, so it can't be taken for one of the per-project locks (_lock_key, a single bigint)
CLEANUP_LOCK = (0x4E454D, 1)
# How often a wipe that found a run in progress tries again (a wipe waits; a scheduled run skips its turn)
CLEANUP_LOCK_RETRY_SECONDS = 5
# Cleanup counts as stalled once its last success is older than three schedule intervals plus this: a run that
# expunges a large project takes a while, and a run skipped while another holds the lock is not a failure
STALE_GRACE = timedelta(hours=1)


class StepIncomplete(Exception):
    """A step could not finish this run (something is left, or a service did not answer); the next run retries it.
    The name of the subclass is what is recorded (project_expunge_runs.last_error_class)."""


class WorkflowsRemain(StepIncomplete): ...


class QueuesBusy(StepIncomplete): ...


class QueuesUnreachable(StepIncomplete): ...


class ServiceUnanswered(StepIncomplete): ...


class ObjectsRemain(StepIncomplete): ...


class ScratchRemains(StepIncomplete): ...


class DataRemains(StepIncomplete): ...


async def get_db_pool():
    """Get the global database connection pool."""
    global db_pool
    if db_pool is None:
        raise RuntimeError("Database pool not initialized")
    return db_pool


def _storage() -> StorageS3:
    if storage is None:
        raise RuntimeError("Storage not initialized")
    return storage


async def claim_due_projects() -> None:
    """Start the expunge of every project whose retention has run out. Claiming can't be undone: from here the
    project's dates can no longer be changed (web-api refuses), it takes no data (the database's fence, and object
    uploads need the project's key, which a claimed project no longer gives out) and its data is deleted."""
    pool = await get_db_pool()
    async with pool.acquire() as conn:
        raw = await conn.fetch(
            """
            UPDATE projects SET state = 'expunging_raw'
            WHERE state = 'active' AND ends_at + make_interval(days => raw_retention_days) <= now()
            RETURNING id
            """
        )
        retained = await conn.fetch(
            """
            UPDATE projects SET state = 'expunging_retained'
            WHERE state = 'raw_expunged' AND ends_at + make_interval(days => retained_retention_days) <= now()
            RETURNING id
            """
        )
    for record in raw:
        logger.info("Project retention ended: expunging its data", project_id=str(record["id"]))
    for record in retained:
        logger.info("Project retained-data retention ended: expunging the rest", project_id=str(record["id"]))


async def get_projects_in_state(state: str) -> list[asyncpg.Record]:
    """The ids of the projects in a stored state."""
    pool = await get_db_pool()
    async with pool.acquire() as conn:
        return await conn.fetch("SELECT id FROM projects WHERE state = $1 ORDER BY created_at, id", state)


# --- rows ---


async def delete_project_rows(project_id: UUID | None, tables: tuple[str, ...] = PROJECT_TABLES) -> int | None:
    """
    Delete a project's rows (every project's when ``project_id`` is None) from TABLES, in batches.

    Returns the number of rows deleted, or None if a table failed (the rest are still attempted).
    """
    pool = await get_db_pool()
    deleted = 0
    failed = False
    for table in tables:
        try:
            while True:
                async with pool.acquire() as conn:
                    result = await conn.execute(
                        f"DELETE FROM {table} WHERE ctid = ANY (ARRAY("  # noqa: S608  # constant names
                        f"SELECT ctid FROM {table} WHERE $1::uuid IS NULL OR project_id = $1 LIMIT $2))",
                        project_id,
                        DELETE_BATCH_ROWS,
                    )
                batch = int(result.split()[-1])
                deleted += batch
                if batch < DELETE_BATCH_ROWS:
                    break
        except Exception:
            logger.exception(message="Error deleting project rows", table=table)
            failed = True
    return None if failed else deleted


async def vacuum_tables(tables: tuple[str, ...]) -> None:
    """Reclaim the space of deleted rows, so they stop lingering in the tables' files (best effort)."""
    pool = await get_db_pool()
    for table in tables:
        try:
            async with pool.acquire() as conn:
                await conn.execute(f"VACUUM (ANALYZE) {table}")
        except Exception:
            logger.warning("Could not vacuum a table after deleting project rows", table=table)


async def tables_with_rows(project_id: UUID) -> list[str]:
    """The project-data tables that still hold a row of the project: the check that a deletion reached everything."""
    pool = await get_db_pool()
    remaining = []
    async with pool.acquire() as conn:
        for table in ALL_PROJECT_TABLES:
            if await conn.fetchval(f"SELECT EXISTS (SELECT 1 FROM {table} WHERE project_id = $1)", project_id):  # noqa: S608
                remaining.append(table)
    return remaining


# --- the services' part: workflows and scratch files ---


def expunge_services() -> tuple[str, ...]:
    settings = get_settings()
    return (
        EXPUNGE_SERVICES
        + (LLM_EXPUNGE_SERVICES if settings.llm_enabled else ())
        + (MOUNTED_EXPUNGE_SERVICES if settings.enable_mounted_containers else ())
    )


async def ask_services(project_id: UUID) -> dict[str, ExpungeResult]:
    """Ask every service to drop what it holds of the project; their answers say what is left. A service that doesn't
    answer fails the step (it is asked again on the next run)."""
    port = get_settings().dapr_http_port
    answers: dict[str, ExpungeResult] = {}
    for app_id in expunge_services():
        try:
            answers[app_id] = await asyncio.to_thread(invoke_expunge, app_id, project_id, port)
        except ExpungeCallError as e:
            raise ServiceUnanswered(str(e)) from e
    return answers


def _dapr_state_pattern(project_id: UUID) -> str:
    # Workflow instance IDs carry the project's ID (common.workflows.tracking_service), and so does every key Dapr
    # stores their state under
    return f"%{project_id}%"


async def dapr_state_rows(project_id: UUID) -> bool:
    pool = await get_db_pool()
    async with pool.acquire() as conn:
        return bool(
            await conn.fetchval(
                f"SELECT EXISTS (SELECT 1 FROM {dapr_state_table()} WHERE key LIKE $1)",  # noqa: S608 (a constant)
                _dapr_state_pattern(project_id),
            )
        )


async def step_cancel_workflows(project_id: UUID) -> None:
    answers = await ask_services(project_id)
    if any(answer.workflows for answer in answers.values()):
        raise WorkflowsRemain("a service still has workflows of the project")
    # Backstop: whatever state the workflows' owners left behind
    pool = await get_db_pool()
    async with pool.acquire() as conn:
        await conn.execute(
            f"DELETE FROM {dapr_state_table()} WHERE key LIKE $1",  # noqa: S608 (a constant)
            _dapr_state_pattern(project_id),
        )


# --- queues ---


async def _management() -> RabbitMQManagement:
    return RabbitMQManagement(await get_rabbitmq_auth_header())


def _drain_queues(mq: RabbitMQManagement, project_id: UUID) -> None:
    """(blocking) Remove the project's messages from the queues nobody consumes (dead letters, a stopped service's),
    and wait until each consumed queue has been seen empty."""
    mq.ensure_dlq_policy()
    busy: set[str] = set()
    for queue in mq.queues():
        if queue.is_dead_letter or queue.consumers == 0:
            removed = mq.drain_project(queue, project_id)
            if removed:
                logger.info("Removed an expunged project's queued messages", project_id=str(project_id), count=removed)
        elif queue.messages:
            busy.add(queue.name)
    deadline = time.monotonic() + QUEUE_WAIT_SECONDS
    while busy:
        for name in list(busy):
            queue = mq.queue(name)
            if queue is None or queue.messages == 0:
                busy.discard(name)
            elif queue.consumers == 0:
                mq.drain_project(queue, project_id)
                busy.discard(name)
        if busy and time.monotonic() >= deadline:
            raise QueuesBusy("a consumed queue was not seen empty")
        if busy:
            time.sleep(QUEUE_POLL_SECONDS)


async def step_queues(project_id: UUID) -> None:
    try:
        await asyncio.to_thread(_drain_queues, await _management(), project_id)
    except ManagementError as e:
        raise QueuesUnreachable(str(e)) from e


def _queued_messages(mq: RabbitMQManagement, project_id: UUID) -> bool:
    """(blocking) Whether a queue nobody consumes still holds a message of the project."""
    return any(
        mq.count_project_messages(queue, project_id)
        for queue in mq.queues()
        if queue.is_dead_letter or queue.consumers == 0
    )


# --- the other steps ---


async def step_rows(project_id: UUID) -> None:
    if await delete_project_rows(project_id) is None:
        raise DataRemains("a table could not be deleted from")
    await vacuum_tables(PROJECT_TABLES)


async def step_objects(project_id: UUID) -> None:
    """Delete everything under the project's prefix until two listings OBJECT_SETTLE_SECONDS apart find nothing."""
    empty_listings = 0
    for round_num in range(OBJECT_ROUNDS):
        deleted, failed = await _storage().delete_project_objects(project_id)
        if failed:
            raise ObjectsRemain("some objects could not be deleted")
        if deleted:
            logger.info("Deleted the project's stored objects", project_id=str(project_id), count=deleted)
        empty_listings = 0 if deleted else empty_listings + 1
        if empty_listings == 2:
            return
        if round_num < OBJECT_ROUNDS - 1:
            await asyncio.sleep(OBJECT_SETTLE_SECONDS)
    raise ObjectsRemain("objects kept appearing under the project's prefix")


async def step_key(project_id: UUID) -> None:
    """Destroy the project's object key: whatever copy of its objects is left anywhere can't be read any more."""
    if await delete_project_rows(project_id, KEY_TABLES) is None:
        raise DataRemains("the project's key could not be deleted")


async def step_scratch(project_id: UUID) -> None:
    answers = await ask_services(project_id)
    if any(answer.scratch for answer in answers.values()):
        raise ScratchRemains("a service still has scratch files of the project")
    if any(answer.workflows for answer in answers.values()):
        raise WorkflowsRemain("a service still has workflows of the project")


# Every store of project data outside the tables (common.data_registry.STORES), and how to tell that nothing of a
# project is left in it. A test keeps this complete.
async def _objects_left(project_id: UUID) -> bool:
    return await _storage().project_has_objects(project_id)


async def _workflow_state_left(project_id: UUID) -> bool:
    if await dapr_state_rows(project_id):
        return True
    return any(answer.workflows for answer in (await ask_services(project_id)).values())


async def _queued_left(project_id: UUID) -> bool:
    try:
        return await asyncio.to_thread(_queued_messages, await _management(), project_id)
    except ManagementError as e:
        raise QueuesUnreachable(str(e)) from e


async def _scratch_left(project_id: UUID) -> bool:
    return any(answer.scratch for answer in (await ask_services(project_id)).values())


STORE_CHECKS: dict[StoreKind, Callable[[UUID], Awaitable[bool]]] = {
    StoreKind.OBJECTS: _objects_left,
    StoreKind.WORKFLOW_STATE: _workflow_state_left,
    StoreKind.QUEUES: _queued_left,
    StoreKind.SCRATCH: _scratch_left,
}


async def stores_with_data(project_id: UUID) -> list[str]:
    """Every table and store that still holds something of the project (empty: the expunge reached everything)."""
    left = list(await tables_with_rows(project_id))
    for store in STORES:
        if await STORE_CHECKS[store.kind](project_id):
            left.append(store.kind.value)
    return left


async def step_verify(project_id: UUID) -> None:
    left = await stores_with_data(project_id)
    if left:
        logger.error("Project data is left after its expunge; retrying", project_id=str(project_id), stores=left)
        raise DataRemains("data of the project is left")


STEPS: dict[str, Callable[[UUID], Awaitable[None]]] = {
    "cancel_workflows": step_cancel_workflows,
    "queues": step_queues,
    "rows": step_rows,
    "objects": step_objects,
    "key": step_key,
    "scratch": step_scratch,
    "verify": step_verify,
}


# --- the run record ---


async def start_attempt(project_id: UUID, stage: str) -> asyncpg.Record:
    """Count the attempt and return the run (its step, attempts and when the stage was due)."""
    pool = await get_db_pool()
    async with pool.acquire() as conn:
        return await conn.fetchrow(
            """
            WITH run AS (
                INSERT INTO project_expunge_runs (project_id, stage, attempts, step) VALUES ($1, $2, 1, $3)
                ON CONFLICT (project_id, stage) DO UPDATE SET attempts = project_expunge_runs.attempts + 1
                RETURNING step, attempts
            )
            SELECT run.step, run.attempts,
                   CASE WHEN $2 = 'raw' THEN l.raw_expunge_at ELSE l.retained_expunge_at END AS due_at
            FROM run, project_lifecycle l WHERE l.id = $1
            """,
            project_id,
            stage,
            EXPUNGE_STEPS[0],
        )


async def record_step(project_id: UUID, stage: str, step: str) -> None:
    pool = await get_db_pool()
    async with pool.acquire() as conn:
        await conn.execute(
            "UPDATE project_expunge_runs SET step = $3 WHERE project_id = $1 AND stage = $2", project_id, stage, step
        )


async def record_failure(project_id: UUID, stage: str, error_class: str) -> None:
    """Only the kind of failure is kept: a message could carry file names or paths."""
    try:
        pool = await get_db_pool()
        async with pool.acquire() as conn:
            await conn.execute(
                "UPDATE project_expunge_runs SET last_error_class = $3 WHERE project_id = $1 AND stage = $2",
                project_id,
                stage,
                error_class,
            )
    except Exception:
        logger.exception(message="Error recording the expunge failure")


async def finish_stage(project_id: UUID, stage: str, expunging: str, done: str) -> None:
    """Record the stage as verified and move the project on, together."""
    pool = await get_db_pool()
    async with pool.acquire() as conn, conn.transaction():
        await conn.execute(
            "UPDATE project_expunge_runs SET finished_at = now(), verified_at = now(), last_error_class = NULL, "
            "step = $3 WHERE project_id = $1 AND stage = $2",
            project_id,
            stage,
            STEP_DONE,
        )
        await conn.execute("UPDATE projects SET state = $3 WHERE id = $1 AND state = $2", project_id, expunging, done)


def _lock_key(project_id: UUID) -> int:
    """The advisory lock that keeps two housekeeping runs (or replicas) off the same project."""
    return int.from_bytes(project_id.bytes[:8], "big", signed=True)


async def expunge_project(project_id: UUID, stage: str) -> bool:
    """
    Delete everything a project holds, for one stage ('raw' or 'retained'), step by step (EXPUNGE_STEPS), and record
    the stage as verified once every table and store reports nothing of the project left. No data is classed as
    retained yet, so the retained stage runs the same steps over whatever appeared after the raw one.

    A step that can't finish stops the run; the next run resumes at that step.

    Returns True once the stage is finished and verified.
    """
    expunging, done = ("expunging_raw", "raw_expunged") if stage == "raw" else ("expunging_retained", "expunged")
    # Logs name a project by its id: names can identify a client
    pid = str(project_id)
    pool = await get_db_pool()
    async with pool.acquire() as lock_conn:
        if not await lock_conn.fetchval("SELECT pg_try_advisory_lock($1)", _lock_key(project_id)):
            logger.info("Project expunge already running elsewhere", project_id=pid, stage=stage)
            return False
        try:
            run = await start_attempt(project_id, stage)
            step = run["step"] if run["step"] in EXPUNGE_STEPS else EXPUNGE_STEPS[0]
            try:
                for name in EXPUNGE_STEPS[EXPUNGE_STEPS.index(step) :]:
                    await STEPS[name](project_id)
                    following = EXPUNGE_STEPS[EXPUNGE_STEPS.index(name) + 1 :]
                    if following:
                        await record_step(project_id, stage, following[0])
                await finish_stage(project_id, stage, expunging, done)
            except Exception as e:
                await record_failure(project_id, stage, type(e).__name__)
                _report_failure(e, run, pid, stage)
                return False
        finally:
            await lock_conn.execute("SELECT pg_advisory_unlock($1)", _lock_key(project_id))
    logger.info("Project expunge finished and verified", project_id=pid, stage=stage)
    return True


def _report_failure(error: Exception, run: asyncpg.Record, project_id: str, stage: str) -> None:
    """A failed run is retried on the next; one that keeps failing, or is a day late, is an error to look at."""
    overdue = run["due_at"] is not None and datetime.now(UTC) - run["due_at"] > ALERT_OVERDUE
    if run["attempts"] >= ALERT_ATTEMPTS or overdue:
        logger.error(
            "Project expunge keeps failing; its data is still stored",
            error_class=type(error).__name__,
            attempts=run["attempts"],
            overdue=overdue,
            project_id=project_id,
            stage=stage,
        )
    elif isinstance(error, StepIncomplete):
        logger.warning(
            "Project expunge incomplete; retrying on the next run",
            error_class=type(error).__name__,
            project_id=project_id,
            stage=stage,
        )
    else:
        logger.error("Error expunging project", error_class=type(error).__name__, project_id=project_id, stage=stage)


# --- agents and MCP actions -----------------------------------------------------------------------------------------
# Agent runs, batches and MCP actions are project data: they are deleted with their project like every other row
# (common.data_registry). These rules trim, meanwhile, what would otherwise only grow until then. They use
# DEFAULT_EXPIRATION_DAYS: a row is kept that long after it finished or was decided.

# A run's statuses once it is over; queued and running ones are never deleted here
_FINAL_RUN_STATUSES = ("succeeded", "failed", "cancelled", "budget_exceeded", "skipped")
# An MCP action's statuses once it was decided; pending and awaiting_upload ones expire on their own (web-api)
_DECIDED_ACTION_STATUSES = ("executed", "failed", "rejected", "expired", "denied")
# What a stripped action's summary reads (the column is NOT NULL, and its text was written from the arguments)
EXPIRED_SUMMARY = "[expired]"
# Spend is kept at least this long, and longer when an agent's budget_duration is longer
MIN_SPEND_RETENTION = timedelta(days=30)


def _retention_cutoff() -> datetime:
    """Rows that ended before this are trimmed: DEFAULT_EXPIRATION_DAYS ago."""
    return datetime.now(UTC) - timedelta(days=get_settings().default_expiration_days)


async def delete_expired_agent_runs() -> bool:
    """
    Delete agent runs about no file or finding (a source, text) once they have been over for DEFAULT_EXPIRATION_DAYS,
    then the batches left without runs or (with no unfinished run) older than that. A run about a file or finding goes
    with it (foreign keys), and every run and batch of a project with the project.

    A run's age counts from finished_at, or created_at for a run that ended without starting (cancelled while
    queued). Deleting a run clears mcp_actions.agent_run_id and its children's parent_run_id (foreign keys); deleting a
    batch only detaches its runs (batch_id NULL), which then follow their own rule. Unfinished runs (queued, running)
    are never deleted here.

    Returns:
        bool: True if successful, False otherwise.
    """
    cutoff = _retention_cutoff()
    try:
        pool = await get_db_pool()
        async with pool.acquire() as conn:
            async with conn.transaction():
                runs = await conn.fetch(
                    """
                    DELETE FROM agent_runs
                    WHERE object_id IS NULL AND finding_id IS NULL
                      AND status = ANY($2::text[])
                      AND COALESCE(finished_at, created_at) < $1
                    RETURNING id
                    """,
                    cutoff,
                    list(_FINAL_RUN_STATUSES),
                )
                batches = await conn.fetch(
                    """
                    DELETE FROM agent_batches b
                    WHERE NOT EXISTS (SELECT 1 FROM agent_runs r WHERE r.batch_id = b.id)
                       OR (b.created_at < $1
                           AND NOT EXISTS (SELECT 1 FROM agent_runs r
                                           WHERE r.batch_id = b.id AND r.status IN ('queued', 'running')))
                    RETURNING id
                    """,
                    cutoff,
                )
        logger.info("Deleted expired agent runs and batches", runs=len(runs), batches=len(batches), cutoff=cutoff)
        return True
    except Exception:
        logger.exception(message="Error deleting expired agent runs")
        return False


async def strip_expired_mcp_actions() -> bool:
    """
    Clear the content of MCP actions decided more than DEFAULT_EXPIRATION_DAYS ago, keeping the record until the
    project's data is deleted.

    An action's content (arguments, summary, decision note, result, error, downstream_ref) can hold text derived from
    the project's files, so it is cleared; who asked (user, principal and credential kind, client, agent), the
    tool, policy, status, project, who decided and every time are kept. content_expired_at marks it, once. Age counts
    from the decision (decided_at, else executed_at, else created_at). Pending and awaiting_upload actions are never
    touched, nor are those of a project whose data is being deleted (its rows can't change any more, and go with it).

    Returns:
        bool: True if successful, False otherwise.
    """
    cutoff = _retention_cutoff()
    try:
        pool = await get_db_pool()
        async with pool.acquire() as conn:
            stripped = await conn.fetch(
                """
                UPDATE mcp_actions
                SET arguments = '{}'::jsonb, summary = $3, decision_note = NULL, result = NULL, error = NULL,
                    downstream_ref = NULL, content_expired_at = now()
                WHERE content_expired_at IS NULL
                  AND status = ANY($2::text[])
                  AND COALESCE(decided_at, executed_at, created_at) < $1
                  AND project_id IN (SELECT p.id FROM projects p WHERE p.state = 'active')
                RETURNING id
                """,
                cutoff,
                list(_DECIDED_ACTION_STATUSES),
                EXPIRED_SUMMARY,
            )
        logger.info("Cleared the content of expired MCP actions", actions=len(stripped), cutoff=cutoff)
        return True
    except Exception:
        logger.exception(message="Error clearing expired MCP actions")
        return False


async def delete_expired_chats() -> bool:
    """
    Delete chats whose last turn was more than CHAT_RETENTION_DAYS ago, with the agent runs of their turns.

    A chat's age counts from chat_sessions.updated_at (its last turn). Its messages go with it (foreign key), and
    first the runs its messages point to, once they are over (queued and running ones are kept). A chat with a turn in
    progress (a queued or running chat run, which no message names yet: the run's input holds the session id) is
    skipped, and so is a chat of a project whose data is being deleted (it goes with the project). 0 keeps chats until
    the project's data is deleted.

    Returns:
        bool: True if successful, False otherwise.
    """
    days = get_settings().chat_retention_days
    if days <= 0:
        return True
    cutoff = datetime.now(UTC) - timedelta(days=days)
    try:
        pool = await get_db_pool()
        async with pool.acquire() as conn:
            async with conn.transaction():
                sessions = await conn.fetch(
                    """
                    SELECT s.id FROM chat_sessions s
                    WHERE s.updated_at < $1
                      AND s.project_id IN (SELECT p.id FROM projects p WHERE p.state = 'active')
                      AND NOT EXISTS (
                          SELECT 1 FROM chat_messages m JOIN agent_runs r ON r.id = m.run_id
                          WHERE m.session_id = s.id AND r.status IN ('queued', 'running'))
                      AND NOT EXISTS (
                          SELECT 1 FROM agent_runs r
                          WHERE r.trigger_type = 'chat' AND r.status IN ('queued', 'running')
                            AND r.input->>'session_id' = s.id::text)
                    FOR UPDATE OF s
                    """,
                    cutoff,
                )
                ids = [row["id"] for row in sessions]
                runs = await conn.fetch(
                    """
                    DELETE FROM agent_runs
                    WHERE id IN (SELECT m.run_id FROM chat_messages m
                                 WHERE m.session_id = ANY($1::uuid[]) AND m.run_id IS NOT NULL)
                      AND status = ANY($2::text[])
                    RETURNING id
                    """,
                    ids,
                    list(_FINAL_RUN_STATUSES),
                )
                await conn.execute("DELETE FROM chat_sessions WHERE id = ANY($1::uuid[])", ids)
        logger.info("Deleted expired chats", chats=len(ids), runs=len(runs), cutoff=cutoff)
        return True
    except Exception:
        logger.exception(message="Error deleting expired chats")
        return False


_DURATION = re.compile(r"^\s*(\d+)\s*(s|m|h|d|w|mo)\s*$")
_DURATION_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 7 * 86400, "mo": 30 * 86400}


def parse_budget_duration(value: object) -> timedelta | None:
    """A LiteLLM budget_duration ("30d", "12h", "1mo", ...) as a timedelta, or None for anything else."""
    if not isinstance(value, str):
        return None
    match = _DURATION.match(value)
    if not match:
        return None
    return timedelta(seconds=int(match.group(1)) * _DURATION_UNITS[match.group(2)])


def spend_retention(durations: list[object]) -> timedelta:
    """How long spend rows are kept: the longest budget_duration among the agents, and never under 30 days."""
    parsed = [d for d in (parse_budget_duration(v) for v in durations) if d is not None]
    return max([MIN_SPEND_RETENTION, *parsed])


async def trim_agent_spend() -> bool:
    """
    Delete agent_spend rows older than the longest budget_duration of any agent (at least 30 days).

    Spend holds no content and names no project, and is the record per-agent budgets are enforced from, so it is
    trimmed by age alone and kept by the deployment reset: deleting data must not reset an agent's spend.

    Returns:
        bool: True if successful, False otherwise.
    """
    try:
        pool = await get_db_pool()
        async with pool.acquire() as conn:
            rows = await conn.fetch("SELECT budget->>'budget_duration' AS duration FROM agent_definitions")
            durations = [r["duration"] for r in rows if r["duration"] is not None]
            unreadable = sorted({d for d in durations if parse_budget_duration(d) is None})
            if unreadable:
                logger.warning("Ignoring budget durations that can't be read", durations=unreadable)
            retention = spend_retention(durations)
            deleted = await conn.fetch(
                "DELETE FROM agent_spend WHERE created_at < $1 RETURNING id", datetime.now(UTC) - retention
            )
        logger.info("Trimmed agent spend", rows=len(deleted), retention_days=retention.days)
        return True
    except Exception:
        logger.exception(message="Error trimming agent spend")
        return False


async def trim_agent_records() -> None:
    """The retention rules above, each on its own: one that fails is logged and tried again on the next run."""
    await delete_expired_agent_runs()
    await delete_expired_chats()
    await strip_expired_mcp_actions()
    await trim_agent_spend()


_WIPE_ROUNDS = 3
_WIPE_ROUND_DELAY = 20


async def wipe_everything() -> None:
    """Delete the data of every project (the deployment reset), agent runs, batches and MCP actions included, whatever
    their state. Projects, their keys, users, settings, the agents' definitions and what they spent stay."""
    # Objects written after this point (uploads arriving during the job) are never swept.
    job_started = datetime.now(UTC)

    # Several rounds, to catch what in-flight processing writes after the first
    for round_num in range(_WIPE_ROUNDS):
        rows = await delete_project_rows(None)
        logger.info("Wipe round complete", round=round_num, clean=rows is not None)
        if round_num < _WIPE_ROUNDS - 1:
            await asyncio.sleep(_WIPE_ROUND_DELAY)

    # Every object stored before the job started, whatever its project, recorded in a row or not
    swept, sweep_failed = await _storage().delete_objects_modified_before(job_started)
    logger.info("Swept stored objects", deleted=swept, failed=sweep_failed)


def stale_after(schedule: str, now: datetime | None = None) -> timedelta:
    """How old the last successful cleanup may get under SCHEDULE (crontab) before cleanup counts as stalled: three
    of its longest intervals, plus STALE_GRACE."""
    trigger = CronTrigger.from_crontab(schedule, timezone=UTC)
    fire = trigger.get_next_fire_time(None, now or datetime.now(UTC))
    times = [fire]
    for _ in range(4):
        fire = trigger.get_next_fire_time(fire, fire)
        if fire is None:
            break
        times.append(fire)
    interval = max((b - a for a, b in zip(times, times[1:], strict=False)), default=timedelta(days=1))
    return 3 * interval + STALE_GRACE


# The columns note_run sets for each event: when it happened, and for a failure the kind of error (never its message:
# it could carry data)
_RUN_EVENTS = {
    # At startup: the row exists from then on, so a cleanup that never succeeds is seen as stalled too
    "registered": (),
    "started": ("last_started_at",),
    "succeeded": ("last_succeeded_at",),
    "failed": ("last_failed_at", "last_error_class"),
}


async def note_run(event: str, error_class: str | None = None) -> None:
    """Record in housekeeping_status that a cleanup run started, succeeded or failed (EVENT). A failure to record is
    only logged: it must not stop the cleanup."""
    columns = _RUN_EVENTS[event]
    values = ["now()", "$1"][: len(columns)]
    args = (error_class,) if event == "failed" else ()
    # "registered" only makes the row (first_seen_at); a row already there stays as it is
    on_conflict = f"DO UPDATE SET {', '.join(f'{c} = EXCLUDED.{c}' for c in columns)}" if columns else "DO NOTHING"
    try:
        pool = await get_db_pool()
        async with pool.acquire() as conn:
            await conn.execute(
                f"INSERT INTO housekeeping_status (id{''.join(', ' + c for c in columns)}) "  # noqa: S608 (constants)
                f"VALUES (TRUE{''.join(', ' + v for v in values)}) ON CONFLICT (id) {on_conflict}",
                *args,
            )
    except Exception:
        logger.warning("Could not record the cleanup run", run_event=event)


async def cleanup_status() -> dict:
    """The freshness of cleanup, from housekeeping_status: the age of its last success (or, before any, of the row,
    made at startup), the age at which it counts as stalled (from this replica's own CLEANUP_SCHEDULE), and the last
    run's times. Raises when the database can't be read; LookupError when housekeeping has never started against this
    database."""
    pool = await get_db_pool()
    async with pool.acquire() as conn:
        row = await conn.fetchrow(
            "SELECT first_seen_at, last_started_at, last_succeeded_at, last_failed_at, last_error_class,"
            " now() AS now FROM housekeeping_status WHERE id"
        )
    if row is None:
        raise LookupError("housekeeping_status has no row")
    age = (row["now"] - (row["last_succeeded_at"] or row["first_seen_at"])).total_seconds()
    limit = int(stale_after(get_settings().cleanup_schedule, row["now"]).total_seconds())
    return {
        "last_started_at": row["last_started_at"],
        "last_succeeded_at": row["last_succeeded_at"],
        "last_failed_at": row["last_failed_at"],
        "last_error_class": row["last_error_class"],
        "age_seconds": max(age, 0.0),
        "stale_after_seconds": limit,
        "stale": age > limit,
    }


async def run_cleanup_job(wipe_all: bool = False):
    """
    Expunge the projects whose retention has run out, and carry on with any expunge already started.

    One run at a time across every replica (CLEANUP_LOCK): a scheduled run that finds another in progress skips its
    turn; a wipe waits for it. Each run's start, success or failure is recorded in housekeeping_status.

    Args:
        wipe_all: Delete every project's data instead, whatever its dates.
    """
    logger.info("Starting cleanup job", wipe_all=wipe_all)

    if not is_initialized or storage is None:
        logger.error("Cleanup job aborted - service not initialized")
        return

    async with _cleanup_lock:
        try:
            pool = await get_db_pool()
            # Held for the whole run: with a project's lock (expunge_project) and the work itself, a run holds up to
            # three of the pool's connections at once
            async with pool.acquire() as lock_conn:
                while not await lock_conn.fetchval("SELECT pg_try_advisory_lock($1, $2)", *CLEANUP_LOCK):
                    if not wipe_all:
                        logger.info("Cleanup skipped: another housekeeping run is in progress")
                        return
                    await asyncio.sleep(CLEANUP_LOCK_RETRY_SECONDS)
                try:
                    await _run_cleanup(wipe_all)
                finally:
                    await lock_conn.execute("SELECT pg_advisory_unlock($1, $2)", *CLEANUP_LOCK)
        except Exception:
            logger.exception(message="Error running cleanup job")


async def _run_cleanup(wipe_all: bool) -> None:
    await note_run("started")
    try:
        if wipe_all:
            await wipe_everything()
        else:
            await claim_due_projects()
            for state, stage in (("expunging_raw", "raw"), ("expunging_retained", "retained")):
                for record in await get_projects_in_state(state):
                    await expunge_project(record["id"], stage)
            await trim_agent_records()
    except Exception as e:
        logger.exception(message="Error running cleanup job")
        await note_run("failed", type(e).__name__)
        return
    await note_run("succeeded")
    logger.info("Cleanup completed!")


async def set_dead_letter_ttl() -> None:
    """Dead-lettered messages are data: RabbitMQ drops them after a week (common.rabbitmq.DLQ_POLICY)."""
    try:
        await asyncio.to_thread((await _management()).ensure_dlq_policy)
    except Exception:
        logger.warning("Could not set the dead-letter TTL policy; retrying with the next expunge")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifespan manager for FastAPI - handles startup and shutdown events"""
    global storage, scheduler, is_initialized, db_pool
    # Variables that look meant for this service but aren't read as written (typos, wrong case or underscores)
    warn_unknown_env(Settings, logger)

    try:
        logger.info("Initializing Housekeeping Service")

        # Initialize database connection pool
        db_pool = await create_pool(
            get_postgres_connection_str(),
            min_size=2,
            max_size=10,
            command_timeout=60,
        )
        logger.info("Database connection pool initialized", min_size=2, max_size=10)

        storage = StorageS3()
        await note_run("registered")

        cron_schedule = get_settings().cleanup_schedule  # CLEANUP_SCHEDULE (validated at startup)

        # Schedule the cleanup job using a cron trigger
        scheduler.add_job(
            run_cleanup_job,
            CronTrigger.from_crontab(cron_schedule),
            id="cleanup_job",
            replace_existing=True,
        )

        # Start the scheduler
        scheduler.start()
        task = asyncio.create_task(set_dead_letter_ttl())
        background_tasks.add(task)
        task.add_done_callback(background_tasks.discard)
        logger.info(
            "Scheduler started",
            cleanup_schedule=cron_schedule,
        )

        # Set initialization flag
        is_initialized = True

        yield

        # Cleanup on shutdown
        logger.info("Shutting down Housekeeping Service")

        # Shut down the scheduler
        if scheduler.running:
            scheduler.shutdown()
            logger.info("Scheduler shutdown")

        # Close database connection pool
        if db_pool:
            await db_pool.close()
            logger.info("Database connection pool closed")

    except Exception:
        logger.exception(message="Error during service initialization")
        raise


class CleanupRequest(BaseModel):
    # True deletes the data of every project (the deployment reset) instead of only the projects that are due
    all: bool = False


# Create FastAPI application with lifespan handler
app = FastAPI(
    title="Housekeeping Service",
    description="Service that expunges the data of projects whose retention has ended",
    version="0.1.0",
    lifespan=lifespan,
)


@app.api_route("/healthz", methods=["GET", "HEAD"])
async def healthcheck():
    """
    Health check endpoint for Docker healthcheck.
    """
    return {"status": "healthy"}


@app.get("/")
async def root():
    """
    Root endpoint that shows service information.
    """
    return {
        "name": "Housekeeping Service",
        "version": "0.1.0",
        "status": "operational",
        "description": "Service that expunges the data of projects whose retention has ended",
    }


CLEANUP_AGE = Gauge(
    "nemesis_housekeeping_cleanup_age_seconds",
    "Seconds since cleanup last succeeded (before any success: since housekeeping first started)",
)
CLEANUP_STALE_AFTER = Gauge(
    "nemesis_housekeeping_cleanup_stale_after_seconds",
    "The age at which cleanup counts as stalled: three schedule intervals plus an hour",
)


@app.get("/metrics")
async def metrics():
    """Prometheus metrics. The cleanup gauges are read from the database at each scrape, so every replica reports the
    same and a restart loses nothing. 503 when they can't be read, so the scrape fails rather than report old values."""
    try:
        status = await cleanup_status()
    except Exception:
        logger.warning("Could not read the cleanup status for metrics")
        return PlainTextResponse("cleanup status unavailable\n", status_code=503)
    CLEANUP_AGE.set(status["age_seconds"])
    CLEANUP_STALE_AFTER.set(status["stale_after_seconds"])
    return PlainTextResponse(generate_latest(), media_type="text/plain; version=0.0.4; charset=utf-8")


@app.get("/cleanup-status")
async def get_cleanup_status():
    """Whether cleanup is running on schedule (k8s/scripts/verify.sh): `stale` once its last success is older than
    `stale_after_seconds`. 503 when the status can't be read."""
    try:
        return await cleanup_status()
    except Exception:
        logger.warning("Could not read the cleanup status")
        return JSONResponse({"detail": "cleanup status unavailable"}, status_code=503)


# Only housekeeping's own sidecar (its app token, APP_API_TOKEN), which admits web-api alone: a container that reaches
# this port directly must not be able to delete every project's data
@app.post("/trigger-cleanup", dependencies=[Depends(require_sidecar)])
async def trigger_cleanup(request: CleanupRequest):
    """
    Run the cleanup job now instead of waiting for its schedule.

    Optional parameters:
    - all: delete the data of every project, whatever its dates
    """
    if not is_initialized:
        return {"message": "Service not initialized yet", "status": "error"}

    if request.all:
        logger.info("Triggering cleanup with 'all' option - will remove ALL files")

    task = asyncio.create_task(run_cleanup_job(request.all))
    background_tasks.add(task)
    task.add_done_callback(background_tasks.discard)

    return {"message": "Cleanup job triggered successfully", "mode": "all" if request.all else "projects"}


# Run this file directly for local testing
if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
