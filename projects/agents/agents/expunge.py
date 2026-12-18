"""POST /internal/projects/expunge on agents: housekeeping expunges a project (common.project_expunge). Agents
cancels the project's queued and running runs (a running one stops at its next step; the rows themselves are deleted
with the project's data) and drops its scratch files.

The route is internal: only agents' own Dapr sidecar may call it (the app token, APP_API_TOKEN), and agents' Dapr
configuration admits housekeeping."""

from uuid import UUID

import asyncpg
from agents import metrics, runs
from agents.database import agents_connection_str
from common.db import create_pool
from common.project_expunge import asyncpg_project_state, expunge_router
from fastapi import APIRouter

_pool: asyncpg.Pool | None = None

# A closed project takes no new run or batch (the schema's fence); the ones it has are ended here. No cancel handler
# runs: nothing more goes out about a project whose data is being deleted.
_CANCEL_RUNS = """
    UPDATE agent_runs SET status = 'cancelled', finished_at = CURRENT_TIMESTAMP
    WHERE project_id = $1 AND status IN ('queued', 'running')
    RETURNING agent_name, trigger_type
"""
_CANCEL_BATCHES = "UPDATE agent_batches SET status = 'cancelled' WHERE project_id = $1 AND status = 'running'"
_RUNS_LEFT = "SELECT count(*) FROM agent_runs WHERE project_id = $1 AND status IN ('queued', 'running')"


async def get_pool() -> asyncpg.Pool:
    """A small pool for the route, opened on first use (agents otherwise reads the database through psycopg)."""
    global _pool
    if _pool is None:
        _pool = await create_pool(agents_connection_str(), min_size=0, max_size=2)
    return _pool


async def close_pool() -> None:
    global _pool
    if _pool is not None:
        await _pool.close()
        _pool = None


async def cancel_project_runs(project_id: UUID) -> int:
    """Cancel PROJECT_ID's queued and running runs and its running batches; returns how many runs are still queued
    or running (none, unless one was created meanwhile)."""
    pool = await get_pool()
    async with pool.acquire() as conn:
        for cancelled in await conn.fetch(_CANCEL_RUNS, project_id):
            metrics.record_finished(cancelled["agent_name"], runs.CANCELLED, cancelled["trigger_type"])
        await conn.execute(_CANCEL_BATCHES, project_id)
        return await conn.fetchval(_RUNS_LEFT, project_id)


def router() -> APIRouter:
    async def project_state(project_id: UUID) -> str | None:
        pool = await get_pool()
        return await asyncpg_project_state(lambda: pool)(project_id)

    return expunge_router(project_state, cancel_project_runs)
