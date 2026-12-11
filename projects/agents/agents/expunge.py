"""POST /internal/projects/expunge on agents: housekeeping expunges a project (common.project_expunge). Agents drops
the project's finding triage workflows (agents.triage_tracking) and its scratch files.

The route is internal: only agents' own Dapr sidecar may call it (the app token, APP_API_TOKEN), and agents' Dapr
configuration admits housekeeping."""

from collections.abc import Callable
from uuid import UUID

import asyncpg
from agents.triage_tracking import TRIAGE_WORKFLOW
from common.db import get_postgres_connection_str
from common.project_expunge import asyncpg_project_state, expunge_router
from common.workflows.project_cancel import cancel_project_workflows
from dapr.ext.workflow.aio import DaprWorkflowClient
from fastapi import APIRouter, HTTPException

_pool: asyncpg.Pool | None = None


async def get_pool() -> asyncpg.Pool:
    """A small pool for the route, opened on first use (agents otherwise reads the database through psycopg)."""
    global _pool
    if _pool is None:
        _pool = await asyncpg.create_pool(get_postgres_connection_str(), min_size=0, max_size=2)
    return _pool


async def close_pool() -> None:
    global _pool
    if _pool is not None:
        await _pool.close()
        _pool = None


def router(workflow_client: Callable[[], DaprWorkflowClient | None]) -> APIRouter:
    async def project_state(project_id: UUID) -> str | None:
        pool = await get_pool()
        return await asyncpg_project_state(lambda: pool)(project_id)

    async def cancel_workflows(project_id: UUID) -> int:
        client = workflow_client()
        if client is None:
            raise HTTPException(status_code=503, detail="Not ready")
        return await cancel_project_workflows(await get_pool(), client, project_id, [TRIAGE_WORKFLOW])

    return expunge_router(project_state, cancel_workflows)
