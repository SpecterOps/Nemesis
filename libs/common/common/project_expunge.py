"""A service's part in expunging a project.

When housekeeping expunges a project it asks each service that runs workflows or keeps temporary files to drop what it
holds of the project: POST /internal/projects/expunge (through Dapr service invocation; each service's Dapr
configuration admits housekeeping for that route only, and the route admits only the service's own sidecar, by the
app token, APP_API_TOKEN, each service's own). The service terminates and purges the project's workflow
instances (common.workflows.project_cancel.cancel_project_workflows), removes the project's scratch directory
(common.scratch) and anything else it keeps per project, and answers with what is left. Housekeeping asks again until
nothing is, and once more to verify.

The route acts only on a project that is no longer active (one housekeeping has claimed): asked about an active
project it refuses (409), so it can't be used to disrupt a project in use.
"""

from collections.abc import Awaitable, Callable
from datetime import timedelta
from pathlib import Path
from uuid import UUID

import asyncpg
import urllib3
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from .auth.deps import internal, require_sidecar
from .dapr_auth import dapr_api_headers
from .logger import get_logger
from .scratch import SCRATCH_ROOT, project_scratch_exists, remove_project_scratch

logger = get_logger(__name__)

EXPUNGE_ROUTE = "/internal/projects/expunge"

# An expunge that has failed this many runs, or is this late, is a problem: housekeeping logs it as an error, and
# holders of system:Read see it in a banner (web-api GET /system/project-expunges)
FAILING_AFTER_ATTEMPTS = 12
OVERDUE_AFTER = timedelta(hours=24)


class ExpungeRequest(BaseModel):
    project: str
    project_id: UUID


class ExpungeResult(BaseModel):
    """What the service still holds of the project (all zero / false: nothing)."""

    workflows: int = 0  # workflow instances not yet purged
    scratch: bool = False  # temporary files left


# The project's (id, state), or None when there is no such project
ProjectState = Callable[[str], Awaitable[tuple[UUID, str] | None]]
# Cancels the project's workflows; returns how many are left
CancelWorkflows = Callable[[str], Awaitable[int]]
# Removes whatever else the service keeps of the project; returns True when something is left
RemoveOther = Callable[[str, UUID], Awaitable[bool]]


def expunge_router(
    project_state: ProjectState,
    cancel_workflows: CancelWorkflows | None = None,
    remove_other: RemoveOther | None = None,
    scratch_root: Path = SCRATCH_ROOT,
) -> APIRouter:
    """The router a service mounts to serve EXPUNGE_ROUTE."""
    router = APIRouter()

    # Only the service's own sidecar (its app token), also in a service without the Authenticator
    @router.post(EXPUNGE_ROUTE, include_in_schema=False, dependencies=[Depends(require_sidecar)])
    @internal
    async def expunge_project(request: ExpungeRequest) -> ExpungeResult:
        found = await project_state(request.project)
        if found is None or found[0] != request.project_id:
            raise HTTPException(status_code=404, detail="No such project")
        if found[1] == "active":
            raise HTTPException(status_code=409, detail="The project is active")
        result = ExpungeResult()
        if cancel_workflows is not None:
            result.workflows = await cancel_workflows(request.project)
        remove_project_scratch(request.project_id, scratch_root)
        result.scratch = project_scratch_exists(request.project_id, scratch_root)
        if remove_other is not None:
            result.scratch = await remove_other(request.project, request.project_id) or result.scratch
        logger.info(
            "Dropped what this service held of an expunged project",
            project_id=str(request.project_id),
            workflows_left=result.workflows > 0,
            scratch_left=result.scratch,
        )
        return result

    return router


def asyncpg_project_state(pool_getter: Callable[[], asyncpg.Pool | None]) -> ProjectState:
    """A ProjectState that reads the projects table through an asyncpg pool (POOL_GETTER returns it)."""

    async def state(project: str) -> tuple[UUID, str] | None:
        pool = pool_getter()
        if pool is None:
            raise HTTPException(status_code=503, detail="Not ready")
        async with pool.acquire() as conn:
            row = await conn.fetchrow("SELECT id, state FROM projects WHERE name = $1", project)
        return None if row is None else (row["id"], row["state"])

    return state


class ExpungeCallError(Exception):
    """A service did not answer the expunge request (down, refused, or an answer that can't be read)."""


_http = urllib3.PoolManager(num_pools=1, maxsize=4, timeout=urllib3.Timeout(connect=5, read=300), retries=False)


def invoke_expunge(app_id: str, project: str, project_id: UUID, dapr_http_port: int) -> ExpungeResult:
    """(blocking) Ask APP_ID, through this service's Dapr sidecar, to drop what it holds of the project."""
    url = f"http://localhost:{dapr_http_port}/v1.0/invoke/{app_id}/method{EXPUNGE_ROUTE}"
    try:
        response = _http.request(
            "POST", url, json={"project": project, "project_id": str(project_id)}, headers=dapr_api_headers()
        )
    except urllib3.exceptions.HTTPError as e:
        raise ExpungeCallError(f"{app_id} can't be reached") from e
    if response.status != 200:
        raise ExpungeCallError(f"{app_id} answered {response.status}")
    try:
        return ExpungeResult.model_validate_json(response.data)
    except ValueError as e:
        raise ExpungeCallError(f"{app_id}'s answer can't be read") from e
