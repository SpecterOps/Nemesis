"""read_file's zip reads (a member listing, a member's bytes), done by the archive worker: web-api parses no archive.

Each call goes through Dapr service invocation to the worker's POST /internal/zip/list or /internal/zip/read
(common.worker_contracts: the request, the answer and its validators). web-api's own sidecar sends it, so the worker
knows the caller as web-api, and the worker's answer is validated before anything of it is shown.

The worker may be scaled to zero. A read first registers demand (an archive_worker_requests row for the project,
which public.archive_worker_demand() counts and which lets the worker fetch the project's object key from
/internal/object-keys), then waits up to START_WAIT_SECONDS for the worker to answer, and otherwise tells the caller
to try again shortly. The row is removed when the read ends; if that fails it expires on its own (DEMAND_SECONDS).

Nothing the worker writes reaches the tool's result outside its data block: a refusal is a code and a few typed,
bounded numbers (ArchiveCallError, no text), which web_api.mcp.tools.content words into its message.
"""

import asyncio
import time
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from datetime import timedelta
from typing import Any
from uuid import UUID, uuid4

import httpx
from common.dapr_auth import dapr_api_headers
from common.logger import get_logger
from common.worker_contracts.archive import (
    ArchiveCallError,
    ZipListRequest,
    ZipListResponse,
    ZipReadRequest,
    ZipReadResponse,
    validate_zip_list,
    validate_zip_read,
)
from common.worker_contracts.base import ContractViolation, StrictModel, parse_output
from common.worker_contracts.identity import ARCHIVE_WORKER_APP_ID, ZIP_LIST_METHOD, ZIP_READ_METHOD
from pydantic import BaseModel, ValidationError
from web_api.db import get_db_pool
from web_api.settings import get_settings

from mcp.server.mcpserver.exceptions import ToolError

logger = get_logger(__name__)

# How long a read waits for a worker that is not running yet (inside the MCP request's 60 seconds, with CALL_SECONDS)
START_WAIT_SECONDS = 20.0
RETRY_SECONDS = 1.0
# One call to a running worker: its own limit (ARCHIVE_ZIP_CALL_SECONDS, 30 by default) and a margin
CALL_SECONDS = 35.0
# A demand row lasts this long unless the read removes it: long enough for a worker started by a read that gave up
# waiting to still be there when the caller tries again
DEMAND_SECONDS = 120

DOWNLOAD_HINT = "Download it from the file's page in the web interface (or GET /api/files/{object_id}) instead."
STARTING = "The archive worker is starting; try again shortly."
UNAVAILABLE = "The archive worker could not read this zip just now; try again shortly."
BUSY = "The archive worker is busy with other reads; try again shortly."


class ArchiveRefusal(Exception):
    """The worker refused the read; ERROR says why (validated: a code and typed numbers only)."""

    def __init__(self, error: ArchiveCallError) -> None:
        super().__init__(error.code)
        self.error = error

    @property
    def code(self) -> str:
        return self.error.code


def _now() -> float:
    return time.monotonic()


def _worker_url(method: str) -> str:
    return f"http://localhost:{get_settings().dapr_http_port}/v1.0/invoke/{ARCHIVE_WORKER_APP_ID}/method/{method}"


async def _post(method: str, body: dict[str, Any]) -> httpx.Response:
    """POST BODY to the worker's METHOD through web-api's sidecar."""
    timeout = httpx.Timeout(CALL_SECONDS, connect=5.0)
    async with httpx.AsyncClient(timeout=timeout) as client:
        return await client.post(_worker_url(method), json=body, headers=dapr_api_headers())


def _refusal(response: httpx.Response) -> ArchiveCallError | None:
    """The worker's refusal in RESPONSE, or None when the body is not one (Dapr's own error: no worker reached)."""
    try:
        return ArchiveCallError.model_validate(response.json())
    except (ValueError, ValidationError):
        return None


def _add_demand(request_id: UUID, project_id: UUID) -> None:
    with get_db_pool().connection() as conn:
        conn.execute(
            "INSERT INTO archive_worker_requests (request_id, project_id, expires_at) VALUES (%s, %s, now() + %s)",
            (request_id, project_id, timedelta(seconds=DEMAND_SECONDS)),
        )


def _remove_demand(request_id: UUID) -> None:
    with get_db_pool().connection() as conn:
        conn.execute("DELETE FROM archive_worker_requests WHERE request_id = %s", (request_id,))


@asynccontextmanager
async def demand(project_id: UUID) -> AsyncGenerator[None]:
    """Archive-worker demand for PROJECT_ID while the block runs (see the module docstring)."""
    request_id = uuid4()
    try:
        await asyncio.to_thread(_add_demand, request_id, project_id)
    except Exception as e:
        logger.warning("Could not register archive worker demand", error=type(e).__name__)
        raise ToolError(UNAVAILABLE) from None
    try:
        yield
    finally:
        try:
            await asyncio.to_thread(_remove_demand, request_id)
        except Exception as e:  # noqa: BLE001 - it expires on its own
            logger.warning("Could not remove archive worker demand", error=type(e).__name__)


async def _call[Answer: StrictModel](method: str, request: BaseModel, answer: type[Answer]) -> Answer:
    """One read on the worker, waiting for a worker that is not running yet (inside a `demand` block). Raises
    ArchiveRefusal for a refusal, a ToolError when the worker is not there or its answer is refused."""
    give_up = _now() + START_WAIT_SECONDS
    body = request.model_dump(mode="json")
    while True:
        try:
            response = await _post(method, body)
        except httpx.TimeoutException:
            # CALL_SECONDS passed: a worker took the call and did not finish it in time
            raise ArchiveRefusal(ArchiveCallError(code="timed_out", call_seconds=int(CALL_SECONDS))) from None
        except httpx.TransportError as e:
            logger.warning("Could not reach the Dapr sidecar for an archive read", error=type(e).__name__)
            response = None
        if response is not None:
            if response.status_code == 200:
                try:
                    return parse_output(answer, response.json(), "answer")
                except (ContractViolation, ValueError) as e:
                    logger.warning("Refused the archive worker's answer", method=method, error=type(e).__name__)
                    raise ToolError(UNAVAILABLE) from None
            refusal = _refusal(response)
            if refusal is not None:
                if refusal.code == "busy":
                    raise ToolError(BUSY)
                raise ArchiveRefusal(refusal)
            # Not the worker's answer: Dapr could not deliver the call (no worker running yet)
        if _now() >= give_up:
            raise ToolError(STARTING)
        await asyncio.sleep(RETRY_SECONDS)


async def zip_list(project_id: UUID, object_id: UUID, offset: int, limit: int) -> ZipListResponse:
    request = ZipListRequest(project_id=project_id, object_id=object_id, offset=offset, limit=limit)
    response = await _call(ZIP_LIST_METHOD, request, ZipListResponse)
    try:
        validate_zip_list(request, response)
    except ContractViolation as e:
        logger.warning("Refused the archive worker's listing", violations=sorted(c.value for c in e.codes))
        raise ToolError(UNAVAILABLE) from None
    return response


async def zip_read(project_id: UUID, object_id: UUID, member: str, offset: int, length: int) -> ZipReadResponse:
    request = ZipReadRequest(project_id=project_id, object_id=object_id, member=member, offset=offset, length=length)
    response = await _call(ZIP_READ_METHOD, request, ZipReadResponse)
    try:
        validate_zip_read(request, response)
    except ContractViolation as e:
        logger.warning("Refused the archive worker's member read", violations=sorted(c.value for c in e.codes))
        raise ToolError(UNAVAILABLE) from None
    return response
