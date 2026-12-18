"""Container uploads (POST /containers) as archive imports: web-api stages the upload as an object of the project and
asks file-enrichment, the coordinator, to import it; the archive worker extracts it. web-api parses no archive.

Starting: POST /imports on file-enrichment through Dapr service invocation (web-api's sidecar; file-enrichment's
Dapr configuration admits web-api for it). The request names a stable import ID, so asking again after an answer
that was lost starts nothing new. Waiting: the import's container_processing row, until its extraction has ended;
the import goes on when the client hangs up (its workflow is durable) and deletes the staged upload itself when
it ends.
"""

import asyncio
from dataclasses import dataclass
from typing import Any
from uuid import UUID

import httpx
from common.dapr_auth import dapr_api_headers
from common.logger import get_logger
from common.worker_contracts.identity import COORDINATOR_APP_ID
from web_api.db import get_db_pool
from web_api.settings import get_settings

logger = get_logger(__name__)

# One POST /imports: the coordinator creates the row and schedules the workflow (Dapr may take a few seconds)
SUBMIT_SECONDS = 30.0
SUBMIT_ATTEMPTS = 3
# How often the row is read while the extraction runs, at first and at most. A small archive is extracted in well
# under a second, and the answer waits for the next read: a slow backoff (0.5 s doubling to 5 s) made every upload
# take 7.5 s. One indexed read a second per waiting upload costs little.
POLL_FIRST_SECONDS = 0.25
POLL_MAX_SECONDS = 1.0

WORKER_ACTIVE = ("submitted", "processing", "extracting")


class ImportRefused(Exception):
    """The coordinator refused the import: STATUS is the HTTP status to answer with, DETAIL its message."""

    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


class ImportNotStarted(Exception):
    """The coordinator could not be asked (or did not answer) whether the import started."""


@dataclass(frozen=True)
class ImportRow:
    status: str
    outcome: str | None
    error_message: str | None
    total_files_extracted: int
    total_bytes_extracted: int
    members_failed: int

    @property
    def extraction_ended(self) -> bool:
        return self.status not in WORKER_ACTIVE


def _imports_url() -> str:
    return f"http://localhost:{get_settings().dapr_http_port}/v1.0/invoke/{COORDINATOR_APP_ID}/method/imports"


async def _post_import(body: dict[str, Any]) -> httpx.Response:
    timeout = httpx.Timeout(SUBMIT_SECONDS, connect=5.0)
    async with httpx.AsyncClient(timeout=timeout) as client:
        return await client.post(_imports_url(), json=body, headers=dapr_api_headers())


async def submit_import(body: dict[str, Any]) -> None:
    """Start the import BODY describes (file-enrichment's ImportRequest). Asked again on an error that leaves it open
    whether it started (same import ID: the same import). Raises ImportRefused, or ImportNotStarted when the
    coordinator could not be reached."""
    for attempt in range(SUBMIT_ATTEMPTS):
        try:
            response = await _post_import(body)
        except httpx.HTTPError as e:
            logger.warning("Could not reach file-enrichment to start an import", error=type(e).__name__)
        else:
            if response.status_code == 200:
                return
            if response.status_code in (400, 404, 409, 422):
                raise ImportRefused(response.status_code, _detail(response))
            logger.warning("file-enrichment could not start an import", status=response.status_code)
        if attempt + 1 < SUBMIT_ATTEMPTS:
            await asyncio.sleep(1.0 + attempt)
    raise ImportNotStarted


def _detail(response: httpx.Response) -> str:
    try:
        detail = response.json().get("detail")
    except (ValueError, AttributeError):
        detail = None
    return detail if isinstance(detail, str) else "The container could not be imported"


_ROW_SQL = """
    SELECT status, outcome, error_message, total_files_extracted, total_bytes_extracted, members_failed
    FROM container_processing WHERE container_id = %s
"""


def read_import(import_id: UUID) -> ImportRow | None:
    """The import's row (web-api's own login: the caller's access was checked before)."""
    with get_db_pool().connection() as conn:
        row = conn.execute(_ROW_SQL, (import_id,)).fetchone()
    return ImportRow(*row) if row else None


async def wait_for_extraction(import_id: UUID) -> ImportRow | None:
    """The import's row once its extraction has ended; None when the row is gone (its project was deleted)."""
    delay = POLL_FIRST_SECONDS
    while True:
        row = await asyncio.to_thread(read_import, import_id)
        if row is None or row.extraction_ended:
            return row
        await asyncio.sleep(delay)
        delay = min(delay * 2, POLL_MAX_SECONDS)


_STATUS_SQL = """
    SELECT status, workflows_total, workflows_completed, workflows_failed, total_bytes_extracted,
           total_bytes_processed, processing_started_at, error_message
    FROM container_processing WHERE container_id = %s
"""


def container_status(container_id: UUID) -> dict[str, Any] | None:
    """GET /containers/{id}/status's numbers."""
    with get_db_pool().connection() as conn:
        row = conn.execute(_STATUS_SQL, (container_id,)).fetchone()
    if row is None:
        return None
    keys = (
        "status",
        "workflows_total",
        "workflows_completed",
        "workflows_failed",
        "total_bytes_extracted",
        "total_bytes_processed",
        "processing_started_at",
        "error_message",
    )
    return dict(zip(keys, row, strict=True))
