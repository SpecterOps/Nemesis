"""file-enrichment's import routes, through this service's Dapr sidecar: POST /imports (start an import of a claimed
file), GET /imports/{id} (how it is going) and GET /imports/project-state/{id} (for the expunge route).

file-enrichment's Dapr configuration admits folder-watcher for these routes only. The watcher holds no database
login: the coordinator resolves the project the config names and refuses a closed one.
"""

from typing import Any
from uuid import UUID

import httpx
from common.dapr_auth import dapr_api_headers
from common.worker_contracts.identity import COORDINATOR_APP_ID
from pydantic import BaseModel

from .settings import get_settings

# The import is still running on the worker in these (file-enrichment's archive_import.WORKER_ACTIVE)
ACTIVE = ("submitted", "processing", "extracting")
# Extraction outcomes after which the file is done with (deleted, or moved to completed/)
SUCCEEDED = ("succeeded", "empty")
# The worker found no archive or disk image format in the file (decided by content)
NOT_ARCHIVE = "not_archive"


class Unavailable(Exception):
    """file-enrichment could not be reached or could not answer now: try again later."""


class Refused(Exception):
    """file-enrichment refused the import for good (no such project, a closed one, a bad request). PROJECT_ID: the
    project, when the refusal names it (a closed project): its file belongs in that project's failed folder."""

    def __init__(self, status: int, detail: str, project_id: UUID | None = None) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.project_id = project_id


class ImportStatus(BaseModel):
    """What GET /imports/{id} answers (the fields the watcher reads)."""

    import_id: UUID
    project_id: UUID
    status: str
    outcome: str | None = None
    error_message: str | None = None

    @property
    def extraction_ended(self) -> bool:
        return self.status not in ACTIVE

    @property
    def succeeded(self) -> bool:
        return self.outcome in SUCCEEDED


def _url(path: str) -> str:
    return f"http://localhost:{get_settings().dapr_http_port}/v1.0/invoke/{COORDINATOR_APP_ID}/method/{path}"


async def _request(method: str, path: str, body: dict[str, Any] | None = None) -> httpx.Response:
    timeout = httpx.Timeout(get_settings().coordinator_timeout_seconds, connect=5.0)
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            return await client.request(method, _url(path), json=body, headers=dapr_api_headers())
    except httpx.HTTPError as e:
        raise Unavailable(type(e).__name__) from e


def _json(response: httpx.Response) -> dict[str, Any]:
    try:
        body = response.json()
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}


def _detail(response: httpx.Response) -> str:
    detail = _json(response).get("detail")
    return detail if isinstance(detail, str) else f"HTTP {response.status_code}"


def _refused_project(response: httpx.Response) -> UUID | None:
    """The project a 409 refusal names (a closed project), else None."""
    if response.status_code != 409:
        return None
    try:
        return UUID(str(_json(response)["project_id"]))
    except (KeyError, ValueError):
        return None


async def submit_import(body: dict[str, Any]) -> ImportStatus:
    """Start the import BODY describes (safe to repeat with the same import ID)."""
    response = await _request("POST", "imports", body)
    if response.status_code == 200:
        return ImportStatus.model_validate(response.json())
    if response.status_code in (400, 404, 409, 422):
        raise Refused(response.status_code, _detail(response), _refused_project(response))
    raise Unavailable(f"HTTP {response.status_code}")


async def get_import(import_id: UUID) -> ImportStatus | None:
    """The import's status; None when file-enrichment has no such import (never submitted, or deleted with its
    project). Raises Unavailable when it can't say."""
    response = await _request("GET", f"imports/{import_id}")
    if response.status_code == 200:
        return ImportStatus.model_validate(response.json())
    if response.status_code == 404 and _detail(response) == "No such import":
        return None
    raise Unavailable(f"HTTP {response.status_code}")


async def project_state(project_id: UUID) -> str | None:
    """The project's state ("active", ...), None when there is no such project."""
    response = await _request("GET", f"imports/project-state/{project_id}")
    if response.status_code == 200:
        return response.json().get("state")
    raise Unavailable(f"HTTP {response.status_code}")
