"""POST /internal/zip/list and /internal/zip/read: the interactive ZIP reads web-api's MCP tools invoke through Dapr
(common.worker_contracts.identity.ZIP_LIST_METHOD, ZIP_READ_METHOD).

Only this service's own sidecar may call them (its app token, APP_API_TOKEN: require_sidecar), and its Dapr
configuration admits only web-api, for these two operations. A refusal answers with an HTTP error status and an
ArchiveCallError body: its code says why, with typed numbers for web-api's message (no text).
"""

from common.auth.deps import internal, require_sidecar
from common.logger import get_logger
from common.worker_contracts.archive import (
    ArchiveCallError,
    ZipListRequest,
    ZipListResponse,
    ZipReadRequest,
    ZipReadResponse,
)
from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse

from ..admission import Busy
from ..service import WorkerService
from ..store import ObjectMissing
from ..zipread import ZipCallError

logger = get_logger(__name__)

router = APIRouter(prefix="/internal/zip", dependencies=[Depends(require_sidecar)])

STATUS = {
    "not_a_zip": 422,
    "corrupt": 422,
    "encrypted": 422,
    "unsupported": 422,
    "not_found": 404,
    "too_large": 413,
    "out_of_range": 416,
    "timed_out": 504,
    "busy": 503,
}


def _error(code: str, **facts: str | int) -> JSONResponse:
    body = ArchiveCallError.model_validate({"code": code, **facts})
    return JSONResponse(status_code=STATUS[code], content=body.model_dump(mode="json", exclude_none=True))


def _service(request: Request) -> WorkerService:
    service = request.app.state.service
    if service is None:
        raise RuntimeError("archive-worker is not initialized")
    return service


async def _answer(call):
    try:
        return await call
    except ZipCallError as e:
        return _error(e.code, **e.facts)
    except ObjectMissing:
        return _error("not_found")
    except Busy:
        return _error("busy")


@router.post("/list", response_model=ZipListResponse)
@internal
async def zip_list(body: ZipListRequest, request: Request):
    return await _answer(_service(request).zip_list(body))


@router.post("/read", response_model=ZipReadResponse)
@internal
async def zip_read(body: ZipReadRequest, request: Request):
    return await _answer(_service(request).zip_read(body))
