"""GET /healthz: for the container's health check."""

from common.auth.deps import public
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

router = APIRouter(tags=["health"])


@router.api_route("/healthz", methods=["GET", "HEAD"])
@public
async def health_check(request: Request):
    if getattr(request.app.state, "service", None) is None:
        return JSONResponse(status_code=503, content={"status": "unhealthy", "reason": "not initialized"})
    return {"status": "healthy"}
