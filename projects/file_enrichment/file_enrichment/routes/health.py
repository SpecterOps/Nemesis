import file_enrichment.global_vars as global_vars
from common.db import get_pool_stats, update_pool_gauges
from fastapi import APIRouter
from fastapi.responses import JSONResponse, PlainTextResponse
from prometheus_client import generate_latest

router = APIRouter()


@router.api_route("/healthz", methods=["GET", "HEAD"])
async def healthcheck():
    """Health check endpoint for Docker healthcheck."""
    runner = global_vars.module_runner
    if runner is not None and runner.saturated:
        # Timed-out module threads can't be killed: a restart is the way to get the workers back
        return JSONResponse(
            status_code=503,
            content={
                "status": "unhealthy",
                "reason": f"{runner.stuck} timed-out enrichment module calls still running",
            },
        )
    return {"status": "healthy"}


@router.get("/system/pool-stats")
async def pool_stats():
    """Return asyncpg connection pool utilization stats."""
    if global_vars.asyncpg_pool is None:
        return {"error": "pool not initialized"}
    return get_pool_stats(global_vars.asyncpg_pool)


@router.get("/metrics")
async def metrics():
    """Prometheus metrics endpoint. Updates pool gauges on each scrape."""
    if global_vars.asyncpg_pool is not None:
        update_pool_gauges(global_vars.asyncpg_pool)
    return PlainTextResponse(generate_latest(), media_type="text/plain; version=0.0.4; charset=utf-8")
