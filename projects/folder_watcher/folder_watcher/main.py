"""folder-watcher: turns the archives dropped into the mounted container folder into imports on file-enrichment
(watcher.py). It parses nothing, reads no database and no object storage: it moves files within the folder and calls
file-enrichment through its Dapr sidecar.

Run exactly one replica with one process (UVICORN_WORKERS=1): the watcher is the only one that claims the folder's
files.
"""

import asyncio
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from uuid import UUID

from common.auth.deps import public
from common.env_hints import warn_unknown_env
from common.logger import get_logger
from common.project_expunge import expunge_router
from common.tracing import setup_tracing
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from . import coordinator
from .settings import Settings, get_settings
from .watcher import Watcher, same_filesystem

logger = get_logger(__name__)


def build_watcher(settings: Settings) -> Watcher:
    intake, claims = Path(settings.mounted_container_path), Path(settings.claims_path)
    claims.mkdir(parents=True, exist_ok=True)
    if not same_filesystem(intake, claims):
        # A claim must be one rename: across filesystems a file could be copied twice or half-claimed
        raise RuntimeError("CLAIMS_PATH must be on the same filesystem as MOUNTED_CONTAINER_PATH")
    return Watcher(
        intake, claims, settle_seconds=settings.settle_seconds, cleanup=settings.cleanup_containers_after_processing
    )


async def run(watcher: Watcher, interval: float) -> None:
    """Pass after pass until cancelled; a pass that fails is logged and the next one runs."""
    while True:
        try:
            await watcher.tick()
        except Exception as e:
            logger.exception("A pass over the mounted folder failed", error=type(e).__name__)
        await asyncio.sleep(interval)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    warn_unknown_env(Settings, logger)
    watcher = build_watcher(settings)
    app.state.watcher = watcher
    task = asyncio.create_task(run(watcher, settings.scan_interval_seconds))
    logger.info("folder-watcher started", interval=settings.scan_interval_seconds)
    try:
        yield
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
        app.state.watcher = None


app = FastAPI(lifespan=lifespan)
app.state.watcher = None
setup_tracing(app, "folder_watcher", databases=False)


@app.api_route("/healthz", methods=["GET", "HEAD"])
@public
async def health_check(request: Request):
    """Healthy while the watcher runs; last_pass is the monotonic time its last pass ended (None before the first)."""
    watcher: Watcher | None = request.app.state.watcher
    if watcher is None:
        return JSONResponse(status_code=503, content={"status": "unhealthy", "reason": "not initialized"})
    return {"status": "healthy", "last_pass": watcher.last_tick}


async def _project_state(project_id: UUID) -> str | None:
    return await coordinator.project_state(project_id)


async def _remove_project(project_id: UUID) -> bool:
    watcher: Watcher | None = app.state.watcher
    if watcher is None:
        return True  # not started: asked again later
    return await asyncio.to_thread(watcher.remove_project, project_id)


# Housekeeping's expunge: the project's processed containers and claims. The project's state comes from file-enrichment
app.include_router(expunge_router(_project_state, remove_other=_remove_project))
