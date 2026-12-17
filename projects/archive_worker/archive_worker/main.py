"""archive-worker: parses archives and disk images for file-enrichment, the coordinator.

It is assumed compromised by any file it parses, so it holds nothing worth taking: no database, pub/sub or secret
store, and it writes object storage only at the IDs the coordinator derived for each job. What it does:

- the archive activities (activities.py), called across apps from the coordinator's workflows: extraction batches
  of an import (engine.py) and a stored archive's listing (listing.py). It hosts no workflows;
- the interactive ZIP reads web-api invokes for MCP (routes/zip.py).
"""

import asyncio
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path

from common.env_hints import warn_unknown_env
from common.logger import get_logger
from common.storage import StorageS3
from common.tracing import setup_tracing
from common.workflows.setup import set_workflow_runtime_loop, wf_runtime
from fastapi import FastAPI

from . import activities
from .admission import Admission
from .routes.health import router as health_router
from .routes.zip import router as zip_router
from .scratch import wipe_scratch
from .service import WorkerService
from .settings import Settings, get_settings
from .store import S3ObjectStore

logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    warn_unknown_env(Settings, logger)
    # Whatever a killed process of this worker left in scratch
    wipe_scratch(Path(settings.scratch_dir))
    set_workflow_runtime_loop(asyncio.get_running_loop())

    admission = Admission(
        settings.archive_batch_slots, settings.archive_interactive_slots, settings.archive_interactive_wait_seconds
    )
    service = WorkerService(S3ObjectStore(StorageS3()), settings, admission)
    async with AsyncExitStack() as stack:
        stack.callback(admission.shutdown)
        activities.set_service(service)
        stack.callback(activities.set_service, None)
        app.state.service = service
        stack.callback(setattr, app.state, "service", None)
        wf_runtime.start()
        stack.callback(wf_runtime.shutdown)
        logger.info(
            "archive-worker started",
            batch_slots=settings.archive_batch_slots,
            interactive_slots=settings.archive_interactive_slots,
        )
        yield


app = FastAPI(lifespan=lifespan)
app.state.service = None
# No database driver is loaded here, so none is instrumented
setup_tracing(app, "archive_worker", databases=False)
app.include_router(health_router)
app.include_router(zip_router)
