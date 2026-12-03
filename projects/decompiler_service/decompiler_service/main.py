"""decompiler_service: on-demand decompilation of PE, ELF and Mach-O files, with PDB symbols from symbol stores.

web_api publishes a DecompileRequest on decompiler/decompile_request; this service resolves symbols, runs the selected
backend and publishes a DecompilerEnrichmentResult on decompiler/decompile_output, which file_enrichment stores as the
file's transforms.
"""

import asyncio
from contextlib import AsyncExitStack, asynccontextmanager
from typing import Any

from common.dapr_auth import dapr_stream_interceptors
from common.db import create_connection_pool
from common.env_hints import warn_unknown_env
from common.logger import get_logger
from common.models import CloudEvent, DecompileRequest
from common.queues import DECOMPILE_OUTPUT_TOPIC, DECOMPILE_REQUEST_TOPIC, DECOMPILER_PUBSUB
from common.storage import StorageS3
from common.tracing import setup_tracing
from dapr.aio.clients import DaprClient
from dapr.ext.fastapi import DaprApp
from fastapi import Body, FastAPI, HTTPException
from pydantic import ValidationError

from decompiler_service.settings import Settings, get_settings

from . import symbols
from .backends import Limits, Registry
from .pdb_cache import PdbCache
from .runner import RunConfig, Runner

logger = get_logger(__name__)

SUCCESS = {"status": "SUCCESS"}
DROP = {"status": "DROP"}

_settings = get_settings()
MAX_CONCURRENT = _settings.decompiler_max_concurrent
LIMITS = Limits(
    timeout_seconds=_settings.decompiler_timeout_seconds,
    jobs=_settings.decompiler_jobs,
    max_function_seconds=_settings.decompiler_max_function_seconds,
    max_function_memory_mb=_settings.decompiler_max_function_memory_mb,
)

registry = Registry.from_config()
state: dict[str, Any] = {}
slots = asyncio.Semaphore(MAX_CONCURRENT)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Variables that look meant for this service but aren't read as written (typos, wrong case or underscores)
    warn_unknown_env(Settings, logger)
    async with AsyncExitStack() as stack:
        dapr = await stack.enter_async_context(DaprClient(interceptors=dapr_stream_interceptors()))
        pool = await create_connection_pool(dapr)
        stack.push_async_callback(pool.close)
        storage = await asyncio.to_thread(StorageS3)
        await symbols.seed_stores(pool)
        state.update(
            dapr=dapr,
            runner=Runner(
                pool,
                storage,
                registry,
                RunConfig(limits=LIMITS, workdir=_settings.decompiler_workdir),
                pdb_cache=PdbCache.from_env(),
            ),
        )
        for info in registry.describe():
            logger.info("Decompiler backend", **info.as_json())
        yield
        state.clear()


app = FastAPI(lifespan=lifespan)
setup_tracing(app, "decompiler_service")
dapr_app = DaprApp(app)


async def decompile_request_handler(event: dict[str, Any] = Body(...)) -> dict[str, str]:
    """Run one decompilation (at most DECOMPILER_MAX_CONCURRENT at a time) and publish its result."""
    try:
        request = CloudEvent[DecompileRequest].model_validate(event).data
    except ValidationError as e:
        logger.exception("Dropping malformed decompile request", event_id=event.get("id"), error=str(e))
        return DROP
    async with slots:
        result = await state["runner"].run(request)  # raises on transient failures: Dapr redelivers
        await state["dapr"].publish_event(
            pubsub_name=DECOMPILER_PUBSUB,
            topic_name=DECOMPILE_OUTPUT_TOPIC,
            data=result.model_dump_json(),
            data_content_type="application/json",
        )
    logger.info(
        "Decompilation finished",
        object_id=request.object_id,
        decompiler=request.decompiler,
        status=result.status,
        symbols=result.symbols.model_dump() if result.symbols else None,
    )
    return SUCCESS


# Registered without the decorator, which returns None (the handler stays callable, e.g. in tests)
dapr_app.subscribe(pubsub=DECOMPILER_PUBSUB, topic=DECOMPILE_REQUEST_TOPIC)(decompile_request_handler)


@app.get("/decompilers")
async def list_decompilers() -> dict[str, list[dict[str, Any]]]:
    """The configured decompilers and whether each is installed."""
    return {"decompilers": [info.as_json() for info in registry.describe()]}


@app.api_route("/healthz", methods=["GET", "HEAD"])
async def healthz() -> dict[str, str]:
    if "runner" not in state:
        raise HTTPException(status_code=503, detail="starting")
    return {"status": "healthy"}
