"""A run's progress, shown on the file's page: the run's placeholder transform (added by web_api with status queued) is
marked running and refreshed every DECOMPILATION_HEARTBEAT_SECONDS with how far the run is, until the run's result
replaces it. A placeholder that stops being refreshed goes stale, so a run that died can be requested again.
"""

import asyncio
import contextlib
import json
from datetime import UTC, datetime

import asyncpg
from common.logger import get_logger
from common.models import (
    DECOMPILATION_HEARTBEAT_SECONDS,
    DecompilationProgress,
    DecompileRequest,
    decompilation_placeholder_id,
)

logger = get_logger(__name__)

# Merged into the placeholder's metadata (requested_at, symbols.requested stay); only while the run is in progress, so
# a heartbeat racing the result never brings a finished run's placeholder back.
_UPDATE_PLACEHOLDER = """
    UPDATE transforms SET metadata = metadata || $3::jsonb, updated_at = CURRENT_TIMESTAMP
    WHERE object_id = $1 AND transform_object_id = $2 AND metadata->>'status' IN ('queued', 'running')
"""


class Heartbeat:
    """`async with Heartbeat(pool, request, progress) as hb: hb.update(progress)` keeps the placeholder running and current."""

    def __init__(
        self,
        pool: asyncpg.Pool,
        request: DecompileRequest,
        progress: DecompilationProgress,
        interval: float = DECOMPILATION_HEARTBEAT_SECONDS,
    ) -> None:
        self.pool = pool
        self.request = request
        self.interval = interval
        self.placeholder_id = decompilation_placeholder_id(request.object_id, request.decompiler)
        self.progress = progress
        self._changed = asyncio.Event()
        self._task: asyncio.Task[None] | None = None

    def update(self, progress: DecompilationProgress) -> None:
        """The latest progress (written at the next beat; a phase change is written right away)."""
        phase_changed = progress.phase != self.progress.phase
        self.progress = progress
        if phase_changed:
            self._changed.set()

    async def __aenter__(self) -> "Heartbeat":
        await self.write()
        self._task = asyncio.create_task(self._beat())
        return self

    async def __aexit__(self, *exc: object) -> None:
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task

    async def _beat(self) -> None:
        while True:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._changed.wait(), timeout=self.interval)
            self._changed.clear()
            await self.write()

    async def write(self) -> None:
        """Best effort: a missed beat only delays what the page shows."""
        patch = {
            "status": "running",
            "updated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "progress": self.progress.model_dump(mode="json", exclude_none=True),
        }
        try:
            await self.pool.execute(_UPDATE_PLACEHOLDER, self.request.object_id, self.placeholder_id, json.dumps(patch))
        except (asyncpg.PostgresError, OSError) as e:
            logger.warning(
                "Could not update the decompilation's progress",
                object_id=self.request.object_id,
                error=type(e).__name__,
            )
