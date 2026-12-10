"""Whether a project's alerts may be sent out.

Alerts carry project data (finding names, file paths) to the deployment's alert channels, outside Nemesis. They go
out only for projects whose alert notifications are switched on, for the deployment and in the project
(common.workspaces.ALERTS, off in new projects), and while the project still holds its data. This service reads the
findings with Hasura's admin secret, which sees every project, so it asks here before sending each alert.
"""

import asyncio
from typing import Any

from common.auth.access import switched_on
from common.db import create_connection_pool
from common.logger import get_logger
from common.workspaces import ALERTS
from dapr.aio.clients import DaprClient as AsyncDaprClient

logger = get_logger(__name__)

_pool: Any = None
_pool_lock = asyncio.Lock()


async def _get_pool() -> Any:
    global _pool
    async with _pool_lock:
        if _pool is None:
            async with AsyncDaprClient() as dapr:
                _pool = await create_connection_pool(dapr)
    return _pool


async def alerts_on(project: str | None) -> bool:
    """True when alerts may be sent for PROJECT. No project, or no answer from the database: False (nothing is
    sent rather than something that may not be)."""
    if not project:
        return False
    try:
        return await switched_on(await _get_pool(), ALERTS.name, project)
    except Exception as e:
        logger.warning("Could not read the project's alert switch: not alerting", error=type(e).__name__)
        return False


async def close_pool() -> None:
    global _pool
    async with _pool_lock:
        if _pool is not None:
            await _pool.close()
            _pool = None
