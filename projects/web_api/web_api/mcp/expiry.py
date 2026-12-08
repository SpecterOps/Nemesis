"""Ending overdue MCP actions on a timer (docs/mcp.md, "Approving and rejecting": expiry).

actions.expire_due ends the actions whose time is up (a pending action nobody decided, an upload that never came, one
interrupted by a restart) and removes their secrets; the approval routes and get_action call it before they read.
This runs it on a timer as well, so an overdue action is marked expired, its secrets cleared and its
`mcp_action_decided` event published even when nobody uses the queue.

    async with periodic_expiry(enabled=nemesis_mcp.enable_write_tools):   # in web_api's lifespan
        ...

- Only while write tools are enabled (MCP_ENABLE_WRITE_TOOLS): without them nothing is queued.
- Every web-api process runs it, with no lock: expire_due claims each overdue row with FOR UPDATE SKIP LOCKED and ends
  it in the same transaction, so two processes (or replicas) running at once each end a row once, and its event is
  published once, by the one that ended it.
- It never stops the app: a failed pass is logged (once until a pass succeeds again) and the next one runs on time. A
  database without the mcp_actions table (older than the approval queue) is logged once.
- Leaving the block cancels it without waiting for a pass in progress (that pass's database work finishes on its
  own in its worker thread).
"""

import asyncio
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

import psycopg
from common.logger import get_logger
from web_api.mcp import actions

logger = get_logger(__name__)

# How often overdue actions are ended. A constant: the TTL is hours, so a few minutes late changes nothing.
INTERVAL_SECONDS = 300.0
# The first pass, a little after startup (not during it)
FIRST_DELAY_SECONDS = 30.0
# How long leaving the block waits for the cancelled task to finish
STOP_TIMEOUT_SECONDS = 5.0


async def expire_once(state: dict[str, bool]) -> list[actions.Action]:
    """One pass: end the overdue actions, then publish an event for each (actions.expire_and_publish, with its two
    halves called here so a missing table can be told apart and logged once). Never raises. STATE carries what was
    already logged across passes."""
    try:
        ended = await asyncio.to_thread(actions.expire_due)
    except psycopg.errors.UndefinedTable:
        if not state.get("no_table"):
            logger.warning(
                "MCP action expiry: the mcp_actions table does not exist (the database predates the approval "
                "queue); expiry does nothing until it does"
            )
            state["no_table"] = True
        return []
    except Exception:
        if not state.get("failing"):
            logger.warning("MCP action expiry failed; retrying on the next pass", exc_info=True)
            state["failing"] = True
        return []
    if state.get("failing") or state.get("no_table"):
        logger.info("MCP action expiry is working again")
    state["failing"] = state["no_table"] = False
    for action in ended:
        await actions.publish_decided(action)
    if ended:
        logger.info("MCP actions ended by expiry", count=len(ended), action_ids=[a.id for a in ended])
    return ended


async def _loop() -> None:
    state: dict[str, bool] = {}
    await asyncio.sleep(FIRST_DELAY_SECONDS)
    while True:
        try:
            await expire_once(state)
        except Exception:  # expire_once doesn't raise; this keeps the timer alive if it ever does
            logger.warning("MCP action expiry pass failed", exc_info=True)
        await asyncio.sleep(INTERVAL_SECONDS)


@asynccontextmanager
async def periodic_expiry(*, enabled: bool) -> AsyncGenerator[asyncio.Task[None] | None]:
    """Run the expiry timer while inside, when ENABLED (write tools on). Yields its task (None when not enabled)."""
    if not enabled:
        yield None
        return
    task = asyncio.create_task(_loop(), name="mcp-action-expiry")
    logger.info("MCP action expiry started", interval_seconds=INTERVAL_SECONDS)
    try:
        yield task
    finally:
        task.cancel()
        # Waits for the task to end (never raises its outcome), at most STOP_TIMEOUT_SECONDS
        await asyncio.wait({task}, timeout=STOP_TIMEOUT_SECONDS)
        logger.info("MCP action expiry stopped")
