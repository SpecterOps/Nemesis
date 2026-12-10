"""Keeps this process's YARA rules in step with the database.

Every worker process (and every replica) checks the rule set's version (table yara_ruleset, counted up by the database
when a rule is added, deleted, edited, enabled or disabled) every YARA_RULESET_CHECK_SECONDS, and reloads the rules
when it differs from the version it loaded. Each check is one ordinary pooled query, so it works through a
transaction-pooling proxy (pgbouncer), and a worker that was restarting or lost its connection catches up at its next
check.
"""

import asyncio
from collections.abc import Mapping
from typing import Any, Protocol, runtime_checkable

from common.logger import get_logger

logger = get_logger(__name__)


@runtime_checkable
class ReloadableRules(Protocol):
    async def reload_if_changed(self) -> bool: ...


def yara_rule_manager(modules: Mapping[str, Any]) -> ReloadableRules | None:
    """The YARA module's rule manager among the loaded enrichment `modules`, or None when it is not loaded."""
    module = modules.get("yara")
    manager = getattr(module, "rule_manager", None)
    return manager if isinstance(manager, ReloadableRules) else None


async def check_yara_ruleset(rule_manager: ReloadableRules) -> bool:
    """Reload the rules if their version changed; returns whether they were reloaded. A failure is logged and keeps
    the rules in use (the next check tries again)."""
    try:
        return await rule_manager.reload_if_changed()
    except Exception as e:
        logger.warning("Checking the yara rules for changes failed; keeping the rules in use", error=type(e).__name__)
        return False


async def watch_yara_ruleset(rule_manager: ReloadableRules, interval_seconds: float) -> None:
    """Check the rule set every `interval_seconds` until cancelled."""
    logger.info("Checking the yara rules for changes", interval_seconds=interval_seconds)
    while True:
        await asyncio.sleep(interval_seconds)
        await check_yara_ruleset(rule_manager)
