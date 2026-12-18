"""Records whether each project's YARA rules compile, soon after they change.

Every worker process (and every replica) checks every YARA_RULESET_CHECK_SECONDS for the projects whose rule set
version (yara_rulesets, counted up by the database when a project's rule is added, deleted, edited, enabled or
disabled) has no compile status recorded yet, and compiles those: the YARA page then shows which rules don't compile,
and the worker has them ready for the project's next scan. A scan compiles its project's rules itself when they
changed, so the rules in use never wait for this check. Each check is one ordinary pooled query, so it works through
a transaction-pooling proxy (pgbouncer), and a worker that was restarting or lost its connection catches up at its
next check.
"""

import asyncio
from collections.abc import Mapping
from typing import Any, Protocol, runtime_checkable

from common.logger import get_logger

logger = get_logger(__name__)


@runtime_checkable
class CompilableRules(Protocol):
    async def compile_pending(self) -> int: ...


def yara_rule_manager(modules: Mapping[str, Any]) -> CompilableRules | None:
    """The YARA module's rule manager among the loaded enrichment `modules`, or None when it is not loaded."""
    module = modules.get("yara")
    manager = getattr(module, "rule_manager", None)
    return manager if isinstance(manager, CompilableRules) else None


async def check_yara_ruleset(rule_manager: CompilableRules) -> int:
    """Compile the rule sets whose compile status is not recorded yet; returns how many. A failure is logged and the
    next check tries again."""
    try:
        return await rule_manager.compile_pending()
    except Exception as e:
        logger.warning("Checking the yara rules for changes failed", error=type(e).__name__)
        return 0


async def watch_yara_ruleset(rule_manager: CompilableRules, interval_seconds: float) -> None:
    """Check the rule sets every `interval_seconds` until cancelled."""
    logger.info("Checking the yara rules for changes", interval_seconds=interval_seconds)
    while True:
        await asyncio.sleep(interval_seconds)
        await check_yara_ruleset(rule_manager)
