"""Everything alerting reads and writes in the database: the functions of the `alerting` schema (01-schema.sql, "THE
ALERTING SERVICE"), called as nemesis_alerting.

That role is granted no table. The functions hand it only what an alert says, and only of projects whose alerts may
go out now: switched on for the deployment and in the project (common.workspaces.ALERTS, off in new projects), while
the project still holds its data. Feedback and LLM triage entries of the other projects are marked handled in the
database and never reach this service.
"""

import asyncio
from collections.abc import Iterable
from typing import Any

import asyncpg
from alerting.settings import AlertingDbSettings
from common.db import create_pool, skip_session_reset
from common.db_auth import rds_iam_enabled, rds_iam_url
from common.logger import get_logger
from common.projects import parse_project_id
from common.settings import DbPoolSettings, load_settings

logger = get_logger(__name__)

ROLE = "nemesis_alerting"
_pool: Any = None
_pool_lock = asyncio.Lock()


async def _get_pool() -> Any:
    global _pool
    async with _pool_lock:
        if _pool is None:
            sizes = load_settings(DbPoolSettings)
            options = {
                "min_size": sizes.db_pool_min_size,
                "max_size": sizes.db_pool_max_size,
                "reset": skip_session_reset,
            }
            if rds_iam_enabled():
                # No password: each connection logs in with an RDS IAM token for nemesis_alerting, over the TLS
                # POSTGRES_PARAMETERS asks for (common.db_auth)
                _pool = await create_pool(rds_iam_url(user=ROLE), **options)
                return _pool
            db = load_settings(AlertingDbSettings)
            if not db.nemesis_alerting_db_password:
                raise RuntimeError("NEMESIS_ALERTING_DB_PASSWORD is not set: alerting can't read the database")
            _pool = await asyncpg.create_pool(
                host=db.postgres_host,
                port=db.postgres_port,
                user=ROLE,
                password=db.nemesis_alerting_db_password,
                database=db.postgres_db,
                **options,
            )
    return _pool


async def alerts_on(project_id: object) -> bool:
    """True when alerts may be sent for project PROJECT_ID (a UUID or its string form). No project, or no answer
    from the database: False (nothing is sent rather than something that may not be)."""
    parsed = parse_project_id(project_id)
    if parsed is None:
        return False
    try:
        return bool(await (await _get_pool()).fetchval("SELECT alerting.alerts_on($1)", parsed))
    except Exception as e:
        logger.warning("Could not read the project's alert switch: not alerting", error=type(e).__name__)
        return False


async def read_project_name(project_id: object) -> str | None:
    """The current name of project PROJECT_ID, for an alert's text; None when unknown, unreadable, or its alerts are
    off."""
    parsed = parse_project_id(project_id)
    if parsed is None:
        return None
    try:
        return await (await _get_pool()).fetchval("SELECT alerting.project_name($1)", parsed)
    except Exception as e:
        logger.warning("Could not read the project's name", error=type(e).__name__)
        return None


async def read_alert_destination(project_id: object) -> str | None:
    """The Apprise URL project PROJECT_ID's finding alerts go to instead of the deployment's destination; None when it
    has none. Raises when the database can't answer."""
    parsed = parse_project_id(project_id)
    if parsed is None:
        return None
    return await (await _get_pool()).fetchval("SELECT alerting.alert_destination($1)", parsed)


async def read_deployment_destination(purpose: str) -> str | None:
    """The Apprise URL the deployment's alerts of PURPOSE ('alerts' or 'feedback') go to; None when none is set.
    Raises when the database can't answer."""
    return await (await _get_pool()).fetchval("SELECT alerting.deployment_destination($1)", purpose)


async def read_alert_settings(project_id: object) -> dict[str, Any] | None:
    """Which of project PROJECT_ID's findings are alerted on (its alert filters); None when it keeps the defaults.
    Raises when the database can't answer."""
    parsed = parse_project_id(project_id)
    if parsed is None:
        return None
    row = await (await _get_pool()).fetchrow("SELECT * FROM alerting.alert_settings($1)", parsed)
    return dict(row) if row is not None else None


async def pending_feedback(limit: int) -> list[dict[str, Any]]:
    """File feedback not alerted on yet, of projects whose alerts are on, oldest first (at most LIMIT)."""
    rows = await (await _get_pool()).fetch("SELECT * FROM alerting.pending_feedback($1)", limit)
    return [dict(row) for row in rows]


async def mark_feedback_sent(object_id: object) -> bool:
    """Marks the feedback on file OBJECT_ID alerted on; False when none was pending."""
    return bool(await (await _get_pool()).fetchval("SELECT alerting.mark_feedback_sent($1)", object_id))


async def claim_triaged_findings(limit: int) -> list[dict[str, Any]]:
    """Claims LLM triage entries not alerted on yet (at most LIMIT, each claimed once) and returns those of projects
    whose alerts are on, with what their alerts say of the finding."""
    rows = await (await _get_pool()).fetch("SELECT * FROM alerting.claim_triaged_findings($1)", limit)
    return [dict(row) for row in rows]


async def claim_untriaged_finding(finding_id: int, excluded_categories: Iterable[str]) -> dict[str, Any] | None:
    """Claims the alert held for finding FINDING_ID's LLM triage and returns the finding with what its alert says, while
    that alert is still owed: never triaged, no triage run of it queued or running, its project's alerts on, its
    category not one of EXCLUDED_CATEGORIES, and not claimed before (each finding is claimed once, by one caller,
    however often the message comes or however many replicas run). None otherwise, and nothing is claimed. Raises when
    the database can't answer."""
    row = await (await _get_pool()).fetchrow(
        "SELECT * FROM alerting.claim_untriaged_finding($1, $2)",
        finding_id,
        sorted(str(c) for c in excluded_categories),
    )
    return dict(row) if row is not None else None


async def close_pool() -> None:
    global _pool
    async with _pool_lock:
        if _pool is not None:
            await _pool.close()
            _pool = None
