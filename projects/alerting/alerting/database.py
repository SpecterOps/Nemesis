"""Everything alerting reads and writes in the database: the functions of the `alerting` schema (01-schema.sql, "THE
ALERTING SERVICE"), called as nemesis_alerting.

That role is granted no table. The functions hand it only what an alert says, and only of projects whose alerts may
go out now: switched on for the deployment and in the project (common.workspaces.ALERTS, off in new projects), while
the project still holds its data. Feedback and LLM triage entries of the other projects are marked handled in the
database and never reach this service.
"""

import asyncio
import json
from typing import Any
from uuid import UUID

import asyncpg
from alerting.settings import AlertingDbSettings
from common.db import skip_session_reset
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
            db = load_settings(AlertingDbSettings)
            if not db.nemesis_alerting_db_password:
                raise RuntimeError("NEMESIS_ALERTING_DB_PASSWORD is not set: alerting can't read the database")
            sizes = load_settings(DbPoolSettings)
            _pool = await asyncpg.create_pool(
                host=db.postgres_host,
                port=db.postgres_port,
                user=ROLE,
                password=db.nemesis_alerting_db_password,
                database=db.postgres_db,
                min_size=sizes.db_pool_min_size,
                max_size=sizes.db_pool_max_size,
                reset=skip_session_reset,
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
    """The Apprise URL project PROJECT_ID's finding alerts go to instead of the deployment's channels; None when it
    has none. Raises when the database can't answer."""
    parsed = parse_project_id(project_id)
    if parsed is None:
        return None
    return await (await _get_pool()).fetchval("SELECT alerting.alert_destination($1)", parsed)


async def read_alert_settings() -> dict[str, Any] | None:
    """The alert settings (the Settings page's filters); None when there are none. Raises when the database can't
    answer."""
    row = await (await _get_pool()).fetchrow("SELECT * FROM alerting.alert_settings()")
    return dict(row) if row is not None else None


async def pending_feedback(limit: int) -> list[dict[str, Any]]:
    """File feedback not alerted on yet, of projects whose alerts are on, oldest first (at most LIMIT)."""
    rows = await (await _get_pool()).fetch("SELECT * FROM alerting.pending_feedback($1)", limit)
    return [dict(row) for row in rows]


async def claim_feedback(object_id: UUID, token: UUID) -> bool:
    return bool(await (await _get_pool()).fetchval("SELECT alerting.claim_feedback($1, $2)", object_id, token))


async def finish_feedback(object_id: UUID, token: UUID, handled: bool) -> None:
    await (await _get_pool()).execute("SELECT alerting.finish_feedback($1, $2, $3)", object_id, token, handled)


async def enqueue_finding_alert(finding_id: int, payload: dict[str, Any]) -> bool:
    return bool(
        await (await _get_pool()).fetchval(
            "SELECT alerting.enqueue_finding_alert($1, $2)", finding_id, json.dumps(payload)
        )
    )


async def pending_finding_alerts(limit: int) -> list[dict[str, Any]]:
    rows = await (await _get_pool()).fetch("SELECT * FROM alerting.pending_finding_alerts($1)", limit)
    return [dict(row) | {"payload": json.loads(row["payload"])} for row in rows]


async def claim_finding_alert(finding_id: int, token: UUID) -> bool:
    return bool(await (await _get_pool()).fetchval("SELECT alerting.claim_finding_alert($1, $2)", finding_id, token))


async def finish_finding_alert(finding_id: int, token: UUID, outcome: str, triage_id: int | None) -> None:
    await (await _get_pool()).execute(
        "SELECT alerting.finish_finding_alert($1, $2, $3, $4)", finding_id, token, outcome, triage_id
    )


async def pending_triaged_findings(limit: int) -> list[dict[str, Any]]:
    rows = await (await _get_pool()).fetch("SELECT * FROM alerting.pending_triaged_findings($1)", limit)
    return [dict(row) for row in rows]


async def untriaged_finding(finding_id: int) -> dict[str, Any] | None:
    """Finding FINDING_ID with what its alert says, while the alert held for its LLM triage is still owed: never
    triaged, no triage run of it queued or running, and its project's alerts on. None otherwise. Raises when the
    database can't answer."""
    row = await (await _get_pool()).fetchrow("SELECT * FROM alerting.untriaged_finding($1)", finding_id)
    return dict(row) if row is not None else None


async def close_pool() -> None:
    global _pool
    async with _pool_lock:
        if _pool is not None:
            await _pool.close()
            _pool = None
