"""What automated finding triage reads and writes, straight from the database (agents already holds its login; it
holds no Hasura admin secret)."""

from collections import Counter
from typing import Any, LiteralString
from uuid import UUID

import psycopg
from common.logger import get_logger
from psycopg.rows import dict_row

logger = get_logger(__name__)

# Categories triage never looks at
UNTRIAGED_CATEGORIES = ("extracted_hash", "yara_match", "extracted_data")

# Findings no one has triaged yet, newest first; `skip` holds the ones looked at recently (still untriaged: skipped,
# no model answered, or failed), so they can't crowd the others out of the batch
_PENDING: LiteralString = """
    SELECT f.finding_id FROM findings f
    WHERE f.triage_id IS NULL
      AND f.category <> ALL(%(categories)s)
      AND f.finding_id <> ALL(%(skip)s)
      AND NOT EXISTS (SELECT 1 FROM findings_triage_history h WHERE h.finding_id = f.finding_id)
    ORDER BY f.created_at DESC
    LIMIT %(limit)s
"""

_DETAILS: LiteralString = """
    SELECT f.finding_name, f.category, f.severity, f.object_id, f.origin_type, f.origin_name, f.data, f.raw_data,
           fe.path AS file_path
    FROM findings f JOIN files_enriched fe ON fe.object_id = f.object_id
    WHERE f.finding_id = %s
"""

# The latest decision of the built-in triage agent on each of the file's findings: automated entries without an
# action_id. An entry with an action_id was written through the MCP server's triage_finding (a model behind someone's
# token, which file text may have steered) and must not spread to the file's other findings. The intended rule is "no
# action_id, or its action has an agent_name" (a built-in agent calling through MCP), but no agent calls the MCP
# server yet, so every action today is an outside client's.
_LATEST_AGENT_DECISIONS: LiteralString = """
    SELECT DISTINCT ON (h.finding_id) h.value
    FROM findings f JOIN findings_triage_history h ON h.finding_id = f.finding_id
    WHERE f.object_id = %s AND h.automated AND h.action_id IS NULL
    ORDER BY h.finding_id, h.timestamp DESC, h.id DESC
"""

# project_id is the finding's, copied by the set_project trigger
_INSERT_TRIAGE: LiteralString = """
    INSERT INTO findings_triage_history
        (finding_id, username, value, explanation, confidence, true_positive_context, automated)
    VALUES (%s, %s, %s, %s, %s, %s, true)
"""


async def pending_finding_ids(conninfo: str, skip: list[int], limit: int) -> list[int]:
    async with await psycopg.AsyncConnection.connect(conninfo) as conn:
        cur = await conn.execute(_PENDING, {"categories": list(UNTRIAGED_CATEGORIES), "skip": skip, "limit": limit})
        return [row[0] for row in await cur.fetchall()]


async def finding_details(conninfo: str, finding_id: int) -> dict[str, Any] | None:
    """The finding's fields triage needs and its file's path; None when it (or its file) is gone."""
    async with await psycopg.AsyncConnection.connect(conninfo) as conn, conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(_DETAILS, (finding_id,))
        return await cur.fetchone()


def consensus(decisions: list[str], object_id: UUID | str, threshold: int) -> dict[str, Any] | None:
    """{'has_consensus': True, 'decision', 'count'} when `threshold` of the file's findings were last decided the
    same way (true or false positive); else None."""
    counts = Counter(d for d in decisions if d in ("true_positive", "false_positive"))
    for decision, count in counts.most_common():
        if count >= threshold:
            logger.info(f"Found triage consensus for object {object_id}: {decision} ({count} findings)")
            return {"has_consensus": True, "decision": decision, "count": count}
    return None


def check_triage_consensus(conninfo: str, object_id: UUID | str, threshold: int = 3) -> dict[str, Any] | None:
    """(blocking) The built-in triage agent's consensus on the file's findings (see consensus); None on error."""
    try:
        with psycopg.connect(conninfo) as conn:
            rows = conn.execute(_LATEST_AGENT_DECISIONS, (object_id,)).fetchall()
        return consensus([row[0] for row in rows], object_id, threshold)
    except Exception:
        logger.exception(message=f"Error checking triage consensus for object {object_id}")
        return None


def insert_triage(
    conninfo: str,
    finding_id: int,
    username: str,
    value: str,
    explanation: str | None,
    confidence: float | None,
    true_positive_context: str | None,
) -> None:
    """(blocking) Record an automated triage decision on the finding."""
    with psycopg.connect(conninfo) as conn:
        conn.execute(_INSERT_TRIAGE, (finding_id, username, value, explanation, confidence, true_positive_context))
