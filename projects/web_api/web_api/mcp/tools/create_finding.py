"""create_finding: raise a finding on a file, as the caller (docs/mcp.md, "create_finding").

A write tool (actions.WriteTool): every call goes through the action flow. Outside clients wait for approval by
default (policy.EXTERNAL_DEFAULTS): a finding is shown to every analyst who can see the file, and with the LLM
services on it can start a triage run.

What is stored: one `findings` row in the shape the credential analyzer writes (projects/agents/agents/tasks/
credential_analyzer.py): origin_type `ai_agent`, origin_name the caller's namespace (`mcp:<encoded username>`, or
`agent:<agent_name>` for an agent run; actions.namespace),
raw_data the caller's `details` (or {}), and data `[{"type": "finding_summary", "object_id": null, "metadata": {"summary": ...}}]`,
which the findings page renders as markdown. Written through the scoped pool as the caller, so row-level security's
WITH CHECK refuses a file outside their projects.

One difference from the credential analyzer: `alerted_at` is set when the row is inserted. This tool sends no alert,
and file_enrichment claims every finding of a file whose `alerted_at` is NULL (activities/publish_findings.py) the
next time that file is enriched again, so without it a later re-run of any module on the file would alert this
finding then.

Idempotent: the findings table's unique index (object_id, origin_name, finding_name, md5(raw_data::text)) turns an
identical second call into nothing (ON CONFLICT DO NOTHING); the result says the finding already existed and gives
its finding_id.

The summary line for the approval page has only server-written words, the category and severity (both checked
against fixed lists) and the file's object_id: never the finding's name, summary or details, which a model wrote.
"""

import asyncio
import json
import re
from typing import Annotated, Any
from uuid import UUID

import psycopg
from common.helpers import sanitize_for_jsonb_report
from common.models import FileObject, FindingCategory, FindingOrigin
from psycopg.types.json import Jsonb
from pydantic import Field
from web_api.db import user_db
from web_api.mcp.actions import Execution, Performed, Prepared, WriteTool, namespace
from web_api.mcp.db import read_connection
from web_api.mcp.server import NemesisMcp, write_annotations

from mcp.server.mcpserver.exceptions import ToolError

NAME = "create_finding"
# The values findings.category's CHECK allows (infra/postgres/01-schema.sql; a test pins the two together)
CATEGORIES: tuple[str, ...] = tuple(c.value for c in FindingCategory)
FINDING_NAME_MAX_CHARS = 255  # findings.finding_name is VARCHAR(255)
_FINDING_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")


def _settings() -> Any:
    from web_api.settings import get_settings  # noqa: PLC0415  (read when asked, not at import)

    return get_settings()


def _clean(value: Any) -> Any:
    """VALUE as PostgreSQL's JSONB takes it (NUL bytes, other control characters and lone surrogates removed)."""
    return sanitize_for_jsonb_report(value)[0]


def _file_project(object_id: UUID) -> UUID | None:
    """The project of the file OBJECT_ID, looked up as the caller (blocking): None when it doesn't exist or is in a
    project the caller can't see."""
    with read_connection() as conn:
        row = conn.execute("SELECT project_id FROM files_enriched WHERE object_id = %s", (object_id,)).fetchone()
    return row[0] if row is not None else None


async def prepare(
    object_id: Annotated[str, Field(description="The file to raise it on.", max_length=64)],
    finding_name: Annotated[str, Field(description="Short slug, e.g. kerberoastable_account.", max_length=255)],
    category: Annotated[str, Field(description=f"One of: {', '.join(CATEGORIES)}.", max_length=40)],
    severity: Annotated[int, Field(description="0 (none) to 10 (critical).", ge=0, le=10)],
    summary: Annotated[str, Field(description="Markdown shown to analysts.")],
    details: Annotated[dict[str, Any] | None, Field(description="Structured data (a JSON object).")] = None,
) -> Prepared:
    try:
        oid = UUID(object_id)
    except (ValueError, TypeError, AttributeError):
        raise ToolError("object_id must be a file's object_id (a UUID).") from None
    if not isinstance(finding_name, str) or not finding_name or len(finding_name) > FINDING_NAME_MAX_CHARS:
        raise ToolError(f"finding_name must be 1 to {FINDING_NAME_MAX_CHARS} characters.")
    if not _FINDING_NAME.fullmatch(finding_name):
        raise ToolError(
            "finding_name must be a slug: letters, digits, '_', '.' and '-', starting with a letter or digit."
        )
    if category not in CATEGORIES:
        raise ToolError(f"Unknown category. Valid values: {', '.join(CATEGORIES)}.")
    if isinstance(severity, bool) or not isinstance(severity, int) or not 0 <= severity <= 10:
        raise ToolError("severity must be a whole number from 0 to 10.")
    cap = _settings().mcp_inline_text_chars
    if not isinstance(summary, str) or not summary.strip():
        raise ToolError("summary is empty: say what was found, in markdown.")
    if len(summary) > cap:
        raise ToolError(f"summary is {len(summary)} characters, over this server's limit of {cap}. Shorten it.")
    if details is None:
        details = {}
    if not isinstance(details, dict):
        raise ToolError("details must be a JSON object.")
    try:
        details_size = len(json.dumps(details, ensure_ascii=False, allow_nan=False))
    except (TypeError, ValueError):
        raise ToolError("details must be plain JSON (no NaN or Infinity).") from None
    if details_size > cap:
        raise ToolError(f"details is {details_size} characters of JSON, over this server's limit of {cap}.")

    project_id = await asyncio.to_thread(_file_project, oid)
    if project_id is None:
        raise ToolError(f"Unknown object_id: {oid}")
    return Prepared(
        {
            "object_id": str(oid),
            "finding_name": finding_name,
            "category": category,
            "severity": severity,
            "summary": _clean(summary),
            "details": _clean(details),
        },
        project_id,
        f"Raise a {category} finding (severity {severity}) on file {oid}",
    )


# Inserted only when the file is the caller's (row-level security filters the lookup; its WITH CHECK holds besides).
# alerted_at is set: this tool sends no alert, and a NULL would let file_enrichment's claim alert it later.
_INSERT = """
    INSERT INTO findings (category, finding_name, origin_type, origin_name, object_id, severity, raw_data, data,
        alerted_at)
    SELECT %(category)s, %(finding_name)s, %(origin_type)s, %(origin_name)s, fe.object_id, %(severity)s,
        %(raw_data)s, %(data)s, now()
    FROM files_enriched fe WHERE fe.object_id = %(object_id)s
    ON CONFLICT DO NOTHING
    RETURNING finding_id
"""

# The finding an identical call created (the dedupe index's columns)
_EXISTING = """
    SELECT finding_id FROM findings
    WHERE object_id = %(object_id)s AND origin_name = %(origin_name)s AND finding_name = %(finding_name)s
      AND md5(raw_data::text) = md5(%(raw_data)s::jsonb::text)
"""


def _store(execution: Execution, arguments: dict[str, Any]) -> tuple[int, bool]:
    """Insert the finding as EXECUTION's principal (blocking): (finding_id, whether it was created now)."""
    object_id = UUID(arguments["object_id"])
    data = [FileObject(type="finding_summary", metadata={"summary": arguments["summary"]}).model_dump(mode="json")]
    params = {
        "category": arguments["category"],
        "finding_name": arguments["finding_name"],
        "origin_type": FindingOrigin.AI_AGENT.value,
        "origin_name": namespace(execution.principal.username, execution.agent_name),
        "object_id": object_id,
        "severity": arguments["severity"],
        "raw_data": Jsonb(arguments.get("details") or {}),
        "data": Jsonb(data),
    }
    try:
        with user_db().connection() as conn:
            if conn.execute("SELECT 1 FROM files_enriched WHERE object_id = %s", (object_id,)).fetchone() is None:
                raise ToolError("The file is gone, or no longer in a project you can reach. Nothing was raised.")
            row = conn.execute(_INSERT, params).fetchone()
            if row is not None:
                return int(row[0]), True
            existing = conn.execute(_EXISTING, params).fetchone()
    except (psycopg.errors.ForeignKeyViolation, psycopg.errors.InsufficientPrivilege):
        # The file was removed (or left the caller's projects) between the check and the insert
        raise ToolError("The file is gone, or no longer in a project you can reach. Nothing was raised.") from None
    if existing is None:
        raise ToolError("The finding could not be stored. Nothing was raised.")
    return int(existing[0]), False


async def perform(execution: Execution, arguments: dict[str, Any]) -> Performed:
    finding_id, created = await asyncio.to_thread(_store, execution, arguments)
    return Performed({"finding_id": finding_id, "created": created, "object_id": arguments["object_id"]})


TOOL = WriteTool(NAME, prepare, perform)


DESCRIPTION = (
    "Raise a finding on a file: it appears in every analyst's findings list and is triaged like any other (no alert "
    "is sent). An identical call (same file, name and details) creates nothing new; the result gives the finding_id "
    "either way."
)


def register(server: NemesisMcp) -> None:
    server.add_write_tool(
        TOOL, description=DESCRIPTION, annotations=write_annotations(destructive=False, idempotent=True)
    )
