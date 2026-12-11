"""Finding tools: search_findings and get_finding.

Scoping: `findings` and `findings_triage_history` carry their file's project_id, and row-level security shows a row
only in the projects where the caller holds findings:List. So every query here runs as the caller (read_connection)
and joins `files_enriched fe` only for the filter columns and the file's source: the join is not the access
control. A finding the caller can't see is simply not found. get_finding needs findings:View (policy.TOOLS); a
caller who holds it in only some of their projects sees the finding's detail in those.

Triage state: `findings.triage_value` / `triage_automated` are kept equal to the newest `findings_triage_history`
entry by a trigger, so searches read them from `findings` and never join the history. NULL and 'not_triaged' both mean
untriaged. Only get_finding reads the history itself.
"""

import asyncio
import json
from typing import Annotated
from uuid import UUID

from common.auth.deps import caller
from common.auth.permissions import Permission
from pydantic import Field
from web_api.mcp.db import Order, SortKey, clamp_limit, count_rows, fetch_page, group_counts, read_connection
from web_api.mcp.filters import (
    DEFAULT_LIMIT,
    FINDINGS,
    AgentId,
    CreatedAfter,
    Cursor,
    EndTime,
    Filters,
    GroupBy,
    Limit,
    PathLike,
    ProjectId,
    Sort,
    Source,
    StartTime,
    Where,
    apply_filters,
    choose,
    contains_pattern,
    refuse_cursor_with_group_by,
)
from web_api.mcp.formatting import Section, cell, render_groups, render_rows, render_sections
from web_api.mcp.server import NemesisMcp

from mcp.server.mcpserver.exceptions import ToolError

CATEGORIES = (
    "credential",
    "extracted_hash",
    "extracted_data",
    "vulnerability",
    "yara_match",
    "pii",
    "misc",
    "informational",
)
STORED_TRIAGE = ("true_positive", "false_positive", "needs_review", "not_triaged", "error")
TRIAGE_VALUES = (*(v for v in STORED_TRIAGE if v != "not_triaged"), "untriaged")
MAX_HISTORY = 50  # triage entries get_finding lists (newest first)
EXCERPT_CHARS = 300

FROM = "FROM findings f JOIN files_enriched fe ON fe.object_id = f.object_id"
# 'untriaged' covers findings never triaged (NULL) and the stored 'not_triaged'
TRIAGE_EXPR = "COALESCE(NULLIF(f.triage_value, 'not_triaged'), 'untriaged')"
GROUP_COLUMNS = {
    "category": "f.category",
    "severity": "f.severity",
    "triage_value": TRIAGE_EXPR,
    "origin_name": "f.origin_name",
    "source": "fe.source",
    "finding_name": "f.finding_name",
}
SELECT = (
    "SELECT f.finding_id, f.finding_name, f.category, f.severity, f.file_path, f.object_id, fe.source, "
    f"f.origin_name, {TRIAGE_EXPR}, COALESCE(f.triage_automated, FALSE), f.created_at, "
    f"left(f.data::text, {EXCERPT_CHARS}) {FROM}"
)
COLUMNS = (
    "finding_id",
    "finding_name",
    "category",
    "severity",
    "file_path",
    "object_id",
    "source",
    "origin_name",
    "triage_value",
    "triage_automated",
    "created_at",
    "data_excerpt",
)
# What get_file(include=["findings"]) runs: the same columns as the search (SELECT), for one file, worst first
FILE_FINDINGS_SQL = SELECT + " WHERE f.object_id = %(oid)s ORDER BY f.severity DESC, f.finding_id LIMIT %(n)s"
ORDER = Order(
    {
        "created_at": SortKey("COALESCE(f.created_at, 'epoch'::timestamptz)", "timestamp"),
        "severity": SortKey("f.severity", "int"),
        "finding_name": SortKey("f.finding_name", "text"),
        "file_path": SortKey("COALESCE(f.file_path, '')", "text"),
    },
    default="created_at",
    tiebreak=SortKey("f.finding_id", "int"),
)

GET_FINDING_SQL = (
    "SELECT f.finding_id, f.finding_name, f.category, f.severity, f.origin_type, f.origin_name, f.object_id, "
    f"f.file_path, fe.source, fe.project_id, {TRIAGE_EXPR}, COALESCE(f.triage_automated, FALSE), f.created_at, "
    "f.data, f.raw_data "
    f"{FROM} WHERE f.finding_id = %(finding_id)s"
)
HISTORY_SQL = (
    "SELECT h.id, h.username, h.value, h.explanation, h.confidence, h.true_positive_context, "
    "COALESCE(h.automated, FALSE), h.timestamp FROM findings_triage_history h WHERE h.finding_id = %(finding_id)s "
    "ORDER BY h.timestamp DESC, h.id DESC LIMIT %(history_limit)s"
)
HISTORY_FIELDS = (
    "id",
    "username",
    "value",
    "explanation",
    "confidence",
    "true_positive_context",
    "automated",
    "timestamp",
)

# One cell of the finding's own record can be long (a path); the data sections get the rest of the budget
RECORD_CELL_CHARS = 1000
HISTORY_CELL_CHARS = 1500


def _object_id(value: str | None) -> str | None:
    text = (value or "").strip()
    if not text:
        return None
    try:
        return str(UUID(text))
    except ValueError:
        raise ToolError("object_id must be a UUID, as returned by search_files or get_file.") from None


def _text(value: str | None) -> str | None:
    return (value or "").strip() or None


async def search_findings(
    project_id: ProjectId = None,
    source: Source = None,
    agent_id: AgentId = None,
    path: PathLike = None,
    start_time: StartTime = None,
    end_time: EndTime = None,
    created_after: CreatedAfter = None,
    object_id: Annotated[str | None, Field(description="Only this file's findings.", max_length=64)] = None,
    category: Annotated[list[str] | None, Field(description="Any of these categories.")] = None,
    min_severity: Annotated[int | None, Field(description="Severity of at least (0-10).", ge=0, le=10)] = None,
    triage_value: Annotated[list[str] | None, Field(description="Any of these triage states.")] = None,
    triage_automated: Annotated[bool | None, Field(description="Triaged by an agent (or a person).")] = None,
    origin_name: Annotated[str | None, Field(description="Raised by (contains).", max_length=255)] = None,
    finding_name: Annotated[str | None, Field(description="Name contains this text.", max_length=255)] = None,
    data_contains: Annotated[str | None, Field(description="Data contains this text (slow).", max_length=500)] = None,
    group_by: GroupBy = None,
    sort: Sort = None,
    limit: Limit = DEFAULT_LIMIT,
    cursor: Cursor = None,
) -> str:
    filters = Filters(
        project_id=project_id,
        source=source,
        agent_id=agent_id,
        path=path,
        start_time=start_time,
        end_time=end_time,
        created_after=created_after,
    )
    where = apply_filters(Where(), filters, FINDINGS)
    file_id = _object_id(object_id)
    if file_id:
        where.equals("f.object_id", file_id)
    categories = choose(category, CATEGORIES, "category")
    if categories:
        where.any_of("f.category", categories)
    if min_severity is not None:
        where.add("f.severity >= {}", min_severity)
    triage = choose(triage_value, TRIAGE_VALUES, "triage_value")
    if triage:
        stored = [v for v in triage if v != "untriaged"]
        if "untriaged" in triage:
            where.add("(f.triage_value = ANY({}) OR f.triage_value IS NULL OR f.triage_value = 'not_triaged')", stored)
        else:
            where.any_of("f.triage_value", stored)
    if triage_automated is not None:
        where.add("COALESCE(f.triage_automated, FALSE) = {}", triage_automated)
    origin = _text(origin_name)
    if origin:
        where.contains("f.origin_name", origin)
    name = _text(finding_name)
    if name:
        where.contains("f.finding_name", name)
    needle = _text(data_contains)
    if needle:
        # findings.data is JSONB and no index serves a substring match on its text form: this scans (see docs)
        where.add("f.data::text ILIKE {} ESCAPE '\\'", contains_pattern(needle))
    groups = choose(group_by, GROUP_COLUMNS, "group_by", max_count=3)
    refuse_cursor_with_group_by(groups, cursor)
    scope = {
        "tool": "search_findings",
        **filters.given(),
        "object_id": file_id,
        "category": categories,
        "min_severity": min_severity,
        "triage_value": triage,
        "triage_automated": triage_automated,
        "origin_name": origin,
        "finding_name": name,
        "data_contains": needle,
    }
    # Everything above is validated before the connection opens; an invalid value never costs a query
    keyset = None if groups else ORDER.keyset(sort, True, cursor, scope=scope)
    page_limit = None if groups else clamp_limit(limit)

    def work() -> str:
        with read_connection() as conn, conn.cursor() as cur:
            if groups:
                rows, truncated = group_counts(cur, FROM, where, groups, GROUP_COLUMNS)
                return render_groups(groups, rows, truncated=truncated)
            assert keyset is not None and page_limit is not None
            page = fetch_page(cur, SELECT, where, keyset, page_limit)
            total = count_rows(cur, FROM, where)
            return render_rows(
                COLUMNS, page.rows, total_count=total, has_more=page.has_more, cursor_for=page.cursor_after
            )

    return await asyncio.to_thread(work)


def _record_json(values: dict[str, object]) -> str:
    return json.dumps(
        {k: cell(v, RECORD_CELL_CHARS) for k, v in values.items()}, ensure_ascii=False, separators=(",", ":")
    )


def _json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)


async def get_finding(
    finding_id: Annotated[int, Field(description="From search_findings.", ge=1, le=9_223_372_036_854_775_807)],
    include: Annotated[list[str] | None, Field(description="Extra sections: raw_data.")] = None,
) -> str:
    sections_wanted = choose(include, ("raw_data",), "include")
    principal = caller()

    def work() -> str:
        with read_connection() as conn, conn.cursor() as cur:
            cur.execute(GET_FINDING_SQL, {"finding_id": finding_id})
            row = cur.fetchone()
            # Missing, in a project the caller can't see, or one where they may list findings but not view them:
            # the same answer
            if row is None or not principal.has_in(row[9], Permission.FINDINGS_VIEW):
                raise ToolError("Finding not found: check the finding_id (search_findings lists them).")
            cur.execute(HISTORY_SQL, {"finding_id": finding_id, "history_limit": MAX_HISTORY + 1})
            history = cur.fetchall()
        return _render(row, history, sections_wanted)

    return await asyncio.to_thread(work)


def _render(row: tuple, history: list[tuple], include: list[str]) -> str:
    (
        fid,
        name,
        category,
        severity,
        origin_type,
        origin_name,
        object_id,
        file_path,
        source,
        project_id,
        triage,
        auto,
    ) = row[:12]
    created_at, data, raw_data = row[12:]
    record = _record_json(
        {
            "finding_id": fid,
            "finding_name": name,
            "category": category,
            "severity": severity,
            "origin_type": origin_type,
            "origin_name": origin_name,
            "triage_value": triage,
            "triage_automated": auto,
            "created_at": created_at,
            "object_id": object_id,
            "file_path": file_path,
            "source": source,
            "project_id": project_id,
        }
    )
    notes = []
    shown = history[:MAX_HISTORY]
    if len(history) > MAX_HISTORY:
        notes.append(f"Triage history shows the newest {MAX_HISTORY} entries.")
    lines = [
        _json(
            dict(
                zip(
                    HISTORY_FIELDS,
                    (cell(v, HISTORY_CELL_CHARS) for v in entry),
                    strict=True,
                )
            )
        )
        for entry in shown
    ]
    sections = [
        Section("finding", record),
        Section("data", _json(data), "Run search_findings(object_id=…) for the file's other findings."),
    ]
    if "raw_data" in include:
        sections.append(Section("raw_data", _json(raw_data)))
    if lines:
        sections.append(Section("triage_history", "\n".join(lines)))
    else:
        # The server's own words, so outside the data: no triage_history section at all
        notes.append("No triage history: the finding was never triaged.")
    return render_sections({"finding_id": fid}, sections, notes=notes)


def register(server: NemesisMcp) -> None:
    server.add_tool(
        search_findings,
        description=(
            "Search findings (credentials, hashes, vulnerabilities, YARA matches, PII) by category, severity, "
            "triage state, origin, name, file or text in the data (data_contains, e.g. a host name). "
            "Rows carry a data excerpt; get_finding has the rest. "
            f"category: {', '.join(CATEGORIES)}. triage_value: {', '.join(TRIAGE_VALUES)}. "
            "sort: created_at (default, newest first), severity, finding_name, file_path. "
            f"group_by: {', '.join(GROUP_COLUMNS)}."
        ),
    )
    server.add_tool(
        get_finding,
        description=(
            "One finding in full: its data, the file it is on and its triage history (who, value, explanation, "
            "confidence). include=['raw_data'] adds the module's raw output."
        ),
    )
