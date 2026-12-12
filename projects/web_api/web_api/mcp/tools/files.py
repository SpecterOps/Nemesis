"""File tools: search_files, get_file and get_enrichment (read_file is in content.py).

Every query runs through read_connection(): the caller's read-only, row-level-security-scoped transaction, so a file
the caller cannot see is simply not there ("not found"). SQL is fixed text plus parameters; names a caller picks
(`group_by`, `sort`, `include`) are checked against the allowlists below first.

Everything that comes from a file, the database or an enrichment goes in the delimited data block (formatting.py);
the lines this module writes itself carry counts, cursors and notes only.
"""

import asyncio
import json
import re
from typing import Annotated, Any
from uuid import UUID

from common.auth.permissions import Permission
from pydantic import Field
from web_api.mcp.caller import current_caller
from web_api.mcp.db import (
    Order,
    SortKey,
    clamp_limit,
    count_rows,
    fetch_page,
    findings_count,
    group_counts,
    read_connection,
)
from web_api.mcp.filters import (
    DEFAULT_LIMIT,
    FILES,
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
    choose_one,
    contains_pattern,
    refuse_cursor_with_group_by,
)
from web_api.mcp.formatting import Section, cell, output_budget, render, render_groups, render_rows, render_sections
from web_api.mcp.server import NemesisMcp
from web_api.mcp.tools import findings as findings_tool
from web_api.mcp.tools.content import past_end

from mcp.server.mcpserver.exceptions import ToolError

# --- search_files ------------------------------------------------------------------------------------------------

ORDER = Order(
    {
        "timestamp": SortKey("fe.timestamp", "timestamp"),
        "size": SortKey("fe.size", "int"),
        "findings_count": SortKey(f"COALESCE({findings_count()}, -1)", "int"),
        "created_at": SortKey("COALESCE(fe.created_at, 'epoch'::timestamptz)", "timestamp"),
    },
    default="timestamp",
    tiebreak=SortKey("fe.object_id", "uuid"),
)
COLUMNS = ["object_id", "path", "source", "project_id", "size", "mime_type", "findings_count", "tags", "timestamp"]
# findings_count() is constant text
SELECT = f"""SELECT fe.object_id, fe.path, fe.source, fe.project_id, fe.size, fe.mime_type, {findings_count()},
    fe.file_tags, fe.timestamp FROM files_enriched fe"""  # noqa: S608
FROM = "FROM files_enriched fe"
# What each group_by name groups on. A file has several tags and several enrichments, so those two groupings join
# (one row per file and tag, per file and module) instead of using a plain column.
GROUP_COLUMNS = {
    "project_id": "fe.project_id",
    "source": "fe.source",
    "extension": "fe.extension",
    "mime_type": "fe.mime_type",
    "tag": "tg.tag",
    "enrichment_module": "en.module_name",
}
TAG_JOIN = "LEFT JOIN LATERAL unnest(COALESCE(fe.file_tags, '{}'::text[])) AS tg(tag) ON TRUE"
ENRICHMENT_JOIN = "LEFT JOIN enrichments en ON en.object_id = fe.object_id"
HASH_KEYS = {32: "md5", 40: "sha1", 64: "sha256"}
_HEX = re.compile(r"[0-9a-fA-F]+")
EXCERPT_CHARS = 200
EXCERPT_LEAD = 60
EXCERPT_SQL = (
    "SELECT object_id, substr(t, greatest(pos - %(lead)s, 1), %(len)s) FROM ("
    "SELECT object_id, result_data::text AS t, strpos(lower(result_data::text), lower(%(term)s)) AS pos "
    "FROM enrichments WHERE module_name = %(module)s AND object_id = ANY(%(ids)s)) s"
)


def _text(value: str | None) -> str | None:
    value = value.strip() if isinstance(value, str) else value
    return value or None


def _hash_condition(where: Where, value: str) -> None:
    value = value.strip().lower()
    key = HASH_KEYS.get(len(value))
    if key is None or not _HEX.fullmatch(value):
        raise ToolError("hash must be an MD5 (32), SHA-1 (40) or SHA-256 (64 characters) hex digest.")
    where.add("fe.hashes @> {}::jsonb", json.dumps({key: value}))


def _extension_values(value: str) -> list[str]:
    bare = value.strip().lower().lstrip(".")
    return [bare, f".{bare}"]


async def search_files(
    project_id: ProjectId = None,
    source: Source = None,
    agent_id: AgentId = None,
    path: PathLike = None,
    start_time: StartTime = None,
    end_time: EndTime = None,
    created_after: CreatedAfter = None,
    file_name: Annotated[str | None, Field(description="Name contains this text.", max_length=1000)] = None,
    extension: Annotated[str | None, Field(description="Extension, e.g. exe.", max_length=50)] = None,
    hash: Annotated[  # noqa: A002 (the parameter name is part of the tool)
        str | None, Field(description="MD5, SHA-1 or SHA-256.", max_length=64)
    ] = None,
    mime_type: Annotated[str | None, Field(description="MIME type contains this text.", max_length=255)] = None,
    tag: Annotated[str | None, Field(description="Has this tag.", max_length=255)] = None,
    has_findings: Annotated[bool | None, Field(description="With (or without) findings.")] = None,
    is_container: Annotated[bool | None, Field(description="Archives only (or not).")] = None,
    enrichment_module: Annotated[str | None, Field(description="Module that ran on the file.", max_length=255)] = None,
    enrichment_contains: Annotated[
        str | None, Field(description="Its result contains this text.", max_length=1000)
    ] = None,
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
    file_name, extension, file_hash, mime_type, tag = (_text(v) for v in (file_name, extension, hash, mime_type, tag))
    enrichment_module, enrichment_contains = _text(enrichment_module), _text(enrichment_contains)
    if enrichment_contains and not enrichment_module:
        raise ToolError("enrichment_contains needs enrichment_module (the module whose result to search).")
    names = choose(group_by, GROUP_COLUMNS, "group_by", max_count=3)
    refuse_cursor_with_group_by(names, cursor)
    page_size = clamp_limit(limit)

    def build_where(joined_enrichment: bool) -> Where:
        where = apply_filters(Where(), filters, FILES)
        if file_name:
            where.contains("fe.file_name", file_name)
        if extension:
            where.add("lower(fe.extension) = ANY({})", _extension_values(extension))
        if file_hash:
            _hash_condition(where, file_hash)
        if mime_type:
            where.contains("fe.mime_type", mime_type)
        if tag:
            where.add("{} = ANY(fe.file_tags)", tag)
        if has_findings is not None:
            where.add(f"{findings_count()} > 0" if has_findings else f"{findings_count()} = 0")
        if is_container is not None:
            where.equals("fe.is_container", is_container)
        if enrichment_module and joined_enrichment:
            where.equals("en.module_name", enrichment_module)
            if enrichment_contains:
                where.add("en.result_data::text ILIKE {} ESCAPE '\\'", contains_pattern(enrichment_contains))
        elif enrichment_module:
            text_match = " AND en.result_data::text ILIKE {} ESCAPE '\\'" if enrichment_contains else ""
            values = [enrichment_module] + ([contains_pattern(enrichment_contains)] if enrichment_contains else [])
            where.add(
                "EXISTS (SELECT 1 FROM enrichments en WHERE en.object_id = fe.object_id AND en.module_name = {}"  # noqa: S608  # constant clause; values are parameters
                + text_match
                + ")",
                *values,
            )
        return where

    def work() -> str:
        with read_connection() as conn, conn.cursor() as cur:
            if names:
                joins = [j for n, j in (("tag", TAG_JOIN), ("enrichment_module", ENRICHMENT_JOIN)) if n in names]
                where = build_where("enrichment_module" in names)
                rows, truncated = group_counts(cur, " ".join([FROM, *joins]), where, names, GROUP_COLUMNS)
                return render_groups(names, rows, truncated=truncated)
            where = build_where(False)
            scope = {
                "tool": "search_files",
                **filters.given(),
                **{
                    k: v
                    for k, v in {
                        "file_name": file_name,
                        "extension": extension,
                        "hash": file_hash,
                        "mime_type": mime_type,
                        "tag": tag,
                        "has_findings": has_findings,
                        "is_container": is_container,
                        "enrichment_module": enrichment_module,
                        "enrichment_contains": enrichment_contains,
                    }.items()
                    if v is not None
                },
            }
            keyset = ORDER.keyset(sort, True, cursor, scope=scope)
            page = fetch_page(cur, SELECT, where, keyset, page_size)
            total = count_rows(cur, FROM, where)
            columns, rows = COLUMNS, page.rows
            if enrichment_contains and rows:
                cur.execute(
                    EXCERPT_SQL,
                    {
                        "lead": EXCERPT_LEAD,
                        "len": EXCERPT_CHARS,
                        "term": enrichment_contains,
                        "module": enrichment_module,
                        "ids": [r[0] for r in rows],
                    },
                )
                excerpts = {row[0]: row[1] for row in cur.fetchall()}
                columns = [*COLUMNS, "excerpt"]
                rows = [(*r, excerpts.get(r[0])) for r in rows]
            return render_rows(columns, rows, total_count=total, has_more=page.has_more, cursor_for=page.cursor_after)

    return await asyncio.to_thread(work)


# --- get_file ----------------------------------------------------------------------------------------------------

INCLUDE = ("enrichments", "transforms", "findings", "related")
DETAILS = ("summary", "full")
SECTION_CAP = 50  # rows of the findings, children and links sections
TRANSFORM_CAP = 100
ENRICHMENT_CAP = 100  # modules listed in the enrichments section
FILE_COLUMNS = (
    "object_id, path, file_name, source, project_id, agent_id, extension, size, mime_type, magic_type, is_plaintext, "
    "is_container, originating_object_id, nesting_level, timestamp, file_creation_time, file_access_time, "
    f"file_modification_time, hashes, file_tags, {findings_count('')} AS findings_count, created_at"
)
_FILE_FIELDS = [c.strip().split(" AS ")[-1] if " AS " in c else c.strip() for c in FILE_COLUMNS.split(",")]
UNTRIAGED = "CASE WHEN triage_value IS NULL OR triage_value = 'not_triaged' THEN 'untriaged' ELSE triage_value END"


def parse_object_id(object_id: str) -> UUID:
    try:
        return UUID(object_id.strip())
    except (ValueError, AttributeError):
        raise ToolError("object_id must be a UUID, as in the object_id column of search_files.") from None


def _table(columns: list[str], rows: list[tuple[Any, ...]]) -> str:
    lines = ",\n".join(json.dumps([cell(v) for v in row], ensure_ascii=False, separators=(",", ":")) for row in rows)
    return '{"columns":' + json.dumps(columns, separators=(",", ":")) + ',"rows":[\n' + lines + "\n]}"


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)


def _capped(rows: list[Any], cap: int) -> tuple[list[Any], bool]:
    return rows[:cap], len(rows) > cap


async def get_file(
    object_id: Annotated[str, Field(description="The file's object_id.", max_length=64)],
    include: Annotated[
        list[str] | None,
        Field(description="Sections to add (see description).", max_length=4),
    ] = None,
    detail: Annotated[str, Field(description="'full' adds security_info.")] = "summary",
) -> str:
    oid = parse_object_id(object_id)
    sections_wanted = choose(include, INCLUDE, "include")
    detail = choose_one(detail, DETAILS, "detail", "summary")
    can_read_findings = current_caller().principal.has(Permission.FINDINGS_LIST)

    def work() -> str:
        notes: list[str] = []
        sections: list[Section] = []
        with read_connection() as conn, conn.cursor() as cur:
            extra = ", security_info" if detail == "full" else ""
            cur.execute(f"SELECT {FILE_COLUMNS}{extra} FROM files_enriched WHERE object_id = %(oid)s", {"oid": oid})  # noqa: S608  # constant column list; values are parameters
            row = cur.fetchone()
            if row is None:
                raise ToolError("File not found: check the object_id (search_files lists them).")
            record = {
                k: cell(v) if not isinstance(v, dict | list) else v
                for k, v in zip(_FILE_FIELDS + ["security_info"], row, strict=False)
            }
            record["tags"] = record.pop("file_tags")
            cur.execute(
                "SELECT module_name FROM enrichments WHERE object_id = %(oid)s ORDER BY module_name", {"oid": oid}
            )
            record["enrichment_modules"] = [r[0] for r in cur.fetchall()]
            cur.execute("SELECT count(*) FROM transforms WHERE object_id = %(oid)s", {"oid": oid})
            record["transform_count"] = int(cur.fetchone()[0])
            if can_read_findings:
                cur.execute(
                    f"SELECT category, {UNTRIAGED} AS state, count(*) FROM findings WHERE object_id = %(oid)s "  # noqa: S608  # constant expression; values are parameters
                    "GROUP BY 1, 2 ORDER BY 3 DESC, 1, 2",
                    {"oid": oid},
                )
                record["findings"] = [{"category": c, "triage_value": s, "count": int(n)} for c, s, n in cur.fetchall()]
            else:
                record.pop("findings_count", None)
                if "findings" in sections_wanted:
                    sections_wanted.remove("findings")
                notes.append("Findings are left out: they need the findings:List permission.")
            sections.append(Section("file", _json(record)))

            for name in sections_wanted:
                if name == "enrichments":
                    cur.execute(
                        "SELECT module_name, created_at, length(result_data::text), CASE WHEN "
                        "jsonb_typeof(result_data) = 'object' THEN (SELECT array_agg(k) FROM "
                        "(SELECT jsonb_object_keys(result_data) AS k LIMIT 20) s) END "
                        "FROM enrichments WHERE object_id = %(oid)s ORDER BY module_name LIMIT %(n)s",
                        {"oid": oid, "n": ENRICHMENT_CAP + 1},
                    )
                    rows, more = _capped(cur.fetchall(), ENRICHMENT_CAP)
                    if more:
                        notes.append(
                            f"enrichments: only the first {ENRICHMENT_CAP} modules are listed; "
                            "get_enrichment(object_id=…, module_name=…) reads any one, and "
                            "search_files(enrichment_module=…) finds files by module."
                        )
                    sections.append(
                        Section(
                            "enrichments",
                            _table(["module_name", "created_at", "size", "keys"], rows),
                            hint="get_enrichment(object_id=…, module_name=…) returns a module's result",
                        )
                    )
                elif name == "transforms":
                    cur.execute(
                        "SELECT transform_id, type, module_name, metadata, transform_object_id FROM transforms "
                        "WHERE object_id = %(oid)s ORDER BY transform_id LIMIT %(n)s",
                        {"oid": oid, "n": TRANSFORM_CAP + 1},
                    )
                    rows, more = _capped(cur.fetchall(), TRANSFORM_CAP)
                    if more:
                        notes.append(f"transforms: only the first {TRANSFORM_CAP} are listed.")
                    sections.append(
                        Section(
                            "transforms",
                            _table(["transform_id", "type", "module_name", "metadata", "transform_object_id"], rows),
                            hint="read_file(object_id=<transform_object_id>) reads one",
                        )
                    )
                elif name == "findings":
                    cur.execute(findings_tool.FILE_FINDINGS_SQL, {"oid": oid, "n": SECTION_CAP + 1})
                    # the search_findings row: the same columns from the same SQL text
                    rows, more = _capped(cur.fetchall(), SECTION_CAP)
                    if more:
                        notes.append(
                            f"findings: only the first {SECTION_CAP} are listed; use search_findings(object_id=…)."
                        )
                    sections.append(
                        Section(
                            "findings",
                            _table(list(findings_tool.COLUMNS), rows),
                            hint="search_findings(object_id=…) lists them",
                        )
                    )
                elif name == "related":
                    sections.append(_related(cur, oid, row, notes))
        return render_sections({"object_id": str(oid)}, sections, notes=notes)

    return await asyncio.to_thread(work)


def _related(cur: Any, oid: UUID, row: tuple[Any, ...], notes: list[str]) -> Section:
    parent_id = row[_FILE_FIELDS.index("originating_object_id")]
    path, source, project_id = (row[_FILE_FIELDS.index(k)] for k in ("path", "source", "project_id"))
    parent = None
    if parent_id is not None:
        cur.execute("SELECT path FROM files_enriched WHERE object_id = %(id)s", {"id": parent_id})
        found = cur.fetchone()
        parent = {"object_id": str(parent_id), "path": found[0] if found else None}
    cur.execute(
        "SELECT object_id, path, size FROM files_enriched WHERE originating_object_id = %(oid)s "
        "ORDER BY path, object_id LIMIT %(n)s",
        {"oid": oid, "n": SECTION_CAP + 1},
    )
    children, more_children = _capped(cur.fetchall(), SECTION_CAP)
    cur.execute(
        "SELECT CASE WHEN lk.file_path_1 = %(path)s THEN 'requires' ELSE 'required_by' END, lk.link_type, "
        "CASE WHEN lk.file_path_1 = %(path)s THEN lk.file_path_2 ELSE lk.file_path_1 END, "
        "EXISTS (SELECT 1 FROM files_enriched o WHERE o.project_id = lk.project_id AND o.source = lk.source AND o.path = "
        "CASE WHEN lk.file_path_1 = %(path)s THEN lk.file_path_2 ELSE lk.file_path_1 END) "
        "FROM file_linkings lk WHERE lk.project_id = %(project_id)s AND lk.source = %(source)s "
        "AND (lk.file_path_1 = %(path)s OR lk.file_path_2 = %(path)s) ORDER BY lk.linking_id LIMIT %(n)s",
        {"path": path, "project_id": project_id, "source": source, "n": SECTION_CAP + 1},
    )
    links, more_links = _capped(cur.fetchall(), SECTION_CAP)
    if more_children:
        notes.append(f"related: only the first {SECTION_CAP} children are listed; search_files(path=…) finds the rest.")
    if more_links:
        notes.append(f"related: only the first {SECTION_CAP} links are listed.")
    text = "\n".join(
        [
            "parent: " + _json(parent),
            "children: " + _table(["object_id", "path", "size"], children),
            "links: " + _table(["direction", "link_type", "other_path", "collected"], links),
        ]
    )
    return Section("related", text, hint="search_files(path=…) finds files by path")


# --- get_enrichment ----------------------------------------------------------------------------------------------

DEFAULT_ENRICHMENT_LENGTH = 8000
MAX_PATH_PARTS = 20
MAX_PATH_PART_CHARS = 200
ENRICHMENT_SQL = (
    "SELECT length(s.t), substr(s.t, %(off)s + 1, %(len)s), s.created_at FROM ("
    "SELECT {expression}::text AS t, created_at FROM enrichments "
    "WHERE object_id = %(oid)s AND module_name = %(module)s) s"
)


def parse_json_path(json_path: str | None) -> list[str] | None:
    """'parsed.credentials.0' as its parts (array positions are numbers), None for no path."""
    json_path = _text(json_path)
    if json_path is None:
        return None
    parts = json_path.split(".")
    if len(parts) > MAX_PATH_PARTS or any(not p or len(p) > MAX_PATH_PART_CHARS for p in parts):
        raise ToolError(
            f"json_path is dotted names (e.g. 'parsed.credentials.0'), at most {MAX_PATH_PARTS} parts, none empty."
        )
    return parts


async def get_enrichment(
    object_id: Annotated[str, Field(description="The file's object_id.", max_length=64)],
    module_name: Annotated[str, Field(description="Enrichment module name.", max_length=255)],
    json_path: Annotated[
        str | None, Field(description="Dotted path, e.g. parsed.credentials.", max_length=2000)
    ] = None,
    offset: Annotated[int, Field(description="Characters to skip.", ge=0)] = 0,
    length: Annotated[int, Field(description="Characters to return.", ge=1, le=20000)] = DEFAULT_ENRICHMENT_LENGTH,
) -> str:
    oid = parse_object_id(object_id)
    module = _text(module_name)
    if module is None:
        raise ToolError("module_name is required (get_file(include=['enrichments']) lists a file's modules).")
    parts = parse_json_path(json_path)
    take = min(length, max(output_budget() - 600, 200))

    def work() -> str:
        expression = "(result_data #> %(path)s::text[])" if parts is not None else "result_data"
        sql = ENRICHMENT_SQL.format(expression=expression)
        params: dict[str, Any] = {"off": offset, "len": take, "oid": oid, "module": module}
        if parts is not None:
            params["path"] = parts
        with read_connection() as conn, conn.cursor() as cur:
            cur.execute(sql, params)
            row = cur.fetchone()
        if row is None:
            raise ToolError(
                "File or enrichment not found: check object_id and module_name "
                "(get_file(include=['enrichments']) lists a file's modules)."
            )
        total, chunk, created_at = row
        if total is None:
            raise ToolError("json_path is not in that enrichment's result (get_file lists its top-level keys).")
        past_end(offset, total, "result")
        end = offset + len(chunk or "")
        meta = {
            "object_id": str(oid),
            "created_at": created_at,
            "total_length": total,
            "offset": offset,
            "returned": len(chunk or ""),
            "next_offset": end if end < total else None,
        }
        notes = []
        if end < total:
            notes.append("More follows: call again with offset=next_offset.")
        return render(meta, chunk or "", notes=notes, hint=f"get_enrichment(offset={end}) continues")

    return await asyncio.to_thread(work)


def register(server: NemesisMcp) -> None:
    server.add_tool(
        search_files,
        description=(
            "Search files by name, path, extension, hash, MIME type, tag, findings, or what an enrichment module "
            "found in them. sort: timestamp (default), size, findings_count, created_at. group_by: project_id, source, "
            "extension, mime_type, tag, enrichment_module."
        ),
    )
    server.add_tool(
        get_file,
        description=(
            "One file's record: hashes, times, tags, module names, findings and transform counts. include: "
            "enrichments (sizes, keys), transforms, findings, related (parent, children, links)."
        ),
    )
    server.add_tool(
        get_enrichment,
        description=(
            "One enrichment module's JSON result for a file, or the part at json_path, in slices (offset, length)."
        ),
    )
