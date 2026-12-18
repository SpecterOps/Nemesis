"""Content tools: search_content (full-text search inside file text) and read_file (a slice of a file's text or bytes).

Both read as the caller (db.read_connection): row-level security hides every file of a project the caller can't
see, and plaintext_content and transforms are visible only when their file is. read_file looks the object up that
way before it touches object storage, so a stored object is never fetched by an ID the caller merely supplied.
"""

import asyncio
import base64
import codecs
import io
import re
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass
from typing import Annotated, Any
from uuid import UUID

from common.auth.deps import caller
from common.auth.permissions import Permission
from common.helpers import create_text_reader
from common.logger import get_logger
from common.storage import StorageS3
from common.worker_contracts.archive import ArchiveCallError, ZipListEntry
from common.worker_contracts.limits import (
    MAX_MEMBER_PATH_CHARS,
    ZIP_MAX_DIRECTORY_BYTES,
    ZIP_MAX_FETCH_BYTES,
    ZIP_MAX_MEMBER_SCAN_BYTES,
    ZIP_MAX_MEMBERS,
    ZIP_READ_MAX_BYTES,
)
from common.worker_contracts.limits import ZIP_LIST_MAX as LIMITS_ZIP_LIST_MAX
from pydantic import Field
from web_api.mcp import archive_reads, linescan
from web_api.mcp.archive_reads import DOWNLOAD_HINT
from web_api.mcp.db import MAX_GROUPS, Order, SortKey, clamp_limit, fetch_page, group_counts, read_connection
from web_api.mcp.filters import (
    CONTENT,
    DEFAULT_LIMIT,
    AgentId,
    CreatedAfter,
    Cursor,
    EndTime,
    Filters,
    GroupBy,
    Limit,
    PathLike,
    ProjectId,
    Source,
    StartTime,
    Where,
    apply_filters,
    choose,
    choose_one,
    refuse_cursor_with_group_by,
)
from web_api.mcp.formatting import (
    MIN_OUTPUT_CHAR_BUDGET,
    data_room,
    output_budget,
    render,
    render_groups,
    render_rows,
)
from web_api.mcp.server import NemesisMcp

from mcp.server.mcpserver.exceptions import ToolError

logger = get_logger(__name__)

# --- search_content ----------------------------------------------------------------------------------------------

GROUP_COLUMNS = {"source": "fe.source", "project_id": "fe.project_id", "extension": "fe.extension"}
COLUMNS = [
    "object_id",
    "path",
    "source",
    "project_id",
    "chunk_number",
    "offset",
    "snippet",
    "original_object_id",
    "original_path",
]
MAX_QUERY_CHARS = 500
SNIPPET_CELL_CHARS = 600
# One hit is one chunk of one file, newest file first. The unique tiebreak is (file, chunk) as one text value.
ORDER = Order(
    {"timestamp": SortKey("fe.timestamp", "timestamp")},
    "timestamp",
    SortKey("(pc.object_id::text || ':' || lpad(pc.chunk_number::text, 10, '0'))", "text"),
    bound_sort=True,  # the tiebreak spans two tables: fe.timestamp alone must bound the files index scan after a cursor
)
FROM = "FROM plaintext_content pc JOIN files_enriched fe ON fe.object_id = pc.object_id"
MATCH = "pc.content_vector @@ websearch_to_tsquery('simple', {})"
# Text around the match, with the matched words in «», cut to one short fragment
HEADLINE_OPTIONS = "StartSel=«, StopSel=», MaxFragments=1, MinWords=8, MaxWords=30"
# A query word, escaped for a regular expression: these characters get a backslash (a parameter, not SQL text)
_REGEX_SPECIAL = r"([.^$*+?()[\]{}|\\])"
_REGEX_ESCAPED = r"\\\1"
# websearch_to_tsquery's syntax: a -word or -"phrase" excludes, a bare OR joins; neither is text to look for
_QUERY_TERM = re.compile(r'-?"[^"]*"?|\S+')

# Only for the page of winners: the snippet, where its match is in the file's text, and (for text extracted from a
# PDF or Office file, which is indexed under a child file) the original document.
#
# The text is searched and highlighted as the index sees it: content_vector parses the content with < and > turned
# into spaces (01-schema.sql), and so does the headline here. translate() keeps every character's position, so a
# position in the translated text is a position in the content.
#
# Where the match is: the headline is a run of the text with «» around the matched words. Without the «» it is found
# in the chunk (strpos), and the first « inside it says how far in the match is; a hit that starts or ends inside a
# longer word (strpos can find the plain text earlier, inside other words) is not taken. When that fails (the text
# itself has « or »), the first whole-word occurrence of any of the query's words is taken; when that fails too, the
# chunk's start. Character offsets count from 0, as read_file's do.
# A word character here is a letter or digit, as for the text parser: it splits words at _ (managed_user_id is three
# words), and at - it indexes the parts as well as the whole, so a match may be located at a part.
# Each LATERAL ends in OFFSET 0 so Postgres computes the headline once per row instead of once per use.
_DETAIL_SQL = f"""
    WITH winners AS (
        SELECT * FROM unnest(%(object_ids)s::uuid[], %(chunk_numbers)s::int[]) AS w(object_id, chunk_number)
    ),
    -- Characters before each winner's chunk: one pass over a file's chunks up to its last winner, not one pass per
    -- winner (length() reads every chunk's whole text: a hit late in a 200 MB file cost 0.3 s, 25 of them 8 s)
    before AS (
        SELECT c.object_id, c.chunk_number,
               COALESCE(sum(length(c.content)) OVER (PARTITION BY c.object_id ORDER BY c.chunk_number
                                                     ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING), 0) AS chars
        FROM plaintext_content c
        WHERE c.object_id = ANY(%(object_ids)s::uuid[])
          AND c.chunk_number <= (SELECT max(m.chunk_number) FROM winners m WHERE m.object_id = c.object_id)
    ),
    terms AS (
        SELECT websearch_to_tsquery('simple', %(query)s) AS tsq,
               (SELECT '(?<![[:alnum:]])(?:' || string_agg(regexp_replace(l, %(special)s, %(escaped)s, 'g'), '|')
                       || ')(?![[:alnum:]])'
                FROM unnest(tsvector_to_array(to_tsvector('simple', translate(%(words)s, '<>', '  ')))) AS l
               ) AS pattern
    )
    SELECT w.object_id, w.chunk_number, h.snippet,
           b.chars::bigint
           + COALESCE(
               CASE WHEN f.mark > 0 AND f.at > 0
                     AND NOT (substr(tx.text, f.at - 1, 1) ~ '[[:alnum:]]' AND left(f.plain, 1) ~ '[[:alnum:]]')
                     AND NOT (right(f.plain, 1) ~ '[[:alnum:]]'
                              AND substr(tx.text, f.at + length(f.plain), 1) ~ '[[:alnum:]]')
                    THEN f.at + f.mark - 2 END,
               NULLIF(regexp_instr(tx.text, terms.pattern, 1, 1, 0, 'i'), 0) - 1,
               0),
           orig.object_id, orig.path
    FROM winners w
    CROSS JOIN terms
    JOIN plaintext_content pc ON pc.object_id = w.object_id AND pc.chunk_number = w.chunk_number
    JOIN before b ON b.object_id = w.object_id AND b.chunk_number = w.chunk_number
    CROSS JOIN LATERAL (SELECT translate(pc.content, '<>', '  ') AS text OFFSET 0) tx
    CROSS JOIN LATERAL (SELECT ts_headline('simple', tx.text, terms.tsq, '{HEADLINE_OPTIONS}') AS snippet OFFSET 0) h
    CROSS JOIN LATERAL (
        SELECT replace(replace(h.snippet, '«', ''), '»', '') AS plain, strpos(h.snippet, '«') AS mark OFFSET 0
    ) f0
    CROSS JOIN LATERAL (SELECT f0.plain, f0.mark, strpos(tx.text, f0.plain) AS at OFFSET 0) f
    LEFT JOIN LATERAL (
        SELECT o.object_id, o.path FROM transforms t JOIN files_enriched o ON o.object_id = t.object_id
        WHERE t.transform_object_id = pc.object_id AND t.type = 'extracted_text' ORDER BY t.transform_id LIMIT 1
    ) orig ON TRUE
"""  # noqa: S608  # constant headline options; values are parameters

SEARCH_DESCRIPTION = (
    "Full-text search inside file text, extracted documents included: one row per matching chunk with a snippet "
    "(matches in «»), the snippet's match offset (pass it to read_file) and the original document for extracted "
    'text. Whole words, not stems; "phrase", OR and -word work. Newest files first. group_by: source, project_id, '
    "extension. Or, in one file (object_id): pattern, an RE2 regex (no backreferences or lookaround) matched per "
    "line, returns matching lines with line numbers and offsets; continue with offset=next_offset. "
    "group_by=['match'] counts distinct matches."
)
# A word search on one file: that object's own text, or its extracted text (as read_file follows it). The second
# branch is `= ANY (ARRAY(subquery))`, evaluated once, not `IN (subquery)`: Postgres turns that into a hashed subplan
# that can't be an index condition, so the planner walked every file (1.9 s at 200,000 files); with the array both
# branches are conditions on the primary key (milliseconds).
ONE_OBJECT = (
    "(pc.object_id = {} OR pc.object_id = ANY (ARRAY(SELECT t.transform_object_id FROM transforms t "
    "WHERE t.object_id = {} AND t.type = 'extracted_text')))"
)
# What a pattern search refuses: these parameters apply to a word search across files
_NOT_WITH_PATTERN = ("project_id", "source", "agent_id", "path", "start_time", "end_time", "created_after", "cursor")
_ONLY_WITH_PATTERN = "ignore_case, context_lines and offset apply only with pattern."


def match_words(query: str) -> str:
    """The words of QUERY that a matching chunk contains: without -excluded terms and the OR operator."""
    return " ".join(t for t in _QUERY_TERM.findall(query) if not t.startswith("-") and t.lower() != "or")


def _object_id(object_id: str | None) -> UUID | None:
    if object_id is None or not object_id.strip():
        return None
    try:
        return UUID(object_id.strip())
    except ValueError:
        raise ToolError("object_id must be a UUID, as returned by search_files or get_file.") from None


async def search_content(
    query: Annotated[str | None, Field(description="Words to find.", max_length=500)] = None,
    project_id: ProjectId = None,
    source: Source = None,
    agent_id: AgentId = None,
    path: PathLike = None,
    start_time: StartTime = None,
    end_time: EndTime = None,
    created_after: CreatedAfter = None,
    group_by: GroupBy = None,
    limit: Limit = DEFAULT_LIMIT,
    cursor: Cursor = None,
    object_id: Annotated[str | None, Field(description="Only this file (object_id or transform_object_id).")] = None,
    pattern: Annotated[
        str | None,
        Field(description="RE2 regex matched per line, instead of query; needs object_id.", max_length=500),
    ] = None,
    ignore_case: Annotated[bool, Field(description="pattern: ignore case.")] = False,
    context_lines: Annotated[
        int, Field(description="pattern: lines shown before and after each matching line.", ge=0, le=5)
    ] = 0,
    offset: Annotated[int | None, Field(description="pattern: character to start at (next_offset).", ge=0)] = None,
) -> str:
    query = (query or "").strip()
    oid = _object_id(object_id)
    if pattern is not None and pattern != "":
        if query:
            raise ToolError("Give query (words) or pattern (a regular expression), not both.")
        return await _search_pattern(
            oid,
            pattern,
            given={
                "project_id": project_id,
                "source": source,
                "agent_id": agent_id,
                "path": path,
                "start_time": start_time,
                "end_time": end_time,
                "created_after": created_after,
                "cursor": cursor,
            },
            group_by=group_by,
            ignore_case=ignore_case,
            context_lines=context_lines,
            offset=offset or 0,
            limit=limit,
        )
    if not query:
        raise ToolError(
            "Give query (the words to find) or, with object_id, pattern (a regular expression matched per line)."
        )
    if ignore_case or context_lines or offset is not None:
        raise ToolError(f"{_ONLY_WITH_PATTERN} Word searches ignore case already.")
    if group_by and "match" in group_by:
        raise ToolError("group_by match counts a pattern's matches: give pattern and object_id with it.")
    f = Filters(
        project_id=project_id,
        source=source,
        agent_id=agent_id,
        path=path,
        start_time=start_time,
        end_time=end_time,
        created_after=created_after,
    )
    where = apply_filters(Where(), f, CONTENT)
    if oid is not None:
        where.add(ONE_OBJECT, oid, oid)
    where.add(MATCH, query)
    refuse_cursor_with_group_by(choose(group_by, GROUP_COLUMNS, "group_by", max_count=3), cursor)
    page_size = clamp_limit(limit)
    scope: dict[str, Any] = {"tool": "search_content", "query": query, **f.given()}
    if oid is not None:
        scope["object_id"] = str(oid)

    def work() -> str:
        with read_connection() as conn, conn.cursor() as cur:
            if group_by:
                rows, truncated = group_counts(cur, FROM, where, group_by, GROUP_COLUMNS)
                return render_groups(
                    group_by, rows, truncated=truncated, notes=["Counts are matching text chunks, not files."]
                )
            keyset = ORDER.keyset(None, True, cursor, scope=scope)
            select = "SELECT pc.object_id, pc.chunk_number, fe.path, fe.source, fe.project_id " + FROM
            page = fetch_page(cur, select, where, keyset, page_size)
            details: dict[tuple[str, int], tuple[Any, ...]] = {}
            if page.rows:
                cur.execute(
                    _DETAIL_SQL,
                    {
                        "query": query,
                        "words": match_words(query),
                        "special": _REGEX_SPECIAL,
                        "escaped": _REGEX_ESCAPED,
                        "object_ids": [r[0] for r in page.rows],
                        "chunk_numbers": [r[1] for r in page.rows],
                    },
                )
                details = {(str(r[0]), r[1]): r for r in cur.fetchall()}
            rows = []
            for object_id, chunk, file_path, file_source, file_project in page.rows:
                found = details.get((str(object_id), chunk))
                snippet, offset, original_id, original_path = (
                    (found[2], found[3], found[4], found[5])
                    if found
                    else (
                        None,
                        None,
                        None,
                        None,
                    )
                )
                rows.append(
                    (
                        object_id,
                        file_path,
                        file_source,
                        file_project,
                        chunk,
                        offset,
                        snippet,
                        original_id,
                        original_path,
                    )
                )
            return render_rows(
                COLUMNS,
                rows,
                has_more=page.has_more,
                cursor_for=page.cursor_after,
                max_cell_chars=SNIPPET_CELL_CHARS,
            )

    return await asyncio.to_thread(work)


# --- search_content: a pattern in one file --------------------------------------------------------------------------
#
# The file's indexed text (plaintext_content, read as the caller, looked up exactly as read_file looks it up) is
# streamed a few chunks at a time and scanned line by line (linescan). With an offset, reading starts at the chunk
# before the one holding it (for the line's start and the context before it), and the line number there is counted
# in the database from the chunks before, which are not read.

CHUNKS_PER_READ = 4  # chunks fetched per query while scanning (each at most 100,000 bytes)
_PATTERN_RESERVE = 900  # a pattern result's header lines and notes
_NEWLINES_BEFORE = (
    "SELECT COALESCE(sum(length(content) - length(replace(content, E'\\n', ''))), 0)::bigint "
    "FROM plaintext_content WHERE object_id = %(id)s AND chunk_number < %(chunk)s"
)
_LINES_NOTE = (
    "Lines: <line>:<offsets>:<text> for a matching line (matches in «», offsets in characters, as read_file takes "
    "them), <line>-<text> for context (-- between groups). A long line is cut around its first match (…)."
)


def _no_indexed_text() -> ToolError:
    return ToolError(
        "This object has no indexed text, so it can't be searched: query and pattern search only the text Nemesis "
        f"indexed. read_file reads an unindexed text's first {MAX_STORAGE_TEXT_BYTES} bytes, or a binary's bytes "
        "(format='strings')."
    )


def _first_chunk(sizes: list[tuple[int, int]], offset: int) -> tuple[int, int]:
    """(index of the first chunk to read, the character it starts at): the chunk before the one holding OFFSET."""
    start = 0
    for i, (_, size) in enumerate(sizes):
        if start + size > offset:
            if i == 0:
                return 0, 0
            return i - 1, start - sizes[i - 1][1]
        start += size
    return 0, 0


def _stop_note(result: linescan.ScanResult, count: bool) -> str | None:
    """What stopped a scan early and how to go on (None: it reached the end of the text)."""
    if result.reason is None:
        return None
    go_on = f"call again with offset={result.next_offset} (same object_id and pattern)"
    if count:
        go_on += " and add its counts to these"
    why = {
        "limit": "More matching lines follow",
        "output": "Output limit reached",
        "chars": f"Stopped after {linescan.MAX_SCAN_CHARS:,} characters, the most one call scans",
        "time": f"Stopped at the {linescan.MAX_SCAN_SECONDS:g}-second limit of one call",
        "distinct": f"Stopped at {linescan.MAX_DISTINCT:,} distinct values",
    }[result.reason]
    partial = "; the counts cover only the text scanned" if count else ""
    return f"{why}{partial}: {go_on}."


async def _search_pattern(
    oid: UUID | None,
    pattern: str,
    *,
    given: dict[str, Any],
    group_by: list[str] | None,
    ignore_case: bool,
    context_lines: int,
    offset: int,
    limit: int,
) -> str:
    """search_content with a pattern: the matching lines of one object's indexed text, or (group_by match) counts of
    the distinct matches."""
    if oid is None:
        raise ToolError(
            "pattern searches one file: give its object_id (find it with search_files, or with a word search)."
        )
    refused = [name for name in _NOT_WITH_PATTERN if given.get(name) not in (None, "")]
    if refused:
        raise ToolError(
            f"{', '.join(refused)} {'does' if len(refused) == 1 else 'do'} not apply with pattern, which searches the "
            "one file object_id names. Leave them out, or find files with a word query first."
        )
    count = bool(group_by)
    if group_by and list(group_by) != ["match"]:
        raise ToolError("With pattern, group_by takes only ['match'] (counts of the distinct matches).")
    if count and context_lines:
        raise ToolError("context_lines does not apply with group_by.")
    if not 0 <= context_lines <= linescan.MAX_CONTEXT_LINES:
        raise ToolError(f"context_lines must be a whole number from 0 to {linescan.MAX_CONTEXT_LINES}.")
    compiled = linescan.compile_pattern(pattern, ignore_case)
    page_size = clamp_limit(limit)
    budget = output_budget()
    room = max(data_room("x" * _PATTERN_RESERVE, budget), 200)

    def work() -> tuple[_Found, int, linescan.ScanResult]:
        with read_connection() as conn, conn.cursor() as cur:
            try:
                found = _resolve(cur, oid)
            except _NotText:
                raise _no_indexed_text() from None
            if not found.in_database or found.total is None:
                raise _no_indexed_text()
            total = found.total
            past_end(offset, total, "text")
            cur.execute(
                "SELECT chunk_number, length(content) FROM plaintext_content WHERE object_id = %(id)s "
                "ORDER BY chunk_number",
                {"id": found.source},
            )
            sizes = [(int(n), int(s)) for n, s in cur.fetchall()]
            first, first_char = _first_chunk(sizes, offset)
            first_line = 1
            if first:
                cur.execute(_NEWLINES_BEFORE, {"id": found.source, "chunk": sizes[first][0]})
                row = cur.fetchone()
                first_line += int(row[0]) if row and row[0] else 0

            def chunks() -> Iterator[str]:
                numbers = [n for n, _ in sizes[first:]]
                for i in range(0, len(numbers), CHUNKS_PER_READ):
                    cur.execute(
                        "SELECT content FROM plaintext_content WHERE object_id = %(id)s "
                        "AND chunk_number = ANY(%(chunks)s) ORDER BY chunk_number",
                        {"id": found.source, "chunks": numbers[i : i + CHUNKS_PER_READ]},
                    )
                    for (text,) in cur.fetchall():
                        yield text or ""

            scan = linescan.Scan(
                compiled,
                start=offset,
                total=total,
                count=count,
                limit=page_size,
                context_lines=context_lines,
                room=room,
                max_chars=linescan.MAX_SCAN_CHARS,
                max_seconds=linescan.MAX_SCAN_SECONDS,
            )
            return found, total, scan.run(chunks(), first_char, first_line)

    found, total, result = await asyncio.to_thread(work)
    meta: dict[str, Any] = {
        "object_id": oid,
        "text_source": found.note,
        "total_length": total,
        "scanned_from": offset,
        "scanned_to": result.scanned_to,
        "lines_scanned": result.lines_scanned,
        "matching_lines": result.matching_lines,
        "matches": result.matches,
        "next_offset": result.next_offset,
    }
    notes: list[str] = []
    if result.split_lines:
        notes.append(
            f"A line over {linescan.MAX_LINE_CHARS:,} characters was matched in pieces; a match across two pieces is "
            "missed."
        )
    stop = _stop_note(result, count)
    hint = f"search_content(object_id=…, pattern=…, offset={result.next_offset})"
    if count:
        what = "its first capture group" if compiled.groups else "the whole match"
        notes.insert(0, f"Each distinct match ({what}) and how often it occurs, most frequent first.")
        if stop:
            notes.append(stop)
        rows = sorted(result.counts.items(), key=lambda item: (-item[1], item[0]))
        if len(rows) > MAX_GROUPS:
            notes.append(f"Only the {MAX_GROUPS} most frequent are listed.")
        head = render(meta, None, notes=notes)
        body = render_rows(
            ["match", "count"],
            rows[:MAX_GROUPS],
            total_count=len(rows),
            budget=max(budget - len(head) - 1, MIN_OUTPUT_CHAR_BUDGET),
            cut_advice="the most frequent are listed first.",
        )
        return f"{head}\n{body}"
    if result.text:
        notes.insert(0, _LINES_NOTE)
    else:
        notes.append("No line matches" + (" in the text scanned." if stop else "."))
    if stop:
        notes.append(stop)
    return render(meta, result.text or None, notes=notes, budget=budget, hint=hint)


# --- read_file ---------------------------------------------------------------------------------------------------

DEFAULT_LENGTH = 8000
_RESERVE = 600  # the header lines, the block tags and the cut marker around the text
# Text read straight from storage (an object that is not in plaintext_content) is read from its start, up to this
MAX_STORAGE_TEXT_BYTES = 1024 * 1024
FORMATS = ("text", "hex", "strings", "base64")
HEX_LINE_BYTES = 32  # one hex line: the byte offset (decimal), then this many bytes as hex digits
MAX_STRINGS_SCAN = 256 * 1024  # format=strings reads at most this many bytes per call
MIN_STRING_CHARS = 5  # as the extracted_strings transform (document_conversion) uses
# What a transform's own row (its metadata) says its object is. Binary: not decoded as text (read its bytes with a
# byte format). Text: decoded even when it holds NUL bytes (a parser's dump of a table with binary values does).
_BINARY_DISPLAY_TYPES = frozenset({"pdf"})
_BINARY_NAME = re.compile(
    r"\.(pdf|zip|7z|gz|tgz|bz2|xz|tar|rar|cab|png|jpe?g|gif|bmp|ico|exe|dll|sys|bin|db|sqlite|parquet)$", re.I
)
_TEXT_DISPLAY_TYPES = frozenset({"monaco", "markdown", "csv"})
_TEXT_NAME = re.compile(r"\.(txt|md|csv|json|xml|log)$", re.I)
_TEXT_SAMPLE_BYTES = 4096  # the start of a stored object that must decode before it is read as text
_ASCII_RUN = re.compile(rb"[\x20-\x7e]+")
_UTF16_RUN = re.compile(rb"(?:[\x20-\x7e]\x00)+")
_STORAGE_ERROR = "Object storage could not be read just now; try again shortly."
_STRINGS_HEAD = 250  # format=strings has more header lines than the other formats: its notes
_LOOKBEHIND = 2  # bytes before a strings scan, to tell a string that continues from before the offset


def max_length() -> int:
    """The most characters one read_file call returns: what the output budget leaves after the wrapper."""
    return max(output_budget() - _RESERVE, 1)


def _offset_width(total: int) -> int:
    return max(8, len(str(max(total - 1, 0))))


def max_byte_length(fmt: str, total: int) -> int:
    """The most bytes one call of a byte format reads (a larger length is clamped to this). hex and base64: as many as
    fit the output budget (whole hex lines; whole base64 groups). strings: the scan size, whatever the budget; its
    output is cut to the budget instead."""
    room = max_length()
    if fmt == "hex":
        line = _offset_width(total) + 2 + 2 * HEX_LINE_BYTES + 1
        return max(room // line, 1) * HEX_LINE_BYTES
    if fmt == "base64":
        return max(room // 4, 1) * 3
    return MAX_STRINGS_SCAN


@dataclass(frozen=True)
class _Found:
    """What the database lookup resolved, before anything is fetched from storage."""

    source: UUID  # the object whose text is read
    project_id: UUID  # the project of the file it belongs to: its objects are stored under it
    note: str | None  # server-written: which transform was followed
    in_database: bool  # True: the text is in plaintext_content
    total: int | None = None  # characters in plaintext_content (when in_database)
    declared: str | None = None  # what the object's own row says it is: "text", "binary" or nothing


def get_storage() -> StorageS3:
    """web-api's object store (web_api.main.storage): every read names the object's project, whose key decrypts it."""
    from web_api import main  # noqa: PLC0415  (imported late: main imports this package)

    return main.storage


def past_end(offset: int, total: int, what: str) -> None:
    """The rule read_file and get_enrichment share: an offset at or past the end of a non-empty text is a ToolError
    (the last slice already said so by having no next_offset); offset 0 of an empty text is an empty slice."""
    if offset > 0 and offset >= total:
        last = f"; offsets run from 0 to {total - 1}" if total else ""
        raise ToolError(f"offset {offset} is at or past the end of the {what} (total_length {total}{last}).")


def _not_found() -> ToolError:
    return ToolError("File not found: check the object_id (search_files lists them).")


class _NotText(ToolError):
    """format=text found no text for an object it may read (read_file then lists its members if it is a zip). PROJECT
    is the object's file's project, which the lookup already checked."""

    def __init__(self, message: str, project_id: UUID):
        super().__init__(message)
        self.project_id = project_id


def _chunk_stats(cur: Any, object_id: UUID) -> tuple[int, int]:
    cur.execute(
        "SELECT count(*), COALESCE(sum(length(content)), 0)::bigint FROM plaintext_content WHERE object_id = %(id)s",
        {"id": object_id},
    )
    row = cur.fetchone()
    return (int(row[0]), int(row[1])) if row else (0, 0)


def _visible(cur: Any, object_id: UUID) -> tuple[Any, Any, UUID]:
    """(files_enriched row, transform row, the file's project) for OBJECT_ID as the caller sees it; one of the rows is
    set, or it is not found. Under row-level security a file, or a transform of a file, in a project the caller can't
    see is not found, the same as one that does not exist; so is one in a project where the caller may list files but
    not read their content (files:View, as GET /files/{object_id}). Nothing reaches object storage before this has
    passed."""
    cur.execute("SELECT is_plaintext, project_id FROM files_enriched WHERE object_id = %(id)s", {"id": object_id})
    file_row = cur.fetchone()
    if file_row is not None:
        project_id = file_row[1]
        transform_row = None
    else:
        # A transform's object: visible only when the file it belongs to is
        cur.execute(
            "SELECT t.transform_id, t.type, t.metadata, fe.project_id FROM transforms t "
            "JOIN files_enriched fe ON fe.object_id = t.object_id "
            "WHERE t.transform_object_id = %(id)s ORDER BY t.transform_id DESC LIMIT 1",
            {"id": object_id},
        )
        transform_row = cur.fetchone()
        if transform_row is None:
            raise _not_found()
        project_id = transform_row[3]
    if not caller().has_in(project_id, Permission.FILES_VIEW):
        raise _not_found()
    return file_row, transform_row, project_id


def _declared(transform_row: Any) -> str | None:
    """What a transform's own row says its object is: "binary" (shown as a PDF, or named like an archive, image or
    executable), "text" (shown as text, Markdown or CSV, or named like a text file) or None. Either way its bytes are
    then checked (_text_encoding)."""
    metadata = transform_row[2] if isinstance(transform_row[2], dict) else {}
    display = str(metadata.get("display_type_in_dashboard") or "").lower()
    name = str(metadata.get("file_name") or "")
    if display in _BINARY_DISPLAY_TYPES or transform_row[1] == "converted_pdf" or _BINARY_NAME.search(name):
        return "binary"
    if display in _TEXT_DISPLAY_TYPES or _TEXT_NAME.search(name):
        return "text"
    return None


def _resolve(cur: Any, object_id: UUID) -> _Found:
    """Decide where OBJECT_ID's text is, as the caller (see _visible)."""
    file_row, transform_row, project_id = _visible(cur, object_id)
    chunks, total = _chunk_stats(cur, object_id)
    if chunks:
        return _Found(object_id, project_id, None, True, total)
    if file_row is None:
        return _Found(object_id, project_id, None, False, declared=_declared(transform_row))
    # A file with no indexed text: follow its extracted_text transform (a transform of a visible file)
    cur.execute(
        "SELECT t.transform_id, t.transform_object_id FROM transforms t "
        "WHERE t.object_id = %(id)s AND t.type = 'extracted_text' ORDER BY t.transform_id DESC LIMIT 1",
        {"id": object_id},
    )
    transform = cur.fetchone()
    if transform is not None:
        transform_id, transform_object_id = transform[0], transform[1]
        note = f"extracted_text transform {transform_id}"
        chunks, total = _chunk_stats(cur, transform_object_id)
        if chunks:
            return _Found(transform_object_id, project_id, note, True, total)
        return _Found(transform_object_id, project_id, note, False, declared="text")
    if file_row[0]:
        return _Found(object_id, project_id, None, False, declared="text")  # plaintext but not indexed (yet)
    raise _NotText(
        "This file has no indexed text and no extracted_text transform. Read its bytes with format='strings' (or "
        "'hex'), or check get_file(include=['transforms']) for a text transform of it.",
        project_id,
    )


def _slice_from_database(cur: Any, object_id: UUID, total: int, offset: int, length: int) -> str:
    """Characters OFFSET to OFFSET+LENGTH of the object's text, from its chunks in order (they are contiguous and
    do not overlap, so character offsets are exact)."""
    cur.execute(
        "SELECT chunk_number, length(content) FROM plaintext_content WHERE object_id = %(id)s ORDER BY chunk_number",
        {"id": object_id},
    )
    parts: list[str] = []
    start = 0
    end = min(offset + length, total)
    for chunk_number, size in cur.fetchall():
        chunk_end = start + size
        if chunk_end > offset and start < end:
            first = max(offset - start, 0) + 1  # substr is 1-based
            count = min(end, chunk_end) - start - (first - 1)
            cur.execute(
                "SELECT substr(content, %(first)s, %(count)s) FROM plaintext_content "
                "WHERE object_id = %(id)s AND chunk_number = %(chunk)s",
                {"first": first, "count": count, "id": object_id, "chunk": chunk_number},
            )
            row = cur.fetchone()
            parts.append(row[0] if row and row[0] else "")
        start = chunk_end
        if start >= end:
            break
    return "".join(parts)


async def _object_size(object_id: UUID, project_id: UUID) -> int:
    """The stored object's size in bytes. Only called after _visible passed. A missing object is not found; storage
    that can't be reached is a ToolError that names neither the object's key nor the store."""
    try:
        storage = await asyncio.to_thread(get_storage)
        if not await storage.check_file_exists(object_id, project_id=project_id):
            raise _not_found()
        stats = await storage.get_object_stats(object_id, project_id=project_id)
    except ToolError:
        raise
    except Exception as error:
        logger.warning("read_file could not reach object storage", error_type=type(error).__name__)
        raise ToolError(_STORAGE_ERROR) from None
    return int(getattr(stats, "size", 0) or 0)


async def _object_bytes(object_id: UUID, offset: int, length: int, project_id: UUID) -> bytes:
    """LENGTH bytes of the object from OFFSET (a ranged read, as GET /files/{object_id} does with offset/length).
    LENGTH 0 reads nothing (storage would read 0 as "to the end")."""
    if length <= 0:
        return b""
    try:
        storage = await asyncio.to_thread(get_storage)
        return await storage.download_bytes(object_id, offset, length, project_id=project_id)
    except Exception as error:
        logger.warning("read_file could not read object storage", error_type=type(error).__name__)
        raise ToolError(_STORAGE_ERROR) from None


def _text_encoding(data: bytes, declared_text: bool = False) -> str | None:
    """The encoding to read DATA (a stored object's start) as text, or None when it is not text: a UTF-16 byte order
    mark, or a start that decodes as UTF-8 and has no NUL (NULs are allowed when the object's row says it is text;
    they are dropped). A character cut at the end of the sample is not held against it."""
    if data.startswith(codecs.BOM_UTF16_LE):
        return "utf-16-le"
    if data.startswith(codecs.BOM_UTF16_BE):
        return "utf-16-be"
    sample = data[:_TEXT_SAMPLE_BYTES]
    if b"\x00" in sample and not declared_text:
        return None
    try:
        codecs.getincrementaldecoder("utf-8")().decode(sample, final=len(data) <= _TEXT_SAMPLE_BYTES)
    except UnicodeDecodeError:
        return None
    return "utf-8"


async def _text_from_storage(object_id: UUID, project_id: UUID, declared_text: bool = False) -> tuple[str, bool, str]:
    """The text of a stored object that is not indexed: its first MAX_STORAGE_TEXT_BYTES, decoded. Returns (text, cut,
    encoding). Only called after the lookup proved the caller can see the object's file."""
    size = await _object_size(object_id, project_id)
    data = await _object_bytes(object_id, 0, min(size, MAX_STORAGE_TEXT_BYTES), project_id)
    encoding = _text_encoding(data, declared_text)
    if encoding is None:
        raise _NotText(
            "That object is not text: read its bytes with format='strings' or 'hex', or use "
            "get_file(include=['transforms']) to look for a text transform of it.",
            project_id,
        )
    with create_text_reader(io.BytesIO(data)) as reader:
        text = reader.read().replace("\x00", "")
    return text.removeprefix("﻿"), size > MAX_STORAGE_TEXT_BYTES, encoding


def _slice_result(
    object_id: UUID, piece: str, total: int, offset: int, note: str | None, notes: list[str] | None = None
) -> str:
    end = offset + len(piece)
    meta = {
        "object_id": object_id,
        "text_source": note,
        "total_length": total,
        "offset": offset,
        "returned": len(piece),
        "next_offset": end if end < total else None,
    }
    return render(meta, piece, notes=notes or (), hint=f"read_file(object_id=…, offset={end})")


async def _read_text(oid: UUID, offset: int, length: int) -> str:
    if length > max_length():
        raise ToolError(f"length is at most {max_length()} characters; read the rest with offset.")

    def lookup() -> tuple[_Found, str]:
        with read_connection() as conn, conn.cursor() as cur:
            found = _resolve(cur, oid)
            text = ""
            if found.in_database:
                assert found.total is not None
                past_end(offset, found.total, "text")
                text = _slice_from_database(cur, found.source, found.total, offset, length)
            return found, text

    found, text = await asyncio.to_thread(lookup)
    if found.in_database:
        assert found.total is not None
        return _slice_result(oid, text, found.total, offset, found.note)
    if found.declared == "binary":
        raise _NotText(
            "That object is not text (its transform is a PDF or an archive): use format='strings' or 'hex'.",
            found.project_id,
        )
    # Not indexed: the lookup above showed the caller can see this object's file, so its bytes may be fetched
    full, cut, encoding = await _text_from_storage(found.source, found.project_id, found.declared == "text")
    past_end(offset, len(full), "text")
    source = f"{found.note}, decoded from storage ({encoding})" if found.note else f"storage, decoded as {encoding}"
    notes = [f"Only the first {MAX_STORAGE_TEXT_BYTES} bytes of this object can be read; total_length counts those."]
    return _slice_result(oid, full[offset : offset + length], len(full), offset, source, notes if cut else None)


def _hex_lines(data: bytes, start: int, width: int) -> str:
    return "\n".join(
        f"{start + i:0{width}d}: {data[i : i + HEX_LINE_BYTES].hex()}" for i in range(0, len(data), HEX_LINE_BYTES)
    )


@dataclass(frozen=True)
class _String:
    start: int  # byte offset of its first character
    end: int  # byte offset after its last character
    wide: bool  # UTF-16LE (two bytes a character), else ASCII
    continued: bool  # it began before the scan's offset: only its part from there is listed
    reaches: bool = False  # it reaches the end of a scan that is not the object's end: it may go on

    @property
    def step(self) -> int:
        return 2 if self.wide else 1


def scan_strings(data: bytes, base: int, offset: int, end: int, total: int) -> tuple[list[_String], int | None]:
    """The strings of bytes OFFSET..END of an object of TOTAL bytes, and where the next scan starts (None: the object
    is done). DATA holds bytes BASE..END (BASE is up to _LOOKBEHIND bytes before OFFSET).

    A string is a run of at least MIN_STRING_CHARS printable ASCII characters (0x20-0x7e), one byte each (ASCII) or
    each followed by a zero byte (UTF-16LE). A run that begins before OFFSET is listed from OFFSET whatever its
    length (it continues one an earlier call cut). A run that reaches END (it may go on past it) is left for the
    next scan, which then starts where it starts, so no string is split by a scan boundary; only when such a run
    fills the whole scan is it listed cut at END, and the next scan lists the rest as a continued string."""
    found: list[_String] = []
    for wide, pattern in ((False, _ASCII_RUN), (True, _UTF16_RUN)):
        step = 2 if wide else 1
        for match in pattern.finditer(data):
            start, stop = base + match.start(), base + match.end()
            if stop <= offset:
                continue
            continued = start < offset
            if continued:
                start = offset + (offset - start) % step
                if start >= stop:
                    continue
            reaches = end < total and stop >= end - (step - 1)
            if continued or reaches or (stop - start) // step >= MIN_STRING_CHARS:
                found.append(_String(start, stop, wide, continued, reaches))
    found.sort(key=lambda s: (s.start, s.wide))
    if end >= total:
        return found, None
    reaching = [s.start for s in found if s.reaches]
    if reaching and min(reaching) > offset:
        # Leave the runs that reach the end to the next scan, which starts at the first of them
        cut = min(reaching)
        return [s for s in found if s.start < cut], cut
    # Nothing reaches the end, or a run fills the whole scan: list it cut at END; the next scan continues it
    return found, end


def _string_text(data: bytes, base: int, s: _String, chars: int | None = None) -> str:
    raw = data[s.start - base : s.end - base]
    text = (raw[::2] if s.wide else raw).decode("ascii")
    return text if chars is None else text[:chars]


def _strings_block(
    data: bytes, base: int, strings: list[_String], next_offset: int | None, room: int
) -> tuple[str, int, int | None, bool]:
    """The strings as lines `offset<TAB>a|u<TAB>text`, cut to ROOM characters at a whole line. Returns (lines, how
    many, next_offset, whether the last line is a long string cut short). A cut moves next_offset back to the first
    string not listed; a string that can't be left for later (the first, or one that starts where the scan does) is
    listed in part, and next_offset is where it goes on."""
    lines: list[str] = []
    used = 0
    for s in strings:
        prefix = f"{s.start}\t{'u' if s.wide else 'a'}\t"
        line = prefix + _string_text(data, base, s)
        if used + len(line) + 1 > room:
            if lines and s.start > strings[0].start:
                return "\n".join(lines), len(lines), s.start, False
            keep = max(room - used - len(prefix) - 1, 1)
            lines.append(prefix + _string_text(data, base, s, keep))
            return "\n".join(lines), len(lines), s.start + keep * s.step, True
        lines.append(line)
        used += len(line) + 1
    return "\n".join(lines), len(lines), next_offset, False


def _check_visible(oid: UUID) -> UUID:
    """The project id of OID, a visible file's or transform's object (see _visible)."""
    with read_connection() as conn, conn.cursor() as cur:
        return _visible(cur, oid)[2]


async def _read_bytes(oid: UUID, fmt: str, offset: int, length: int | None) -> str:
    # Before storage: only a visible file's or transform's object is read
    project_id = await asyncio.to_thread(_check_visible, oid)
    total = await _object_size(oid, project_id)
    past_end(offset, total, "file")

    async def read(start: int, count: int) -> bytes:
        return await _object_bytes(oid, start, count, project_id)

    meta: dict[str, Any] = {"object_id": oid, "format": fmt, "total_length": total, "offset": offset}
    return await _bytes_result(
        meta, total, fmt, offset, length, read, f"read_file(object_id=…, format='{fmt}', offset=…)"
    )


async def _bytes_result(
    meta: dict[str, Any],
    total: int,
    fmt: str,
    offset: int,
    length: int | None,
    read: Callable[[int, int], Awaitable[bytes]],
    hint: str,
    notes: list[str] | None = None,
) -> str:
    """A byte format's slice of something TOTAL bytes long (a stored object, a zip member) that READ(start, count)
    reads: hex, base64 or strings, with its length clamped to what one result holds."""
    most = max_byte_length(fmt, total)
    notes = list(notes or [])
    if length is not None and length > most:
        unit = "the scan size" if fmt == "strings" else f"what one {fmt} result holds"
        notes.append(f"length clamped to {most} bytes ({unit}); continue with next_offset.")
    want = min(length or most, most)
    end = min(offset + want, total)
    if fmt == "strings":
        base = max(offset - _LOOKBEHIND, 0)
        data = await read(base, end - base)
        end = base + len(data)
        strings, next_offset = scan_strings(data, base, offset, end, total)
        room = max(max_length() - _STRINGS_HEAD, 100)
        text, count, next_offset, split = _strings_block(data, base, strings, next_offset, room)
        meta |= {"scanned": (next_offset if next_offset is not None else end) - offset, "strings": count}
        meta["next_offset"] = next_offset
        notes.append(
            f"Lines: byte offset, a (ASCII) or u (UTF-16LE), the string (at least {MIN_STRING_CHARS} characters)."
        )
        if split:
            notes.append("The last string is longer than the output limit; it goes on at next_offset.")
        if strings and strings[0].continued:
            notes.append("The first string began before offset; only its part from offset is listed.")
        return render(meta, text, notes=notes, hint=hint)
    data = await read(offset, end - offset)
    stop = offset + len(data)
    meta |= {"returned": len(data), "next_offset": stop if stop < total else None}
    if fmt == "hex":
        text = _hex_lines(data, offset, _offset_width(total))
        notes.append(f"Each line: the decimal byte offset, then {HEX_LINE_BYTES} bytes in hex.")
    else:
        text = base64.b64encode(data).decode("ascii")
    return render(meta, text, notes=notes, hint=hint)


# --- read_file: zip members ---------------------------------------------------------------------------------------
# The archive worker parses the zip (web_api.mcp.archive_reads); this formats what it answers.

ZIP_LIST_MAX = LIMITS_ZIP_LIST_MAX  # members one listing shows at most
MAX_MEMBER_TEXT_BYTES = ZIP_READ_MAX_BYTES  # a member read as text: its first bytes only
MAX_MEMBER_SCAN_BYTES = ZIP_MAX_MEMBER_SCAN_BYTES  # the worker decompresses at most this much of a member per call
_EOCD_SIGNATURE = b"PK\x05\x06"
_EOCD_SEARCH = 65_535 + 22  # the end-of-central-directory record and its comment are in the last this many bytes
_LIST_RESERVE = 400  # the listing's header lines and notes
_LIST_NOTE = (
    "Lines: the member's size in bytes (uncompressed), how it is stored (stored, deflate, bzip2, lzma, directory, "
    "encrypted, or an unreadable method), its path. offset, length and next_offset count members. "
    "read_file(object_id=…, member=<path as listed>) reads one (format text, hex, base64 or strings)."
)
_NOT_A_ZIP = "That object is not a zip archive, so it has no members: leave member out."
_NO_MEMBER = (
    'No member of this zip has that path. List them with read_file(object_id=…) or member="", and pass a path '
    "exactly as listed."
)
_METHOD = re.compile(r"method_(\d+)")


_NOT_DECRYPTED = "(format='hex' without member reads the zip's own bytes.)"
_SLOWER = "Read a smaller slice (length) or an earlier offset."


def _too_large(error: ArchiveCallError, zip_size: int | None) -> str:
    if error.reason == "archive_bytes":
        size = f"{zip_size} bytes" if zip_size is not None else "larger than allowed"
        limit = f"of {error.max_archive_bytes} bytes " if error.max_archive_bytes is not None else ""
        return (
            f"This zip is {size}, over this server's limit {limit}(MCP_MAX_ZIP_BYTES) for listing and reading members."
        )
    if error.reason == "directory":
        counts = [f"{error.members} members"] if error.members is not None else []
        counts += [f"{error.directory_bytes} bytes"] if error.directory_bytes is not None else []
        stated = f"{', '.join(counts)}; " if counts else ""
        return (
            f"This zip's directory is too large to read here ({stated}the limits are {ZIP_MAX_MEMBERS} members and "
            f"{ZIP_MAX_DIRECTORY_BYTES} bytes)."
        )
    if error.reason == "fetch_bytes":
        return (
            f"Reading this would fetch more than {ZIP_MAX_FETCH_BYTES} bytes of the zip in one call, so the call "
            f"stopped. {_SLOWER}"
        )
    return "This zip is too large to read here (its size or its directory is over this server's limits)."


def _refused(error: ArchiveCallError, offset: int = 0, zip_size: int | None = None) -> ToolError:
    """The tool's message for the archive worker's refusal ERROR. Only its code and typed numbers are used, with what
    web-api knows itself (the zip's size from its own metadata, the shared limits, the request's offset): never text
    from the worker."""
    if error.code == "too_large":
        return ToolError(f"{_too_large(error, zip_size)} {DOWNLOAD_HINT}")
    if error.code == "unsupported":
        if error.reason == "directory_member":
            return ToolError("That member is a directory: list the zip to see the files in it.")
        method = f" (method {error.method})" if error.method is not None else ""
        return ToolError(
            f"That member is compressed with a method this server can't read{method}. {DOWNLOAD_HINT} {_NOT_DECRYPTED}"
        )
    if error.code == "timed_out":
        took = f"longer than {error.call_seconds} seconds" if error.call_seconds is not None else "too long"
        return ToolError(f"Reading this zip took {took}, so the call stopped. {_SLOWER} {DOWNLOAD_HINT}")
    messages = {
        "not_a_zip": _NOT_A_ZIP,
        "corrupt": f"This zip or member is damaged or not a valid zip (its directory or data does not read back). "
        f"{DOWNLOAD_HINT}",
        "encrypted": f"That member is encrypted; members are not decrypted here. {DOWNLOAD_HINT} {_NOT_DECRYPTED}",
        "not_found": _NO_MEMBER,
        "out_of_range": f"offset {offset} is past the first {MAX_MEMBER_SCAN_BYTES} bytes of this compressed member, "
        f"the most one call decompresses. {DOWNLOAD_HINT}",
    }
    return ToolError(messages.get(error.code, archive_reads.UNAVAILABLE))


async def _zip_size(oid: UUID, project_id: UUID) -> int | None:
    """The object's size if it ends like a zip (its end-of-central-directory signature in its last bytes), else None:
    only then is the archive worker asked. A signature check, not a parse."""
    size = await _object_size(oid, project_id)
    if size < 22:
        return None
    start = max(size - _EOCD_SEARCH, 0)
    return size if _EOCD_SIGNATURE in await _object_bytes(oid, start, size - start, project_id) else None


def _listing_lines(entries: list[ZipListEntry], room: int) -> tuple[list[str], bool]:
    lines: list[str] = []
    used = 0
    truncated = False
    for entry in entries:
        kind = _METHOD.sub(r"method \1", entry.kind)
        line = f"{entry.size}\t{kind}\t{entry.path}"
        if lines and used + len(line) + 1 > room:
            break
        lines.append(line)
        used += len(line) + 1
        truncated = truncated or entry.path_truncated
    return lines, truncated


async def _zip_listing(oid: UUID, project_id: UUID, offset: int, length: int | None) -> str:
    """One page of the zip's member listing: OFFSET is the index of the first member (central-directory order),
    LENGTH the most members (at most ZIP_LIST_MAX; fewer when the output budget is reached)."""
    notes = [_LIST_NOTE]
    if length is not None and length > ZIP_LIST_MAX:
        notes.append(f"length clamped to {ZIP_LIST_MAX} members; continue with next_offset.")
    most = min(length or ZIP_LIST_MAX, ZIP_LIST_MAX)
    try:
        page = await archive_reads.zip_list(project_id, oid, offset, most)
    except archive_reads.ArchiveRefusal as refusal:
        if refusal.code != "out_of_range":
            raise
        # Past the last member: say where the listing ends, as for any other offset past the end
        page = await archive_reads.zip_list(project_id, oid, 0, 1)
        past_end(offset, page.total_members, "member listing")
        raise
    total = page.total_members
    past_end(offset, total, "member listing")
    lines, truncated = _listing_lines(page.entries, max(max_length() - _LIST_RESERVE, 100))
    if truncated:
        notes.append("Some paths are cut at their first 4096 characters; such a member can't be read by its path here.")
    end = offset + len(lines)
    meta = {
        "object_id": oid,
        "zip_members": total,
        "offset": offset,
        "returned": len(lines),
        "next_offset": end if end < total else None,
    }
    return render(meta, "\n".join(lines), notes=notes, hint='read_file(object_id=…, member="", offset=…)')


async def _member_bytes(oid: UUID, project_id: UUID, member: str, start: int, count: int) -> bytes:
    """COUNT bytes of the member from START, in as many reads as the worker's answer size needs."""
    parts: list[bytes] = []
    while count > 0:
        answer = await archive_reads.zip_read(project_id, oid, member, start, min(count, ZIP_READ_MAX_BYTES))
        if not answer.data:
            break
        parts.append(answer.data)
        start += len(answer.data)
        count -= len(answer.data)
    return b"".join(parts)


async def _member_text(oid: UUID, project_id: UUID, member: str, offset: int, length: int) -> str:
    if length > max_length():
        raise ToolError(f"length is at most {max_length()} characters; read the rest with offset.")
    answer = await archive_reads.zip_read(project_id, oid, member, 0, MAX_MEMBER_TEXT_BYTES)
    notes = _same_name_note(answer.same_name_count)
    data = answer.data
    encoding = _text_encoding(data)
    if encoding is None:
        raise ToolError("That member is not text: read it with format='strings' or 'hex' (with the same member).")
    with create_text_reader(io.BytesIO(data)) as reader:
        text = reader.read().replace("\x00", "").removeprefix("﻿")
    past_end(offset, len(text), "text")
    if answer.declared_size > MAX_MEMBER_TEXT_BYTES:
        notes.append(
            f"Only the first {MAX_MEMBER_TEXT_BYTES} bytes of this member are read as text; total_length counts "
            "those. Read further with format='hex', 'base64' or 'strings'."
        )
    piece = text[offset : offset + length]
    end = offset + len(piece)
    meta = {
        "object_id": oid,
        "text_source": f"zip member, decoded as {encoding}",
        "total_length": len(text),
        "offset": offset,
        "returned": len(piece),
        "next_offset": end if end < len(text) else None,
    }
    return render(meta, piece, notes=notes, hint=f"read_file(object_id=…, member=…, offset={end})")


def _same_name_note(same: int) -> list[str]:
    return [f"{same} members have this path; the last of them in the zip's directory is read."] if same > 1 else []


async def _read_member(oid: UUID, project_id: UUID, member: str, fmt: str, offset: int, length: int | None) -> str:
    if len(member) > MAX_MEMBER_PATH_CHARS or "\x00" in member:
        raise ToolError(_NO_MEMBER)  # no member's path is that long, or holds NUL
    if fmt == "text":
        text_length = min(DEFAULT_LENGTH, max_length()) if length is None else length
        return await _member_text(oid, project_id, member, offset, text_length)
    # Its sizes first (one byte of it): where it ends, and how far one call may read into it
    probe = await archive_reads.zip_read(project_id, oid, member, 0, 1)
    notes = _same_name_note(probe.same_name_count)
    total = probe.member_size
    if total < probe.declared_size:
        notes.append(
            f"Only the first {total} bytes of this compressed member can be read here (reaching further means "
            "decompressing everything before it); total_length counts those."
        )
    past_end(offset, total, "member")

    async def read(start: int, count: int) -> bytes:
        return await _member_bytes(oid, project_id, member, start, count)

    meta: dict[str, Any] = {
        "object_id": oid,
        "format": fmt,
        "member_size": probe.declared_size,
        "total_length": total,
        "offset": offset,
    }
    hint = f"read_file(object_id=…, member=…, format='{fmt}', offset=…)"
    return await _bytes_result(meta, total, fmt, offset, length, read, hint, notes)


async def _read_zip(oid: UUID, fmt: str, offset: int, length: int | None, member: str) -> str:
    """read_file with `member`: "" lists the zip's members, a path reads that member in FMT."""
    if member == "" and fmt != "text":
        raise ToolError(
            "member=\"\" lists a zip's members and takes no format. Give a member's path to read it in that format, or "
            "leave member out to read the zip's own bytes."
        )
    # Before storage and the worker: only a visible file's or transform's object is read
    project_id = await asyncio.to_thread(_check_visible, oid)
    zip_size = await _zip_size(oid, project_id)
    if zip_size is None:
        raise ToolError(_NOT_A_ZIP)
    try:
        async with archive_reads.demand(project_id):
            if member == "":
                return await _zip_listing(oid, project_id, offset, length)
            return await _read_member(oid, project_id, member, fmt, offset, length)
    except archive_reads.ArchiveRefusal as refusal:
        raise _refused(refusal.error, offset, zip_size) from None


async def _listing_instead(oid: UUID, project_id: UUID, offset: int, length: int | None) -> str | None:
    """format=text found no text in OID (of a file in PROJECT, already checked): its member listing if it is a zip
    (decided by its content), else None (the text error stands). A zip that can't be listed here says why (too large,
    too slow, the worker not up yet); not a zip after all, or a damaged one, leaves the text error, as does storage
    that can't be read."""
    try:
        zip_size = await _zip_size(oid, project_id)
    except ToolError:
        return None
    if zip_size is None:
        return None
    try:
        async with archive_reads.demand(project_id):
            return await _zip_listing(oid, project_id, offset, length)
    except archive_reads.ArchiveRefusal as refusal:
        if refusal.code in ("not_a_zip", "corrupt", "not_found"):
            return None
        raise _refused(refusal.error, offset, zip_size) from None


READ_DESCRIPTION = (
    "Read a file or transform object in slices, with total_length and next_offset. format text (default) gives "
    "characters, a PDF's or Office file's through its extracted text; hex, base64 and strings give this object's own "
    "bytes. A zip without text of its own (decompiler output) lists its members instead; member=<path> reads one in "
    'any format, member="" lists any zip\'s members.'
)


async def read_file(
    object_id: Annotated[str, Field(description="object_id or transform_object_id.")],
    offset: Annotated[int, Field(description="First character (text), byte or listed member.", ge=0)] = 0,
    length: Annotated[int | None, Field(description="Characters (text), bytes or members.", ge=1)] = None,
    format: Annotated[str, Field(description="text, hex, strings or base64.")] = "text",  # noqa: A002
    member: Annotated[
        str | None, Field(description='A zip member\'s path, as listed; "" lists the members.', max_length=65535)
    ] = None,
) -> str:
    try:
        oid = UUID(object_id.strip())
    except (ValueError, AttributeError):
        raise ToolError("object_id must be a UUID, as returned by search_files or get_file.") from None
    fmt = choose_one(format, FORMATS, "format", "text")
    if member is not None:
        return await _read_zip(oid, fmt, offset, length, member)
    if fmt == "text":
        try:
            return await _read_text(oid, offset, min(DEFAULT_LENGTH, max_length()) if length is None else length)
        except _NotText as not_text:
            # The object was found and may be read, but has no text: a zip's member listing, if it is one
            listing = await _listing_instead(oid, not_text.project_id, offset, length)
            if listing is None:
                raise
            return listing
    return await _read_bytes(oid, fmt, offset, length)


def register(server: NemesisMcp) -> None:
    server.add_tool(search_content, description=SEARCH_DESCRIPTION)
    server.add_tool(read_file, description=READ_DESCRIPTION)
