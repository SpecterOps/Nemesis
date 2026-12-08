"""Content tools: search_content (full-text search inside file text) and read_file (a slice of a file's text).

Both read as the caller (db.read_connection): row-level security hides every file of a project the caller can't
see, and plaintext_content and transforms are visible only when their file is. read_file looks the object up that
way before it touches object storage, so a stored object is never fetched by an ID the caller merely supplied.
"""

import asyncio
import io
import re
import threading
from dataclasses import dataclass
from typing import Annotated, Any
from uuid import UUID

from common.helpers import create_text_reader, is_plaintext
from common.storage import StorageS3
from pydantic import Field
from web_api.mcp.db import Order, SortKey, clamp_limit, fetch_page, group_counts, read_connection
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
    Project,
    Source,
    StartTime,
    Where,
    apply_filters,
    choose,
    refuse_cursor_with_group_by,
)
from web_api.mcp.formatting import output_budget, render, render_groups, render_rows
from web_api.mcp.server import NemesisMcp

from mcp.server.mcpserver.exceptions import ToolError

# --- search_content ----------------------------------------------------------------------------------------------

GROUP_COLUMNS = {"source": "fe.source", "project": "fe.project", "extension": "fe.extension"}
COLUMNS = [
    "object_id",
    "path",
    "source",
    "project",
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
    WITH terms AS (
        SELECT websearch_to_tsquery('simple', %(query)s) AS tsq,
               (SELECT '(?<![[:alnum:]])(?:' || string_agg(regexp_replace(l, %(special)s, %(escaped)s, 'g'), '|')
                       || ')(?![[:alnum:]])'
                FROM unnest(tsvector_to_array(to_tsvector('simple', translate(%(words)s, '<>', '  ')))) AS l
               ) AS pattern
    )
    SELECT w.object_id, w.chunk_number, h.snippet,
           (SELECT COALESCE(sum(length(p2.content)), 0)::bigint FROM plaintext_content p2
             WHERE p2.object_id = pc.object_id AND p2.chunk_number < pc.chunk_number)
           + COALESCE(
               CASE WHEN f.mark > 0 AND f.at > 0
                     AND NOT (substr(tx.text, f.at - 1, 1) ~ '[[:alnum:]]' AND left(f.plain, 1) ~ '[[:alnum:]]')
                     AND NOT (right(f.plain, 1) ~ '[[:alnum:]]'
                              AND substr(tx.text, f.at + length(f.plain), 1) ~ '[[:alnum:]]')
                    THEN f.at + f.mark - 2 END,
               NULLIF(regexp_instr(tx.text, terms.pattern, 1, 1, 0, 'i'), 0) - 1,
               0),
           orig.object_id, orig.path
    FROM unnest(%(object_ids)s::uuid[], %(chunk_numbers)s::int[]) AS w(object_id, chunk_number)
    CROSS JOIN terms
    JOIN plaintext_content pc ON pc.object_id = w.object_id AND pc.chunk_number = w.chunk_number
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
    'text. Whole words, not stems; "phrase", OR and -word work. Newest files first. group_by: source, project, '
    "extension."
)


def match_words(query: str) -> str:
    """The words of QUERY that a matching chunk contains: without -excluded terms and the OR operator."""
    return " ".join(t for t in _QUERY_TERM.findall(query) if not t.startswith("-") and t.lower() != "or")


async def search_content(
    query: Annotated[str, Field(description="Words to find.", max_length=500)],
    project: Project = None,
    source: Source = None,
    agent_id: AgentId = None,
    path: PathLike = None,
    start_time: StartTime = None,
    end_time: EndTime = None,
    created_after: CreatedAfter = None,
    group_by: GroupBy = None,
    limit: Limit = DEFAULT_LIMIT,
    cursor: Cursor = None,
) -> str:
    query = (query or "").strip()
    if not query:
        raise ToolError("query is empty: give the words to search for.")
    f = Filters(
        project=project,
        source=source,
        agent_id=agent_id,
        path=path,
        start_time=start_time,
        end_time=end_time,
        created_after=created_after,
    )
    where = apply_filters(Where(), f, CONTENT)
    where.add(MATCH, query)
    refuse_cursor_with_group_by(choose(group_by, GROUP_COLUMNS, "group_by", max_count=3), cursor)
    page_size = clamp_limit(limit)

    def work() -> str:
        with read_connection() as conn, conn.cursor() as cur:
            if group_by:
                rows, truncated = group_counts(cur, FROM, where, group_by, GROUP_COLUMNS)
                return render_groups(
                    group_by, rows, truncated=truncated, notes=["Counts are matching text chunks, not files."]
                )
            keyset = ORDER.keyset(None, True, cursor, scope={"tool": "search_content", "query": query, **f.given()})
            select = "SELECT pc.object_id, pc.chunk_number, fe.path, fe.source, fe.project " + FROM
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


# --- read_file ---------------------------------------------------------------------------------------------------

DEFAULT_LENGTH = 8000
_RESERVE = 600  # the header lines, the block tags and the cut marker around the text
# Text read straight from storage (an object that is not in plaintext_content) is read from its start, up to this
MAX_STORAGE_TEXT_BYTES = 1024 * 1024


def max_length() -> int:
    """The most characters one read_file call returns: what the output budget leaves after the wrapper."""
    return max(output_budget() - _RESERVE, 1)


@dataclass(frozen=True)
class _Found:
    """What the database lookup resolved, before anything is fetched from storage."""

    source: UUID  # the object whose text is read
    note: str | None  # server-written: which transform was followed
    in_database: bool  # True: the text is in plaintext_content
    total: int | None = None  # characters in plaintext_content (when in_database)


_STORAGE: StorageS3 | None = None
_STORAGE_LOCK = threading.Lock()


def get_storage() -> StorageS3:
    """The object store, built on first use. Construction reads secrets from Dapr, so it is blocking: call this from a
    worker thread (`await asyncio.to_thread(get_storage)`). The lock makes two first calls build one client."""
    global _STORAGE  # noqa: PLW0603
    if _STORAGE is None:
        with _STORAGE_LOCK:
            if _STORAGE is None:
                _STORAGE = StorageS3()
    return _STORAGE


def past_end(offset: int, total: int, what: str) -> None:
    """The rule read_file and get_enrichment share: an offset at or past the end of a non-empty text is a ToolError
    (the last slice already said so by having no next_offset); offset 0 of an empty text is an empty slice."""
    if offset > 0 and offset >= total:
        last = f"; offsets run from 0 to {total - 1}" if total else ""
        raise ToolError(f"offset {offset} is at or past the end of the {what} (total_length {total}{last}).")


def _not_found() -> ToolError:
    return ToolError("File not found: check the object_id (search_files lists them).")


def _chunk_stats(cur: Any, object_id: UUID) -> tuple[int, int]:
    cur.execute(
        "SELECT count(*), COALESCE(sum(length(content)), 0)::bigint FROM plaintext_content WHERE object_id = %(id)s",
        {"id": object_id},
    )
    row = cur.fetchone()
    return (int(row[0]), int(row[1])) if row else (0, 0)


def _resolve(cur: Any, object_id: UUID) -> _Found:
    """Decide where OBJECT_ID's text is, as the caller. Everything here is under row-level security: a file or a
    transform of a file in a project the caller can't see is not found, the same as one that does not exist."""
    cur.execute("SELECT is_plaintext FROM files_enriched WHERE object_id = %(id)s", {"id": object_id})
    file_row = cur.fetchone()
    is_file = file_row is not None
    if not is_file:
        # A transform's object: visible only when the file it belongs to is
        cur.execute(
            "SELECT t.transform_id FROM transforms t JOIN files_enriched fe ON fe.object_id = t.object_id "
            "WHERE t.transform_object_id = %(id)s LIMIT 1",
            {"id": object_id},
        )
        if cur.fetchone() is None:
            raise _not_found()
    chunks, total = _chunk_stats(cur, object_id)
    if chunks:
        return _Found(object_id, None, True, total)
    if not is_file:
        return _Found(object_id, None, False)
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
            return _Found(transform_object_id, note, True, total)
        return _Found(transform_object_id, note, False)
    if file_row[0]:
        return _Found(object_id, None, False)  # plaintext but not indexed (yet)
    raise ToolError(
        "This file has no indexed text and no extracted_text transform. Check get_file(include=['transforms']) for "
        "other output, or download it (GET /files/{object_id}) and inspect it locally."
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


async def _text_from_storage(object_id: UUID) -> tuple[str, bool]:
    """The text of a stored object that is not indexed: its first MAX_STORAGE_TEXT_BYTES, decoded like the indexer
    does. Returns (text, cut). Only called after the lookup proved the caller can see the object's file."""
    storage = await asyncio.to_thread(get_storage)
    if not await storage.check_file_exists(object_id):
        raise _not_found()
    stats = await storage.get_object_stats(object_id)
    size = int(getattr(stats, "size", 0) or 0)
    data = await storage.download_bytes(object_id, 0, MAX_STORAGE_TEXT_BYTES)
    if not is_plaintext(data):
        raise ToolError(
            "That object is not text. Use get_file(include=['transforms']) to look for a text transform of it."
        )
    with create_text_reader(io.BytesIO(data)) as reader:
        text = reader.read().replace("\x00", "")
    return text, size > MAX_STORAGE_TEXT_BYTES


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


async def read_file(
    object_id: Annotated[str, Field(description="object_id or transform_object_id.")],
    offset: Annotated[int, Field(description="First character.", ge=0)] = 0,
    length: Annotated[int, Field(description="Characters to return.", ge=1)] = DEFAULT_LENGTH,
) -> str:
    try:
        oid = UUID(object_id.strip())
    except (ValueError, AttributeError):
        raise ToolError("object_id must be a UUID, as returned by search_files or get_file.") from None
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
    # Not indexed: the lookup above showed the caller can see this object's file, so its bytes may be fetched
    full, cut = await _text_from_storage(found.source)
    past_end(offset, len(full), "text")
    notes = [f"Only the first {MAX_STORAGE_TEXT_BYTES} bytes of this object can be read; total_length counts those."]
    return _slice_result(oid, full[offset : offset + length], len(full), offset, found.note, notes if cut else None)


def register(server: NemesisMcp) -> None:
    server.add_tool(search_content, description=SEARCH_DESCRIPTION)
    server.add_tool(
        read_file,
        description=(
            "Read text from a file by character offset and length, with total_length and next_offset. Only text: "
            "a PDF or Office file is read through its extracted text, and the result says so."
        ),
    )
