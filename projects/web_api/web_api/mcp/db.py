"""Database access for MCP tools: as the caller, under row-level security.

Every curated tool queries through web_api's scoped pool (`nemesis_api`, the caller named for one transaction), so
the database returns only the rows of the caller's projects. Read tools also make that transaction read-only and
give each statement a time limit. `nemesis_api` may write, so read-only is a safeguard against a bug in a tool,
not the access control: the control for read tools is that their SQL is ours.

Also here, for the search tools (a typical one: filters.py builds the WHERE, then):

    order = Order({"timestamp": SortKey("fe.timestamp", "timestamp")}, "timestamp", SortKey("fe.object_id", "uuid"))
    keyset = order.keyset(sort, descending, cursor, scope={"tool": "search_files", **filters.given()})
    page = fetch_page(cur, "SELECT fe.object_id, fe.path FROM files_enriched fe", where, keyset, limit)
    # page.rows, page.has_more, page.cursor_after(n)  ->  formatting.render_rows(..., cursor_for=page.cursor_after)
    total = count_rows(cur, "FROM files_enriched fe", where)
    groups, truncated = group_counts(cur, "FROM files_enriched fe", where, group_by, {"source": "fe.source"})

Paging is by keyset (the sort value and a unique tiebreak column), never OFFSET: a page costs the same however deep,
and rows added meanwhile don't shift it. Cursors are opaque to the client and checked on the way back in.

Blocking: call from a worker thread (asyncio.to_thread), like the rest of web_api's database code.
"""

import base64
import binascii
import hashlib
import json
from collections.abc import Generator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID

from common.logger import get_logger
from web_api.db import user_db
from web_api.mcp.filters import DEFAULT_LIMIT, MAX_LIMIT, Where, choose, choose_one, no_percent

from mcp.server.mcpserver.exceptions import ToolError

logger = get_logger(__name__)

# How long one statement of a read tool may run. Well under the 60 s request timeout web_api applies to /mcp.
READ_STATEMENT_TIMEOUT_MS = 10_000


def findings_count(alias: str = "fe.") -> str:
    """A file's number of findings, for a caller who may list findings in its project, else NULL: files are read with
    files:List, findings with findings:List, and the stored count (files_enriched.findings_total) would otherwise tell
    which files have findings to one who may not list them. As the GraphQL field (files_enriched_findings_count)."""
    return (
        f"(CASE WHEN {alias}project_id = ANY ((SELECT auth.current_projects('findings:List'))::uuid[]) "
        f"THEN {alias}findings_total END)"
    )


@contextmanager
def read_connection(statement_timeout_ms: int = READ_STATEMENT_TIMEOUT_MS) -> Generator[Any]:
    """One read-only transaction as the request's caller, each statement limited to STATEMENT_TIMEOUT_MS.

    Raises LookupError outside an authenticated request (see web_api.db.user_db)."""
    with user_db().connection(read_only=True, statement_timeout_ms=statement_timeout_ms) as conn:
        yield conn


# --- Row caps and paging -----------------------------------------------------------------------------------------

# The most groups a group_by answer lists (largest first)
MAX_GROUPS = 200
_CURSOR_VERSION = 1
_MAX_CURSOR_CHARS = 1000
_MAX_CURSOR_TEXT = 2000
Kind = Literal["int", "text", "timestamp", "uuid"]


def clamp_limit(limit: int | None, *, default: int = DEFAULT_LIMIT, maximum: int = MAX_LIMIT) -> int:
    """The page size: LIMIT, or DEFAULT when None. Below 1 or above MAXIMUM is a ToolError, never a silent change."""
    if limit is None:
        return default
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= maximum:
        raise ToolError(f"limit must be a whole number from 1 to {maximum}.")
    return limit


@dataclass(frozen=True)
class SortKey:
    """One sortable column. COLUMN is SQL text from a tool's own constants; KIND says how a cursor carries its value.
    It must never be NULL in a row (wrap it: `COALESCE(col, 'epoch')`), or paging could skip rows."""

    column: str
    kind: Kind


@dataclass(frozen=True)
class Order:
    """The sorts a tool offers (name -> key, the only names a caller may pick), the default one, and the unique
    column that breaks ties (so paging returns each row exactly once)."""

    keys: Mapping[str, SortKey]
    default: str
    tiebreak: SortKey
    # Also bound the sort column alone after a cursor (`col <= value`, implied by the row comparison). Needed when the
    # tiebreak is an expression over another table: the row comparison then can't be an index condition, and without
    # the bound each page would walk the sort column's index again from its start.
    bound_sort: bool = False

    def keyset(self, sort: str | None, descending: bool, cursor: str | None, *, scope: Mapping[str, Any]) -> "Keyset":
        """Validate SORT against the allowlist and CURSOR against this query. SCOPE is everything that makes the query
        what it is (tool name, filters, sort): a cursor from another query, or a malformed or altered one, is a
        ToolError that tells the caller to start again without a cursor.

        SORT is one convention for every tool: a name sorts ascending, `-name` descending. With no SORT the tool's
        default sort is used, in the direction DESCENDING says (the tool's default order)."""
        name, sort_descending = split_sort(sort)
        name = choose_one(name, self.keys, "sort", self.default)
        if sort_descending is not None:
            descending = sort_descending
        return Keyset(
            self.keys[name],
            self.tiebreak,
            descending,
            _scope_id({**scope, "sort": name, "desc": descending}),
            cursor,
            self.bound_sort,
        )


def split_sort(sort: str | None) -> tuple[str | None, bool | None]:
    """(name, descending) from a caller's SORT: `created_at` is (created_at, False), `-created_at` is
    (created_at, True), blank or None is (None, None): the tool's default sort in its default direction."""
    text = (sort or "").strip()
    if not text:
        return None, None
    if text.startswith("-"):
        return text[1:].strip(), True
    return text, False


def _scope_id(scope: Mapping[str, Any]) -> str:
    text = json.dumps(scope, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def _encode_value(value: Any, kind: Kind) -> str:
    if value is None:
        raise ValueError("A sort column used for paging must never be NULL")
    if kind == "timestamp":
        if not isinstance(value, datetime):
            raise ValueError(f"Expected a datetime, got {type(value).__name__}")
        return (value if value.tzinfo else value.replace(tzinfo=UTC)).isoformat()
    return str(value)


def _decode_value(text: Any, kind: Kind) -> Any:
    if not isinstance(text, str) or len(text) > _MAX_CURSOR_TEXT:
        raise ValueError("bad value")
    if kind == "int":
        if not text.lstrip("-").isdigit():
            raise ValueError("bad int")
        return int(text)
    if kind == "uuid":
        return UUID(text)
    if kind == "timestamp":
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            raise ValueError("timestamp without a zone")
        return parsed
    return text


def _bad_cursor() -> ToolError:
    return ToolError(
        "Invalid cursor: pass next_cursor exactly as returned, with the same filters and sort, or omit it."
    )


def encode_cursor(scope_id: str, sort_value: str, tie_value: str) -> str:
    raw = json.dumps({"v": _CURSOR_VERSION, "q": scope_id, "s": sort_value, "t": tie_value}, separators=(",", ":"))
    return base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")


def decode_cursor(cursor: str, scope_id: str) -> tuple[str, str]:
    """(sort value, tiebreak value) as text, from a cursor made for the query SCOPE_ID. Anything else raises a
    ToolError: wrong length or alphabet, not base64, not our JSON, another version, another query."""
    if not isinstance(cursor, str) or not 1 <= len(cursor) <= _MAX_CURSOR_CHARS or not cursor.isascii():
        raise _bad_cursor()
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
        data = json.loads(raw)
    except (binascii.Error, ValueError):
        raise _bad_cursor() from None
    if (
        not isinstance(data, dict)
        or set(data) != {"v", "q", "s", "t"}
        or data["v"] != _CURSOR_VERSION
        or data["q"] != scope_id
        or not isinstance(data["s"], str)
        or not isinstance(data["t"], str)
    ):
        raise _bad_cursor()
    return data["s"], data["t"]


@dataclass(frozen=True)
class Keyset:
    """The ORDER BY and the 'after the cursor' condition of one query. Build it with Order.keyset()."""

    sort: SortKey
    tiebreak: SortKey
    descending: bool
    scope_id: str
    cursor: str | None = None
    bound_sort: bool = False

    @property
    def order_by(self) -> str:
        direction = "DESC" if self.descending else "ASC"
        return f"{self.sort.column} {direction}, {self.tiebreak.column} {direction}"

    @property
    def select_columns(self) -> str:
        """The two columns fetch_page appends to the SELECT list, to read the last row's position."""
        return f"{self.sort.column}, {self.tiebreak.column}"

    def apply(self, where: Where) -> Where:
        """A copy of WHERE with the condition 'after the cursor' added (the copy equals WHERE when there is no
        cursor). WHERE itself is never changed."""
        where = where.copy()
        if self.cursor is None:
            return where
        sort_text, tie_text = decode_cursor(self.cursor, self.scope_id)
        try:
            sort_value = _decode_value(sort_text, self.sort.kind)
            tie_value = _decode_value(tie_text, self.tiebreak.kind)
        except ValueError:
            raise _bad_cursor() from None
        op = "<" if self.descending else ">"
        if self.bound_sort:
            where.add(f"{self.sort.column} {op}= {{}}", sort_value)
        return where.add(f"({self.sort.column}, {self.tiebreak.column}) {op} ({{}}, {{}})", sort_value, tie_value)

    def cursor_for(self, sort_value: Any, tie_value: Any) -> str:
        return encode_cursor(
            self.scope_id, _encode_value(sort_value, self.sort.kind), _encode_value(tie_value, self.tiebreak.kind)
        )


@dataclass(frozen=True)
class Page:
    """One page of rows (without the keyset columns), whether more follow, and each row's position."""

    rows: list[tuple[Any, ...]]
    has_more: bool
    positions: list[tuple[Any, Any]]
    keyset: Keyset

    def cursor_after(self, n: int) -> str | None:
        """The cursor that continues after the first N rows of this page (None: N is 0 or past the page)."""
        if not 1 <= n <= len(self.positions):
            return None
        sort_value, tie_value = self.positions[n - 1]
        return self.keyset.cursor_for(sort_value, tie_value)

    @property
    def next_cursor(self) -> str | None:
        return self.cursor_after(len(self.rows)) if self.has_more else None


def fetch_page(cur: Any, select: str, where: Where, keyset: Keyset, limit: int) -> Page:
    """Run `SELECT ... FROM ... WHERE ... ORDER BY ... LIMIT limit+1` and cut it to a Page.

    SELECT is the tool's text up to and including its FROM and JOINs (constants: `SELECT fe.object_id, fe.path FROM
    files_enriched fe`); the keyset's two columns are appended to the select list, read back and removed. The cursor condition is
    added to a copy: WHERE is left as it was, so count_rows can still use it. One extra row is fetched to know whether more follow."""
    where = keyset.apply(where)
    no_percent(select, "select")
    head, sep, tail = select.partition(" FROM ")
    if not sep or not head.upper().startswith("SELECT "):
        raise ValueError("select must be 'SELECT <columns> FROM <tables and joins>'")
    sql = f"{head}, {keyset.select_columns} FROM {tail} WHERE {where.sql()} ORDER BY {keyset.order_by} LIMIT %(page_limit)s"
    cur.execute(sql, {**where.params, "page_limit": limit + 1})
    fetched = cur.fetchall()
    has_more = len(fetched) > limit
    fetched = fetched[:limit]
    return Page(
        rows=[tuple(r[:-2]) for r in fetched],
        has_more=has_more,
        positions=[(r[-2], r[-1]) for r in fetched],
        keyset=keyset,
    )


def count_rows(cur: Any, from_clause: str, where: Where) -> int:
    """`SELECT count(*) FROM_CLAUSE WHERE ...` (FROM_CLAUSE starts with FROM; a constant from the tool's code)."""
    no_percent(from_clause, "from_clause")
    cur.execute(f"SELECT count(*) {from_clause} WHERE {where.sql()}", where.params)
    row = cur.fetchone()
    return int(row[0]) if row else 0


def group_counts(
    cur: Any,
    from_clause: str,
    where: Where,
    group_by: Sequence[str] | None,
    allowed: Mapping[str, str],
    *,
    max_groups: int = MAX_GROUPS,
    max_columns: int = 3,
) -> tuple[list[tuple[Any, ...]], bool]:
    """Counts per distinct value of the GROUP_BY columns, largest first: (rows of values... + count, truncated).

    GROUP_BY names must be keys of ALLOWED (name -> SQL expression, constants of the tool); anything else is a
    ToolError listing the valid names, and the names never reach the SQL: only the allowlisted expressions do.
    At most MAX_GROUPS groups come back, with `truncated` True when there were more."""
    names = choose(group_by, allowed, "group_by", max_count=max_columns)
    if not names:
        raise ToolError(f"group_by needs at least one column: {', '.join(sorted(allowed))}.")
    no_percent(from_clause, "from_clause")
    expressions = [no_percent(allowed[n], "group_by expression") for n in names]
    positions = ", ".join(str(i + 1) for i in range(len(expressions)))
    sql = (
        f"SELECT {', '.join(expressions)}, count(*) AS n {from_clause} WHERE {where.sql()} "
        f"GROUP BY {positions} ORDER BY n DESC, {positions} LIMIT %(group_limit)s"
    )
    cur.execute(sql, {**where.params, "group_limit": max_groups + 1})
    fetched = [tuple(r) for r in cur.fetchall()]
    return fetched[:max_groups], len(fetched) > max_groups
