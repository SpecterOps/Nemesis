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

run_readonly_sql is the exception: it runs SQL a model wrote, so it does not use nemesis_api (which may write) but
`mcp_readonly`, a role that can only SELECT a fixed list of tables (infra/postgres/01-schema.sql), from its own small
pool (sql_connection). Its grants are the control; the read-only transaction and time limits set here are defence
in depth, and every call's transaction is rolled back.

Blocking: call from a worker thread (asyncio.to_thread), like the rest of web_api's database code.
"""

import base64
import binascii
import hashlib
import json
import threading
from collections.abc import Generator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID

from common.auth.scoped import scoped_connection_str
from common.db import get_postgres_connection_str
from common.logger import get_logger
from psycopg.pq import TransactionStatus
from psycopg_pool import ConnectionPool, PoolTimeout
from web_api.db import user_db
from web_api.mcp.filters import DEFAULT_LIMIT, MAX_LIMIT, Where, choose, choose_one, no_percent
from web_api.settings import get_settings

from mcp.server.mcpserver.exceptions import ToolError

logger = get_logger(__name__)

# How long one statement of a read tool may run. Well under the 60 s request timeout web_api applies to /mcp.
READ_STATEMENT_TIMEOUT_MS = 10_000


@contextmanager
def read_connection(statement_timeout_ms: int = READ_STATEMENT_TIMEOUT_MS) -> Generator[Any]:
    """One read-only transaction as the request's caller, each statement limited to STATEMENT_TIMEOUT_MS.

    Raises LookupError outside an authenticated request (see web_api.db.user_db)."""
    with user_db().connection(read_only=True, statement_timeout_ms=statement_timeout_ms) as conn:
        yield conn


# --- run_readonly_sql: the mcp_readonly role ---------------------------------------------------------------------

SQL_ROLE = "mcp_readonly"
SQL_POOL_MAX_SIZE = 2  # statements at once per web-api replica; more wait up to SQL_POOL_WAIT_SECONDS
SQL_POOL_WAIT_SECONDS = 5.0
SQL_LOCK_TIMEOUT_MS = 2_000  # a statement waiting for a lock gives up after this
SQL_IDLE_IN_TRANSACTION_TIMEOUT_MS = 60_000  # a transaction left open (web-api stopped mid-call) is ended
SQL_SEARCH_PATH = "public"  # other schemas (chromium) are named in the SQL

# Every call's transaction starts with this: read-only, the time limits, and the search path, all transaction-local,
# so they hold whatever the role's defaults or an earlier session said and end with the transaction.
_SQL_TRANSACTION = (
    "SELECT set_config('transaction_read_only', 'on', true), set_config('statement_timeout', %s, true), "
    "set_config('lock_timeout', %s, true), set_config('idle_in_transaction_session_timeout', %s, true), "
    "set_config('search_path', %s, true)"
)

_sql_pool: ConnectionPool | None = None
_sql_pool_lock = threading.Lock()


def _get_sql_pool() -> ConnectionPool:
    """The mcp_readonly pool, created on first use. A ToolError when the role's password isn't configured."""
    global _sql_pool
    with _sql_pool_lock:
        if _sql_pool is None:
            password = get_settings().mcp_db_password
            if not password:
                raise ToolError("run_readonly_sql is not set up on this server (MCP_DB_PASSWORD is not set).")
            _sql_pool = ConnectionPool(
                scoped_connection_str(get_postgres_connection_str(), password, role=SQL_ROLE),
                min_size=0,
                max_size=SQL_POOL_MAX_SIZE,
                # No server-side prepared statements: nothing named is left on a connection (or a pgbouncer server
                # connection) for a later call to meet
                kwargs={"prepare_threshold": None},
                name="mcp-readonly-sql",
                open=True,
            )
        return _sql_pool


@contextmanager
def sql_connection(statement_timeout_ms: int) -> Generator[Any]:
    """One read-only transaction as mcp_readonly, each statement limited to STATEMENT_TIMEOUT_MS, always rolled back.

    For run_readonly_sql only. Nothing a statement does in it outlasts it: SET and set_config end with the rollback,
    and DISCARD ALL then drops what a rollback leaves (PREPAREd statements, LISTEN, session settings made after a
    COMMIT). A connection that cannot be cleaned is closed, not returned to the pool."""
    if isinstance(statement_timeout_ms, bool) or not isinstance(statement_timeout_ms, int) or statement_timeout_ms < 1:
        # 0 would mean "no limit" to Postgres
        raise ValueError(f"statement_timeout_ms must be a positive integer, not {statement_timeout_ms!r}")
    pool = _get_sql_pool()
    try:
        conn = pool.getconn(timeout=SQL_POOL_WAIT_SECONDS)
    except PoolTimeout:
        raise ToolError("The SQL tool is busy with other statements; try again shortly.") from None
    try:
        with conn.cursor() as cur:
            cur.execute(
                _SQL_TRANSACTION,
                (
                    str(statement_timeout_ms),
                    str(SQL_LOCK_TIMEOUT_MS),
                    str(SQL_IDLE_IN_TRANSACTION_TIMEOUT_MS),
                    SQL_SEARCH_PATH,
                ),
            )
        yield conn
    finally:
        _clean_and_return(pool, conn)


def _clean_and_return(pool: ConnectionPool, conn: Any) -> None:
    """Roll back, clear the session (DISCARD ALL, which cannot run inside a transaction block: so with autocommit on
    for that one statement), and give CONN back to POOL. Any failure closes CONN instead: the pool discards a
    closed connection and opens a new one, and nothing a caller left behind is ever served to the next."""
    try:
        if conn.pgconn.transaction_status == TransactionStatus.INTRANS:
            # Inside the call's own transaction, so behind pgbouncer's transaction pooling it reaches the same server
            # connection as the call did; a PREPARE would otherwise stay on that one
            with conn.cursor() as cur:
                cur.execute("DEALLOCATE ALL")
        conn.rollback()
        conn.autocommit = True
        try:
            with conn.cursor() as cur:
                cur.execute("DISCARD ALL")
        finally:
            conn.autocommit = False
    except Exception:  # noqa: BLE001 - whatever went wrong, this connection is not reused
        logger.warning("run_readonly_sql: could not clean a connection; closing it")
        try:
            conn.close()
        except Exception:  # noqa: BLE001, S110 - already broken
            pass
    pool.putconn(conn)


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
            self.keys[name], self.tiebreak, descending, _scope_id({**scope, "sort": name, "desc": descending}), cursor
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
