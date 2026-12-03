"""Read SQLite databases collected from assessed hosts without letting them stall file enrichment.

A collected database is attacker-controlled. A VIEW can stand in for an expected table and run a
query that never ends, and every workflow activity shares one event loop, so a single such file
would stop all enrichment. A generated column can make every row it is read from allocate hundreds
of megabytes (`x BLOB AS (zeroblob(200000000)) VIRTUAL`) from a file of a few kilobytes. Reads here are
read-only, bounded by a time budget and a per-value size limit, and the async entry point runs them in a
worker thread so the event loop keeps serving other files and /healthz.
"""

import asyncio
import sqlite3
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

# Generous for real browser databases (a full read of a large History file takes about a second)
DEFAULT_TIME_BUDGET_SECONDS = 30.0
# SQLite VM instructions between deadline checks; cheap at any realistic query speed
_PROGRESS_CHECK_INTERVAL = 10_000
# Largest string or blob SQLite may build or return (SQLITE_LIMIT_LENGTH). Real browser values are a
# few KB; anything bigger fails with sqlite3.DataError ("string or blob too big") instead of allocating.
DEFAULT_MAX_VALUE_BYTES = 8 * 1024 * 1024
# PRAGMA table_xinfo "hidden" values of generated columns: 2 = VIRTUAL (computed on every read), 3 = STORED
_GENERATED_COLUMN_HIDDEN = (2, 3)


class UntrustedSqliteError(Exception):
    """A collected SQLite database could not be read safely."""


class SqliteTimeBudgetExceeded(UntrustedSqliteError):
    """Reading the database took longer than its time budget, so the query was aborted."""


class UnexpectedSqliteSchema(UntrustedSqliteError):
    """The database does not have the tables the parser expects."""


def _text(value: Any) -> str:
    # Values come back as bytes when the caller set text_factory = bytes
    return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else str(value)


def _quote_identifier(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def schema_objects(conn: sqlite3.Connection) -> dict[str, str]:
    """Map each lower-cased schema object name to its kind: table, view, index, trigger or virtual table."""
    found = {}
    for name, kind, rootpage in conn.execute("SELECT name, type, rootpage FROM sqlite_master"):
        kind = _text(kind)
        # A virtual table is listed as a table with no b-tree of its own
        found[_text(name).lower()] = "virtual table" if kind == "table" and not rootpage else kind
    return found


def generated_columns(conn: sqlite3.Connection, table: str) -> list[str]:
    """Names of the table's generated columns, whose expressions SQLite evaluates when they are read."""
    rows = conn.execute(f"PRAGMA table_xinfo({_quote_identifier(table)})").fetchall()
    return [_text(row[1]) for row in rows if row[6] in _GENERATED_COLUMN_HIDDEN]


def require_tables(conn: sqlite3.Connection, *names: str) -> None:
    """Raise UnexpectedSqliteSchema unless every name is a plain table.

    Refused: missing names, views and virtual tables (which run code instead of reading rows), and
    tables with generated columns (whose expressions can allocate arbitrary memory per row read).
    """
    found = schema_objects(conn)
    for name in names:
        kind = found.get(name.lower())
        if kind != "table":
            raise UnexpectedSqliteSchema(f"expected {name!r} to be a table, found {kind or 'nothing'}")
        generated = generated_columns(conn, name)
        if generated:
            raise UnexpectedSqliteSchema(f"table {name!r} has generated columns: {', '.join(generated)}")


def table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    """Lower-cased names of a table's columns."""
    return {_text(row[1]).lower() for row in conn.execute(f"PRAGMA table_xinfo({_quote_identifier(table)})")}


def select_list(conn: sqlite3.Connection, table: str, columns: list[str], *, required: tuple[str, ...] = ()) -> str:
    """SELECT list reading `columns` from `table` in order, with NULL for each one the table doesn't have.

    Browser databases gain columns over versions (Chromium's cookies.last_update_utc, logins.date_password_modified),
    so older files and Electron apps lack some; selecting them would fail the whole file with "no such column".
    Raises UnexpectedSqliteSchema if any `required` column is missing.
    """
    present = table_columns(conn, table)
    missing = [c for c in required if c.lower() not in present]
    if missing:
        raise UnexpectedSqliteSchema(f"table {table!r} is missing column(s): {', '.join(missing)}")
    return ", ".join(
        _quote_identifier(c) if c.lower() in present else f"NULL AS {_quote_identifier(c)}" for c in columns
    )


def read_untrusted_sqlite[T](
    path: str | Path,
    reader: Callable[[sqlite3.Connection], T],
    *,
    time_budget: float = DEFAULT_TIME_BUDGET_SECONDS,
    max_value_bytes: int = DEFAULT_MAX_VALUE_BYTES,
    **connect_kwargs: Any,
) -> T:
    """Open a collected database read-only and return reader(conn), aborting after time_budget seconds.

    The budget covers everything the reader does, so it must fetch its rows before returning. Any string
    or blob longer than max_value_bytes raises sqlite3.DataError rather than being built.
    Blocks the calling thread; from async code use read_untrusted_sqlite_async.
    """
    # immutable=1 also skips locking and journal/WAL files, which a lone collected file can't have
    uri = Path(path).resolve().as_uri() + "?mode=ro&immutable=1"
    conn = sqlite3.connect(uri, uri=True, **connect_kwargs)
    deadline = time.monotonic() + time_budget
    try:
        conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, max_value_bytes)
        # Schema objects (views, triggers, generated columns) may not call functions with side effects
        conn.execute("PRAGMA trusted_schema = OFF")
        conn.set_progress_handler(lambda: time.monotonic() > deadline, _PROGRESS_CHECK_INTERVAL)
        try:
            return reader(conn)
        except sqlite3.OperationalError as e:
            if time.monotonic() > deadline:
                raise SqliteTimeBudgetExceeded(f"SQLite read exceeded its {time_budget:g}s budget") from e
            raise
    finally:
        conn.close()


async def read_untrusted_sqlite_async[T](
    path: str | Path,
    reader: Callable[[sqlite3.Connection], T],
    *,
    time_budget: float = DEFAULT_TIME_BUDGET_SECONDS,
    max_value_bytes: int = DEFAULT_MAX_VALUE_BYTES,
    **connect_kwargs: Any,
) -> T:
    """read_untrusted_sqlite in a worker thread, so a slow database never blocks the event loop."""
    return await asyncio.to_thread(  # ty: ignore[invalid-explicit-return]
        read_untrusted_sqlite,
        path,
        reader,
        time_budget=time_budget,
        max_value_bytes=max_value_bytes,
        **connect_kwargs,
    )


async def read_schema_objects_async(path: str | Path, *, time_budget: float = 5.0) -> dict[str, str]:
    """schema_objects of a collected file, or {} when it can't be read as a SQLite database.

    Reads only the schema, so memory use doesn't grow with the file. Used to recognize a database by
    its tables, which can sit anywhere in the file, without loading the whole file to scan it.
    """
    try:
        return await read_untrusted_sqlite_async(path, schema_objects, time_budget=time_budget)
    except (sqlite3.Error, UntrustedSqliteError):
        return {}
