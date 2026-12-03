"""A small persistent key-value store on SQLite, used for connector state.

Keys are text and values are bytes (text values are stored UTF-8 encoded). One process holds a store open at a time:
opening takes SQLite's exclusive lock and keeps it until ``close``, so a second process for the same collector
instance fails fast with ``StoreLockedError`` instead of interleaving its writes.
"""

import os
import sqlite3
import threading
from collections.abc import Iterable, Mapping
from pathlib import Path
from types import TracebackType


class StoreLockedError(RuntimeError):
    """Another process has the store open."""


def _encode(value: str | bytes) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8")
    raise TypeError(f"value must be str or bytes, not {type(value).__name__}")


def _prefix_upper_bound(prefix: str) -> str | None:
    """The smallest string greater than every string starting with ``prefix``; None if there is none.

    SQLite compares TEXT keys bytewise, and UTF-8 byte order is code point order, so incrementing the last code point
    gives an exact bound. A last code point with no successor (U+10FFFF) is dropped and the one before it incremented.
    """
    while prefix:
        last = ord(prefix[-1]) + 1
        if 0xD800 <= last <= 0xDFFF:  # surrogates cannot be encoded; the next encodable code point is U+E000
            last = 0xE000
        if last <= 0x10FFFF:
            return prefix[:-1] + chr(last)
        prefix = prefix[:-1]
    return None


class KVStore:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        # Create the file private to this user before SQLite opens it with the default (umask) mode.
        os.close(os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600))
        # timeout=0: a store held by another process fails at once rather than after the default 5 s wait.
        # The lock guards the shared connection so the store is safe to use from any thread.
        self._conn = sqlite3.connect(self.path, timeout=0, isolation_level=None, check_same_thread=False)
        self._lock = threading.Lock()
        try:
            # Exclusive locking first, so WAL keeps its index in heap memory and needs no -shm file.
            self._conn.execute("PRAGMA locking_mode=EXCLUSIVE")
            # WAL halves the cost of a durable commit (one fsync, not two); synchronous=FULL keeps every commit
            # on disk once write_batch returns, so a power loss cannot cause a finished upload to be repeated.
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=FULL")
            self._conn.execute("BEGIN EXCLUSIVE")
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value BLOB NOT NULL) WITHOUT ROWID"
            )
            self._conn.execute("COMMIT")
        except sqlite3.OperationalError as exc:
            self._conn.close()
            if "locked" in str(exc):
                raise StoreLockedError(f"{self.path} is in use by another process") from exc
            raise

    def get(self, key: str) -> bytes | None:
        with self._lock:
            row = self._conn.execute("SELECT value FROM kv WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

    def put(self, key: str, value: str | bytes) -> None:
        self.write_batch({key: value})

    def delete(self, key: str) -> None:
        self.write_batch({}, [key])

    def write_batch(self, puts: Mapping[str, str | bytes], deletes: Iterable[str] = ()) -> None:
        """Apply all puts, then all deletes, in one transaction: either every change is stored or none is."""
        with self._lock:
            self._conn.execute("BEGIN")
            try:
                self._conn.executemany(
                    "INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)",
                    [(key, _encode(value)) for key, value in puts.items()],
                )
                self._conn.executemany("DELETE FROM kv WHERE key = ?", [(key,) for key in deletes])
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            self._conn.execute("COMMIT")

    def items(self, prefix: str = "") -> list[tuple[str, bytes]]:
        """Entries whose key starts with ``prefix``, in key order.

        Queried as a key range so SQLite walks the primary-key index; matching on ``substr`` or ``LIKE`` instead
        scans the whole table, which costs hundreds of milliseconds per call at millions of entries.
        """
        upper = _prefix_upper_bound(prefix)
        query, args = "SELECT key, value FROM kv WHERE key >= ?", [prefix]
        if upper is not None:
            query += " AND key < ?"
            args.append(upper)
        with self._lock:
            rows = self._conn.execute(query + " ORDER BY key", args).fetchall()
        return [(key, value) for key, value in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "KVStore":
        return self

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        self.close()
