import logging
from collections.abc import Mapping

from nemesis_cli.kvstore import KVStore

logger = logging.getLogger(__name__)


class DatabaseError(RuntimeError):
    """A state database operation failed; progress must stop rather than be skipped."""


class Database:
    """The Mythic connector's state: a SQLite key-value store with Redis-like integer helpers."""

    def __init__(self, path: str):
        self.db = KVStore(path)

    def get(self, key: str) -> int | None:
        """Return the integer stored at ``key``, or None if it is missing or unreadable."""
        try:
            value = self.db.get(str(key))
            return int(value.decode("utf-8")) if value else None
        except Exception as e:
            logger.exception(f"Error getting key {key}: {type(e).__name__}")
            return None

    def mset(self, mapping: dict[str, int]) -> None:
        """Set multiple integer values atomically."""
        try:
            self.db.write_batch({str(key): str(value) for key, value in mapping.items()})
        except Exception as e:
            logger.exception(f"Error setting values: {type(e).__name__}")

    def delete(self, key: str) -> None:
        try:
            self.db.delete(str(key))
        except Exception as e:
            logger.exception(f"Error deleting key {key}: {type(e).__name__}")

    def close(self) -> None:
        self.db.close()

    def get_strict(self, key: str) -> bytes | None:
        """Read raw bytes and propagate storage errors to the supervisor."""
        try:
            return self.db.get(str(key))
        except Exception as exc:
            raise DatabaseError(f"State read failed for key {key!r}") from exc

    def items_strict(self, prefix: str) -> list[tuple[str, bytes]]:
        """Entries under ``prefix``, propagating storage errors."""
        try:
            return self.db.items(prefix)
        except Exception as exc:
            raise DatabaseError(f"State iteration failed for prefix {prefix!r}") from exc

    def write_batch(self, puts: Mapping[str, str | bytes], deletes: list[str] | None = None) -> None:
        """Atomically apply string/byte values and deletions, raising on failure."""
        try:
            self.db.write_batch({str(key): value for key, value in puts.items()}, [str(key) for key in deletes or []])
        except Exception as exc:
            raise DatabaseError("State atomic write failed") from exc
