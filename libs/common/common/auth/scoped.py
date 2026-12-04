"""Database connections that see only the caller's projects.

The database enforces it (row-level security, infra/postgres/01-schema.sql): queries run as the role `nemesis_api`,
which sees a row only when its project is one of the caller's. The caller is named by two settings that last until
the transaction ends. A query on a connection that never named a caller, or after its transaction was committed,
sees no rows.

    with ScopedPool(pool, principal).connection() as conn:   # one transaction, as this caller
        conn.execute("SELECT ... FROM files_enriched")        # only the caller's projects

ScopedPool has the `connection()` of a psycopg pool, so code written against a pool takes one unchanged.
"""

import json
from collections.abc import Generator
from contextlib import contextmanager
from typing import Any
from urllib.parse import quote

from common.auth.principal import Principal

SCOPED_ROLE = "nemesis_api"

_SET_CALLER = "SELECT set_config('nemesis.user_id', %s, true), set_config('nemesis.token_projects', %s, true)"


def set_caller(conn: Any, principal: Principal) -> None:
    """Name the caller for the connection's current transaction (and start it)."""
    token_projects = json.dumps(list(principal.token_projects)) if principal.token_projects is not None else ""
    with conn.cursor() as cur:
        cur.execute(_SET_CALLER, (str(principal.user_id), token_projects))


class ScopedPool:
    """A pool of `nemesis_api` connections, handing each one out for one transaction as PRINCIPAL."""

    def __init__(self, pool: Any, principal: Principal):
        self._pool = pool
        self.principal = principal

    @contextmanager
    def connection(self, timeout: float | None = None) -> Generator[Any]:
        with self._pool.connection(timeout=timeout) as conn:
            set_caller(conn, self.principal)
            yield conn


def scoped_connection_str(owner_connection_str: str, password: str) -> str:
    """OWNER_CONNECTION_STR (postgresql://user:password@host...) with nemesis_api and its password in place of the
    owner's: the same server, database and parameters."""
    scheme, sep, rest = owner_connection_str.partition("://")
    _, at, location = rest.rpartition("@")
    if not sep or not at:
        raise ValueError("Expected a postgresql://user:password@host connection string")
    return f"{scheme}://{SCOPED_ROLE}:{quote(password, safe='')}@{location}"
