"""Database connections that see only the caller's projects.

The database enforces it (row-level security, infra/postgres/01-schema.sql): queries run as the role `nemesis_api`,
which sees a row only when its project is one of the caller's. The caller is named by two settings that last until
the transaction ends. A query on a connection that never named a caller, or after its transaction was committed,
sees no rows.

    with ScopedPool(pool, principal).connection() as conn:   # one transaction, as this caller
        conn.execute("SELECT ... FROM files_enriched")        # only the caller's projects

ScopedPool has the `connection()` of a psycopg pool, so code written against a pool takes one unchanged.

`connection(read_only=True, statement_timeout_ms=...)` also makes that transaction read-only and limits how long each
statement may run. Both are transaction-local settings named in the same statement as the caller, so like the
caller they end with the transaction and never carry over to the connection's next user. (psycopg's own
`conn.read_only` is a property of the connection, which would outlive the checkout; it is not used.)
"""

import json
from collections.abc import Generator
from contextlib import contextmanager
from typing import Any
from urllib.parse import quote

from common.auth.principal import Principal

SCOPED_ROLE = "nemesis_api"

_SET_CALLER = "SELECT set_config('nemesis.user_id', %s, true), set_config('nemesis.token_projects', %s, true)"
# Appended to _SET_CALLER when asked for. `SET LOCAL` can't take bind parameters; set_config(..., true) is the same
# transaction-local setting and can.
_SET_READ_ONLY = ", set_config('transaction_read_only', 'on', true)"
_SET_STATEMENT_TIMEOUT = ", set_config('statement_timeout', %s, true)"


def set_caller(
    conn: Any, principal: Principal, *, read_only: bool = False, statement_timeout_ms: int | None = None
) -> None:
    """Name the caller for the connection's current transaction (and start it).

    READ_ONLY makes the transaction refuse writes; STATEMENT_TIMEOUT_MS cancels any statement in it that runs longer
    (a positive number of milliseconds). Both last until the transaction ends, as the caller does."""
    if statement_timeout_ms is not None and (
        isinstance(statement_timeout_ms, bool) or not isinstance(statement_timeout_ms, int) or statement_timeout_ms < 1
    ):
        # 0 would mean "no limit" to Postgres: a caller asking for a limit never gets none by mistake
        raise ValueError(f"statement_timeout_ms must be a positive integer, not {statement_timeout_ms!r}")
    limit = principal.project_limit
    # A JSON array of project id strings
    project_ids = json.dumps([str(p) for p in limit]) if limit is not None else ""
    sql = _SET_CALLER
    params: tuple[str, ...] = (str(principal.user_id), project_ids)
    if read_only:
        sql += _SET_READ_ONLY
    if statement_timeout_ms is not None:
        sql += _SET_STATEMENT_TIMEOUT
        params += (str(statement_timeout_ms),)
    with conn.cursor() as cur:
        cur.execute(sql, params)


class ScopedPool:
    """A pool of `nemesis_api` connections, handing each one out for one transaction as PRINCIPAL."""

    def __init__(self, pool: Any, principal: Principal):
        self._pool = pool
        self.principal = principal

    @contextmanager
    def connection(
        self, timeout: float | None = None, *, read_only: bool = False, statement_timeout_ms: int | None = None
    ) -> Generator[Any]:
        """One transaction as the caller (see set_caller for READ_ONLY and STATEMENT_TIMEOUT_MS). TIMEOUT is how
        long to wait for a free connection, as in psycopg's pool."""
        with self._pool.connection(timeout=timeout) as conn:
            set_caller(conn, self.principal, read_only=read_only, statement_timeout_ms=statement_timeout_ms)
            yield conn


def scoped_connection_str(service_connection_str: str, password: str | None) -> str:
    """SERVICE_CONNECTION_STR (postgresql://user[:password]@host..., the service's own login) with nemesis_api in place
    of its user: the same server, database and parameters. With PASSWORD, nemesis_api's password replaces the
    service's; without one (RDS IAM authentication, common.db_auth) only the user changes, and connecting adds a token
    for nemesis_api."""
    scheme, sep, rest = service_connection_str.partition("://")
    _, at, location = rest.rpartition("@")
    if not sep or not at:
        raise ValueError("Expected a postgresql://user[:password]@host connection string")
    user = quote(SCOPED_ROLE, safe="")
    if password is None:
        return f"{scheme}://{user}@{location}"
    return f"{scheme}://{user}:{quote(password, safe='')}@{location}"
