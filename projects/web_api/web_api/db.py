"""web-api's database connections (synchronous psycopg; handlers use them from worker threads).

Two pools, for two kinds of work:

- user_db(): what a request handler uses for the caller's data. Its connections log in as `nemesis_api`
  and see only the rows of the caller's projects (common.auth.scoped); a query made without naming a caller sees
  nothing.
- get_db_pool(): web-api's own role (nemesis_web), which sees every row of what it is granted. Only for the
  service's own work, where there is no caller's data to protect: accounts and sessions, startup, health checks,
  cleanup, the container monitor.
"""

import threading
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import replace
from typing import Any

from common.auth.deps import caller
from common.auth.scoped import ScopedPool, scoped_connection_str
from common.db import get_postgres_connection_str, pool_kwargs
from common.db_auth import rds_iam_enabled
from psycopg import Connection
from psycopg.rows import TupleRow
from psycopg_pool import ConnectionPool
from web_api.settings import get_settings

# Takes a connection for one transaction (committed when the `with` block ends, rolled back on an exception), as
# get_db_pool().connection does. Code that also calls other servers takes one only around its database work: a
# connection held across a slow or unreachable server would be one fewer for every other request.
Connect = Callable[[], AbstractContextManager[Any]]

_db_pool: ConnectionPool[Connection[TupleRow]] | None = None
_scoped_pool: ConnectionPool[Connection[TupleRow]] | None = None
# Handlers run in worker threads and the first requests come in together: without it two of them could each make a
# pool, and the one that loses is dropped with its connections and worker threads still open
_pool_lock = threading.Lock()


def get_db_pool() -> ConnectionPool[Connection[TupleRow]]:
    global _db_pool
    if _db_pool is None:
        with _pool_lock:
            if _db_pool is None:
                conninfo = get_postgres_connection_str()
                _db_pool = ConnectionPool(conninfo, kwargs=pool_kwargs(conninfo), min_size=1, max_size=5)
    return _db_pool


def _get_scoped_pool() -> ConnectionPool[Connection[TupleRow]]:
    global _scoped_pool
    if _scoped_pool is None:
        with _pool_lock:
            if _scoped_pool is None:
                _scoped_pool = _new_scoped_pool()
    return _scoped_pool


def _new_scoped_pool() -> ConnectionPool[Connection[TupleRow]]:
    """The pool of nemesis_api (see user_db)."""
    password = None  # with RDS IAM authentication nemesis_api logs in with a token (common.db_auth)
    if not rds_iam_enabled():
        password = get_settings().nemesis_api_db_password
        if not password:
            raise RuntimeError("NEMESIS_API_DB_PASSWORD is not set: web-api can't read data for its callers")
    conninfo = scoped_connection_str(get_postgres_connection_str(), password)
    return ConnectionPool(conninfo, kwargs=pool_kwargs(conninfo), min_size=1, max_size=5)


def user_db() -> ScopedPool:
    """The database as the request's caller sees it: only the rows of their projects.

    Raises LookupError where there is no signed-in caller (a public or internal route, a background task): such
    code has no business reading a user's data and must say what it needs through get_db_pool() instead.
    """
    principal = caller()  # first: without a caller there is nothing to connect for
    return ScopedPool(_get_scoped_pool(), principal)


def user_db_any_project() -> ScopedPool:
    """user_db() without the narrowing to the request's active project: still only the caller's projects (and their
    token's limit). For telling the web interface which of them an object is in, never for reading data."""
    return ScopedPool(_get_scoped_pool(), replace(caller(), active_project_id=None))
