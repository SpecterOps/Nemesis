"""Database access for MCP tools: as the caller, under row-level security.

Every curated tool queries through web_api's scoped pool (`nemesis_api`, the caller named for one transaction), so
the database returns only the rows of the caller's projects. Read tools also make that transaction read-only and
give each statement a time limit. `nemesis_api` may write, so read-only is a safeguard against a bug in a tool,
not the access control: the control for read tools is that their SQL is ours.

Blocking: call from a worker thread (asyncio.to_thread), like the rest of web_api's database code.
"""

from collections.abc import Generator
from contextlib import contextmanager
from typing import Any

from web_api.db import user_db

# How long one statement of a read tool may run. Well under the 60 s request timeout web_api applies to /mcp.
READ_STATEMENT_TIMEOUT_MS = 10_000


@contextmanager
def read_connection(statement_timeout_ms: int = READ_STATEMENT_TIMEOUT_MS) -> Generator[Any]:
    """One read-only transaction as the request's caller, each statement limited to STATEMENT_TIMEOUT_MS.

    Raises LookupError outside an authenticated request (see web_api.db.user_db)."""
    with user_db().connection(read_only=True, statement_timeout_ms=statement_timeout_ms) as conn:
        yield conn
