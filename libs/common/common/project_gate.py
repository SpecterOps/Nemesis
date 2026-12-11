"""Is a project still taking data?

Once the housekeeping service has claimed a project to delete its data, the database refuses every insert and
update of that project's rows (the reject_closed_project trigger, SQLSTATE NM001). Work that was already under way
for the project then has nothing left to do: its message is acknowledged and dropped, not retried.

- ``is_closed_project_error`` recognises that refusal in an exception, so a handler can drop the message.
- ``ProjectGate.is_open`` asks first, so a handler can skip the work altogether.
"""

import time
from typing import Any
from uuid import UUID

# Raised by reject_closed_project() in infra/postgres/01-schema.sql
CLOSED_PROJECT_SQLSTATE = "NM001"

# How long an "open" answer is reused. A "closed" answer is kept for good: a claimed project never reopens.
OPEN_TTL_SECONDS = 30.0


def is_closed_project_error(error: BaseException | None) -> bool:
    """Whether the error, or one it was raised from, is the database refusing a write to a closed project."""
    seen: set[int] = set()
    while error is not None and id(error) not in seen:
        seen.add(id(error))
        if getattr(error, "sqlstate", None) == CLOSED_PROJECT_SQLSTATE:
            return True
        error = error.__cause__ or error.__context__
    return False


class ProjectGate:
    """Caches which projects are open, for services that check before each message (asyncpg pool)."""

    def __init__(self, pool: Any, open_ttl: float = OPEN_TTL_SECONDS) -> None:
        self.pool = pool
        self._open_ttl = open_ttl
        self._open_until: dict[UUID, float] = {}
        self._closed: set[UUID] = set()

    async def is_open(self, project_id: UUID) -> bool:
        """False once the project's data is being deleted or is gone. A project that doesn't exist counts as open:
        the write that follows fails on its own, with an error that says so."""
        if project_id in self._closed:
            return False
        if self._open_until.get(project_id, 0.0) > time.monotonic():
            return True
        async with self.pool.acquire() as conn:
            state = await conn.fetchval("SELECT state FROM projects WHERE id = $1", project_id)
        if state is not None and state != "active":
            self._closed.add(project_id)
            self._open_until.pop(project_id, None)
            return False
        self._open_until[project_id] = time.monotonic() + self._open_ttl
        return True
