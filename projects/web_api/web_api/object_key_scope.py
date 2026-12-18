"""Which callers of POST /internal/object-keys get a project's key, and when.

Most services that call the route are trusted with every project's key (they store and read objects for any
project): they get it as before. A service that parses hostile files is assumed compromised by them, so it gets a
project's key only while it has work for that project. UNTRUSTED_CALLERS lists those services, each with how its
work is recognised; anything else they ask for is answered as for a project with no key (404, "No object key").

The caller is the app ID in the dapr-caller-app-id header. The route is reachable only through web-api's own
sidecar (@internal, and the sidecar's app token), and Dapr sets that header itself: the calling sidecar removes any
dapr-caller-app-id the app sent and writes its own app ID, and the receiving sidecar (web-api's) replaces it with the
ID in the caller's mTLS certificate. So with mTLS on (Nemesis's Dapr configuration) a caller can't claim another
app's ID. A request without the header did not come through Dapr service invocation and is refused.

Known limits: the scope is per project with active work, not per job or object (while an import of project P runs,
the worker can read any object of P), and a key the worker already holds stays usable for its cache's lifetime
(common.object_keys.CACHE_SECONDS, 60 s) after its work ends.
"""

from collections.abc import Callable
from typing import Any
from uuid import UUID

from common.worker_contracts.identity import ARCHIVE_WORKER_APP_ID

CALLER_HEADER = "dapr-caller-app-id"

# The archive worker has work for a project while one of its imports is not finished (submitted, processing,
# extracting: its row is made before the workflow first asks the worker, and ends only after its cleanup) or while
# an interactive read or a listing waits for it (archive_worker_requests, registered before the worker is asked).
# One statement, each half on its own index (idx_container_processing_worker_active,
# idx_archive_worker_requests_project).
_ARCHIVE_WORKER_HAS_WORK = """
    SELECT EXISTS (
        SELECT 1 FROM container_processing
        WHERE project_id = %(project)s AND status IN ('submitted', 'processing', 'extracting')
    ) OR EXISTS (
        SELECT 1 FROM archive_worker_requests WHERE project_id = %(project)s AND expires_at > now()
    )
"""


def _archive_worker_has_work(conn: Any, project_id: UUID) -> bool:
    row = conn.execute(_ARCHIVE_WORKER_HAS_WORK, {"project": project_id}).fetchone()
    return bool(row and row[0])


# Untrusted callers -> whether they have work for a project (a database connection, the project's ID). The
# enrichment worker is added here when it starts asking for keys.
UNTRUSTED_CALLERS: dict[str, Callable[[Any, UUID], bool]] = {
    ARCHIVE_WORKER_APP_ID: _archive_worker_has_work,
}


def may_have_key(caller: str | None, project_id: UUID, connect: Callable[[], Any]) -> bool:
    """Whether CALLER (the dapr-caller-app-id header) may have PROJECT_ID's key now; CONNECT opens a database
    connection (a context manager), used only for an untrusted caller. Blocking."""
    if not caller:
        return False
    has_work = UNTRUSTED_CALLERS.get(caller)
    if has_work is None:
        return True
    with connect() as conn:
        return has_work(conn, project_id)
