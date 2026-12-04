"""Whether a caller may reach one object, for services that read with the database owner's role.

web-api reads through connections the database filters by itself (common.auth.scoped). A service that works with
the owner role, on a file a user named, asks here first. The answer comes from the same rule: the caller's projects
as auth.current_projects() gives them.
"""

from typing import Any
from uuid import UUID

from common.auth.principal import Principal
from common.auth.scoped import set_caller

_FILE_VISIBLE = """
    SELECT EXISTS (
        SELECT 1 FROM files_enriched
        WHERE object_id = %(id)s AND project = ANY (auth.current_projects())
    )
"""


def file_visible(conn: Any, principal: Principal, object_id: UUID) -> bool:
    """Whether OBJECT_ID is an enriched file in one of PRINCIPAL's projects. Uses (and starts) the connection's
    transaction: the caller is named for it only."""
    set_caller(conn, principal)
    with conn.cursor() as cur:
        cur.execute(_FILE_VISIBLE, {"id": object_id})
        row = cur.fetchone()
    return bool(row and row[0])
