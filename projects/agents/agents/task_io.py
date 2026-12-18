"""Storage and database reads shared by the agents' hooks; every call is a coroutine that keeps the event loop free.
(The hooks' writes go through web-api's MCP write tools: hooks.attach_text and builtin/hooks.py.)"""

import functools
from typing import LiteralString
from uuid import UUID

import structlog
from agents.errors import TransientError
from agents.settings import TaskSettings
from common.db import aconnect as pg_aconnect
from common.settings import load_settings
from common.storage import StorageS3

logger = structlog.get_logger(__name__)


class TextUnavailable(TransientError):
    """The file's text couldn't be read (the database or storage failed): the run is retried, not ended as if the
    file had no text."""


@functools.cache
def get_storage() -> StorageS3:
    """The process-wide storage client. The first call reads the S3 credentials from Dapr (blocking), so it is made
    once at startup."""
    return StorageS3()


def _max_text_bytes() -> int:
    """AGENT_MAX_TEXT_BYTES: a large file is read only up to this many bytes (a ranged read)."""
    return load_settings(TaskSettings).agent_max_text_bytes


# The file's project (its objects are stored under it), whether the file is plain text, and its extracted_text
# transform (the first one) if it has one
_TEXT_SOURCES: LiteralString = """
    SELECT e.project_id, e.is_plaintext,
           (SELECT t.transform_object_id FROM transforms t
            WHERE t.object_id = e.object_id AND t.type = 'extracted_text'
            ORDER BY t.transform_id LIMIT 1)
    FROM files_enriched e WHERE e.object_id = %s
"""


async def read_text_content(storage: StorageS3, conninfo: str, object_id: UUID) -> str:
    """The file's text (at most AGENT_MAX_TEXT_BYTES): the file itself when it is plaintext, else (or when that can't
    be read) its extracted_text transform. "" when it has neither, or the file is gone: there is no text, and the run
    is skipped. TextUnavailable when the database or storage fails: that is not "no text", and the run is retried."""
    try:
        async with await pg_aconnect(conninfo) as conn:
            cur = await conn.execute(_TEXT_SOURCES, (object_id,))
            row = await cur.fetchone()
    except Exception as e:
        raise TextUnavailable(f"Could not look up the file's text: {type(e).__name__}: {e}") from e
    if row is None:
        return ""
    project_id, is_plaintext, extracted_text = row
    sources = [s for s in (object_id if is_plaintext else None, extracted_text) if s is not None]
    if not sources:
        return ""
    failure: Exception | None = None
    for stored_id in sources:
        try:
            data = await storage.download_bytes(stored_id, length=_max_text_bytes(), project_id=project_id)
        except Exception as e:
            logger.warning(
                "Could not read a file's text from storage",
                object_id=object_id,
                read_object_id=stored_id,
                error=type(e).__name__,
            )
            failure = e
            continue
        return data.decode("utf-8", errors="replace")
    raise TextUnavailable(f"Could not read the file's text from storage: {type(failure).__name__}: {failure}")
