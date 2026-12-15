"""Storage and database I/O shared by the agents' hooks; every call is a coroutine that keeps the event loop free."""

import asyncio
import functools
from collections.abc import Generator
from contextlib import contextmanager
from typing import Any, LiteralString
from uuid import UUID

import structlog
from agents.errors import TransientError
from agents.settings import TaskSettings
from common.db import aconnect as pg_aconnect
from common.db import connect as pg_connect
from common.helpers import jsonb_dumps
from common.models import Transform
from common.settings import load_settings
from common.storage import StorageS3
from common.transforms_store import delete_unused_transform_files_psycopg, replace_module_transforms_psycopg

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


def transform_module_name(agent: str, transform_type: str, variant: str | None = None) -> str:
    """The `module_name` an agent's transforms are stored under: `agents:<agent>:<type>[:<variant>]`. The agent's next
    transform of the same type and variant on a file replaces the earlier one (common.transforms_store)."""
    return f"agents:{agent}:{transform_type}" + (f":{variant}" if variant else "")


@contextmanager
def _connect(conninfo: str) -> Generator[Any]:
    with pg_connect(conninfo) as conn:
        yield conn


def _replace(conninfo: str, object_id: UUID, module_name: str, transform: Transform) -> list[UUID]:
    with pg_connect(conninfo) as conn, conn.transaction():
        return replace_module_transforms_psycopg(conn, object_id, module_name, [transform])


async def file_project_id(conninfo: str, object_id: UUID) -> UUID:
    """The project ID of the enriched file OBJECT_ID (where its derived objects are stored). LookupError if none."""
    async with await pg_aconnect(conninfo) as conn:
        cur = await conn.execute("SELECT project_id FROM files_enriched WHERE object_id = %s", (object_id,))
        row = await cur.fetchone()
    if row is None:
        raise LookupError(f"file {object_id} is not enriched")
    return row[0]


INSERT_TRANSFORM: LiteralString = """
    INSERT INTO transforms (object_id, type, transform_object_id, metadata)
    VALUES (%s, %s, %s, %s)
"""


async def store_markdown_transform(
    storage: StorageS3,
    conninfo: str,
    object_id: UUID,
    transform_type: str,
    text: str,
    metadata: dict,
    *,
    module_name: str | None = None,
) -> UUID:
    """Upload TEXT as a new object (in the file's project) and record it as a TRANSFORM_TYPE transform of OBJECT_ID.
    With MODULE_NAME, it replaces the transforms stored under that name for the file (and their objects are deleted
    once nothing refers to them); without, it is added beside them."""
    project_id = await file_project_id(conninfo, object_id)
    transform_id = await storage.upload(text.encode("utf-8"), project_id=project_id)
    if module_name is None:
        async with await pg_aconnect(conninfo) as conn:
            await conn.execute(
                INSERT_TRANSFORM,
                (
                    object_id,
                    transform_type,
                    transform_id,
                    jsonb_dumps(metadata, column="transforms.metadata", object_id=object_id),
                ),
            )
        return transform_id
    transform = Transform(type=transform_type, object_id=transform_id, metadata=metadata)
    replaced = await asyncio.to_thread(_replace, conninfo, object_id, module_name, transform)
    if replaced:
        await delete_unused_transform_files_psycopg(lambda: _connect(conninfo), storage, replaced, project_id)
    return transform_id
