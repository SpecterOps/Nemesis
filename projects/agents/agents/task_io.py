"""Storage and database I/O shared by the agents' hooks; every call is a coroutine that keeps the event loop free."""

import asyncio
import functools
from collections.abc import Generator
from contextlib import contextmanager
from typing import Any, LiteralString
from uuid import UUID

import psycopg
import structlog
from agents.errors import TransientError
from agents.settings import TaskSettings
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


# Whether the file is plain text, and its extracted_text transform (the first one) if it has one
_TEXT_SOURCES: LiteralString = """
    SELECT e.is_plaintext,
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
        async with await psycopg.AsyncConnection.connect(conninfo) as conn:
            cur = await conn.execute(_TEXT_SOURCES, (object_id,))
            row = await cur.fetchone()
    except Exception as e:
        raise TextUnavailable(f"Could not look up the file's text: {type(e).__name__}: {e}") from e
    if row is None:
        return ""
    is_plaintext, extracted_text = row
    sources = [s for s in (object_id if is_plaintext else None, extracted_text) if s is not None]
    if not sources:
        return ""
    failure: Exception | None = None
    for source in sources:
        try:
            data = await storage.download_bytes(source, length=_max_text_bytes())
        except Exception as e:
            logger.warning(
                "Could not read a file's text from storage", object_id=object_id, source=source, error=str(e)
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
    with psycopg.connect(conninfo) as conn:
        yield conn


def _replace(conninfo: str, object_id: UUID, module_name: str, transform: Transform) -> list[UUID]:
    with psycopg.connect(conninfo) as conn, conn.transaction():
        return replace_module_transforms_psycopg(conn, object_id, module_name, [transform])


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
    """Upload TEXT as a new object and record it as a TRANSFORM_TYPE transform of OBJECT_ID. With MODULE_NAME, it
    replaces the transforms stored under that name for the file (and their objects are deleted once nothing refers to
    them); without, it is added beside them."""
    transform_id = await storage.upload(text.encode("utf-8"))
    if module_name is None:
        async with await psycopg.AsyncConnection.connect(conninfo) as conn:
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
        await delete_unused_transform_files_psycopg(lambda: _connect(conninfo), storage, replaced)
    return transform_id
