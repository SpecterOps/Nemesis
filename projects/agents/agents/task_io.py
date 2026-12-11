"""Storage and database I/O shared by the agent tasks; every call is a coroutine that keeps the event loop free."""

import asyncio
import functools
from typing import LiteralString
from uuid import UUID

import psycopg
import structlog
from agents.settings import TaskSettings
from common.helpers import jsonb_dumps
from common.settings import load_settings
from common.state_helpers import get_file_enriched
from common.storage import StorageS3

logger = structlog.get_logger(__name__)


@functools.cache
def get_storage() -> StorageS3:
    """The process-wide storage client. The first call reads the S3 credentials from Dapr (blocking), so it is made
    once at startup; later calls (every task construction) are free."""
    return StorageS3()


def _max_text_bytes() -> int:
    """AGENT_MAX_TEXT_BYTES: a large file is read only up to this many bytes (a ranged read)."""
    return load_settings(TaskSettings).agent_max_text_bytes


_EXTRACTED_TEXT_QUERY: LiteralString = """
    SELECT transform_object_id
    FROM transforms
    WHERE object_id = %s AND type = 'extracted_text'
    LIMIT 1
"""


async def read_text_content(storage: StorageS3, conninfo: str, object_id: UUID) -> str:
    """The file's text (at most AGENT_MAX_TEXT_BYTES): the file itself when it is plaintext, else its extracted_text
    transform; "" when there is neither."""
    try:
        # common's lookup is sync psycopg: keep it off the loop
        file_enriched = await asyncio.to_thread(get_file_enriched, object_id)

        if file_enriched.is_plaintext:
            try:
                file_bytes = await storage.download_bytes(
                    object_id, length=_max_text_bytes(), project_id=file_enriched.project_id
                )
                return file_bytes.decode("utf-8", errors="replace")
            except Exception as e:
                logger.warning(f"Failed to decode plaintext file content: {type(e).__name__}")

        async with await psycopg.AsyncConnection.connect(conninfo) as conn:
            cur = await conn.execute(_EXTRACTED_TEXT_QUERY, (object_id,))
            row = await cur.fetchone()
        transform_object_id = row[0] if row else None
        if transform_object_id:
            try:
                transform_bytes = await storage.download_bytes(
                    transform_object_id, length=_max_text_bytes(), project_id=file_enriched.project_id
                )
                return transform_bytes.decode("utf-8", errors="replace")
            except Exception as e:
                logger.exception(f"Failed to get extracted text transform content: {type(e).__name__}")

        return ""

    except Exception as e:
        logger.exception(f"Error getting text content: {type(e).__name__}")
        return ""


async def file_project_id(conninfo: str, object_id: UUID) -> UUID:
    """The project ID of the enriched file OBJECT_ID (where its derived objects are stored). LookupError if none."""
    async with await psycopg.AsyncConnection.connect(conninfo) as conn:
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
    storage: StorageS3, conninfo: str, object_id: UUID, transform_type: str, text: str, metadata: dict
) -> UUID:
    """Upload `text` as a new object (in the file's project) and record it as a `transform_type` transform of
    `object_id`."""
    project_id = await file_project_id(conninfo, object_id)
    transform_id = await storage.upload(text.encode("utf-8"), project_id=project_id)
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
