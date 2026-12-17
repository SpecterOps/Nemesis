"""Basic file analysis activity."""

import asyncio
import hashlib
import json
import pathlib
import posixpath
from datetime import datetime

import common.helpers as helpers
import magic
from common.helpers import as_uuid, get_file_extension, is_container, jsonb_dumps
from common.logger import get_logger
from common.workflows.setup import workflow_activity
from common.workflows.tracking_service import WorkflowStatus
from dapr.ext.workflow.workflow_activity_context import WorkflowActivityContext

from .. import global_vars

logger = get_logger(__name__)


@workflow_activity
async def get_basic_analysis(ctx: WorkflowActivityContext, file_dict: dict) -> dict:
    """
    Perform 'basic' analysis on a file and save to database. Run for every file.

    This activity downloads the file, processes it to extract metadata,
    and saves the results to the database. Returns {"is_container": ...}: the workflow lists archives on the archive
    worker, and must decide that without I/O of its own.
    """
    object_id = as_uuid(file_dict.get("object_id"))

    instance_id = ctx.workflow_id

    logger.info(
        "Updating workflow status to RUNNING",
        instance_id=instance_id,
    )

    assert global_vars.tracking_service is not None
    try:
        await global_vars.tracking_service.update_status(
            instance_id=instance_id,
            status=WorkflowStatus.RUNNING,
        )
    except Exception as e:
        logger.exception(
            "Failed to update workflow status to RUNNING",
            instance_id=instance_id,
            error=type(e).__name__,
        )
        raise e

    logger.info("Executing activity: get_basic_analysis", object_id=object_id)

    async with global_vars.storage.download(object_id, project_id=as_uuid(file_dict["project_id"])) as file:
        # Hashing and libmagic read the whole file: off the service loop
        file_enriched_dict = await asyncio.to_thread(process_basic_analysis, file.name, file_dict)
    await save_file_enriched_to_db(file_enriched_dict)
    return {"is_container": bool(file_enriched_dict.get("is_container"))}


def parse_timestamp(ts):
    """Parse a timestamp string or return the datetime object as-is."""
    if isinstance(ts, str):
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return ts


def process_basic_analysis(temp_file_path: str, file_dict: dict) -> dict:
    """
    Process a file and extract basic metadata including hashes, mime type, etc.

    Args:
        temp_file_path: Path to the temporary file to analyze
        activity_input: Dictionary containing file metadata (object_id, path, etc.)

    Returns:
        Dictionary with all file enrichment data (activity_input merged with basic_analysis)
    """
    path = file_dict.get("path", "")

    mime_type = magic.from_file(temp_file_path, mime=True)
    if mime_type == "text/plain" or helpers.is_text_file(temp_file_path):
        is_plaintext = True
    else:
        is_plaintext = False

    basic_analysis = {
        "file_name": posixpath.basename(path),
        "extension": get_file_extension(path, object_id=as_uuid(file_dict.get("object_id"))),
        "size": pathlib.Path(temp_file_path).stat().st_size,
        "hashes": file_hashes(temp_file_path),
        "magic_type": magic.from_file(temp_file_path),
        "mime_type": mime_type,
        "is_plaintext": is_plaintext,
        "is_container": is_container(mime_type),
    }

    file_enriched = {
        **file_dict,
        **basic_analysis,
    }

    return file_enriched


_HASH_CHUNK = 1 << 20


def file_hashes(path: str) -> dict[str, str]:
    """md5, sha1 and sha256 of the file in one read. Large pieces let hashlib release the GIL for most of the work
    (with 4 KB reads, concurrent analyses spend more CPU contending for the GIL than hashing)."""
    hashers = {
        "md5": hashlib.md5(usedforsecurity=False),
        "sha1": hashlib.sha1(usedforsecurity=False),
        "sha256": hashlib.sha256(),
    }
    with open(path, "rb") as f:
        while chunk := f.read(_HASH_CHUNK):
            for hasher in hashers.values():
                hasher.update(chunk)
    return {name: hasher.hexdigest() for name, hasher in hashers.items()}


async def save_file_enriched_to_db(file_enriched: dict) -> None:
    """
    Save file enrichment data to the PostgreSQL database.

    Args:
        file_enriched: Dictionary containing all file enrichment data
    """
    assert global_vars.asyncpg_pool is not None
    try:
        async with global_vars.asyncpg_pool.acquire() as conn:
            # Convert field names to match database schema
            insert_query = """
                INSERT INTO files_enriched (
                    object_id, agent_id, source, project_id, timestamp, path,
                    file_name, extension, size, magic_type, mime_type,
                    is_plaintext, is_container, originating_object_id, originating_container_id,
                    nesting_level, file_creation_time, file_access_time,
                    file_modification_time, security_info, hashes
                ) VALUES (
                    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16,
                    $17, $18, $19, $20, $21
                )
                ON CONFLICT (object_id) DO UPDATE SET
                    agent_id = EXCLUDED.agent_id,
                    source = EXCLUDED.source,
                    project_id = EXCLUDED.project_id,
                    timestamp = EXCLUDED.timestamp,
                    path = EXCLUDED.path,
                    file_name = EXCLUDED.file_name,
                    extension = EXCLUDED.extension,
                    size = EXCLUDED.size,
                    magic_type = EXCLUDED.magic_type,
                    mime_type = EXCLUDED.mime_type,
                    is_plaintext = EXCLUDED.is_plaintext,
                    is_container = EXCLUDED.is_container,
                    originating_object_id = EXCLUDED.originating_object_id,
                    originating_container_id = EXCLUDED.originating_container_id,
                    nesting_level = EXCLUDED.nesting_level,
                    file_creation_time = EXCLUDED.file_creation_time,
                    file_access_time = EXCLUDED.file_access_time,
                    file_modification_time = EXCLUDED.file_modification_time,
                    security_info = EXCLUDED.security_info,
                    hashes = EXCLUDED.hashes,
                    updated_at = CURRENT_TIMESTAMP
            """

            await conn.execute(
                insert_query,
                file_enriched["object_id"],
                file_enriched.get("agent_id"),
                file_enriched.get("source"),
                as_uuid(file_enriched["project_id"]),
                parse_timestamp(file_enriched.get("timestamp")),
                file_enriched.get("path"),
                file_enriched.get("file_name"),
                file_enriched.get("extension"),
                file_enriched.get("size"),
                file_enriched.get("magic_type"),
                file_enriched.get("mime_type"),
                file_enriched.get("is_plaintext"),
                file_enriched.get("is_container"),
                file_enriched.get("originating_object_id"),
                file_enriched.get("originating_container_id"),
                file_enriched.get("nesting_level"),
                parse_timestamp(file_enriched.get("creation_time")),
                parse_timestamp(file_enriched.get("access_time")),
                parse_timestamp(file_enriched.get("modification_time")),
                jsonb_dumps(
                    file_enriched["security_info"],
                    column="files_enriched.security_info",
                    object_id=file_enriched["object_id"],
                )
                if file_enriched.get("security_info") is not None
                else None,
                json.dumps(file_enriched.get("hashes")) if file_enriched.get("hashes") else None,
            )
            logger.debug("Stored file_enriched in PostgreSQL", object_id=file_enriched["object_id"])
    except Exception:
        logger.exception("Error storing file_enriched in PostgreSQL", object_id=file_enriched.get("object_id"))
        raise
