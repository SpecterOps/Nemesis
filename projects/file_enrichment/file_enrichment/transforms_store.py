"""Storing a module's results (enrichment row, transforms, findings); its transforms replace what it stored before.

A module uploads its transforms (CSV, markdown, decompiled sources, ...) under fresh object IDs every time it runs. A
replayed workflow activity, a redelivered dotnet result, a manual or bulk re-run all run it again for the same file,
which used to add a second copy of every transform (duplicate tabs) and leave the first copies' files behind. Each
transform row records the module that made it, a module's new transforms replace its old ones for that file, and
the old files are deleted once nothing refers to them. That rule lives in common.transforms_store, shared with
web-api's MCP add_transform.
"""

import asyncio
from uuid import UUID

import asyncpg
import common.helpers as helpers
from common.logger import get_logger
from common.models import EnrichmentResult
from common.transforms_store import delete_unused_transform_files, file_project_id, replace_module_transforms

__all__ = [
    "delete_unused_transform_files",
    "file_project_id",
    "replace_module_transforms",
    "store_enrichment_result",
    "store_result",
]

logger = get_logger(__name__)

_UPSERT_ENRICHMENT = """
    INSERT INTO enrichments (object_id, module_name, result_data)
    VALUES ($1, $2, $3)
    ON CONFLICT (object_id, module_name)
    DO UPDATE SET result_data = EXCLUDED.result_data, updated_at = CURRENT_TIMESTAMP
"""
_INSERT_FINDING = """
    INSERT INTO findings (
        finding_name, category, severity, object_id,
        origin_type, origin_name, raw_data, data
    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
    ON CONFLICT DO NOTHING
"""


async def store_enrichment_result(
    conn: asyncpg.Connection, object_id: UUID, module_name: str, result: EnrichmentResult
) -> list[UUID]:
    """Store a module's result for a file: the enrichment row, its transforms (replacing the ones it stored before) and
    its findings. Call inside a transaction; the one place results are written, whatever produced them.

    Returns:
        Replaced transforms' object IDs, for delete_unused_transform_files once the transaction has committed.
    """
    await conn.execute(
        _UPSERT_ENRICHMENT,
        object_id,
        module_name,
        helpers.jsonb_dumps(result, column="enrichments.result_data", object_id=object_id, module=module_name),
    )
    replaced_files = await replace_module_transforms(conn, object_id, module_name, result.transforms or [])
    for finding in result.findings or []:
        await conn.execute(
            _INSERT_FINDING,
            finding.finding_name,
            finding.category,
            finding.severity,
            object_id,
            finding.origin_type,
            finding.origin_name,
            helpers.jsonb_dumps(
                finding.raw_data, column="findings.raw_data", object_id=object_id, finding_name=finding.finding_name
            ),
            # findings.data is an array of objects (one per FileObject)
            helpers.jsonb_dumps(
                [obj.model_dump(mode="json") for obj in finding.data],
                column="findings.data",
                object_id=object_id,
                finding_name=finding.finding_name,
            ),
        )
    return replaced_files


async def store_result(
    pool: asyncpg.Pool,
    storage,
    object_id: UUID,
    module_name: str,
    result: EnrichmentResult,
    *,
    delete_uploads_on_failure: bool,
    project_id: UUID | None = None,
) -> None:
    """Store a module's result in one transaction, then delete the transform files it replaced.

    Args:
        delete_uploads_on_failure: If the store fails, delete the transform files uploaded for this result: no row
            refers to them, so expiration would never find them, and they can hold recovered secrets. Only for a
            caller that will not store the same result again (a redelivered result needs its files).
        project_id: The file's project, which its transform files are stored under. Looked up when a file has to be
            deleted and the caller did not pass it.
    """
    try:
        async with pool.acquire() as conn:
            async with conn.transaction():
                replaced_files = await store_enrichment_result(conn, object_id, module_name, result)
    except (Exception, asyncio.CancelledError):
        uploaded = [transform.object_id for transform in result.transforms or []]
        if delete_uploads_on_failure and uploaded:
            logger.warning(
                "Result was not stored: deleting its uploaded transform files",
                object_id=object_id,
                module_name=module_name,
                transform_count=len(uploaded),
            )
            try:
                # After the rollback: a file that an earlier, committed result still refers to is kept
                await delete_unused_transform_files(
                    pool, storage, uploaded, project_id or await file_project_id(pool, object_id)
                )
            except Exception as e:
                # The store's error is the one to report
                logger.warning(
                    "Could not delete the uploaded transform files", object_id=object_id, error=type(e).__name__
                )
        raise

    if replaced_files:
        # Outside the transaction: the rows are committed, so a failed delete only leaves a file behind
        await delete_unused_transform_files(
            pool, storage, replaced_files, project_id or await file_project_id(pool, object_id)
        )
