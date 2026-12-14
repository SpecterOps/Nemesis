"""Storing a module's results (enrichment row, transforms, findings); its transforms replace what it stored before.

A module uploads its transforms (CSV, markdown, decompiled sources, ...) under fresh object IDs every time it runs. A
replayed workflow activity, a redelivered dotnet result, a manual or bulk re-run all run it again for the same file,
which used to add a second copy of every transform (duplicate tabs) and leave the first copies' files behind. Each
transform row records the module that made it, a module's new transforms replace its old ones for that file, and
the old files are deleted once nothing refers to them.
"""

import asyncio
from collections.abc import Iterable
from uuid import UUID

import asyncpg
import common.helpers as helpers
from common.logger import get_logger
from common.models import EnrichmentResult

logger = get_logger(__name__)

_DELETE_MODULE_TRANSFORMS = """
    DELETE FROM transforms WHERE object_id = $1 AND module_name = $2
    RETURNING transform_object_id
"""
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
_INSERT_TRANSFORM = """
    INSERT INTO transforms (object_id, type, transform_object_id, metadata, module_name)
    VALUES ($1, $2, $3, $4, $5)
    ON CONFLICT (object_id, transform_object_id)
    DO UPDATE SET type = EXCLUDED.type, metadata = EXCLUDED.metadata, module_name = EXCLUDED.module_name
"""
# An output file is still in use if another transform row or a file of its own (it was submitted) refers to it
_STILL_REFERENCED = """
    SELECT EXISTS (SELECT 1 FROM transforms WHERE transform_object_id = $1)
        OR EXISTS (SELECT 1 FROM files_enriched WHERE object_id = $1)
        OR EXISTS (SELECT 1 FROM files WHERE object_id = $1)
"""


async def replace_module_transforms(
    conn: asyncpg.Connection, object_id: UUID, module_name: str, transforms: Iterable
) -> list[UUID]:
    """Store `module_name`'s transforms for a file in place of the ones it stored before (call inside a transaction).

    Args:
        transforms: Transform models (type, object_id, metadata)

    Returns:
        Object IDs of replaced transforms that the new ones don't reuse: candidates for delete_unused_transform_files.
    """
    transforms = list(transforms)
    previous = {
        row["transform_object_id"] for row in await conn.fetch(_DELETE_MODULE_TRANSFORMS, object_id, module_name)
    }
    for transform in transforms:
        await conn.execute(
            _INSERT_TRANSFORM,
            object_id,
            transform.type,
            transform.object_id,
            helpers.jsonb_dumps(
                transform.metadata, column="transforms.metadata", object_id=object_id, module=module_name
            )
            if transform.metadata
            else None,
            module_name,
        )
    kept = {transform.object_id for transform in transforms}
    return [oid for oid in previous if oid not in kept]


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
) -> None:
    """Store a module's result in one transaction, then delete the transform files it replaced.

    Args:
        delete_uploads_on_failure: If the store fails, delete the transform files uploaded for this result: no row
            refers to them, so expiration would never find them, and they can hold recovered secrets. Only for a
            caller that will not store the same result again (a redelivered result needs its files).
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
            # After the rollback: a file that an earlier, committed result still refers to is kept
            await delete_unused_transform_files(pool, storage, uploaded)
        raise

    # Outside the transaction: the rows are committed, so a failed delete only leaves a file behind
    await delete_unused_transform_files(pool, storage, replaced_files)


async def delete_unused_transform_files(pool: asyncpg.Pool, storage, object_ids: Iterable[UUID]) -> None:
    """Best effort: delete replaced transforms' files from storage unless something still refers to them."""
    for object_id in object_ids:
        try:
            async with pool.acquire() as conn:
                if await conn.fetchval(_STILL_REFERENCED, object_id):
                    continue
            await storage.delete_object(object_id)
            logger.debug("Deleted a replaced transform's file", transform_object_id=object_id)
        except Exception as e:
            logger.warning("Could not delete a replaced transform's file", transform_object_id=object_id, error=str(e))
