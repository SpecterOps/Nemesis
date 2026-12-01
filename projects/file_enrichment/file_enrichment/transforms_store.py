"""Storing a module's transforms so that running it again replaces them instead of adding duplicates.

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

logger = get_logger(__name__)

_DELETE_MODULE_TRANSFORMS = """
    DELETE FROM transforms WHERE object_id = $1 AND module_name = $2
    RETURNING transform_object_id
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


async def delete_unused_transform_files(pool: asyncpg.Pool, storage, object_ids: Iterable[UUID]) -> None:
    """Best effort: delete replaced transforms' files from storage unless something still refers to them."""
    for object_id in object_ids:
        try:
            async with pool.acquire() as conn:
                if await conn.fetchval(_STILL_REFERENCED, object_id):
                    continue
            await asyncio.to_thread(storage.delete_object, object_id)
            logger.debug("Deleted a replaced transform's file", transform_object_id=object_id)
        except Exception as e:
            logger.warning("Could not delete a replaced transform's file", transform_object_id=object_id, error=str(e))
