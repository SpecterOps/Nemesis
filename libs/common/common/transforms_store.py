"""A module's transforms replace what it stored before, and replaced output files are deleted once nothing refers to
them. Shared by file_enrichment (asyncpg) and web-api's MCP add_transform (psycopg), so both follow one rule.

A transform row records the module (or MCP caller namespace) that made it, `module_name`. Storing that module's
transforms for a file deletes its earlier rows for the file first, so a re-run never leaves duplicate tabs; the
output files of the deleted rows that the new rows don't reuse are returned, to be deleted from storage after the
transaction commits unless something still refers to them (another transform row, or a file of its own: the output
was submitted).

Two twins of each function, run against the same test cases (libs/common/tests/test_transforms_store.py):
`replace_module_transforms` / `delete_unused_transform_files` take an asyncpg connection and pool,
`replace_module_transforms_psycopg` / `delete_unused_transform_files_psycopg` a psycopg connection and a function that
opens one. Through web-api's caller-scoped pool (row-level security) the "still referenced" check sees only the rows
of the caller's projects.
"""

import asyncio
from collections.abc import Callable, Iterable
from contextlib import AbstractContextManager
from typing import Any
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

# The same statements for psycopg (its placeholders)
_DELETE_MODULE_TRANSFORMS_PG = """
    DELETE FROM transforms WHERE object_id = %(object_id)s AND module_name = %(module_name)s
    RETURNING transform_object_id
"""
_INSERT_TRANSFORM_PG = """
    INSERT INTO transforms (object_id, type, transform_object_id, metadata, module_name)
    VALUES (%(object_id)s, %(type)s, %(transform_object_id)s, %(metadata)s::jsonb, %(module_name)s)
    ON CONFLICT (object_id, transform_object_id)
    DO UPDATE SET type = EXCLUDED.type, metadata = EXCLUDED.metadata, module_name = EXCLUDED.module_name
"""
_STILL_REFERENCED_PG = """
    SELECT EXISTS (SELECT 1 FROM transforms WHERE transform_object_id = %(id)s)
        OR EXISTS (SELECT 1 FROM files_enriched WHERE object_id = %(id)s)
        OR EXISTS (SELECT 1 FROM files WHERE object_id = %(id)s)
"""


def _metadata(transform: Any, object_id: UUID, module_name: str) -> str | None:
    return (
        helpers.jsonb_dumps(transform.metadata, column="transforms.metadata", object_id=object_id, module=module_name)
        if transform.metadata
        else None
    )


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
            _metadata(transform, object_id, module_name),
            module_name,
        )
    kept = {transform.object_id for transform in transforms}
    return [oid for oid in previous if oid not in kept]


async def file_project_id(pool: asyncpg.Pool, object_id: UUID) -> UUID:
    """The id of a file's project (its files_enriched row). LookupError when the file has none."""
    project_id = await pool.fetchval("SELECT project_id FROM files_enriched WHERE object_id = $1", object_id)
    if project_id is None:
        raise LookupError("the file has no files_enriched row")
    return project_id


async def delete_unused_transform_files(
    pool: asyncpg.Pool, storage, object_ids: Iterable[UUID], project_id: UUID
) -> None:
    """Best effort: delete replaced transforms' files (stored in project PROJECT_ID, their file's) from storage unless something
    still refers to them."""
    for object_id in object_ids:
        try:
            async with pool.acquire() as conn:
                if await conn.fetchval(_STILL_REFERENCED, object_id):
                    continue
            await storage.delete_object(object_id, project_id=project_id)
            logger.debug("Deleted a replaced transform's file", transform_object_id=object_id)
        except Exception as e:
            logger.warning(
                "Could not delete a replaced transform's file", transform_object_id=object_id, error=type(e).__name__
            )


# --- the psycopg twins (web-api) ------------------------------------------------------------------------------------


def replace_module_transforms_psycopg(conn: Any, object_id: UUID, module_name: str, transforms: Iterable) -> list[UUID]:
    """replace_module_transforms on a psycopg connection (call inside its transaction; blocking)."""
    transforms = list(transforms)
    with conn.cursor() as cur:
        cur.execute(_DELETE_MODULE_TRANSFORMS_PG, {"object_id": object_id, "module_name": module_name})
        previous = {row[0] for row in cur.fetchall()}
        for transform in transforms:
            cur.execute(
                _INSERT_TRANSFORM_PG,
                {
                    "object_id": object_id,
                    "type": transform.type,
                    "transform_object_id": transform.object_id,
                    "metadata": _metadata(transform, object_id, module_name),
                    "module_name": module_name,
                },
            )
    kept = {transform.object_id for transform in transforms}
    return [oid for oid in previous if oid not in kept]


def _still_referenced_psycopg(connect: Callable[[], AbstractContextManager[Any]], object_id: UUID) -> bool:
    with connect() as conn, conn.cursor() as cur:
        cur.execute(_STILL_REFERENCED_PG, {"id": object_id})
        row = cur.fetchone()
    return bool(row and row[0])


async def delete_unused_transform_files_psycopg(
    connect: Callable[[], AbstractContextManager[Any]], storage, object_ids: Iterable[UUID], project_id: UUID
) -> None:
    """delete_unused_transform_files with psycopg: CONNECT opens one transaction (a pool's `connection`); its
    blocking check runs on a worker thread. The files are stored in project PROJECT_ID (their file's)."""
    for object_id in object_ids:
        try:
            if await asyncio.to_thread(_still_referenced_psycopg, connect, object_id):
                continue
            await storage.delete_object(object_id, project_id=project_id)
            logger.debug("Deleted a replaced transform's file", transform_object_id=object_id)
        except Exception as e:
            logger.warning(
                "Could not delete a replaced transform's file", transform_object_id=object_id, error=type(e).__name__
            )
