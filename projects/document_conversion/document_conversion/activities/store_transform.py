"""Storage and publishing activities."""

import document_conversion.global_vars as global_vars
from common.helpers import as_uuid, jsonb_dumps
from common.logger import get_logger
from common.workflows.setup import workflow_activity

logger = get_logger(__name__)


@workflow_activity
async def store_transform(ctx, activity_input):
    """Store transform data in PostgreSQL."""
    assert global_vars.asyncpg_pool is not None, "asyncpg_pool must be initialized"

    try:
        object_id = as_uuid(activity_input["object_id"])
        transform = activity_input["transform"]
        transform_type = transform["type"]

        async with global_vars.asyncpg_pool.acquire() as conn:
            await conn.execute(
                """
                INSERT INTO transforms (object_id, type, transform_object_id, metadata, module_name)
                VALUES ($1, $2, $3, $4, 'document_conversion')
                -- A replayed store activity stores the same output again: keep one row
                ON CONFLICT (object_id, transform_object_id) DO NOTHING
            """,
                object_id,
                transform["type"],
                as_uuid(transform["object_id"]),
                jsonb_dumps(transform["metadata"], column="transforms.metadata", object_id=object_id)
                if transform.get("metadata")
                else None,
            )

        logger.debug(f"Stored {transform_type} transform", object_id=object_id)
    except Exception:
        logger.exception(
            message="Error storing transform",
            object_id=activity_input.get("object_id"),
            transform_type=(activity_input.get("transform") or {}).get("type"),
        )
        raise
