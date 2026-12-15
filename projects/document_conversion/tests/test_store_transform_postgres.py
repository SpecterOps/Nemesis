"""A replayed store_transform activity keeps one transforms row (opt-in: NEMESIS_TEST_POSTGRES_DSN)."""

import inspect
import os
import uuid
from unittest.mock import MagicMock, patch

import asyncpg
import pytest

with patch("common.storage.StorageS3", MagicMock()):
    import document_conversion.global_vars as global_vars
    from document_conversion.activities.store_transform import store_transform

DSN = os.getenv("NEMESIS_TEST_POSTGRES_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="NEMESIS_TEST_POSTGRES_DSN not set")
# The service's own login role for the code under test (NEMESIS_TEST_POSTGRES_SERVICE_DSN); the owner's when not given
SERVICE_DSN = os.getenv("NEMESIS_TEST_POSTGRES_SERVICE_DSN") or DSN


@pytest.mark.asyncio
async def test_replayed_store_keeps_one_row(monkeypatch):
    pool = await asyncpg.create_pool(DSN, min_size=1, max_size=2)
    service = await asyncpg.create_pool(SERVICE_DSN, min_size=1, max_size=2)
    monkeypatch.setattr(global_vars, "asyncpg_pool", service)
    object_id, transform_id = uuid.uuid4(), uuid.uuid4()
    try:
        async with pool.acquire() as conn:
            await conn.execute(
                "INSERT INTO projects (id, name) VALUES ('00000000-0000-0000-0000-0000000000d1', 'docconv-test') ON CONFLICT DO NOTHING"
            )
            await conn.execute(
                "INSERT INTO files_enriched (object_id, agent_id, source, project_id, timestamp, path,"
                " file_name, size, magic_type, mime_type, is_plaintext, is_container, hashes)"
                " VALUES ($1, 'a', 'host://x', '00000000-0000-0000-0000-0000000000d1', now(), '/x/a.docx', 'a.docx', 1, 'doc',"
                " 'application/msword', false, false, $2)",
                object_id,
                '{"md5": "0", "sha1": "0", "sha256": "0"}',
            )
        activity = inspect.unwrap(store_transform)
        payload = {
            "object_id": str(object_id),
            "transform": {"type": "extracted_text", "object_id": str(transform_id), "metadata": {"file_name": "a.txt"}},
        }
        await activity(None, payload)
        await activity(None, payload)  # the activity is replayed
        async with pool.acquire() as conn:
            rows = await conn.fetch("SELECT module_name FROM transforms WHERE object_id = $1", object_id)
        assert [r["module_name"] for r in rows] == ["document_conversion"]
    finally:
        async with pool.acquire() as conn:
            await conn.execute("DELETE FROM files_enriched WHERE project_id = '00000000-0000-0000-0000-0000000000d1'")
        await service.close()
        await pool.close()
