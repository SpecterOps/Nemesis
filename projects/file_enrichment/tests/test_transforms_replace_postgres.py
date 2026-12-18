"""Running a module again replaces its transforms instead of duplicating them, against a real Postgres.

Opt-in: NEMESIS_TEST_POSTGRES_DSN (see tests/test_findings_idempotent_postgres.py).
"""

import os
import uuid
from unittest.mock import AsyncMock, MagicMock, patch

import asyncpg
import pytest
import pytest_asyncio
from common.models import EnrichmentResult, Transform

with patch("common.storage.StorageS3", MagicMock()):
    import file_enrichment.activities.enrichment_modules as enrichment_modules
    import file_enrichment.global_vars as global_vars
    import file_enrichment.transforms_store as transforms_store

PROJECT_ID = uuid.UUID("00000000-0000-0000-0000-0000000000f3")
DSN = os.getenv("NEMESIS_TEST_POSTGRES_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="NEMESIS_TEST_POSTGRES_DSN not set")
# The service's own login role for the code under test (NEMESIS_TEST_POSTGRES_SERVICE_DSN); the owner's when not given
SERVICE_DSN = os.getenv("NEMESIS_TEST_POSTGRES_SERVICE_DSN") or DSN


async def add_file(pool, object_id):
    async with pool.acquire() as conn:
        await conn.execute(
            "INSERT INTO projects (id, name) VALUES ('00000000-0000-0000-0000-0000000000f3', 'transforms-test') ON CONFLICT DO NOTHING"
        )
        await conn.execute(
            "INSERT INTO files_enriched (object_id, agent_id, source, project_id, timestamp, path, file_name,"
            " size, magic_type, mime_type, is_plaintext, is_container, hashes)"
            " VALUES ($1, 'a', 'host://x', '00000000-0000-0000-0000-0000000000f3', now(), '/x/a', 'a', 1,"
            " 'text', 'text/plain', true, false, $2)",
            object_id,
            '{"md5": "0", "sha1": "0", "sha256": "0"}',
        )


@pytest_asyncio.fixture
async def env(monkeypatch):
    pool = await asyncpg.create_pool(DSN, min_size=1, max_size=4)
    storage = MagicMock(delete_object=AsyncMock())
    service = await asyncpg.create_pool(SERVICE_DSN, min_size=1, max_size=4)
    monkeypatch.setattr(global_vars, "asyncpg_pool", service)
    monkeypatch.setattr(global_vars, "storage", storage)
    object_id = uuid.uuid4()
    await add_file(pool, object_id)
    yield pool, storage, object_id
    async with pool.acquire() as conn:
        await conn.execute("DELETE FROM files_enriched WHERE project_id = '00000000-0000-0000-0000-0000000000f3'")
    await service.close()
    await pool.close()


def result(module: str, *transform_ids: uuid.UUID) -> EnrichmentResult:
    transforms = [
        Transform(type="displayable_parsed", object_id=t, metadata={"file_name": "x.md"}) for t in transform_ids
    ]
    return EnrichmentResult(module_name=module, results={"ok": True}, transforms=transforms)


async def transform_ids(pool, object_id, module=None):
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            "SELECT transform_object_id FROM transforms WHERE object_id = $1 AND ($2::text IS NULL OR module_name = $2)",
            object_id,
            module,
        )
    return {r["transform_object_id"] for r in rows}


@pytest.mark.asyncio
async def test_rerun_replaces_the_modules_transforms_and_deletes_the_old_file(env):
    pool, storage, object_id = env
    first, second = uuid.uuid4(), uuid.uuid4()
    await enrichment_modules.store_enrichment_results(object_id, "mod_a", result("mod_a", first), PROJECT_ID)
    await enrichment_modules.store_enrichment_results(
        object_id, "mod_a", result("mod_a", second), PROJECT_ID
    )  # replay / re-run
    assert await transform_ids(pool, object_id) == {second}
    storage.delete_object.assert_awaited_once_with(first, project_id=PROJECT_ID)


@pytest.mark.asyncio
async def test_other_modules_transforms_are_untouched(env):
    pool, _storage, object_id = env
    a, b, a2 = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    await enrichment_modules.store_enrichment_results(object_id, "mod_a", result("mod_a", a), PROJECT_ID)
    await enrichment_modules.store_enrichment_results(object_id, "mod_b", result("mod_b", b), PROJECT_ID)
    await enrichment_modules.store_enrichment_results(object_id, "mod_a", result("mod_a", a2), PROJECT_ID)
    assert await transform_ids(pool, object_id, "mod_b") == {b}
    assert await transform_ids(pool, object_id, "mod_a") == {a2}


@pytest.mark.asyncio
async def test_same_output_kept_and_files_still_in_use_are_not_deleted(env):
    pool, storage, object_id = env
    kept, published = uuid.uuid4(), uuid.uuid4()
    await enrichment_modules.store_enrichment_results(object_id, "mod_a", result("mod_a", kept, published), PROJECT_ID)
    await add_file(pool, published)  # this output was also submitted as a file of its own
    await enrichment_modules.store_enrichment_results(object_id, "mod_a", result("mod_a", kept), PROJECT_ID)
    assert await transform_ids(pool, object_id) == {kept}
    storage.delete_object.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_failed_file_delete_does_not_fail_the_store(env):
    pool, storage, object_id = env
    storage.delete_object.side_effect = RuntimeError("seaweedfs down")
    await enrichment_modules.store_enrichment_results(object_id, "mod_a", result("mod_a", uuid.uuid4()), PROJECT_ID)
    new = uuid.uuid4()
    await enrichment_modules.store_enrichment_results(object_id, "mod_a", result("mod_a", new), PROJECT_ID)
    assert await transform_ids(pool, object_id) == {new}


@pytest.mark.asyncio
async def test_failed_store_deletes_the_new_upload_but_keeps_committed_files(env, monkeypatch):
    pool, storage, object_id = env
    kept, orphan = uuid.uuid4(), uuid.uuid4()
    await enrichment_modules.store_enrichment_results(object_id, "mod_a", result("mod_a", kept), PROJECT_ID)

    async def fail_after_writing(conn, *args):
        await real_store(conn, *args)
        raise RuntimeError("simulated write failure")

    real_store = transforms_store.store_enrichment_result
    monkeypatch.setattr(transforms_store, "store_enrichment_result", fail_after_writing)
    with pytest.raises(RuntimeError, match="simulated write failure"):
        await enrichment_modules.store_enrichment_results(object_id, "mod_a", result("mod_a", kept, orphan), PROJECT_ID)

    assert await transform_ids(pool, object_id) == {kept}  # rolled back to the committed result
    storage.delete_object.assert_awaited_once_with(orphan, project_id=PROJECT_ID)
