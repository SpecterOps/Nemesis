"""A result that could not be stored does not leave its uploaded transform files behind."""

import asyncio
import uuid
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, MagicMock, call, patch

import pytest
from common.models import EnrichmentResult, Transform

with patch("common.storage.StorageS3", MagicMock()):
    import file_enrichment.activities.enrichment_modules as enrichment_modules
    import file_enrichment.global_vars as global_vars
    import file_enrichment.transforms_store as transforms_store

PROJECT_ID = uuid.uuid4()


class FakePool:
    """acquire() yields a connection whose transaction() records whether it committed."""

    def __init__(self, still_referenced=()):
        self.still_referenced = set(still_referenced)
        self.committed = False
        self.conn = MagicMock(fetchval=AsyncMock(side_effect=self._is_referenced))
        self.conn.transaction = self._transaction

    async def _is_referenced(self, _query, object_id):
        return object_id in self.still_referenced

    @asynccontextmanager
    async def _transaction(self):
        yield
        self.committed = True

    @asynccontextmanager
    async def acquire(self):
        yield self.conn


def result(*transform_ids: uuid.UUID) -> EnrichmentResult:
    transforms = [Transform(type="displayable_parsed", object_id=t) for t in transform_ids]
    return EnrichmentResult(module_name="mod_a", results={"ok": True}, transforms=transforms)


@pytest.fixture
def env(monkeypatch):
    def setup(pool, store):
        storage = MagicMock(delete_object=AsyncMock())
        monkeypatch.setattr(global_vars, "asyncpg_pool", pool)
        monkeypatch.setattr(global_vars, "storage", storage)
        monkeypatch.setattr(transforms_store, "store_enrichment_result", store)
        return storage

    return setup


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [RuntimeError("database down"), asyncio.CancelledError()])
async def test_failed_store_deletes_uploaded_transforms_and_reraises(env, error):
    pool = FakePool()
    storage = env(pool, AsyncMock(side_effect=error))
    first, second = uuid.uuid4(), uuid.uuid4()

    with pytest.raises(type(error)):
        await enrichment_modules.store_enrichment_results(uuid.uuid4(), "mod_a", result(first, second), PROJECT_ID)

    assert pool.committed is False
    assert storage.delete_object.await_args_list == [
        call(first, project_id=PROJECT_ID),
        call(second, project_id=PROJECT_ID),
    ]


@pytest.mark.asyncio
async def test_failed_store_keeps_a_file_that_a_committed_row_still_uses(env):
    reused, new = uuid.uuid4(), uuid.uuid4()
    storage = env(FakePool(still_referenced=[reused]), AsyncMock(side_effect=RuntimeError("database down")))

    with pytest.raises(RuntimeError):
        await enrichment_modules.store_enrichment_results(uuid.uuid4(), "mod_a", result(reused, new), PROJECT_ID)

    storage.delete_object.assert_awaited_once_with(new, project_id=PROJECT_ID)


@pytest.mark.asyncio
async def test_failed_cleanup_does_not_hide_the_store_error(env):
    storage = env(FakePool(), AsyncMock(side_effect=RuntimeError("database down")))
    storage.delete_object.side_effect = OSError("storage down")

    with pytest.raises(RuntimeError, match="database down"):
        await enrichment_modules.store_enrichment_results(uuid.uuid4(), "mod_a", result(uuid.uuid4()), PROJECT_ID)


@pytest.mark.asyncio
async def test_failed_store_without_transforms_only_reraises(env):
    storage = env(FakePool(), AsyncMock(side_effect=RuntimeError("database down")))

    with pytest.raises(RuntimeError):
        await enrichment_modules.store_enrichment_results(uuid.uuid4(), "mod_a", result(), PROJECT_ID)

    storage.delete_object.assert_not_awaited()


@pytest.mark.asyncio
async def test_successful_store_deletes_only_replaced_files(env):
    pool = FakePool()
    replaced, new = uuid.uuid4(), uuid.uuid4()
    storage = env(pool, AsyncMock(return_value=[replaced]))

    await enrichment_modules.store_enrichment_results(uuid.uuid4(), "mod_a", result(new), PROJECT_ID)

    assert pool.committed is True
    storage.delete_object.assert_awaited_once_with(replaced, project_id=PROJECT_ID)


@pytest.mark.asyncio
async def test_caller_that_may_store_the_result_again_keeps_its_uploads(env):
    pool = FakePool()
    storage = env(pool, AsyncMock(side_effect=RuntimeError("database down")))

    with pytest.raises(RuntimeError, match="database down"):
        await transforms_store.store_result(
            pool, storage, uuid.uuid4(), "mod_a", result(uuid.uuid4()), delete_uploads_on_failure=False
        )

    storage.delete_object.assert_not_awaited()
