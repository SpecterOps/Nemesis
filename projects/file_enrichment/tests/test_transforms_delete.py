"""Replaced transforms' files are deleted from their file's project (where they are stored)."""

from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest

ALPHA, BETA = uuid4(), uuid4()

with patch("common.storage.StorageS3", MagicMock()):
    from file_enrichment import transforms_store


class FakePool:
    def __init__(self, referenced=False, project_id=ALPHA):
        self.referenced = referenced
        self.project_id = project_id

    def acquire(self):
        pool = self

        class Conn:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

            async def fetchval(self, query, *args):
                return pool.referenced

        return Conn()

    async def fetchval(self, query, *args):
        return self.project_id


@pytest.mark.asyncio
async def test_unused_files_are_deleted_in_the_files_project():
    storage = MagicMock(delete_object=AsyncMock())
    old = uuid4()
    await transforms_store.delete_unused_transform_files(FakePool(), storage, [old], ALPHA)
    storage.delete_object.assert_awaited_once_with(old, project_id=ALPHA)


@pytest.mark.asyncio
async def test_files_still_referenced_are_kept():
    storage = MagicMock(delete_object=AsyncMock())
    await transforms_store.delete_unused_transform_files(FakePool(referenced=True), storage, [uuid4()], ALPHA)
    storage.delete_object.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_failed_delete_is_not_raised():
    storage = MagicMock(delete_object=AsyncMock(side_effect=RuntimeError("closed")))
    await transforms_store.delete_unused_transform_files(FakePool(), storage, [uuid4()], ALPHA)


@pytest.mark.asyncio
async def test_file_project_reads_the_files_project_id():
    assert await transforms_store.file_project_id(FakePool(project_id=BETA), uuid4()) == BETA
    with pytest.raises(LookupError):
        await transforms_store.file_project_id(FakePool(project_id=None), uuid4())
