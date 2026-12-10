"""Replaced transforms' files are deleted from their file's project (where they are stored)."""

from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest

with patch("common.storage.StorageS3", MagicMock()):
    from file_enrichment import transforms_store


class FakePool:
    def __init__(self, referenced=False, project="alpha"):
        self.referenced = referenced
        self.project = project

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
        return self.project


@pytest.mark.asyncio
async def test_unused_files_are_deleted_in_the_files_project():
    storage = MagicMock(delete_object=AsyncMock())
    old = uuid4()
    await transforms_store.delete_unused_transform_files(FakePool(), storage, [old], "alpha")
    storage.delete_object.assert_awaited_once_with(old, project="alpha")


@pytest.mark.asyncio
async def test_files_still_referenced_are_kept():
    storage = MagicMock(delete_object=AsyncMock())
    await transforms_store.delete_unused_transform_files(FakePool(referenced=True), storage, [uuid4()], "alpha")
    storage.delete_object.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_failed_delete_is_not_raised():
    storage = MagicMock(delete_object=AsyncMock(side_effect=RuntimeError("closed")))
    await transforms_store.delete_unused_transform_files(FakePool(), storage, [uuid4()], "alpha")


@pytest.mark.asyncio
async def test_file_project_reads_the_files_project():
    assert await transforms_store.file_project(FakePool(project="beta"), uuid4()) == "beta"
    with pytest.raises(LookupError):
        await transforms_store.file_project(FakePool(project=None), uuid4())
