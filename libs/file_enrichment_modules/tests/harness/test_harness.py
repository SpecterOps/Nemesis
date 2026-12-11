"""Tests for the test harness infrastructure itself."""

import os
import tempfile

import pytest

from tests.harness.ids import TEST_PROJECT_ID, label_key, label_uuid

from .factories import FileEnrichedFactory
from .harness import ModuleTestHarness
from .mock_pool import MockAsyncpgPool, MockRecord
from .mock_storage import MockStorageMinio


class TestMockStorageMinio:
    """Tests for MockStorageMinio."""

    @pytest.mark.asyncio
    async def test_register_and_download_file(self):
        """Test registering a file and downloading it."""
        storage = MockStorageMinio()

        # Create a temp file
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"test content")
            temp_path = f.name

        try:
            storage.register_file("test-uuid", temp_path)

            async with storage.download("test-uuid", project_id=TEST_PROJECT_ID) as downloaded:
                with open(downloaded.name, "rb") as content_file:
                    content = content_file.read()
                assert content == b"test content"
        finally:
            os.unlink(temp_path)

    @pytest.mark.asyncio
    async def test_download_deletes_temp_file_on_exit(self):
        """download() is an async context manager whose temp file is gone afterwards, like StorageS3's."""
        storage = MockStorageMinio()
        new_id = await storage.upload(b"payload", project_id=TEST_PROJECT_ID)

        async with storage.download(str(new_id), project_id=TEST_PROJECT_ID) as downloaded:
            assert os.path.exists(downloaded.name)
            assert downloaded.read() == b"payload"
        assert not os.path.exists(downloaded.name)

    @pytest.mark.asyncio
    async def test_download_deletes_temp_file_when_body_raises(self):
        storage = MockStorageMinio()
        new_id = await storage.upload(b"payload", project_id=TEST_PROJECT_ID)

        with pytest.raises(RuntimeError):
            async with storage.download(str(new_id), project_id=TEST_PROJECT_ID) as downloaded:
                raise RuntimeError("parse failed")
        assert not os.path.exists(downloaded.name)

    @pytest.mark.asyncio
    async def test_download_tempfile_is_owned_by_caller(self):
        storage = MockStorageMinio()
        new_id = await storage.upload(b"payload", project_id=TEST_PROJECT_ID)

        temp_file = await storage.download_tempfile(str(new_id), delete=False, project_id=TEST_PROJECT_ID)
        try:
            temp_file.close()
            with open(temp_file.name, "rb") as f:
                assert f.read() == b"payload"
        finally:
            os.unlink(temp_file.name)

    @pytest.mark.asyncio
    async def test_download_stream_yields_chunks(self):
        storage = MockStorageMinio()
        new_id = await storage.upload(b"0123456789", project_id=TEST_PROJECT_ID)

        chunks = [
            chunk async for chunk in storage.download_stream(str(new_id), chunk_size=4, project_id=TEST_PROJECT_ID)
        ]
        assert chunks == [b"0123", b"4567", b"89"]

    @pytest.mark.asyncio
    async def test_download_bytes(self):
        """Test downloading raw bytes."""
        storage = MockStorageMinio()

        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"0123456789")
            temp_path = f.name

        try:
            storage.register_file("test-uuid", temp_path)

            # Full file
            assert await storage.download_bytes("test-uuid", project_id=TEST_PROJECT_ID) == b"0123456789"

            # With offset
            assert await storage.download_bytes("test-uuid", offset=5, project_id=TEST_PROJECT_ID) == b"56789"

            # With length
            assert await storage.download_bytes("test-uuid", length=5, project_id=TEST_PROJECT_ID) == b"01234"

            # With offset and length
            assert await storage.download_bytes("test-uuid", offset=2, length=3, project_id=TEST_PROJECT_ID) == b"234"
        finally:
            os.unlink(temp_path)

    @pytest.mark.asyncio
    async def test_upload_bytes(self):
        """Test uploading raw bytes."""
        storage = MockStorageMinio()

        file_uuid = await storage.upload(b"uploaded content", project_id=TEST_PROJECT_ID)

        # Should be able to download it back
        assert await storage.download_bytes(str(file_uuid), project_id=TEST_PROJECT_ID) == b"uploaded content"

    @pytest.mark.asyncio
    async def test_upload_file(self):
        """Test uploading a file by path."""
        storage = MockStorageMinio()

        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"file content")
            temp_path = f.name

        try:
            file_uuid = await storage.upload_file(temp_path, project_id=TEST_PROJECT_ID)

            # Should be able to download it back
            assert await storage.download_bytes(str(file_uuid), project_id=TEST_PROJECT_ID) == b"file content"
        finally:
            os.unlink(temp_path)

    @pytest.mark.asyncio
    async def test_check_file_exists(self):
        """Test checking if a file exists."""
        storage = MockStorageMinio()

        assert not await storage.check_file_exists("nonexistent", project_id=TEST_PROJECT_ID)

        storage._uploaded_files[label_key("exists")] = b"data"
        assert await storage.check_file_exists("exists", project_id=TEST_PROJECT_ID)

    @pytest.mark.asyncio
    async def test_file_not_found_raises(self):
        """Test that downloading non-existent file raises."""
        storage = MockStorageMinio()

        with pytest.raises(FileNotFoundError):
            async with storage.download("nonexistent", project_id=TEST_PROJECT_ID):
                pass

        with pytest.raises(FileNotFoundError):
            await storage.download_bytes("nonexistent", project_id=TEST_PROJECT_ID)


class TestMockAsyncpgPool:
    """Tests for MockAsyncpgPool."""

    @pytest.mark.asyncio
    async def test_register_and_fetchrow(self):
        """Test registering data and fetching it."""
        pool = MockAsyncpgPool()

        pool.register_file_enriched(
            "test-uuid",
            {
                "file_name": "test.exe",
                "size": 1024,
            },
        )

        row = await pool.fetchrow("SELECT * FROM files_enriched WHERE object_id = $1", "test-uuid")

        assert row is not None
        assert row["file_name"] == "test.exe"
        assert row["size"] == 1024
        # Should have default values for required fields
        assert row["object_id"] == label_uuid("test-uuid")
        assert row["agent_id"] == "test-agent"

    @pytest.mark.asyncio
    async def test_fetchrow_returns_none_for_unknown(self):
        """Test that fetchrow returns None for unknown IDs."""
        pool = MockAsyncpgPool()

        row = await pool.fetchrow("SELECT * FROM files_enriched WHERE object_id = $1", "unknown-uuid")

        assert row is None

    @pytest.mark.asyncio
    async def test_execute_log(self):
        """Test that queries are logged."""
        pool = MockAsyncpgPool()

        await pool.execute("INSERT INTO test VALUES ($1)", "value")
        await pool.fetchrow("SELECT * FROM test WHERE id = $1", "id")

        log = pool.get_execute_log()
        assert len(log) == 2
        assert log[0] == ("INSERT INTO test VALUES ($1)", ("value",))
        assert log[1] == ("SELECT * FROM test WHERE id = $1", ("id",))

    def test_mock_record_attribute_access(self):
        """Test that MockRecord supports attribute access."""
        record = MockRecord({"name": "test", "value": 42})

        assert record["name"] == "test"
        assert record.name == "test"
        assert record["value"] == 42
        assert record.value == 42

        with pytest.raises(AttributeError):
            _ = record.nonexistent


class TestFileEnrichedFactory:
    """Tests for FileEnrichedFactory."""

    def test_create_basic(self):
        """Test creating basic file_enriched data."""
        data = FileEnrichedFactory.create(
            object_id="test-id",
            file_name="test.bin",
            size=1024,
        )

        assert data["object_id"] == "test-id"
        assert data["file_name"] == "test.bin"
        assert data["size"] == 1024
        assert data["agent_id"] == "test-agent"
        assert data["hashes"] is not None

    def test_create_pe_file(self):
        """Test creating PE file data."""
        data = FileEnrichedFactory.create_pe_file(
            file_name="malware.exe",
            is_64bit=True,
        )

        assert data["file_name"] == "malware.exe"
        assert "PE32+" in data["magic_type"]
        assert data["mime_type"] == "application/x-dosexec"

    def test_create_plaintext_file(self):
        """Test creating plaintext file data."""
        data = FileEnrichedFactory.create_plaintext_file(
            file_name=".git-credentials",
        )

        assert data["file_name"] == ".git-credentials"
        assert data["is_plaintext"] is True
        assert data["mime_type"] == "text/plain"

    def test_create_container_file(self):
        """Test creating container file data."""
        data = FileEnrichedFactory.create_zip_file(
            file_name="archive.zip",
        )

        assert data["file_name"] == "archive.zip"
        assert data["is_container"] is True
        assert data["mime_type"] == "application/zip"

    def test_create_extracted_file(self):
        """Test creating extracted file data."""
        data = FileEnrichedFactory.create_extracted_file(
            file_name="inner.exe",
            originating_object_id="parent-uuid",
            nesting_level=2,
        )

        assert data["file_name"] == "inner.exe"
        assert data["originating_object_id"] == "parent-uuid"
        assert data["nesting_level"] == 2


class TestModuleTestHarness:
    """Tests for ModuleTestHarness."""

    @pytest.mark.asyncio
    async def test_register_file(self):
        """Test registering a file with the harness."""
        harness = ModuleTestHarness()

        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"test data")
            temp_path = f.name

        try:
            harness.register_file(
                object_id="test-uuid",
                local_path=temp_path,
                file_enriched=FileEnrichedFactory.create_pe_file(object_id="test-uuid"),
            )

            # Should be registered in storage
            assert await harness.storage.check_file_exists("test-uuid", project_id=TEST_PROJECT_ID)

            # Should be registered in pool
            assert label_key("test-uuid") in harness.pool._file_enriched_data
        finally:
            os.unlink(temp_path)

    def test_register_file_auto_metadata(self):
        """Test that harness auto-creates metadata if not provided."""
        harness = ModuleTestHarness()

        with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as f:
            f.write(b"test data")
            temp_path = f.name

        try:
            harness.register_file(
                object_id="test-uuid",
                local_path=temp_path,
            )

            # Should have auto-generated metadata
            data = harness.pool._file_enriched_data[label_key("test-uuid")]
            assert data["file_name"] == os.path.basename(temp_path)
            assert data["size"] == len(b"test data")
        finally:
            os.unlink(temp_path)

    @pytest.mark.asyncio
    async def test_register_file_bytes(self):
        """Test registering raw bytes with the harness."""
        harness = ModuleTestHarness()

        harness.register_file_bytes(
            object_id="test-uuid",
            data=b"binary data",
            file_enriched=FileEnrichedFactory.create(file_name="test.bin"),
        )

        # Should be accessible
        assert await harness.storage.download_bytes("test-uuid", project_id=TEST_PROJECT_ID) == b"binary data"
        assert label_key("test-uuid") in harness.pool._file_enriched_data

    @pytest.mark.asyncio
    async def test_clear(self):
        """Test clearing the harness."""
        harness = ModuleTestHarness()

        harness.register_file_bytes(
            object_id="test-uuid",
            data=b"data",
            file_enriched=FileEnrichedFactory.create(),
        )

        harness.clear()

        assert not await harness.storage.check_file_exists("test-uuid", project_id=TEST_PROJECT_ID)
        assert "test-uuid" not in harness.pool._file_enriched_data

    def test_create_module_sync_patches_storage_during_init(self):
        """Modules that build StorageMinio in __init__ must get the mock, not a Dapr-backed client."""
        import common.storage
        import file_enrichment_modules.container.analyzer as container_mod
        from file_enrichment_modules.container.analyzer import ContainerAnalyzer

        real_definition = common.storage.StorageMinio
        real_import_site = container_mod.StorageMinio
        harness = ModuleTestHarness()

        module = harness.create_module_sync(ContainerAnalyzer)

        assert module.storage is harness.storage
        assert module.asyncpg_pool is harness.pool
        # Patches are only active during construction
        assert common.storage.StorageMinio is real_definition
        assert container_mod.StorageMinio is real_import_site

    def test_create_module_sync_without_storage_import(self):
        """A module that never imported StorageMinio is created without patch errors."""

        class PlainModule:
            def __init__(self):
                self.asyncpg_pool = None

        harness = ModuleTestHarness()
        module = harness.create_module_sync(PlainModule)

        assert module.asyncpg_pool is harness.pool
        assert not hasattr(module, "storage")

    def test_create_module_sync_stops_patches_when_init_fails(self):
        """A failing constructor propagates and leaves StorageMinio unpatched."""
        import common.storage

        real_definition = common.storage.StorageMinio

        class BrokenModule:
            def __init__(self):
                raise RuntimeError("boom")

        with pytest.raises(RuntimeError, match="boom"):
            ModuleTestHarness().create_module_sync(BrokenModule)

        assert common.storage.StorageMinio is real_definition


class TestMockStorageNamesProjects:
    """Like StorageS3, the mock requires every call to name its project."""

    @pytest.mark.asyncio
    async def test_a_call_without_a_project_is_refused(self):
        storage = MockStorageMinio()
        with pytest.raises(TypeError):
            await storage.upload(b"x")  # ty: ignore[missing-argument]
        with pytest.raises(ValueError, match="project_id"):
            await storage.upload(b"x", project_id="alpha")  # ty: ignore[invalid-argument-type]

    @pytest.mark.asyncio
    async def test_uploads_record_their_project(self):
        storage = MockStorageMinio()
        alpha = label_uuid("alpha")
        new_id = await storage.upload(b"x", project_id=alpha)
        assert storage.object_project_ids[str(new_id)] == alpha
        assert storage.project_ids_used == {alpha}
