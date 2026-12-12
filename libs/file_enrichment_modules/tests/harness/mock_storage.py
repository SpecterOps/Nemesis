"""Mock StorageS3 implementation for standalone testing."""

import os
import shutil
import tempfile
import uuid
from collections.abc import AsyncGenerator, AsyncIterator
from contextlib import asynccontextmanager

from .ids import label_key


class MockStorageS3:
    """Mock implementation of StorageS3 for testing without S3 storage.

    Provides the same (async) interface as the real StorageS3 but stores files
    locally in a temporary directory.

    Usage:
        storage = MockStorageS3()

        # Register a local file to be downloadable by object_id
        storage.register_file("uuid-1234", "/path/to/local/file.bin")

        # Download yields a temp file handle, deleted on exit (every call names the project id, as with StorageS3)
        async with storage.download("uuid-1234", project_id=TEST_PROJECT_ID) as f:
            content = f.read()

        # Upload returns a UUID
        new_id = await storage.upload(b"some bytes", project_id=TEST_PROJECT_ID)
        new_id = await storage.upload_file("/path/to/file", project_id=TEST_PROJECT_ID)
    """

    def __init__(self, data_download_dir: str | None = None):
        """Initialize mock storage.

        Args:
            data_download_dir: Optional directory for temp files. If not provided,
                               uses system temp directory.
        """
        self._registered_files: dict[str, str] = {}  # object_id -> local_path
        self._uploaded_files: dict[str, bytes] = {}  # object_id -> bytes
        self._upload_paths: dict[str, str] = {}  # object_id -> original_path
        self.data_download_dir = data_download_dir or tempfile.gettempdir()
        self.bucket_name = "test-files"
        # Like StorageS3, every call names its project id: the projects named, and each upload's project
        self.project_ids_used: set[uuid.UUID] = set()
        self.object_project_ids: dict[str, uuid.UUID] = {}

    def _note(self, project_id: uuid.UUID) -> None:
        """StorageS3 keys and encrypts every object by its project: a call must name it by id."""
        if not isinstance(project_id, uuid.UUID):
            raise ValueError("a storage call must name its project_id (a UUID)")
        self.project_ids_used.add(project_id)

    def register_file(self, object_id: str, local_path: str) -> None:
        """Register a local file to be accessible via object_id.

        Args:
            object_id: The UUID that will be used to reference this file
            local_path: Path to the actual file on disk
        """
        if not os.path.exists(local_path):
            raise FileNotFoundError(f"Cannot register non-existent file: {local_path}")
        self._registered_files[label_key(object_id)] = local_path

    @asynccontextmanager
    async def download(
        self, file_uuid: str, *, project_id: uuid.UUID
    ) -> AsyncGenerator[tempfile._TemporaryFileWrapper]:
        """The file in a temporary file for the duration of the `async with` block, like StorageS3.download."""
        self._note(project_id)
        temp_file = self._download(file_uuid, delete=True)
        try:
            yield temp_file
        finally:
            temp_file.close()

    async def download_tempfile(
        self, file_uuid: str, delete: bool = True, *, project_id: uuid.UUID
    ) -> tempfile._TemporaryFileWrapper:
        """A temporary file the caller owns, like StorageS3.download_tempfile."""
        self._note(project_id)
        return self._download(file_uuid, delete)

    def _download(self, file_uuid: str, delete: bool = True) -> tempfile._TemporaryFileWrapper:
        """Download a file by UUID, returning a temporary file handle.

        Args:
            file_uuid: The UUID of the file to download
            delete: Whether to auto-delete the temp file when closed

        Returns:
            A NamedTemporaryFile containing the file contents
        """
        # Check registered files first
        if label_key(file_uuid) in self._registered_files:
            source_path = self._registered_files[label_key(file_uuid)]
        elif label_key(file_uuid) in self._uploaded_files:
            # Create temp file from uploaded bytes
            temp_file = tempfile.NamedTemporaryFile(  # noqa: SIM115 - returned to the caller, like StorageS3.download_tempfile
                dir=self.data_download_dir,
                delete=delete,
            )
            temp_file.write(self._uploaded_files[label_key(file_uuid)])
            temp_file.flush()
            temp_file.seek(0)
            return temp_file
        elif label_key(file_uuid) in self._upload_paths:
            source_path = self._upload_paths[label_key(file_uuid)]
        else:
            raise FileNotFoundError(f"No file registered for UUID: {file_uuid}")

        # Copy the file to a temporary location
        temp_file = tempfile.NamedTemporaryFile(  # noqa: SIM115 - returned to the caller, like StorageS3.download_tempfile
            dir=self.data_download_dir,
            delete=delete,
        )
        shutil.copyfile(source_path, temp_file.name)
        return temp_file

    async def download_bytes(self, file_uuid: str, offset: int = 0, length: int = 0, *, project_id: uuid.UUID) -> bytes:
        """Download raw bytes from a file.

        Args:
            file_uuid: The UUID of the file
            offset: Byte offset to start reading from
            length: Number of bytes to read (0 = all remaining)

        Returns:
            The requested bytes from the file
        """
        self._note(project_id)
        # Check uploaded bytes first
        if label_key(file_uuid) in self._uploaded_files:
            data = self._uploaded_files[label_key(file_uuid)]
            if length > 0:
                return data[offset : offset + length]
            return data[offset:]

        # Check registered files
        if label_key(file_uuid) in self._registered_files:
            source_path = self._registered_files[label_key(file_uuid)]
        elif label_key(file_uuid) in self._upload_paths:
            source_path = self._upload_paths[label_key(file_uuid)]
        else:
            raise FileNotFoundError(f"No file registered for UUID: {file_uuid}")

        with open(source_path, "rb") as f:
            if offset > 0:
                f.seek(offset)
            if length > 0:
                return f.read(length)
            return f.read()

    async def download_stream(
        self, file_uuid: str, chunk_size: int = 1024 * 1024, *, project_id: uuid.UUID
    ) -> AsyncIterator[bytes]:
        """Stream a file in chunks.

        Args:
            file_uuid: The UUID of the file
            chunk_size: Size of chunks to yield

        Yields:
            Chunks of file data
        """
        self._note(project_id)
        if label_key(file_uuid) in self._uploaded_files:
            data = self._uploaded_files[label_key(file_uuid)]
            for i in range(0, len(data), chunk_size):
                yield data[i : i + chunk_size]
            return

        if label_key(file_uuid) in self._registered_files:
            source_path = self._registered_files[label_key(file_uuid)]
        elif label_key(file_uuid) in self._upload_paths:
            source_path = self._upload_paths[label_key(file_uuid)]
        else:
            raise FileNotFoundError(f"No file registered for UUID: {file_uuid}")

        with open(source_path, "rb") as f:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                yield chunk

    async def upload_file(self, file_path: str, *, project_id: uuid.UUID) -> uuid.UUID:
        """Upload a file and return its UUID.

        Args:
            file_path: Path to the file to upload

        Returns:
            UUID assigned to the uploaded file
        """
        self._note(project_id)
        file_uuid = uuid.uuid4()
        self.object_project_ids[str(file_uuid)] = project_id
        self._upload_paths[str(file_uuid)] = file_path
        return file_uuid

    async def upload(self, data: bytes, *, project_id: uuid.UUID) -> uuid.UUID:
        """Upload raw bytes and return their UUID.

        Args:
            data: Bytes to upload

        Returns:
            UUID assigned to the uploaded data
        """
        self._note(project_id)
        file_uuid = uuid.uuid4()
        self.object_project_ids[str(file_uuid)] = project_id
        self._uploaded_files[str(file_uuid)] = data
        return file_uuid

    async def check_file_exists(self, object_name: str, *, project_id: uuid.UUID) -> bool:
        """Check if a file exists in storage.

        Args:
            object_name: The object ID to check

        Returns:
            True if the file exists, False otherwise
        """
        self._note(project_id)
        return (
            label_key(object_name) in self._registered_files
            or label_key(object_name) in self._uploaded_files
            or label_key(object_name) in self._upload_paths
        )

    async def get_object_stats(self, object_name: str, *, project_id: uuid.UUID) -> dict:
        """Get stats about an object (mock implementation).

        Args:
            object_name: The object ID

        Returns:
            Dict with basic stats (size)
        """
        self._note(project_id)
        if label_key(object_name) in self._uploaded_files:
            return {"size": len(self._uploaded_files[label_key(object_name)])}

        if label_key(object_name) in self._registered_files:
            path = self._registered_files[label_key(object_name)]
        elif label_key(object_name) in self._upload_paths:
            path = self._upload_paths[label_key(object_name)]
        else:
            raise FileNotFoundError(f"No file found for: {object_name}")

        return {"size": os.path.getsize(path)}

    async def delete_object(self, object_id: str, *, project_id: uuid.UUID) -> bool:
        """Delete an object from mock storage.

        Args:
            object_id: The object to delete

        Returns:
            True if deleted, False if not found
        """
        self._note(project_id)
        deleted = False
        if label_key(object_id) in self._registered_files:
            del self._registered_files[label_key(object_id)]
            deleted = True
        if label_key(object_id) in self._uploaded_files:
            del self._uploaded_files[label_key(object_id)]
            deleted = True
        if label_key(object_id) in self._upload_paths:
            del self._upload_paths[label_key(object_id)]
            deleted = True
        return deleted

    def get_uploaded_files(self) -> dict[str, bytes]:
        """Get all files uploaded during testing (for assertions).

        Returns:
            Dict mapping object_id to bytes for in-memory uploads
        """
        return self._uploaded_files.copy()

    def get_uploaded_paths(self) -> dict[str, str]:
        """Get all file paths uploaded during testing (for assertions).

        Returns:
            Dict mapping object_id to original file path
        """
        return self._upload_paths.copy()

    def clear(self) -> None:
        """Clear all registered and uploaded files."""
        self._registered_files.clear()
        self._uploaded_files.clear()
        self._upload_paths.clear()


# Backward-compatibility alias
MockStorageMinio = MockStorageS3
