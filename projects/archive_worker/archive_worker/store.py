"""What the worker does with object storage: read a stored archive in ranges, and write objects at the IDs the
coordinator derived for the job (common.worker_contracts.identity). It never lists, deletes or picks an ID itself.

The parsers are blocking and run on worker threads; SyncStore lets them call the async store on the event loop.
"""

import asyncio
from collections.abc import Coroutine
from typing import Any, Protocol
from uuid import UUID

from common.object_keys import NoObjectKeyError
from common.storage import StorageS3
from minio.error import S3Error


class ObjectMissing(Exception):
    """The object (or its project's key) does not exist."""


class ObjectStore(Protocol):
    async def size(self, project_id: UUID, object_id: UUID) -> int:
        """The object's size; ObjectMissing when there is none."""
        ...

    async def read_range(self, project_id: UUID, object_id: UUID, offset: int, length: int) -> bytes: ...

    async def read_small(self, project_id: UUID, object_id: UUID, max_bytes: int) -> bytes | None:
        """The whole object when it exists and is at most MAX_BYTES long, None when it doesn't exist; a larger one
        raises ValueError."""
        ...

    async def put_file(self, project_id: UUID, object_id: UUID, path: str) -> None: ...

    async def put_bytes(self, project_id: UUID, object_id: UUID, data: bytes) -> None: ...


class S3ObjectStore:
    """ObjectStore over common.storage (the project's prefix and key)."""

    def __init__(self, storage: StorageS3) -> None:
        self._storage = storage

    async def size(self, project_id: UUID, object_id: UUID) -> int:
        try:
            stats = await self._storage.get_object_stats(object_id, project_id=project_id)
        except NoObjectKeyError:
            raise ObjectMissing from None
        except S3Error as e:
            if e.code in ("NoSuchKey", "NoSuchBucket"):
                raise ObjectMissing from None
            raise
        return int(stats.size or 0)

    async def read_range(self, project_id: UUID, object_id: UUID, offset: int, length: int) -> bytes:
        if length <= 0:
            return b""
        return await self._storage.download_bytes(object_id, offset, length, project_id=project_id)

    async def read_small(self, project_id: UUID, object_id: UUID, max_bytes: int) -> bytes | None:
        try:
            size = await self.size(project_id, object_id)
        except ObjectMissing:
            return None
        if size > max_bytes:
            raise ValueError(f"object is over {max_bytes} bytes")
        return await self.read_range(project_id, object_id, 0, size) if size else b""

    async def put_file(self, project_id: UUID, object_id: UUID, path: str) -> None:
        await self._storage.upload_file(path, project_id=project_id, object_id=object_id)

    async def put_bytes(self, project_id: UUID, object_id: UUID, data: bytes) -> None:
        await self._storage.upload(data, project_id=project_id, object_id=object_id)


class SyncStore:
    """The store's calls from a worker thread, run on LOOP (the app's event loop, where the store's client lives)."""

    def __init__(self, store: ObjectStore, loop: asyncio.AbstractEventLoop) -> None:
        self.store = store
        self.loop = loop

    def call[T](self, coro: Coroutine[Any, Any, T], timeout: float | None = None) -> T:
        future = asyncio.run_coroutine_threadsafe(coro, self.loop)
        try:
            return future.result(timeout)
        except BaseException:
            future.cancel()
            raise

    def submit[T](self, coro: Coroutine[Any, Any, T]):
        """Start CORO on the loop and return its concurrent.futures.Future."""
        return asyncio.run_coroutine_threadsafe(coro, self.loop)
