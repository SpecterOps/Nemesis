"""Object storage calls for activities, kept off the shared event loop (StorageS3 is synchronous)."""

import asyncio
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from typing import Any
from uuid import UUID


@asynccontextmanager
async def downloaded(storage: Any, object_id: UUID) -> AsyncGenerator[Any]:
    """`storage.download(object_id)` as an async context manager: the download, and deleting the temp file after
    (tens of milliseconds for a file of a few hundred MB), run on a thread."""
    download = await asyncio.to_thread(storage.download, object_id)
    temp_file = download.__enter__()
    try:
        yield temp_file
    finally:
        await asyncio.to_thread(download.__exit__, None, None, None)
