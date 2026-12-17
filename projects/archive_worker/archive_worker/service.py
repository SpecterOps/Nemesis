"""The worker's operations, each run under admission (admission.py) on its own threads: extraction batches and
listings take batch slots, interactive ZIP reads the interactive slot."""

import asyncio
import math
import threading
from pathlib import Path
from typing import IO, cast

from common.worker_contracts.archive import (
    ArchiveBatchInput,
    ArchiveBatchOutput,
    ZipListRequest,
    ZipListResponse,
    ZipReadRequest,
    ZipReadResponse,
)
from common.worker_contracts.module_run import ModuleRunInput, ModuleRunManifest

from . import zipread
from .admission import Admission
from .engine import BatchDeps, run_batch
from .listing import run_listing
from .ranged import RangedFile
from .settings import Settings
from .store import ObjectStore, SyncStore


class WorkerService:
    def __init__(self, store: ObjectStore, settings: Settings, admission: Admission) -> None:
        self.store = store
        self.settings = settings
        self.admission = admission

    def _deps(self) -> BatchDeps:
        s = self.settings
        return BatchDeps(
            sync=SyncStore(self.store, asyncio.get_running_loop()),
            scratch_root=Path(s.scratch_dir),
            claims_dir=Path(s.claims_dir),
            upload_concurrency=s.member_upload_concurrency,
            upload_window_bytes=s.member_upload_window_bytes,
            block_bytes=s.ranged_read_block_bytes,
            cached_blocks=s.ranged_read_cached_blocks,
            filter_match_seconds=s.filter_match_seconds,
        )

    async def extract_batch(self, job: ArchiveBatchInput) -> ArchiveBatchOutput:
        cancelled = threading.Event()
        try:
            return await self.admission.run_batch(run_batch, job, self._deps(), cancelled)
        except asyncio.CancelledError:
            cancelled.set()  # the batch's thread stops at its next member or write
            raise

    async def list_archive(self, job: ModuleRunInput) -> ModuleRunManifest:
        sync = SyncStore(self.store, asyncio.get_running_loop())
        project_id, object_id = job.job.project_id, job.file.object_id
        size = await self.store.size(project_id, object_id)

        def open_file() -> IO[bytes]:
            return cast(
                IO[bytes],
                RangedFile(
                    size,
                    lambda offset, length: sync.call(self.store.read_range(project_id, object_id, offset, length)),
                    self.settings.ranged_read_block_bytes,
                    self.settings.ranged_read_cached_blocks,
                ),
            )

        return await run_listing(job, self.store, self.admission.run_batch, open_file)

    def _zip_reader(self, sync: SyncStore, project_id, object_id, size: int) -> zipread.RangedReader:
        deadline = zipread.now() + self.settings.zip_call_seconds
        reader: zipread.RangedReader

        def fetch(offset: int, length: int) -> bytes:
            try:
                return sync.call(
                    self.store.read_range(project_id, object_id, offset, length),
                    timeout=max(deadline - zipread.now(), 0.1),
                )
            except TimeoutError:
                reader.check_time()
                raise reader.timed_out("Object storage took too long to answer.") from None

        reader = zipread.RangedReader(size, fetch, deadline, math.ceil(self.settings.zip_call_seconds))
        return reader

    async def zip_list(self, request: ZipListRequest) -> ZipListResponse:
        sync = SyncStore(self.store, asyncio.get_running_loop())
        size = await self.store.size(request.project_id, request.object_id)

        def call() -> ZipListResponse:
            reader = self._zip_reader(sync, request.project_id, request.object_id, size)
            return zipread.list_page(reader, request, self.settings.zip_max_archive_bytes)

        return await self.admission.run_interactive(call)

    async def zip_read(self, request: ZipReadRequest) -> ZipReadResponse:
        sync = SyncStore(self.store, asyncio.get_running_loop())
        size = await self.store.size(request.project_id, request.object_id)

        def call() -> ZipReadResponse:
            reader = self._zip_reader(sync, request.project_id, request.object_id, size)
            return zipread.read_member(reader, request, self.settings.zip_max_archive_bytes)

        return await self.admission.run_interactive(call)
