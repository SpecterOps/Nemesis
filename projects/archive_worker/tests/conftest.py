"""Shared fakes: an in-memory object store, and builders for extraction batches."""

import asyncio
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest

# The worker reads its settings at import in places; keep the tests away from real services
os.environ.setdefault("S3_ACCESS_KEY", "test")
os.environ.setdefault("S3_SECRET_KEY", "test")

from archive_worker.engine import BatchDeps, run_batch  # noqa: E402
from archive_worker.store import ObjectMissing, SyncStore  # noqa: E402
from common.worker_contracts.archive import ArchiveBatchInput, ArchiveBatchOutput, StoredObjectSource  # noqa: E402
from common.worker_contracts.identity import WorkerActivity  # noqa: E402
from common.worker_contracts.jobs import JobEnvelope  # noqa: E402

PROJECT = UUID("11111111-1111-4111-8111-111111111111")
ARCHIVE = UUID("22222222-2222-4222-8222-222222222222")
IMPORT = UUID("33333333-3333-4333-8333-333333333333")
FAR = datetime.now(UTC) + timedelta(days=1)


class FakeStore:
    """Objects by (project, object id) in memory; counts reads and writes."""

    def __init__(self) -> None:
        self.objects: dict[tuple[UUID, UUID], bytes] = {}
        self.puts: list[UUID] = []
        self.ranged_reads = 0
        self.fail_reads = False
        self.fail_puts = False

    def add(self, data: bytes, object_id: UUID = ARCHIVE, project_id: UUID = PROJECT) -> UUID:
        self.objects[(project_id, object_id)] = data
        return object_id

    def get(self, object_id: UUID, project_id: UUID = PROJECT) -> bytes:
        return self.objects[(project_id, object_id)]

    async def size(self, project_id: UUID, object_id: UUID) -> int:
        if (project_id, object_id) not in self.objects:
            raise ObjectMissing(str(object_id))
        return len(self.objects[(project_id, object_id)])

    async def read_range(self, project_id: UUID, object_id: UUID, offset: int, length: int) -> bytes:
        if self.fail_reads:
            raise ConnectionError("store unreachable")
        self.ranged_reads += 1
        return self.objects[(project_id, object_id)][offset : offset + length]

    async def read_small(self, project_id: UUID, object_id: UUID, max_bytes: int) -> bytes | None:
        data = self.objects.get((project_id, object_id))
        if data is not None and len(data) > max_bytes:
            raise ValueError("too large")
        return data

    async def put_file(self, project_id: UUID, object_id: UUID, path: str) -> None:
        if self.fail_puts:
            raise ConnectionError("store unreachable")
        self.objects[(project_id, object_id)] = Path(path).read_bytes()
        self.puts.append(object_id)

    async def put_bytes(self, project_id: UUID, object_id: UUID, data: bytes) -> None:
        if self.fail_puts:
            raise ConnectionError("store unreachable")
        self.objects[(project_id, object_id)] = data
        self.puts.append(object_id)


@pytest.fixture
def store() -> FakeStore:
    return FakeStore()


def make_job(
    sequence: int = 0, cursor: str | None = None, deadline: datetime = FAR, **fields: Any
) -> ArchiveBatchInput:
    job = JobEnvelope.create(
        workflow_id="import.wf",
        activity=WorkerActivity.EXTRACT_ARCHIVE_BATCH,
        project_id=PROJECT,
        object_id=fields.pop("object_id", ARCHIVE),
        deadline=deadline,
        sequence=sequence,
    )
    values: dict[str, Any] = {
        "job": job,
        "import_id": IMPORT,
        "source": StoredObjectSource(object_id=job.object_id or ARCHIVE),
        "cursor": cursor,
        "max_members": 100,
        "max_bytes": 10**9,
    }
    return ArchiveBatchInput(**(values | fields))


class Runner:
    """Runs batches on a worker thread against the fake store, as the activity does."""

    def __init__(self, store: FakeStore, tmp_path: Path) -> None:
        self.store = store
        self.scratch = tmp_path / "scratch"
        self.claims = tmp_path / "claims"
        self.claims.mkdir()
        self.now = None

    async def batch(self, job: ArchiveBatchInput, **deps: Any) -> ArchiveBatchOutput:
        sync = SyncStore(self.store, asyncio.get_running_loop())
        options: dict[str, Any] = {"sync": sync, "scratch_root": self.scratch, "claims_dir": self.claims}
        if self.now is not None:
            options["now"] = self.now
        return await asyncio.to_thread(run_batch, job, BatchDeps(**(options | deps)))

    async def import_all(self, batch_members: int = 100, batch_bytes: int = 10**9, **fields: Any):
        """Every batch of an import, in order: (outputs, members across batches)."""
        outputs = []
        job = make_job(max_members=batch_members, max_bytes=batch_bytes, **fields)
        while True:
            out = await self.batch(job)
            outputs.append(out)
            if out.done:
                return outputs, [m for o in outputs for m in o.members]
            job = job.next_batch(out, deadline=FAR)


@pytest.fixture
def runner(store, tmp_path) -> Runner:
    return Runner(store, tmp_path)
