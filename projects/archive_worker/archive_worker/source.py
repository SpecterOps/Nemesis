"""The archive a batch reads: a stored object (read in ranges from object storage) or a file the folder watcher
claimed on the mounted intake (read in place, under the claims folder only)."""

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, TYPE_CHECKING, cast

from common.worker_contracts.archive import ArchiveBatchInput, MountedClaimSource, StoredObjectSource

from .ranged import RangedFile

if TYPE_CHECKING:
    from .engine import BatchDeps


class ClaimNotFound(Exception):
    """The claimed file is missing, not a regular file, or resolves outside the claims folder."""


@dataclass
class Source:
    file: IO[bytes]
    size: int
    # The file on disk when there is one (a mounted claim): The Sleuth Kit then opens it itself
    local_path: str | None = None
    _errors: list[BaseException] = field(default_factory=list)

    def failed(self) -> BaseException | None:
        """The first failure to read the archive's bytes, if any. Parsers can turn it into their own error (The
        Sleuth Kit reports any failed read as an I/O error), so the batch checks this before blaming the archive."""
        return self._errors[0] if self._errors else None

    def close(self) -> None:
        self.file.close()


def claim_path(claims_dir: Path, relative: str) -> Path:
    """RELATIVE (validated as plain components by the contract) under CLAIMS_DIR, refusing anything that resolves
    outside it (a symlink planted in the intake)."""
    base = claims_dir.resolve()
    path = (base / relative).resolve()
    if base not in path.parents or not path.is_file():
        raise ClaimNotFound("the claimed file is not a regular file under the claims folder")
    return path


def open_source(job: ArchiveBatchInput, deps: "BatchDeps") -> Source:
    source = job.source
    if isinstance(source, MountedClaimSource):
        path = claim_path(deps.claims_dir, source.claim_path)
        file = open(path, "rb")  # noqa: SIM115 - the Source owns it
        return Source(file=file, size=os.fstat(file.fileno()).st_size, local_path=str(path))
    if not isinstance(source, StoredObjectSource):
        raise TypeError("unknown archive source")
    project_id, object_id = job.job.project_id, source.object_id
    size = deps.sync.call(deps.sync.store.size(project_id, object_id))
    errors: list[BaseException] = []

    def fetch(offset: int, length: int) -> bytes:
        try:
            return deps.sync.call(deps.sync.store.read_range(project_id, object_id, offset, length))
        except Exception as e:
            errors.append(e)
            raise

    # RangedFile is a RawIOBase, which the IO[bytes] protocol doesn't name; the parsers only seek, tell and read
    file = cast(IO[bytes], RangedFile(size, fetch, deps.block_bytes, deps.cached_blocks))
    return Source(file=file, size=size, _errors=errors)
