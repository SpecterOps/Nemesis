"""tar members (plain, gzip, bzip2 or xz), in archive order.

**Position**: ``[header offset, ordinal]``: where the next member's header starts in the uncompressed tar stream,
and how many members come before it. A plain tar resumes by seeking to the header: no member data before the cursor
is read. A compressed tar can only be decompressed from its start, so resuming decompresses (and discards)
everything before the cursor again: O(position) per batch, O(n^2/batch) for the import. The job's deadline bounds
each batch; the coordinator can give compressed tars larger batches to cut the repeats. A plain tar resumed mid-way
loses a global pax header at its start (default attributes such as a shared mtime): members then show the times
their own headers give.

**Key**: ``tar:<header offset>`` (in the uncompressed stream).

As today, only regular files are extracted: links, devices and FIFOs are reported as unsafe types (today they were
skipped silently), and member names get the same checks as every format (tarfile's "data" filter is not needed:
nothing is written by a member's name).
"""

import shutil
import tarfile
from typing import IO, Any

from common.file_details import tar_member_details
from common.worker_contracts.archive import ArchiveFormat, MemberFailureReason

from ..cursor import CursorError
from ..engine import Action, ArchiveUnreadable, BatchContext
from ..members import Entry, Writable
from ..source import Source

COPY_CHUNK = 1024 * 1024
# gzip, bzip2, xz
_COMPRESSED_MAGIC = (b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00")


def looks_like_tar(file: IO[bytes]) -> bool:
    try:
        with tarfile.open(fileobj=file, mode="r:*"):
            return True
    except (tarfile.TarError, EOFError, OSError, ValueError):
        return False


def _compressed(file: IO[bytes]) -> bool:
    file.seek(0)
    head = file.read(6)
    file.seek(0)
    return head.startswith(_COMPRESSED_MAGIC)


def _position(value: Any) -> tuple[int, int]:
    if value is None:
        return 0, 0
    if (
        not isinstance(value, list)
        or len(value) != 2
        or not all(isinstance(v, int) and not isinstance(v, bool) and v >= 0 for v in value)
    ):
        raise CursorError("bad tar position")
    return value[0], value[1]


def _entry(tf: tarfile.TarFile, info: tarfile.TarInfo, ordinal: int) -> Entry:
    def write(dest: Writable, size: int) -> None:
        src = tf.extractfile(info)
        if src is None:
            return
        with src:
            shutil.copyfileobj(src, dest, COPY_CHUNK)

    return Entry(
        key=f"tar:{info.offset}",
        path=info.name,
        filter_path=info.name,
        size=int(info.size) if info.isreg() else 0,
        position=[info.offset, ordinal],
        is_dir=info.isdir(),
        is_regular=info.isreg(),
        details=tar_member_details(info),
        write=write,
    )


class TarFormat:
    kind = ArchiveFormat.TAR

    def run(self, ctx: BatchContext, source: Source, position: Any | None) -> Any | None:
        offset, ordinal = _position(position)
        file = source.file
        compressed = _compressed(file)
        try:
            if compressed:
                # A stream: members before the cursor are read through (decompressed) and skipped
                tf = tarfile.open(fileobj=file, mode="r|*")  # noqa: SIM115 - closed below, after the walk
            else:
                file.seek(offset)
                tf = tarfile.open(fileobj=file, mode="r:")  # noqa: SIM115 - closed below, after the walk
        except (tarfile.TarError, EOFError, OSError, ValueError) as e:
            if offset and not compressed:
                return None  # resumed exactly at the end of the archive
            raise ArchiveUnreadable(
                MemberFailureReason.CORRUPT, f"the tar can't be read ({type(e).__name__})"
            ) from None
        try:
            # A plain tar starts at the cursor's member; a compressed one at its first, skipping up to the cursor's
            index, skip = (0, ordinal) if compressed else (ordinal, 0)
            while True:
                try:
                    info = tf.next()
                except (tarfile.TarError, EOFError, OSError, ValueError) as e:
                    if (read_error := ctx.source_failed()) is not None:
                        raise ArchiveUnreadable(MemberFailureReason.OTHER, "reading the archive failed") from read_error
                    raise ArchiveUnreadable(
                        MemberFailureReason.CORRUPT, f"the tar is damaged after member {index} ({type(e).__name__})"
                    ) from None
                # Members already examined are not kept: memory stays flat however long the tar is
                tf.members.clear()  # ty: ignore[missing-attribute]  # set in TarFile.__init__
                if info is None:
                    return None
                if index < skip:
                    index += 1
                    if index % 1000 == 0 and ctx.deadline_passed():
                        # Out of time before reaching the cursor: the next batch starts from it again
                        ctx.stop_reason = "deadline"
                        return [offset, ordinal]
                    continue
                entry = _entry(tf, info, index)
                action = ctx.consider(entry)
                if action is Action.STOP:
                    return entry.position
                if action is Action.EXTRACT:
                    ctx.extract(entry)
                index += 1
        finally:
            tf.close()
