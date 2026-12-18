"""Files in a disk image's filesystems (The Sleuth Kit through pytsk3), in a depth-first walk of each filesystem.

The filesystems are found as today (web_api.large_containers.DDImageContainerExtractor): one at offset 0 (a bare
volume), else one per allocated partition of the partition table (MBR, GPT, ...). With several, member paths start
with ``partition<n>``. Only regular, non-empty files are extracted; other entries (links, devices) are skipped as
before. The walk now refuses to enter a directory that is already one of its ancestors (a damaged or crafted
filesystem can loop), and stops MAX_DIR_DEPTH directories deep (reported as unsupported): the cursor has to fit.

**Position**: ``[filesystem index, [i0, i1, ..., ik]]``: enter entry i0 of the root directory, then entry i1 of
that, ..., and resume at entry ik of the last. Resuming reopens the image and the directories on that path and
skips their entries before the cursor (directory listings only, no file data): O(depth x directory size).

**Key**: ``tsk:<filesystem index>:<directory inode>:<entry index>:<inode>``: two hard links to one file are two
entries; the path is not part of it.

A stored image is read through ranged reads (pytsk3's external image type), so a batch fetches only the
filesystem's metadata and the files it extracts; a mounted claim is opened by path, so formats The Sleuth Kit opens
by name keep working as today.
"""

import posixpath
from typing import Any

import pytsk3
from common.file_details import tsk_meta_details
from common.logger import get_logger
from common.worker_contracts.archive import ArchiveFormat, MemberFailureReason

from ..cursor import CursorError
from ..engine import Action, ArchiveUnreadable, BatchCancelled, BatchContext, SourceReadFailed, StagingError
from ..members import Entry, Writable
from ..source import Source

logger = get_logger(__name__)

READ_CHUNK = 1024 * 1024
MAX_DIR_DEPTH = 64
_PASS_THROUGH = (BatchCancelled, StagingError, SourceReadFailed)


class _RangedImage(pytsk3.Img_Info):
    """An image The Sleuth Kit reads through a Python file (the stored archive's ranged reads)."""

    def __init__(self, file: Any, size: int) -> None:
        self._file = file
        self._size = size
        super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

    def close(self) -> None:
        pass

    def read(self, offset: int, size: int) -> bytes:
        self._file.seek(offset)
        return self._file.read(size)

    def get_size(self) -> int:
        return self._size


def _is_allocated_partition(part: Any) -> bool:
    flags: Any = getattr(part, "flags", None)
    try:
        return bool(int(flags) & int(pytsk3.TSK_VS_PART_FLAG_ALLOC))
    except (TypeError, ValueError):
        return flags == pytsk3.TSK_VS_PART_FLAG_ALLOC


def open_filesystems(image: Any) -> list[tuple[str, Any]]:
    """(path prefix, FS_Info) for every readable filesystem: at offset 0, else in each allocated partition. The prefix
    is "" with one filesystem, else "partition<addr>". Raises ArchiveUnreadable when there is none."""
    try:
        return [("", pytsk3.FS_Info(image, offset=0))]
    except Exception as e:  # noqa: BLE001 - pytsk3 raises IOError and others
        logger.info("No filesystem at offset 0, trying a partition table", error=type(e).__name__)
    try:
        volume = pytsk3.Volume_Info(image)
    except Exception:  # noqa: BLE001
        # Nothing here says it is a disk image at all: the coordinator tells this apart from a damaged archive
        raise ArchiveUnreadable(
            MemberFailureReason.NOT_AN_ARCHIVE, "neither a filesystem nor a partition table was found"
        ) from None
    block_size = volume.info.block_size
    filesystems: list[tuple[str, Any]] = []
    for part in volume:
        if not _is_allocated_partition(part):
            continue
        try:
            filesystems.append((f"partition{part.addr}", pytsk3.FS_Info(image, offset=part.start * block_size)))
        except Exception as e:  # noqa: BLE001
            logger.info("Could not open the filesystem of a partition", partition=part.addr, error=type(e).__name__)
    if not filesystems:
        raise ArchiveUnreadable(MemberFailureReason.UNSUPPORTED, "no readable filesystem in any allocated partition")
    if len(filesystems) == 1:
        return [("", filesystems[0][1])]
    return filesystems


def _position(value: Any) -> tuple[int, list[int]]:
    if value is None:
        return 0, [0]
    ok = (
        isinstance(value, list)
        and len(value) == 2
        and isinstance(value[0], int)
        and value[0] >= 0
        and isinstance(value[1], list)
        and 1 <= len(value[1]) <= MAX_DIR_DEPTH
        and all(isinstance(i, int) and not isinstance(i, bool) and i >= 0 for i in value[1])
    )
    if not ok:
        raise CursorError("bad disk image position")
    return value[0], list(value[1])


def _write_entry(entry: Any, file_size: int):
    def write(dest: Writable, size: int) -> None:
        offset = 0
        while offset < file_size:
            chunk = entry.read_random(offset, min(READ_CHUNK, file_size - offset))
            if not chunk:
                break
            dest.write(chunk)
            offset += len(chunk)

    return write


class _Walk:
    def __init__(self, ctx: BatchContext, fs_index: int, prefix: str) -> None:
        self.ctx = ctx
        self.fs_index = fs_index
        self.prefix = prefix

    def directory(
        self, directory: Any, dir_inode: int, path: str, stack: list[int], resume: list[int], ancestors: frozenset
    ) -> list[int] | None:
        """Walk DIRECTORY (at PATH, entered through the entry indices STACK) from entry RESUME[0], descending into that
        entry with RESUME[1:] when there is more. Returns the position the batch stopped at, or None."""
        start = resume[0] if resume else 0
        descend_at = start if len(resume) > 1 else None
        for index, entry in enumerate(directory):
            if index < start:
                continue
            try:
                name_bytes = entry.info.name.name
                meta = entry.info.meta
                if name_bytes in (b".", b"..") or meta is None or not hasattr(meta, "type"):
                    continue
                name = name_bytes.decode("utf-8", errors="replace")
                file_path = posixpath.join(path, name) if path else name
                kind, inode, size = meta.type, int(meta.addr), int(meta.size)
            except _PASS_THROUGH:
                raise
            except Exception:  # noqa: BLE001, S112 - an entry TSK can't describe is skipped, as before
                logger.debug("Directory entry not readable", exc_info=True)
                continue

            if kind == pytsk3.TSK_FS_META_TYPE_DIR:
                if inode in ancestors:
                    continue  # a loop back to a directory being walked
                if len(stack) + 2 > MAX_DIR_DEPTH:
                    self.ctx.fail_path(self._member_path(file_path), MemberFailureReason.UNSUPPORTED, "nested too deep")
                    continue
                try:
                    sub = entry.as_directory()
                except _PASS_THROUGH:
                    raise
                except Exception:  # noqa: BLE001, S112 - some directories can't be opened, as before
                    logger.debug("Directory not accessible", exc_info=True)
                    continue
                sub_resume = resume[1:] if descend_at == index else []
                stop = self.directory(sub, inode, file_path, [*stack, index], sub_resume, ancestors | {inode})
                if stop is not None:
                    return stop
            elif kind == pytsk3.TSK_FS_META_TYPE_REG:
                member = Entry(
                    key=f"tsk:{self.fs_index}:{dir_inode}:{index}:{inode}",
                    path=self._member_path(file_path),
                    filter_path=file_path,
                    size=size,
                    position=[self.fs_index, [*stack, index]],
                    details=tsk_meta_details(meta),
                    write=_write_entry(entry, size),
                )
                action = self.ctx.consider(member)
                if action is Action.STOP:
                    return member.position
                if action is Action.EXTRACT:
                    self.ctx.extract(member)
        return None

    def _member_path(self, file_path: str) -> str:
        return posixpath.join(self.prefix, file_path) if self.prefix else file_path


class DiskImageFormat:
    kind = ArchiveFormat.DISK_IMAGE

    def run(self, ctx: BatchContext, source: Source, position: Any | None) -> Any | None:
        fs_start, resume = _position(position)
        try:
            if source.local_path is not None:
                image = pytsk3.Img_Info(source.local_path)
            else:
                image = _RangedImage(source.file, source.size)
        except Exception:  # noqa: BLE001
            raise ArchiveUnreadable(MemberFailureReason.CORRUPT, "the disk image can't be opened") from None
        filesystems = open_filesystems(image)
        roots = []
        for prefix, fs in filesystems:
            try:
                roots.append(fs.open_dir(path="/"))
            except Exception:  # noqa: BLE001
                roots.append(None)
                logger.info("Could not open a filesystem's root directory", partition=prefix or None)
        if all(root is None for root in roots):
            raise ArchiveUnreadable(MemberFailureReason.CORRUPT, "no filesystem's root directory can be read")
        for fs_index in range(fs_start, len(filesystems)):
            prefix, fs = filesystems[fs_index]
            root = roots[fs_index]
            first = fs_index == fs_start
            if root is None:
                # Reported by the batch that reaches the filesystem first, not again by one resuming inside it
                if not first or resume == [0]:
                    ctx.fail_path(prefix or "/", MemberFailureReason.CORRUPT, "the filesystem's root can't be read")
                continue
            root_inode = int(fs.info.root_inum)
            walk = _Walk(ctx, fs_index, prefix)
            stop = walk.directory(root, root_inode, "", [], resume if first else [0], frozenset({root_inode}))
            if stop is not None:
                return stop
        return None
