"""7z members, in the order of the archive's file list.

**Position**: the index of the next file in the list. The header (file list, sizes, which folder holds which file)
is read for every batch. A 7z stores files in folders (solid blocks) that decompress only from their start, so
resuming costs: nothing for the folders before the cursor (py7zr seeks past folders without a target), but every
file before the cursor *in the folder that holds it* is decompressed again and discarded. A non-solid archive (a
folder per file) resumes for free; a fully solid one (one folder) costs a batch the decompression of everything
before its cursor, so its import as a whole decompresses O(n^2/batch) bytes. The job's deadline bounds each batch;
the coordinator can give solid 7z imports larger batches (max_members, max_bytes) to cut the repeats.

**Key**: ``7z:<index>``.

Today's 7z extraction refused the whole archive when any entry was a link, not a regular file, or had an unsafe
name. Here such members are reported one by one (UNSAFE_TYPE, UNSAFE_PATH) and the rest extracted: nothing is
written by a member's name, so one bad name no longer needs to stop the archive. Members of encrypted folders are
reported as encrypted; encrypted headers make the archive unreadable.

py7zr pushes data into writers rather than letting the caller pull a member: the batch decides from the header
which members it takes, registers a writer for each (by file id, so duplicate names are fine), and lets py7zr's
extraction worker decompress them in order. The deadline is checked as each member's writer opens.
"""

from typing import IO, Any

import py7zr
from common.file_details import sevenzip_member_details
from common.worker_contracts.archive import ArchiveFormat, MemberFailureReason
from py7zr.compressor import SupportedMethods
from py7zr.exceptions import PasswordRequired, UnsupportedCompressionMethodError
from py7zr.io import MemIO, Py7zIO, WriterFactory

from ..cursor import CursorError
from ..engine import Action, ArchiveUnreadable, BatchContext, MemberSink, SourceReadFailed, StagingError
from ..members import Entry, MemberError
from ..source import Source

SIGNATURE = b"7z\xbc\xaf\x27\x1c"


def looks_like_7z(file: IO[bytes]) -> bool:
    return file.read(len(SIGNATURE)) == SIGNATURE


class _DeadlineStop(Exception):
    def __init__(self, entry: Entry) -> None:
        super().__init__("deadline")
        self.entry = entry


class _MemberWriter(Py7zIO):
    """py7zr's writer for one member: its bytes go to the member's slot; ``close`` (called only when the member
    decompressed and its CRC matched) stages it."""

    def __init__(self, run: "_Run", entry: Entry) -> None:
        self.run = run
        self.entry = entry
        self.sink: MemberSink = run.ctx.open_slot(entry)
        run.open_writer = self

    def write(self, s: bytes | bytearray) -> int:
        return self.sink.write(s)

    def read(self, size: int | None = None) -> bytes:
        return b""

    def seek(self, offset: int, whence: int = 0) -> int:
        return 0

    def flush(self) -> None:
        pass

    def size(self) -> int:
        return self.sink.written

    def close(self) -> None:
        self.run.open_writer = None
        self.run.ctx.finish_slot(self.entry, self.sink)
        self.run.done.add(self.entry.position)


class _Factory(WriterFactory):
    def __init__(self, run: "_Run", entry: Entry) -> None:
        self.run = run
        self.entry = entry

    def create(self, filename: str) -> Py7zIO:
        if self.run.ctx.deadline_passed():
            raise _DeadlineStop(self.entry)
        self.run.started.add(self.entry.position)
        return _MemberWriter(self.run, self.entry)


class _Run:
    def __init__(self, ctx: BatchContext) -> None:
        self.ctx = ctx
        self.open_writer: _MemberWriter | None = None
        self.started: set[int] = set()
        self.done: set[int] = set()


def _open(file: IO[bytes]) -> py7zr.SevenZipFile:
    file.seek(0)
    try:
        return py7zr.SevenZipFile(file)
    except PasswordRequired:
        raise ArchiveUnreadable(MemberFailureReason.ENCRYPTED, "the 7z's header is encrypted") from None
    except UnsupportedCompressionMethodError:
        raise ArchiveUnreadable(MemberFailureReason.UNSUPPORTED, "the 7z uses a method that can't be read") from None
    except Exception as e:  # noqa: BLE001 - py7zr raises many types for a damaged header
        raise ArchiveUnreadable(MemberFailureReason.CORRUPT, f"the 7z can't be read ({type(e).__name__})") from None


def _entry(index: int, file: Any, encrypted: bool) -> Entry:
    written = file.lastwritetime
    return Entry(
        key=f"7z:{index}",
        path=file.filename,
        filter_path=file.filename,
        size=int(file.uncompressed or 0),
        compressed_size=file.compressed if file.folder is not None and len(file.folder.files or []) == 1 else None,
        position=index,
        is_dir=file.is_directory,
        is_regular=file.is_file and not (file.is_symlink or file.is_junction or file.is_socket),
        encrypted=encrypted,
        details=sevenzip_member_details(written.as_datetime() if written is not None else None),
    )


class SevenZipFormat:
    kind = ArchiveFormat.SEVEN_ZIP

    def run(self, ctx: BatchContext, source: Source, position: Any | None) -> Any | None:
        start = 0 if position is None else position
        if not isinstance(start, int) or isinstance(start, bool) or start < 0:
            raise CursorError("bad 7z position")
        archive = _open(source.file)
        try:
            files = list(archive.files)
            encrypted: set[int] = set()
            if archive.needs_password():
                encrypted = {
                    i
                    for i, f in enumerate(files)
                    if f.folder is not None and SupportedMethods.needs_password(f.folder.coders)
                }
        finally:
            archive.close()

        selected: list[Entry] = []
        stop_at: int | None = None
        for index in range(start, len(files)):
            entry = _entry(index, files[index], index in encrypted)
            action = ctx.consider(entry)
            if action is Action.STOP:
                stop_at = index
                break
            if action is Action.EXTRACT:
                selected.append(entry)

        run = _Run(ctx)
        pending = selected
        while pending:
            try:
                self._extract(source, pending, run)
                break
            except _DeadlineStop as stop:
                ctx.stop_at_deadline(stop.entry)
                return stop.entry.position
            except (StagingError, SourceReadFailed):
                raise
            except Exception as e:  # noqa: BLE001 - a damaged folder: that member fails, the rest are tried again
                failed = self._fail_current(ctx, run, pending, e)
            pending = [e for e in pending if e.position > failed.position]
        return stop_at

    @staticmethod
    def _fail_current(ctx: BatchContext, run: _Run, pending: list[Entry], error: Exception) -> Entry:
        """Count the member an error stopped py7zr in: the one being written, else the first not yet started (its
        folder failed while files before it were decompressed). Returns it."""
        writer, run.open_writer = run.open_writer, None
        if writer is not None:
            ctx.abandon(writer.entry, writer.sink, error)
            return writer.entry
        failed = next((e for e in pending if e.position not in run.done), None)
        if failed is None:  # every member was staged before the error
            return pending[-1]
        if (read_error := ctx.source_failed()) is not None:
            raise SourceReadFailed("reading the archive failed") from read_error
        if isinstance(error, MemberError):
            ctx.fail(failed, error.reason, str(error))
        elif isinstance(error, UnsupportedCompressionMethodError):
            ctx.fail(failed, MemberFailureReason.UNSUPPORTED, "compression method not supported")
        else:
            ctx.fail(failed, MemberFailureReason.CORRUPT, f"could not be read ({type(error).__name__})")
        return failed

    @staticmethod
    def _extract(source: Source, pending: list[Entry], run: _Run) -> None:
        """Decompress PENDING (in file-list order) into their slots, in one pass of py7zr's extraction worker. A
        fresh archive object each time: the worker keeps state from an earlier, failed pass."""
        archive = _open(source.file)
        try:
            targets = {e.position: e for e in pending}
            for index, file in enumerate(archive.files):
                entry = targets.get(index)
                if entry is not None:
                    # Registered by file id, never by name: two members may share one
                    archive.worker.register_filelike(file.id, MemIO(file.filename, _Factory(run, entry)))
            archive.worker.extract(archive.fp, None, parallel=False)
        finally:
            archive.close()
