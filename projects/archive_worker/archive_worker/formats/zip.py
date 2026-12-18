"""ZIP members, in central-directory order.

**Position**: the index of the next central-directory entry. Resuming costs one read of the central directory (the
end record, then the directory itself, through ranged reads), never any member data before the cursor: a ZIP gives
random access to each member's local header.

**Key**: ``zip:<index>:<local header offset>``: two members may share a name, never an index.

Today's checks are kept: no unsafe names (BatchContext), encrypted members are reported, not extracted, and a
member is decompressed only up to its declared size (zipfile stops there and checks the CRC). New: a member whose
declared size is over the member limit, or whose ratio of declared to compressed size is over the bomb limit, is not
decompressed at all; symbolic links (Unix mode in the external attributes) are refused like other formats' links
instead of being extracted as a file holding the link's target; a central directory over MAX_ENTRIES entries or
MAX_DIRECTORY_BYTES is refused before it is parsed.
"""

import shutil
import stat
import zipfile
from typing import IO, Any

from common.data_issues import DataIssueKind, log_data_issue
from common.file_details import ZIP_CREATE_SYSTEM_UNIX, zip_member_details
from common.worker_contracts.archive import ArchiveFormat, MemberFailureReason

from ..cursor import CursorError
from ..engine import Action, ArchiveUnreadable, BatchContext
from ..members import Entry, Writable
from ..source import Source

# zipfile parses the whole central directory into memory for every batch
MAX_ENTRIES = 1_000_000
MAX_DIRECTORY_BYTES = 512 * 1024 * 1024
COPY_CHUNK = 1024 * 1024
ENCRYPTED_FLAG = 0x1
# The methods this Python's zipfile decompresses
SUPPORTED_METHODS = frozenset({zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA})
# zipfile's end-of-central-directory record fields (_ECD_ENTRIES_TOTAL, _ECD_SIZE)
_ECD_ENTRIES_TOTAL = 4
_ECD_SIZE = 5


def looks_like_zip(file: IO[bytes]) -> bool:
    return zipfile.is_zipfile(file)


def open_zip(file: IO[bytes]) -> zipfile.ZipFile:
    """FILE's archive with its central directory parsed, or ArchiveUnreadable."""
    try:
        endrec = zipfile._EndRecData(file)  # noqa: SLF001  # ty: ignore[missing-attribute]  # the record zipfile reads
    except (OSError, ValueError, EOFError):
        endrec = None
    if not endrec:
        raise ArchiveUnreadable(MemberFailureReason.CORRUPT, "not a ZIP archive (no end of central directory)")
    if int(endrec[_ECD_ENTRIES_TOTAL]) > MAX_ENTRIES or int(endrec[_ECD_SIZE]) > MAX_DIRECTORY_BYTES:
        raise ArchiveUnreadable(MemberFailureReason.UNSUPPORTED, "the ZIP's central directory is over the limits")
    file.seek(0)
    try:
        archive = zipfile.ZipFile(file)
    except (zipfile.BadZipFile, OSError, ValueError, EOFError, KeyError, IndexError) as e:
        raise ArchiveUnreadable(MemberFailureReason.CORRUPT, f"the ZIP can't be read ({type(e).__name__})") from None
    if len(archive.filelist) > MAX_ENTRIES:
        raise ArchiveUnreadable(MemberFailureReason.UNSUPPORTED, "the ZIP has too many members")
    return archive


def _is_regular(info: zipfile.ZipInfo) -> bool:
    if info.create_system != ZIP_CREATE_SYSTEM_UNIX:
        return True
    mode = info.external_attr >> 16
    return stat.S_IFMT(mode) in (0, stat.S_IFREG)


def zip_entry(archive: zipfile.ZipFile, index: int, info: zipfile.ZipInfo) -> Entry:
    def write(dest: Writable, size: int) -> None:
        with archive.open(info) as src:
            shutil.copyfileobj(src, dest, COPY_CHUNK)

    return Entry(
        key=f"zip:{index}:{info.header_offset}",
        path=info.filename,
        filter_path=info.filename,
        size=int(info.file_size),
        compressed_size=int(info.compress_size),
        position=index,
        is_dir=info.is_dir(),
        is_regular=_is_regular(info),
        encrypted=bool(info.flag_bits & ENCRYPTED_FLAG),
        unsupported=info.compress_type not in SUPPORTED_METHODS,
        details=zip_member_details(info),
        write=write,
    )


class ZipFormat:
    kind = ArchiveFormat.ZIP

    def run(self, ctx: BatchContext, source: Source, position: Any | None) -> Any | None:
        start = 0 if position is None else position
        if not isinstance(start, int) or isinstance(start, bool) or start < 0:
            raise CursorError("bad ZIP position")
        archive = open_zip(source.file)
        extracted = 0
        try:
            for index in range(start, len(archive.filelist)):
                entry = zip_entry(archive, index, archive.filelist[index])
                action = ctx.consider(entry)
                if action is Action.STOP:
                    return index
                if action is Action.EXTRACT:
                    ctx.extract(entry)
                    extracted += 1
            return None
        finally:
            archive.close()
            if extracted:
                # ZIP records local wall-clock times with no timezone; they are stored as UTC
                log_data_issue(
                    DataIssueKind.FILE_TIME_ASSUMED_UTC,
                    field="files.file_modification_time",
                    job_id=str(ctx.job.job.job_id),
                    files=extracted,
                )
