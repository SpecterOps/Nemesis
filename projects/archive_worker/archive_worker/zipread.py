"""Interactive ZIP reads for MCP (common.worker_contracts.archive: ZipListRequest, ZipReadRequest): a page of a
stored ZIP's member listing, or a byte range of one member, within the caller's request. Moved here from web-api
(web_api.mcp.zipread) so the parsing runs on the archive worker; web-api renders the answers as before.

Nothing is downloaded whole and nothing is extracted. The standard library's zipfile reads the archive through
RangedReader, a seekable file over object storage's ranged reads: the end-of-central-directory record (the last
64 KiB at most), the central directory, then only the compressed bytes of the one member asked for. Member data is
decompressed into memory in bounded chunks and only the slice asked for is kept. A member's path is only ever
compared with the names in the central directory: it is never used as a file path, and nothing is written or opened
on the filesystem by any name.

What one call can cost is bounded, whatever the archive claims about itself:

- the archive: at most ZIP_MAX_ARCHIVE_BYTES (checked once the content shows it is a zip; larger ones are refused);
- the central directory: at most MAX_CENTRAL_DIRECTORY_BYTES and MAX_MEMBERS entries, checked from the
  end-of-central-directory record before it is read, and the entry count again after it is parsed;
- a compressed member: at most MAX_MEMBER_SCAN_BYTES decompressed from its start (a slice further in is refused, since
  reaching it means decompressing everything before it); a stored member is read at any offset by seeking;
- a member's text: its first MAX_MEMBER_TEXT_BYTES, decoded;
- bytes fetched from storage: at most MAX_FETCH_BYTES, and the call's deadline (ZIP_CALL_SECONDS) is checked at every
  fetch and every decompressed chunk, so a slow store or a slow decompressor ends the call with an error well inside
  the 60-second request limit.

Errors are ZipCallError: its code, reason and numbers become the ArchiveCallError web-api words its message from
(the message here is for this service only, never sent). Nothing in them is data from the archive but the counts its
end record states.

A member whose real size differs from what the directory says is read up to its declared size at most (zipfile stops
there) and a mismatch shows as a corrupt member; a member claiming a huge size is read only as far as the limits
above. Nested zips are bytes like any other member.
"""

import base64
import io
import lzma
import struct
import time
import unicodedata
import zipfile
import zlib
from collections.abc import Callable
from dataclasses import dataclass

from common.worker_contracts.archive import (
    ZipListEntry,
    ZipListRequest,
    ZipListResponse,
    ZipReadRequest,
    ZipReadResponse,
)
from common.worker_contracts.limits import (
    MAX_MEMBER_PATH_CHARS,
    MAX_ZIP_MEMBER_KIND_CHARS,
    ZIP_MAX_DIRECTORY_BYTES,
    ZIP_MAX_FETCH_BYTES,
    ZIP_MAX_MEMBER_SCAN_BYTES,
    ZIP_MAX_MEMBERS,
    ZIP_READ_BLOCK,
    ZIP_READ_MAX_BYTES,
)

# The shared limits (web-api states them in its messages)
MAX_CENTRAL_DIRECTORY_BYTES = ZIP_MAX_DIRECTORY_BYTES
MAX_MEMBERS = ZIP_MAX_MEMBERS
MAX_MEMBER_SCAN_BYTES = ZIP_MAX_MEMBER_SCAN_BYTES
MAX_MEMBER_TEXT_BYTES = ZIP_READ_MAX_BYTES
READ_BLOCK = ZIP_READ_BLOCK  # what one ranged read fetches at least (zipfile asks for a few KiB at a time)
DECOMPRESS_CHUNK = 1024 * 1024
MAX_FETCH_BYTES = ZIP_MAX_FETCH_BYTES

# How a member is stored, by zipfile's method number: the ones it can read here
METHODS = {
    zipfile.ZIP_STORED: "stored",
    zipfile.ZIP_DEFLATED: "deflate",
    zipfile.ZIP_BZIP2: "bzip2",
    zipfile.ZIP_LZMA: "lzma",
}
_ENCRYPTED_FLAG = 0x1
# Fields of the end-of-central-directory record zipfile._EndRecData returns (zipfile's _ECD_ENTRIES_TOTAL, _ECD_SIZE)
_ECD_ENTRIES_TOTAL = 4
_ECD_SIZE = 5

# What zipfile and its decompressors raise for an archive or member that is not what it claims (bz2: OSError)
_CORRUPT = (
    zipfile.BadZipFile,
    zipfile.LargeZipFile,
    zlib.error,
    lzma.LZMAError,
    EOFError,
    OSError,
    ValueError,
    struct.error,
    NotImplementedError,
    RuntimeError,
    IndexError,
    KeyError,
    OverflowError,
)


def now() -> float:
    """The clock deadlines are measured with (time.monotonic; replaced in tests)."""
    return time.monotonic()


class ZipCallError(Exception):
    """Why a call was refused: CODE is one of ArchiveCallError's codes, FACTS its reason and numbers (the refusal
    sent to web-api); MESSAGE stays here."""

    def __init__(self, code: str, message: str, **facts: str | int) -> None:
        super().__init__(message)
        self.code = code
        self.facts = facts


def _corrupt(what: str = "This zip") -> ZipCallError:
    return ZipCallError("corrupt", f"{what} is damaged or not a valid zip (its directory or data does not read back).")


class RangedReader:
    """A read-only, seekable file of SIZE bytes whose reads are FETCH(offset, length) calls (object storage's ranged
    reads), at least READ_BLOCK at a time, with the last block kept. Every fetch counts against MAX_FETCH_BYTES and
    checks DEADLINE (now()); either one running out is a ZipCallError. Blocking: use it on a worker thread."""

    def __init__(
        self, size: int, fetch: Callable[[int, int], bytes], deadline: float, call_seconds: int | None = None
    ) -> None:
        self.size = size
        self.call_seconds = call_seconds  # the limit DEADLINE was set from, reported when it passes
        self._fetch = fetch
        self.deadline = deadline
        self.fetched = 0
        self.fetches = 0
        self._pos = 0
        self._block_start = 0
        self._block = b""

    # the file protocol zipfile uses
    def seekable(self) -> bool:
        return True

    def readable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            pos = offset
        elif whence == io.SEEK_CUR:
            pos = self._pos + offset
        elif whence == io.SEEK_END:
            pos = self.size + offset
        else:
            raise ValueError("bad whence")
        if pos < 0:
            raise OSError("negative seek position")
        self._pos = pos
        return pos

    def close(self) -> None:
        self._block = b""

    def check_time(self) -> None:
        if now() > self.deadline:
            raise self.timed_out("Reading this zip took too long, so the call stopped.")

    def timed_out(self, message: str) -> ZipCallError:
        facts = {"call_seconds": self.call_seconds} if self.call_seconds else {}
        return ZipCallError("timed_out", message, **facts)

    def read(self, n: int = -1) -> bytes:
        if self._pos >= self.size:
            return b""
        if n is None or n < 0:
            n = self.size - self._pos
        n = min(n, self.size - self._pos)
        if n == 0:
            return b""
        parts: list[bytes] = []
        while n > 0:
            start = self._pos - self._block_start
            if not 0 <= start < len(self._block):
                # Not in the kept block: fetch from here, at least READ_BLOCK (what follows is read next)
                want = min(max(n, READ_BLOCK), self.size - self._pos)
                block = self._get(self._pos, want)
                if not block:
                    break  # the object ended early: zipfile reports what is missing
                self._block_start, self._block, start = self._pos, block, 0
            piece = self._block[start : start + n]
            parts.append(piece)
            self._pos += len(piece)
            n -= len(piece)
        return b"".join(parts)

    def _get(self, offset: int, length: int) -> bytes:
        self.check_time()
        if self.fetched + length > MAX_FETCH_BYTES:
            raise ZipCallError(
                "too_large",
                f"Reading this would fetch more than {MAX_FETCH_BYTES} bytes of the zip in one call.",
                reason="fetch_bytes",
            )
        data = self._fetch(offset, length)
        self.fetched += len(data)
        self.fetches += 1
        return data


@dataclass(frozen=True)
class Member:
    """One member as the listing shows it: INDEX in the central directory, the path as stored (NAME) and as shown
    (SHOWN: control characters escaped), its uncompressed SIZE as the directory states it, and KIND (how it is stored:
    a METHODS value, `directory`, `encrypted` or `method_<n>` for one this server can't read)."""

    index: int
    name: str
    shown: str
    size: int
    kind: str


def shown_name(name: str) -> str:
    """NAME with its control characters escaped (\\n, \\x1b, ...), so a listing line is one line."""
    if not any(unicodedata.category(c) == "Cc" for c in name):
        return name
    out = []
    for c in name:
        if unicodedata.category(c) != "Cc":
            out.append(c)
        elif c == "\n":
            out.append("\\n")
        elif c == "\r":
            out.append("\\r")
        elif c == "\t":
            out.append("\\t")
        else:
            out.append(f"\\x{ord(c):02x}")
    return "".join(out)


def _kind(info: zipfile.ZipInfo) -> str:
    if info.is_dir():
        return "directory"
    if info.flag_bits & _ENCRYPTED_FLAG:
        return "encrypted"
    return METHODS.get(info.compress_type, f"method_{int(info.compress_type)}")


def open_zip(reader: RangedReader, max_zip_bytes: int) -> zipfile.ZipFile:
    """The archive READER holds, its central directory parsed. Raises ZipCallError: not_a_zip when it has no
    end-of-central-directory record (decided by content, not by name), too_large when it is over MAX_ZIP_BYTES or its
    directory is over the limits, corrupt when it is damaged."""
    try:
        endrec = zipfile._EndRecData(reader)  # noqa: SLF001  # ty: ignore[missing-attribute]  # the record zipfile reads
    except ZipCallError:
        raise
    except _CORRUPT:
        endrec = None
    if not endrec:
        raise ZipCallError("not_a_zip", "That object is not a zip archive.")
    if reader.size > max_zip_bytes:
        raise ZipCallError(
            "too_large",
            f"This zip is {reader.size} bytes, over the limit of {max_zip_bytes} bytes for reading members.",
            reason="archive_bytes",
            max_archive_bytes=max_zip_bytes,
        )
    entries = int(endrec[_ECD_ENTRIES_TOTAL])
    directory = int(endrec[_ECD_SIZE])
    if entries > MAX_MEMBERS or directory > MAX_CENTRAL_DIRECTORY_BYTES:
        raise ZipCallError(
            "too_large",
            f"This zip's directory is too large to read here ({entries} members, {directory} bytes; the limits are "
            f"{MAX_MEMBERS} members and {MAX_CENTRAL_DIRECTORY_BYTES} bytes).",
            reason="directory",
            members=entries,
            directory_bytes=directory,
        )
    try:
        archive = zipfile.ZipFile(reader)
    except ZipCallError:
        raise
    except _CORRUPT:
        raise _corrupt() from None
    if len(archive.filelist) > MAX_MEMBERS:
        raise ZipCallError(
            "too_large",
            f"This zip has more than {MAX_MEMBERS} members, too many to read here.",
            reason="directory",
            members=len(archive.filelist),
        )
    return archive


def members(archive: zipfile.ZipFile) -> list[Member]:
    """Every member, in central-directory order."""
    return [
        Member(i, info.filename, shown_name(info.filename), int(info.file_size), _kind(info))
        for i, info in enumerate(archive.filelist)
    ]


def find_member(archive: zipfile.ZipFile, wanted: str) -> tuple[zipfile.ZipInfo, int]:
    """The member named WANTED, matched exactly against the directory's names (as stored, then as the listing shows
    them), never interpreted as a path: no normalisation, so `a/../b` is not `b`. With several of one name, the last
    (as zipfile reads). Returns (member, how many share its name). ZipCallError not_found, which never repeats WANTED,
    when none matches."""
    found = [info for info in archive.filelist if info.filename == wanted]
    if not found:
        found = [info for info in archive.filelist if shown_name(info.filename) == wanted]
    if not found:
        raise ZipCallError("not_found", "No member of this zip has that path: pass a path exactly as listed.")
    return found[-1], len(found)


def readable_size(info: zipfile.ZipInfo) -> int:
    """How many bytes of the member one call may reach: all of a stored member; the first MAX_MEMBER_SCAN_BYTES of a
    compressed one."""
    size = int(info.file_size)
    return size if info.compress_type == zipfile.ZIP_STORED else min(size, MAX_MEMBER_SCAN_BYTES)


def check_member(info: zipfile.ZipInfo) -> None:
    """ZipCallError for a member this server can't read: a directory, encrypted, or an unsupported method."""
    kind = _kind(info)
    if kind == "directory":
        raise ZipCallError("unsupported", "That member is a directory.", reason="directory_member")
    if kind == "encrypted":
        raise ZipCallError("encrypted", "That member is encrypted; members are not decrypted here.")
    if info.compress_type not in METHODS:
        raise ZipCallError(
            "unsupported",
            f"That member is compressed with a method this server can't read ({kind}).",
            reason="compression_method",
            method=int(info.compress_type),
        )


def member_bytes(
    archive: zipfile.ZipFile, info: zipfile.ZipInfo, reader: RangedReader, offset: int, length: int
) -> bytes:
    """Bytes OFFSET to OFFSET+LENGTH of the member (fewer at its end), streamed: a stored member by seeking, a
    compressed one by decompressing from its start in DECOMPRESS_CHUNK pieces, never past readable_size. Blocking."""
    check_member(info)
    limit = readable_size(info)
    if offset >= limit and limit < info.file_size:
        raise ZipCallError(
            "out_of_range",
            f"offset {offset} is past the first {MAX_MEMBER_SCAN_BYTES} bytes of this compressed member, the most one "
            "call decompresses.",
        )
    end = min(offset + max(length, 0), limit)
    if end <= offset:
        return b""
    try:
        with archive.open(info) as member:
            if info.compress_type == zipfile.ZIP_STORED:
                member.seek(offset)  # stored and not encrypted: zipfile seeks the archive, nothing is read
            else:
                skip = offset
                while skip > 0:
                    reader.check_time()
                    got = member.read(min(skip, DECOMPRESS_CHUNK))
                    if not got:
                        raise EOFError("member ends early")
                    skip -= len(got)
            parts: list[bytes] = []
            want = end - offset
            while want > 0:
                reader.check_time()
                got = member.read(min(want, DECOMPRESS_CHUNK))
                if not got:
                    break
                parts.append(got)
                want -= len(got)
    except ZipCallError:
        raise
    except _CORRUPT:
        raise _corrupt("This member") from None
    data = b"".join(parts)
    if len(data) < end - offset and end <= info.file_size:
        raise _corrupt("This member")  # shorter than the directory says
    return data


# --- the two calls (common.worker_contracts.archive) ---


def list_page(reader: RangedReader, request: ZipListRequest, max_zip_bytes: int) -> ZipListResponse:
    """(blocking) One page of the member listing: REQUEST.limit members from index REQUEST.offset."""
    archive = open_zip(reader, max_zip_bytes)
    try:
        everything = members(archive)
    finally:
        archive.close()
    total = len(everything)
    if request.offset > total:
        raise ZipCallError("out_of_range", f"offset {request.offset} is past the last member ({total} members).")
    page = everything[request.offset : request.offset + request.limit]
    entries = [
        ZipListEntry(
            index=member.index,
            path=member.shown[:MAX_MEMBER_PATH_CHARS],
            path_truncated=len(member.shown) > MAX_MEMBER_PATH_CHARS,
            size=member.size,
            kind=member.kind[:MAX_ZIP_MEMBER_KIND_CHARS],
        )
        for member in page
    ]
    end = request.offset + len(entries)
    return ZipListResponse(
        object_id=request.object_id,
        total_members=total,
        offset=request.offset,
        entries=entries,
        next_offset=end if end < total else None,
    )


def read_member(reader: RangedReader, request: ZipReadRequest, max_zip_bytes: int) -> ZipReadResponse:
    """(blocking) Bytes REQUEST.offset to REQUEST.offset + REQUEST.length of the member named REQUEST.member (the last
    of that name), as far as one call may read it."""
    archive = open_zip(reader, max_zip_bytes)
    try:
        info, same = find_member(archive, request.member)
        check_member(info)
        readable = readable_size(info)
        if request.offset > readable:
            raise ZipCallError(
                "out_of_range", f"offset {request.offset} is past what can be read of this member ({readable} bytes)."
            )
        data = member_bytes(archive, info, reader, request.offset, request.length)
    finally:
        archive.close()
    return ZipReadResponse(
        object_id=request.object_id,
        member_size=readable,
        declared_size=int(info.file_size),
        offset=request.offset,
        data=base64.b64encode(data),
        same_name_count=same,
    )
