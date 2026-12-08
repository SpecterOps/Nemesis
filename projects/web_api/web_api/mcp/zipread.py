"""Zip archives in object storage, read for read_file's `member` (its member listing and a member's content).

Nothing is downloaded whole and nothing is extracted. The standard library's zipfile reads the archive through
RangedReader, a seekable file over object storage's ranged reads: the end-of-central-directory record (the last
64 KiB at most), the central directory, then only the compressed bytes of the one member asked for. Member data is
decompressed into memory in bounded chunks and only the slice asked for is kept. A member's path is only ever
compared with the names in the central directory: it is never used as a file path, and nothing is written or opened
on the filesystem by any name.

What one call can cost is bounded, whatever the archive claims about itself:

- the archive: at most MCP_MAX_ZIP_BYTES (checked once the content shows it is a zip; larger ones are refused with a
  pointer to the web interface's download);
- the central directory: at most MAX_CENTRAL_DIRECTORY_BYTES and MAX_MEMBERS entries, checked from the
  end-of-central-directory record before it is read, and the entry count again after it is parsed;
- a compressed member: at most MAX_MEMBER_SCAN_BYTES decompressed from its start (a slice further in is refused, since
  reaching it means decompressing everything before it); a stored member is read at any offset by seeking;
- a member's text: its first MAX_MEMBER_TEXT_BYTES, decoded;
- bytes fetched from storage: at most MAX_FETCH_BYTES, and the call's deadline (CALL_SECONDS) is checked at every
  fetch and every decompressed chunk, so a slow store or a slow decompressor ends the call with an error well inside
  the 60-second request limit.

A member whose real size differs from what the directory says is read up to its declared size at most (zipfile stops
there) and a mismatch shows as a corrupt member; a member claiming a huge size is read only as far as the limits
above. Nested zips are bytes like any other member.
"""

import io
import lzma
import struct
import time
import unicodedata
import zipfile
import zlib
from collections.abc import Callable
from dataclasses import dataclass

from mcp.server.mcpserver.exceptions import ToolError

MAX_CENTRAL_DIRECTORY_BYTES = 16 * 1024 * 1024
MAX_MEMBERS = 100_000
MAX_MEMBER_SCAN_BYTES = 64 * 1024 * 1024
MAX_MEMBER_TEXT_BYTES = 8 * 1024 * 1024
READ_BLOCK = 1024 * 1024  # what one ranged read fetches at least (zipfile asks for a few KiB at a time)
DECOMPRESS_CHUNK = 1024 * 1024
# Compressed data can be a little larger than what it decompresses to (incompressible data): a quarter more is allowed
MAX_FETCH_BYTES = MAX_MEMBER_SCAN_BYTES * 5 // 4 + MAX_CENTRAL_DIRECTORY_BYTES + 8 * READ_BLOCK
CALL_SECONDS = 30.0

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
DOWNLOAD_HINT = "Download it from the file's page in the web interface (or GET /api/files/{object_id}) instead."


def now() -> float:
    """The clock deadlines are measured with (time.monotonic; replaced in tests)."""
    return time.monotonic()


class NotAZip(Exception):
    """The object has no zip end-of-central-directory record: it is not a zip archive."""


class ZipCorrupt(ToolError):
    """The archive or a member does not read back as a valid zip."""


class ZipRefused(ToolError):
    """A zip this server will not read in one call: over MCP_MAX_ZIP_BYTES, a directory over the limits, or a call that
    ran out of time or of bytes to fetch."""


class RangedReader:
    """A read-only, seekable file of SIZE bytes whose reads are FETCH(offset, length) calls (object storage's ranged
    reads), at least READ_BLOCK at a time, with the last block kept. Every fetch counts against MAX_FETCH_BYTES and
    checks DEADLINE (now()); either one running out is a ToolError. Blocking: use it on a worker thread."""

    def __init__(self, size: int, fetch: Callable[[int, int], bytes], deadline: float) -> None:
        self.size = size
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
            raise ZipRefused(
                f"Reading this zip took longer than {int(CALL_SECONDS)} seconds, so the call stopped. Read a smaller "
                f"slice (length) or an earlier offset. {DOWNLOAD_HINT}"
            )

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
            raise ZipRefused(
                f"Reading this would fetch more than {MAX_FETCH_BYTES} bytes of the zip in one call, so the call "
                f"stopped. {DOWNLOAD_HINT}"
            )
        data = self._fetch(offset, length)
        self.fetched += len(data)
        self.fetches += 1
        return data


@dataclass(frozen=True)
class Member:
    """One member as the listing shows it: INDEX in the central directory, the path as stored (NAME) and as shown
    (SHOWN: control characters escaped), its uncompressed SIZE as the directory states it, and KIND (how it is stored:
    a METHODS value, `directory`, `encrypted` or `method <n>` for one this server can't read)."""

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
    return METHODS.get(info.compress_type, f"method {int(info.compress_type)}")


def _corrupt(what: str = "This zip") -> ZipCorrupt:
    return ZipCorrupt(
        f"{what} is damaged or not a valid zip (its directory or data does not read back). {DOWNLOAD_HINT}"
    )


def open_zip(reader: RangedReader, max_zip_bytes: int) -> zipfile.ZipFile:
    """The archive READER holds, its central directory parsed. Raises NotAZip when it has no end-of-central-directory
    record (decided by content, not by name), and a ToolError when it is over MAX_ZIP_BYTES, its directory is over the
    limits, or it is damaged."""
    try:
        endrec = zipfile._EndRecData(reader)  # noqa: SLF001  # ty: ignore[missing-attribute]  # the record zipfile reads
    except ToolError:
        raise
    except _CORRUPT:
        endrec = None
    if not endrec:
        raise NotAZip
    if reader.size > max_zip_bytes:
        raise ZipRefused(
            f"This zip is {reader.size} bytes, over this server's limit of {max_zip_bytes} bytes (MCP_MAX_ZIP_BYTES) "
            f"for listing and reading members. {DOWNLOAD_HINT}"
        )
    entries = int(endrec[_ECD_ENTRIES_TOTAL])
    directory = int(endrec[_ECD_SIZE])
    if entries > MAX_MEMBERS or directory > MAX_CENTRAL_DIRECTORY_BYTES:
        raise ZipRefused(
            f"This zip's directory is too large to read here ({entries} members, {directory} bytes; the limits are "
            f"{MAX_MEMBERS} members and {MAX_CENTRAL_DIRECTORY_BYTES} bytes). {DOWNLOAD_HINT}"
        )
    try:
        archive = zipfile.ZipFile(reader)
    except ToolError:
        raise
    except _CORRUPT:
        raise _corrupt() from None
    if len(archive.filelist) > MAX_MEMBERS:
        raise ZipRefused(f"This zip has more than {MAX_MEMBERS} members, too many to read here. {DOWNLOAD_HINT}")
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
    (as zipfile reads). Returns (member, how many share its name). A ToolError, which never repeats WANTED, when none
    matches."""
    found = [info for info in archive.filelist if info.filename == wanted]
    if not found:
        found = [info for info in archive.filelist if shown_name(info.filename) == wanted]
    if not found:
        raise ToolError(
            'No member of this zip has that path. List them with read_file(object_id=…) or member="", and pass a '
            "path exactly as listed."
        )
    return found[-1], len(found)


def readable_size(info: zipfile.ZipInfo) -> int:
    """How many bytes of the member one call may reach: all of a stored member; the first MAX_MEMBER_SCAN_BYTES of a
    compressed one."""
    size = int(info.file_size)
    return size if info.compress_type == zipfile.ZIP_STORED else min(size, MAX_MEMBER_SCAN_BYTES)


def check_member(info: zipfile.ZipInfo) -> None:
    """A ToolError for a member this server can't read: a directory, encrypted, or an unsupported method."""
    kind = _kind(info)
    if kind == "directory":
        raise ToolError("That member is a directory: list the zip to see the files in it.")
    if kind == "encrypted":
        raise ToolError(
            f"That member is encrypted; members are not decrypted here. {DOWNLOAD_HINT} (format='hex' without "
            "member reads the zip's own bytes.)"
        )
    if info.compress_type not in METHODS:
        raise ToolError(
            f"That member is compressed with a method this server can't read ({kind}). {DOWNLOAD_HINT} "
            "(format='hex' without member reads the zip's own bytes.)"
        )


def member_bytes(
    archive: zipfile.ZipFile, info: zipfile.ZipInfo, reader: RangedReader, offset: int, length: int
) -> bytes:
    """Bytes OFFSET to OFFSET+LENGTH of the member (fewer at its end), streamed: a stored member by seeking, a
    compressed one by decompressing from its start in DECOMPRESS_CHUNK pieces, never past readable_size. Blocking."""
    check_member(info)
    limit = readable_size(info)
    if offset >= limit and limit < info.file_size:
        raise ToolError(
            f"offset {offset} is past the first {MAX_MEMBER_SCAN_BYTES} bytes of this compressed member, the most one "
            f"call decompresses. {DOWNLOAD_HINT}"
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
    except ToolError:
        raise
    except _CORRUPT:
        raise _corrupt("This member") from None
    data = b"".join(parts)
    if len(data) < end - offset and end <= info.file_size:
        raise _corrupt("This member")  # shorter than the directory says
    return data
