"""Cheap structural checks run before handing untrusted files to olefile-based parsers.

olefile (and the copy vendored in office2john) builds the FAT by following header fields without bounding
them, so a 2 KB file whose DIFAT chain points back at itself makes it spin for hours. oletools' VBA_Parser
reads every OLE-looking member of a zip fully into memory. These checks reject such inputs up front.
"""

import io
import struct
import zipfile
from typing import BinaryIO

OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_ENDOFCHAIN = 0xFFFFFFFE
_FREESECT = 0xFFFFFFFF
_HEADER_SIZE = 512
_HEADER_FAT_ENTRIES = 109

# Largest OLE member of a zip (e.g. vbaProject.bin) that is read into memory for macro extraction.
MAX_OLE_MEMBER_SIZE = 64 * 1024 * 1024
# Highest uncompressed:compressed ratio accepted for such a member.
MAX_OLE_MEMBER_RATIO = 100
_RATIO_CHECK_MIN_SIZE = 1024 * 1024
# Largest zip member read whole for metadata (docProps/core.xml).
MAX_XML_MEMBER_SIZE = 16 * 1024 * 1024


def _ceil_div(a: int, b: int) -> int:
    return -(-a // b)


def ole_header_problem(f: BinaryIO) -> str | None:
    """Return why an OLE compound file must not be parsed, or None if its header is sane.

    Checks the sector size, that the declared FAT and DIFAT sector counts fit in the file, and that the
    DIFAT chain stays in the file and never revisits a sector.
    """
    f.seek(0, io.SEEK_END)
    file_size = f.tell()
    f.seek(0)
    header = f.read(_HEADER_SIZE)
    if len(header) < _HEADER_SIZE or header[:8] != OLE_MAGIC:
        return "not an OLE file"

    (sector_shift,) = struct.unpack_from("<H", header, 30)
    if sector_shift not in (9, 12):
        return f"unsupported sector size 2^{sector_shift}"
    sector_size = 1 << sector_shift
    entries_per_sector = sector_size // 4
    # Number of sectors after the header, computed the way olefile does.
    nb_sect = _ceil_div(file_size, sector_size) - 1

    (csect_fat,) = struct.unpack_from("<I", header, 44)
    sect_dif_start, csect_dif = struct.unpack_from("<II", header, 68)

    # The FAT needs one entry per sector in the file. Allow generous slack for sloppy writers while keeping
    # the FAT build (quadratic in olefile) proportional to the file size.
    max_fat = 2 * _ceil_div(nb_sect, entries_per_sector) + 8
    if csect_fat > max_fat:
        return f"FAT sector count {csect_fat} too large for a file of {nb_sect} sectors"

    expected_dif = _ceil_div(max(csect_fat - _HEADER_FAT_ENTRIES, 0), entries_per_sector - 1)
    if csect_dif > expected_dif or csect_dif > nb_sect:
        return f"DIFAT sector count {csect_dif} inconsistent with {csect_fat} FAT sectors"

    visited: set[int] = set()
    isect = sect_dif_start
    for _ in range(csect_dif):
        if isect >= nb_sect:
            return f"DIFAT sector {isect:#x} outside the file"
        if isect in visited:
            return f"DIFAT chain revisits sector {isect:#x}"
        visited.add(isect)
        # The last entry of a DIFAT sector points to the next DIFAT sector.
        f.seek((isect + 1) * sector_size + sector_size - 4)
        raw = f.read(4)
        if len(raw) < 4:
            return "truncated DIFAT sector"
        (isect,) = struct.unpack("<I", raw)
    if csect_dif and isect not in (_ENDOFCHAIN, _FREESECT):
        return "DIFAT chain does not end"
    return None


def ole_file_problem(file_path: str) -> str | None:
    """ole_header_problem for a file on disk."""
    with open(file_path, "rb") as f:
        return ole_header_problem(f)


def is_ole_file(file_path: str) -> bool:
    with open(file_path, "rb") as f:
        return f.read(8) == OLE_MAGIC


def ole_member_problem(info: zipfile.ZipInfo) -> str | None:
    """Return why an OLE member of a zip must not be read into memory, or None if it is safe."""
    if info.file_size > MAX_OLE_MEMBER_SIZE:
        return f"{info.file_size} bytes exceeds the {MAX_OLE_MEMBER_SIZE} byte limit"
    # Small members (mostly zero padding) legitimately compress very well; only large ones are bombs.
    if info.file_size > _RATIO_CHECK_MIN_SIZE and info.file_size > MAX_OLE_MEMBER_RATIO * info.compress_size:
        return f"compression ratio exceeds {MAX_OLE_MEMBER_RATIO}"
    return None
