"""Tiny archives and disk images built in memory, so real parsers (zipfile, py7zr, tarfile, pytsk3) run in the tests.

The FAT12 builder follows web_api's tests (tests/test_large_containers_dd.py) and adds one level of subdirectories.
"""

import io
import struct
import tarfile
import zipfile

import py7zr

SECTOR = 512
FS_SECTORS = 2048
SECTORS_PER_FAT = 7
ROOT_ENTRIES = 16


def build_zip(members: list[tuple[str, bytes]], compression: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compression) as zf:
        for name, data in members:
            if name.endswith("/"):
                zf.writestr(zipfile.ZipInfo(name), b"")
            else:
                zf.writestr(name, data)
    return buf.getvalue()


def zip_with_infos(infos: list[tuple[zipfile.ZipInfo, bytes]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for info, data in infos:
            zf.writestr(info, data)
    return buf.getvalue()


def build_7z(members: list[tuple[str, bytes]], solid: bool = True, password: str | None = None) -> bytes:
    buf = io.BytesIO()
    filters = None if solid else [{"id": py7zr.FILTER_COPY}]
    with py7zr.SevenZipFile(buf, "w", filters=filters, password=password) as sz:
        for name, data in members:
            sz.writestr(data, name)
    return buf.getvalue()


def build_tar(members: list[tuple[str, bytes]], mode: str = "w", links: dict[str, str] | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as tf:  # ty: ignore[no-matching-overload]
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 1_700_000_000
            info.uname, info.gname, info.mode = "alice", "staff", 0o640
            tf.addfile(info, io.BytesIO(data))
        for name, target in (links or {}).items():
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            tf.addfile(info)
    return buf.getvalue()


def _set_fat12(fat: bytearray, cluster: int, value: int) -> None:
    idx = cluster * 3 // 2
    if cluster % 2 == 0:
        fat[idx] = value & 0xFF
        fat[idx + 1] = (fat[idx + 1] & 0xF0) | ((value >> 8) & 0x0F)
    else:
        fat[idx] = (fat[idx] & 0x0F) | ((value << 4) & 0xF0)
        fat[idx + 1] = (value >> 4) & 0xFF


def _dirent(name: str, attr: int, cluster: int, size: int) -> bytes:
    entry = bytearray(32)
    if name in (".", ".."):
        entry[0:11] = name.ljust(11).encode()
    else:
        base, _, ext = name.partition(".")
        entry[0:8] = base.upper().ljust(8).encode()
        entry[8:11] = ext.upper().ljust(3).encode()
    entry[11] = attr
    struct.pack_into("<H", entry, 26, cluster)
    struct.pack_into("<I", entry, 28, size)
    return bytes(entry)


def build_fat12(files: dict[str, bytes], subdirs: dict[str, dict[str, bytes]] | None = None, hidden: int = 0) -> bytes:
    """A FAT12 filesystem: FILES in the root (8.3 names), and SUBDIRS (name -> files) one level down."""
    boot = bytearray(SECTOR)
    boot[0:3] = b"\xeb\x3c\x90"
    boot[3:11] = b"MSDOS5.0"
    struct.pack_into(
        "<HBHBHHBHHHI", boot, 11, SECTOR, 1, 1, 2, ROOT_ENTRIES, FS_SECTORS, 0xF8, SECTORS_PER_FAT, 32, 64, hidden
    )
    boot[36] = 0x80
    boot[38] = 0x29
    boot[39:43] = b"\x12\x34\x56\x78"
    boot[43:54] = b"TESTVOL    "
    boot[54:62] = b"FAT12   "
    boot[510:512] = b"\x55\xaa"

    fat = bytearray(SECTORS_PER_FAT * SECTOR)
    _set_fat12(fat, 0, 0xFF8)
    _set_fat12(fat, 1, 0xFFF)
    data = bytearray()
    next_cluster = 2

    def place(content: bytes) -> int:
        nonlocal next_cluster, data
        if not content:
            return 0
        first = next_cluster
        count = max(1, -(-len(content) // SECTOR))
        for c in range(first, first + count):
            _set_fat12(fat, c, c + 1 if c < first + count - 1 else 0xFFF)
        data += content.ljust(count * SECTOR, b"\x00")
        next_cluster += count
        return first

    root = bytearray()
    for name, content in files.items():
        root += _dirent(name, 0x20, place(content), len(content))
    for dname, dfiles in (subdirs or {}).items():
        cluster = next_cluster
        next_cluster += 1  # the directory's own cluster, filled in below
        data += b"\x00" * SECTOR
        _set_fat12(fat, cluster, 0xFFF)
        body = _dirent(".", 0x10, cluster, 0) + _dirent("..", 0x10, 0, 0)
        for name, content in dfiles.items():
            body += _dirent(name, 0x20, place(content), len(content))
        offset = (cluster - 2) * SECTOR
        data[offset : offset + SECTOR] = body.ljust(SECTOR, b"\x00")
        root += _dirent(dname, 0x10, cluster, 0)
    root = root.ljust(ROOT_ENTRIES * 32, b"\x00")
    image = bytes(boot) + bytes(fat) * 2 + bytes(root) + bytes(data)
    return image.ljust(FS_SECTORS * SECTOR, b"\x00")


def build_mbr_image(partitions: list[dict[str, bytes] | None], start_lba: int = 64) -> bytes:
    """A disk with an MBR partition table; a None entry is an empty (unreadable) partition."""
    mbr = bytearray(SECTOR)
    lba = start_lba
    bodies = []
    for i, files in enumerate(partitions):
        entry = bytearray(16)
        entry[4] = 0x01  # FAT12
        struct.pack_into("<II", entry, 8, lba, FS_SECTORS)
        mbr[446 + i * 16 : 446 + (i + 1) * 16] = entry
        bodies.append(build_fat12(files, hidden=lba) if files is not None else b"\x00" * FS_SECTORS * SECTOR)
        lba += FS_SECTORS
    mbr[510:512] = b"\x55\xaa"
    return bytes(mbr) + b"\x00" * (start_lba - 1) * SECTOR + b"".join(bodies)
