"""Synthetic input files for the smoke suite.

Every builder returns the file's bytes and is built from scratch here: nothing is read from disk or downloaded.
The builders are plain functions so they can be reused by other tests or scripts.
"""

import hashlib
import io
import os
import struct
import time
import uuid
import zipfile
import zlib

# ---------------------------------------------------------------------------------------------------------------------
# ZIP archives
# ---------------------------------------------------------------------------------------------------------------------

ZIP_FLAG_ENCRYPTED = 0x1


def _crc_table() -> list[int]:
    table = []
    for n in range(256):
        c = n
        for _ in range(8):
            c = (c >> 1) ^ 0xEDB88320 if c & 1 else c >> 1
        table.append(c)
    return table


_CRC_TABLE = _crc_table()


class _ZipCrypto:
    """Traditional PKWARE (ZipCrypto) stream cipher, the encryption `zip -e` and Windows Explorer use."""

    def __init__(self, password: bytes):
        self.keys = [0x12345678, 0x23456789, 0x34567890]
        for byte in password:
            self._update(byte)

    @staticmethod
    def _crc(crc: int, byte: int) -> int:
        return (crc >> 8) ^ _CRC_TABLE[(crc ^ byte) & 0xFF]

    def _update(self, byte: int) -> None:
        k0, k1, k2 = self.keys
        k0 = self._crc(k0, byte)
        k1 = ((k1 + (k0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        k2 = self._crc(k2, (k1 >> 24) & 0xFF)
        self.keys = [k0, k1, k2]

    def encrypt(self, data: bytes) -> bytes:
        out = bytearray()
        for byte in data:
            temp = (self.keys[2] | 2) & 0xFFFF
            out.append(byte ^ (((temp * (temp ^ 1)) >> 8) & 0xFF))
            self._update(byte)
        return bytes(out)


def build_zip_with_encrypted_members(
    plain: dict[str, bytes], encrypted: dict[str, bytes], password: bytes = b"smoke-password"
) -> bytes:
    """A stored (uncompressed) zip whose `encrypted` members are ZipCrypto-encrypted with general purpose flag bit 0
    set, exactly as zipfile/Info-ZIP would mark them, and whose `plain` members are not."""
    local = io.BytesIO()
    central = io.BytesIO()
    dos_time, dos_date = 0, (2024 - 1980) << 9 | 1 << 5 | 1  # 2024-01-01 00:00
    members = [(name, data, False) for name, data in plain.items()]
    members += [(name, data, True) for name, data in encrypted.items()]
    for name, data, is_encrypted in members:
        crc = zlib.crc32(data)
        payload = data
        flags = 0
        if is_encrypted:
            # 12-byte encryption header; its last byte is the CRC's high byte so readers can check the password
            header = os.urandom(11) + bytes([crc >> 24])
            payload = _ZipCrypto(password).encrypt(header + data)
            flags = ZIP_FLAG_ENCRYPTED
        encoded_name = name.encode()
        offset = local.tell()
        local.write(
            struct.pack(
                "<IHHHHHIIIHH",
                0x04034B50,
                20,
                flags,
                0,  # stored
                dos_time,
                dos_date,
                crc,
                len(payload),
                len(data),
                len(encoded_name),
                0,
            )
            + encoded_name
            + payload
        )
        central.write(
            struct.pack(
                "<IHHHHHHIIIHHHHHII",
                0x02014B50,
                20,
                20,
                flags,
                0,
                dos_time,
                dos_date,
                crc,
                len(payload),
                len(data),
                len(encoded_name),
                0,
                0,
                0,
                0,
                0,
                offset,
            )
            + encoded_name
        )
    cd = central.getvalue()
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(members), len(members), len(cd), local.tell(), 0)
    return local.getvalue() + cd + eocd


def build_zip(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def build_nested_zips(depth: int, leaf_name: str = "leaf.txt", leaf_data: bytes | None = None) -> bytes:
    """`depth` zips nested in one another: the outer archive is level0.zip, which holds level1.zip, and so on; the
    innermost (level{depth-1}.zip) holds `leaf_name`. Each level carries a unique marker so no two are identical."""
    tag = uuid.uuid4().hex
    data = leaf_data if leaf_data is not None else f"nested leaf {tag}\n".encode()
    name = leaf_name
    for level in range(depth - 1, -1, -1):
        data = build_zip({name: data, f"marker{level}.txt": f"level {level} {tag}\n".encode()})
        name = f"level{level}.zip"
    return data


# ---------------------------------------------------------------------------------------------------------------------
# Office: a real VBA project (vbaProject.bin) in a minimal compound file
# ---------------------------------------------------------------------------------------------------------------------

_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_ENDOFCHAIN = 0xFFFFFFFE
_FREESECT = 0xFFFFFFFF
_FATSECT = 0xFFFFFFFD
_NOSTREAM = 0xFFFFFFFF
_SECTOR = 512
_MINI_SECTOR = 64


def ovba_compress(data: bytes) -> bytes:
    """MS-OVBA 2.4.1 CompressedContainer using literal tokens only (valid, just not smaller than the input)."""
    out = bytearray(b"\x01")
    for start in range(0, max(len(data), 1), 3640):  # 3640 literals + 455 flag bytes fit in one 4096-byte chunk
        chunk = data[start : start + 3640]
        body = bytearray()
        for i in range(0, len(chunk), 8):
            body.append(0)  # flag byte: the next 8 tokens are literals
            body += chunk[i : i + 8]
        out += struct.pack("<H", 0x8000 | 0x3000 | (len(body) + 2 - 3)) + body
    return bytes(out)


def _ole_dir_entry(name: str, entry_type: int, left=_NOSTREAM, right=_NOSTREAM, child=_NOSTREAM, start=0, size=0):
    encoded = (name.encode("utf-16le") + b"\0\0") if name else b""
    return struct.pack(
        "<64sHBBIII16sIQQIII",
        encoded.ljust(64, b"\0"),
        len(encoded),
        entry_type,
        1,  # black
        left,
        right,
        child,
        b"\0" * 16,
        0,
        0,
        0,
        start,
        size,
        0,
    )


def build_compound_file(storages: dict[str, dict[str, bytes]], root_streams: dict[str, bytes]) -> bytes:
    """A version 3 compound file with the given root streams and one level of storages. All streams must be smaller
    than 4096 bytes: they live in the mini stream. Siblings are chained as a right-leaning (sorted) binary tree."""

    def key(name: str):
        return (len(name), name.upper())

    # Directory entries, index 0 = root
    entries: list[dict] = [{"name": "Root Entry", "type": 5, "child": _NOSTREAM}]
    mini = bytearray()

    def add_stream(name: str, data: bytes) -> int:
        assert len(data) < 0x1000, "only mini-stream sized streams are supported"
        start = len(mini) // _MINI_SECTOR
        mini.extend(data.ljust(-(-len(data) // _MINI_SECTOR) * _MINI_SECTOR or _MINI_SECTOR, b"\0"))
        entries.append({"name": name, "type": 2, "start": start, "size": len(data), "child": _NOSTREAM})
        return len(entries) - 1

    def link_siblings(indexes: list[int]) -> int:
        ordered = sorted(indexes, key=lambda i: key(entries[i]["name"]))
        for a, b in zip(ordered, ordered[1:], strict=False):
            entries[a]["right"] = b
        return ordered[0] if ordered else _NOSTREAM

    top = []
    for storage_name, streams in storages.items():
        entries.append({"name": storage_name, "type": 1, "child": _NOSTREAM})
        storage_index = len(entries) - 1
        children = [add_stream(n, d) for n, d in streams.items()]
        entries[storage_index]["child"] = link_siblings(children)
        top.append(storage_index)
    top += [add_stream(n, d) for n, d in root_streams.items()]
    entries[0]["child"] = link_siblings(top)

    mini_sectors = len(mini) // _MINI_SECTOR
    # Mini FAT: each stream's mini sectors form one contiguous chain
    minifat = [_FREESECT] * mini_sectors
    for e in entries[1:]:
        if e["type"] == 2:
            n = max(-(-e["size"] // _MINI_SECTOR), 1)
            for i in range(n):
                minifat[e["start"] + i] = e["start"] + i + 1 if i < n - 1 else _ENDOFCHAIN
    minifat_bytes = struct.pack(f"<{len(minifat)}I", *minifat)
    minifat_bytes = minifat_bytes.ljust(-(-len(minifat_bytes) // _SECTOR) * _SECTOR, b"\xff")
    while len(entries) % 4:
        entries.append({"name": "", "type": 0, "child": _NOSTREAM})

    dir_sectors = len(entries) // 4
    minifat_sectors = len(minifat_bytes) // _SECTOR
    ministream_sectors = -(-len(mini) // _SECTOR)
    # Sector layout: 0 = FAT, then directory, mini FAT, mini stream
    dir_start, minifat_start = 1, 1 + dir_sectors
    ministream_start = minifat_start + minifat_sectors
    total = ministream_start + ministream_sectors
    assert total <= 128, "one FAT sector only"
    fat = [_FATSECT]
    for first, count in (
        (dir_start, dir_sectors),
        (minifat_start, minifat_sectors),
        (ministream_start, ministream_sectors),
    ):
        fat += [first + i + 1 if i < count - 1 else _ENDOFCHAIN for i in range(count)]
    fat_sector = struct.pack("<128I", *(fat + [_FREESECT] * (128 - len(fat))))

    entries[0]["start"] = ministream_start if mini else _ENDOFCHAIN
    entries[0]["size"] = len(mini)
    directory = b"".join(
        _ole_dir_entry(
            e["name"],
            e["type"],
            left=e.get("left", _NOSTREAM),
            right=e.get("right", _NOSTREAM),
            child=e["child"],
            start=e.get("start", 0),
            size=e.get("size", 0),
        )
        for e in entries
    )
    header = _OLE_MAGIC + b"\0" * 16
    header += struct.pack(
        "<HHHHHHLLLLLLLLLL",
        0x3E,
        3,
        0xFFFE,
        9,
        6,
        0,
        0,
        0,
        1,  # FAT sectors
        dir_start,
        0,
        0x1000,
        minifat_start if minifat_sectors else _ENDOFCHAIN,
        minifat_sectors,
        _ENDOFCHAIN,
        0,
    )
    header += struct.pack("<109I", *([0] + [_FREESECT] * 108))
    return header + fat_sector + directory + minifat_bytes + bytes(mini).ljust(ministream_sectors * _SECTOR, b"\0")


def _rec(record_id: int, data: bytes) -> bytes:
    return struct.pack("<HI", record_id, len(data)) + data


def build_vba_project(module_name: str = "Module1", code: str | None = None) -> bytes:
    """A vbaProject.bin with one standard module, per MS-OVBA: PROJECT, VBA/_VBA_PROJECT, VBA/dir, VBA/<module>."""
    if code is None:
        code = f'Attribute VB_Name = "{module_name}"\r\nSub AutoOpen()\r\n    MsgBox "nemesis smoke"\r\nEnd Sub\r\n'
    name = module_name.encode("cp1252")
    uname = module_name.encode("utf-16le")
    project_name = b"VBAProject"
    dir_stream = b"".join(
        [
            _rec(0x0001, struct.pack("<I", 1)),  # PROJECTSYSKIND: Win32
            _rec(0x0002, struct.pack("<I", 0x409)),  # PROJECTLCID
            _rec(0x0014, struct.pack("<I", 0x409)),  # PROJECTLCIDINVOKE
            _rec(0x0003, struct.pack("<H", 1252)),  # PROJECTCODEPAGE
            _rec(0x0004, project_name),  # PROJECTNAME
            _rec(0x0005, b"") + _rec(0x0040, b""),  # PROJECTDOCSTRING (+ unicode)
            _rec(0x0006, b"") + _rec(0x003D, b""),  # PROJECTHELPFILEPATH (+ second path)
            _rec(0x0007, struct.pack("<I", 0)),  # PROJECTHELPCONTEXT
            _rec(0x0008, struct.pack("<I", 0)),  # PROJECTLIBFLAGS
            struct.pack("<HIIH", 0x0009, 4, 1, 0),  # PROJECTVERSION (Reserved=4, major, minor)
            _rec(0x000C, b"") + _rec(0x003C, b""),  # PROJECTCONSTANTS (+ unicode)
            _rec(0x000F, struct.pack("<H", 1)),  # PROJECTMODULES: count
            _rec(0x0013, struct.pack("<H", 0xFFFF)),  # PROJECTCOOKIE
            _rec(0x0019, name),  # MODULENAME
            _rec(0x0047, uname),  # MODULENAMEUNICODE
            _rec(0x001A, name) + _rec(0x0032, uname),  # MODULESTREAMNAME (+ unicode)
            _rec(0x001C, b"") + _rec(0x0048, b""),  # MODULEDOCSTRING (+ unicode)
            _rec(0x0031, struct.pack("<I", 0)),  # MODULEOFFSET: source starts at offset 0 of the stream
            _rec(0x001E, struct.pack("<I", 0)),  # MODULEHELPCONTEXT
            _rec(0x002C, struct.pack("<H", 0xFFFF)),  # MODULECOOKIE
            _rec(0x0021, b""),  # MODULETYPE: procedural
            _rec(0x002B, b""),  # module terminator
            _rec(0x0010, b""),  # dir terminator
        ]
    )
    project = (
        f'ID="{{{str(uuid.uuid4()).upper()}}}"\r\nModule={module_name}\r\nName="VBAProject"\r\n'
        'HelpContextID="0"\r\nVersionCompatible32="393222000"\r\nCMG=""\r\nDPB=""\r\nGC=""\r\n\r\n'
        f"[Host Extender Info]\r\n&H00000001={{3832D640-CF90-11CF-8E43-00A0C911005A}};VBE;&H00000000\r\n"
    ).encode()
    return build_compound_file(
        storages={
            "VBA": {
                "_VBA_PROJECT": b"\xcc\x61\xff\xff\x00\x00\x00",
                "dir": ovba_compress(dir_stream),
                module_name: ovba_compress(code.encode("cp1252")),
            }
        },
        root_streams={"PROJECT": project},
    )


_CONTENT_TYPES = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '<Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/>'
    '<Override PartName="/word/document.xml" ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/>'
    "</Types>"
)
_RELS = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
    'Target="word/document.xml"/></Relationships>'
)
_DOCUMENT = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
    "<w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>"
)


def build_docm_without_core_xml(text: str = "smoke") -> bytes:
    """A macro-enabled Word document with word/vbaProject.bin and no docProps/core.xml. [Content_Types].xml is written
    last, so libmagic reports plain application/zip and the Office module has to route by content."""
    return build_zip(
        {
            "_rels/.rels": _RELS.encode(),
            "word/document.xml": _DOCUMENT.format(text=text).encode(),
            "word/vbaProject.bin": build_vba_project(),
            "[Content_Types].xml": _CONTENT_TYPES.encode(),
        }
    )


def build_docx(text: str = "smoke", core_title: str | None = "Smoke Test") -> bytes:
    members = {
        "[Content_Types].xml": _CONTENT_TYPES.replace(
            "ms-word.document.macroEnabled.main", "openxmlformats-officedocument.wordprocessingml.document.main"
        ).encode(),
        "_rels/.rels": _RELS.encode(),
        "word/document.xml": _DOCUMENT.format(text=text).encode(),
    }
    if core_title is not None:
        members["docProps/core.xml"] = (
            '<?xml version="1.0"?><cp:coreProperties '
            'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            f'xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>{core_title}</dc:title></cp:coreProperties>'
        ).encode()
    return build_zip(members)


def build_encrypted_docx(password: str = "smoke-password") -> bytes:
    """An ECMA-376 agile-encrypted .docx (an OLE wrapper around the encrypted package), encrypted with msoffcrypto."""
    import msoffcrypto.format.ooxml  # only needed for this builder

    out = io.BytesIO()
    msoffcrypto.format.ooxml.OOXMLFile(io.BytesIO(build_docx())).encrypt(password, out)
    return out.getvalue()


# ---------------------------------------------------------------------------------------------------------------------
# PDF: RC4 40-bit (Standard security handler revision 2)
# ---------------------------------------------------------------------------------------------------------------------

_PDF_PADDING = bytes.fromhex("28BF4E5E4E758A4164004E56FFFA01082E2E00B6D0683E802F0CA9FE6453697A")


def _rc4(key: bytes, data: bytes) -> bytes:
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for byte in data:
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(byte ^ s[(s[i] + s[j]) & 0xFF])
    return bytes(out)


def build_encrypted_pdf(user_password: bytes = b"smoke", owner_password: bytes = b"smoke-owner") -> bytes:
    """A one-page PDF encrypted with the Standard handler (V1/R2). O and U are computed per PDF 1.7 algorithms 3
    and 4, so the file opens with `user_password`. It holds no strings or streams, so nothing else needs encrypting."""
    file_id = os.urandom(16)
    permissions = -44
    owner_key = hashlib.md5((owner_password + _PDF_PADDING)[:32]).digest()[:5]
    o_value = _rc4(owner_key, (user_password + _PDF_PADDING)[:32])
    file_key = hashlib.md5(
        (user_password + _PDF_PADDING)[:32] + o_value + struct.pack("<i", permissions) + file_id
    ).digest()[:5]
    u_value = _rc4(file_key, _PDF_PADDING)
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << >> >>",
        b"<< /Filter /Standard /V 1 /R 2 /O <"
        + o_value.hex().encode()
        + b"> /U <"
        + u_value.hex().encode()
        + b"> /P "
        + str(permissions).encode()
        + b" >>",
    ]
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for number, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
    out += b"".join(f"{offset:010d} 00000 n \n".encode() for offset in offsets)
    hex_id = file_id.hex().encode()
    out += (
        b"trailer\n<< /Size "
        + str(len(objects) + 1).encode()
        + b" /Root 1 0 R /Encrypt 4 0 R /ID [<"
        + hex_id
        + b"> <"
        + hex_id
        + b">] >>\nstartxref\n"
        + str(xref).encode()
        + b"\n%%EOF\n"
    )
    return bytes(out)


# ---------------------------------------------------------------------------------------------------------------------
# KeePass headers (same layout as libs/file_enrichment_modules/tests/test_kdbx.py)
# ---------------------------------------------------------------------------------------------------------------------

_KEEPASS_SIG1 = struct.pack("<I", 0x9AA2D903)
_AES_UUID = uuid.UUID("31c1f2e6-bf71-4350-be58-05216afc5aff").bytes
_ARGON2D_UUID = uuid.UUID("ef636ddf-8c29-444b-91f7-a9a403e30a0c").bytes


def build_kdb(rounds: int = 50_000) -> bytes:
    """KeePass 1.x: signatures, the fixed 116-byte header (AES/Rijndael flag), then an encrypted-looking payload."""
    header = struct.pack("<II", 0x2, 0x00030004)
    header += os.urandom(16)  # final random seed
    header += os.urandom(16)  # encryption IV
    header += struct.pack("<II", 1, 2)  # groups, entries
    header += os.urandom(32)  # contents hash
    header += os.urandom(32)  # transform seed
    header += struct.pack("<I", rounds)
    return _KEEPASS_SIG1 + struct.pack("<I", 0xB54BFB65) + header + os.urandom(64)


def build_kdbx3(rounds: int = 60_000) -> bytes:
    def field(field_id: int, data: bytes) -> bytes:
        return struct.pack("<BH", field_id, len(data)) + data

    fields = [
        field(2, _AES_UUID),
        field(3, struct.pack("<I", 1)),
        field(4, os.urandom(32)),
        field(5, os.urandom(32)),
        field(6, struct.pack("<Q", rounds)),
        field(7, os.urandom(16)),
        field(8, os.urandom(32)),
        field(9, os.urandom(32)),
        field(10, struct.pack("<I", 2)),
        field(0, b"\r\n\r\n"),
    ]
    return _KEEPASS_SIG1 + struct.pack("<II", 0xB54BFB67, 0x00030001) + b"".join(fields) + os.urandom(32)


def build_kdbx4() -> bytes:
    def vardict_entry(value_type: int, name: str, value: bytes) -> bytes:
        encoded = name.encode()
        return struct.pack("<BI", value_type, len(encoded)) + encoded + struct.pack("<I", len(value)) + value

    kdf = struct.pack("<H", 0x0100)
    kdf += vardict_entry(0x42, "$UUID", _ARGON2D_UUID)
    kdf += vardict_entry(0x05, "I", struct.pack("<Q", 10))
    kdf += vardict_entry(0x05, "M", struct.pack("<Q", 64 * 1024 * 1024))
    kdf += vardict_entry(0x04, "P", struct.pack("<I", 2))
    kdf += vardict_entry(0x04, "V", struct.pack("<I", 0x13))
    kdf += vardict_entry(0x42, "S", os.urandom(32))
    kdf += b"\x00"
    fields = b"".join(
        struct.pack("<BI", fid, len(data)) + data
        for fid, data in [
            (2, _AES_UUID),
            (3, struct.pack("<I", 1)),
            (4, os.urandom(32)),
            (7, os.urandom(16)),
            (11, kdf),
            (0, b"\r\n\r\n"),
        ]
    )
    return _KEEPASS_SIG1 + struct.pack("<II", 0xB54BFB67, 0x00040000) + fields + os.urandom(64)


# ---------------------------------------------------------------------------------------------------------------------
# PE images
# ---------------------------------------------------------------------------------------------------------------------

_CLR_DIRECTORY_INDEX = 14


def build_pe(dotnet: bool = False) -> bytes:
    """A minimal PE32+ (AMD64) executable with one .text section whose entry point is `ret`. With `dotnet`, the CLR
    runtime header data directory points at an IMAGE_COR20_HEADER followed by a "BSJB" metadata root, which is what
    marks a PE as a .NET assembly."""
    section_rva, section_raw, section_size = 0x1000, 0x200, 0x200
    content = bytearray(section_size)
    content[0] = 0xC3  # ret
    data_dirs = [(0, 0)] * 16
    if dotnet:
        cor20_rva = section_rva + 0x10
        version = b"v4.0.30319\x00\x00"
        metadata_root = b"BSJB" + struct.pack("<HHII", 1, 1, 0, len(version)) + version
        cor20 = struct.pack("<IHHIIII", 72, 2, 5, cor20_rva + 72, len(metadata_root), 1, 0x06000001).ljust(72, b"\0")
        content[0x10 : 0x10 + 72 + len(metadata_root)] = cor20 + metadata_root
        data_dirs[_CLR_DIRECTORY_INDEX] = (cor20_rva, 72)

    dos = bytearray(64)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 64)
    coff = struct.pack("<HHIIIHH", 0x8664, 1, int(time.time()), 0, 0, 240, 0x0022)
    optional = struct.pack(
        "<HBBIIIII",
        0x20B,  # PE32+
        14,
        0,
        section_size,  # SizeOfCode
        0,
        0,
        section_rva,  # AddressOfEntryPoint
        section_rva,  # BaseOfCode
    )
    optional += struct.pack(
        "<QIIHHHHHHIIIIHHQQQQII",
        0x140000000,  # ImageBase
        0x1000,  # SectionAlignment
        0x200,  # FileAlignment
        6,
        0,
        0,
        0,
        6,
        0,
        0,  # Win32VersionValue
        0x2000,  # SizeOfImage
        0x200,  # SizeOfHeaders
        0,  # CheckSum
        3,  # console subsystem
        0x8160,  # DllCharacteristics
        0x100000,
        0x1000,
        0x100000,
        0x1000,
        0,  # LoaderFlags
        16,  # NumberOfRvaAndSizes
    )
    optional += b"".join(struct.pack("<II", rva, size) for rva, size in data_dirs)
    section = struct.pack(
        "<8sIIIIIIHHI", b".text", section_size, section_rva, section_size, section_raw, 0, 0, 0, 0, 0x60000020
    )
    headers = (bytes(dos) + b"PE\0\0" + coff + optional + section).ljust(section_raw, b"\0")
    return headers + bytes(content)


# ---------------------------------------------------------------------------------------------------------------------
# Plain text
# ---------------------------------------------------------------------------------------------------------------------

_ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


def random_alnum(length: int) -> str:
    return "".join(_ALNUM[b % len(_ALNUM)] for b in os.urandom(length))


def fake_github_token() -> str:
    """A GitHub personal access token shaped value (ghp_ + 36 alphanumerics); random, so it is not a real token."""
    return "ghp_" + random_alnum(36)


def build_credential_text(token: str) -> bytes:
    return (
        "# deployment notes\n"
        "export GITHUB_USER=deploy-bot\n"
        f"export GITHUB_TOKEN={token}\n"
        "git clone https://github.com/example/internal-tools.git\n"
    ).encode()


DPAPI_B64_SIGNATURE = b"AQAAANCMnd8BFdERjHoAwE/Cl+"


def build_text_ending_in_dpapi_signature(prefix_size: int = 200_000) -> bytes:
    """Text that ends with the base64 DPAPI blob signature and nothing after it: the carver used to loop forever when
    a base64 run reached the end of the buffer."""
    line = b"lorem ipsum dolor sit amet consectetur adipiscing elit\n"
    return (line * (prefix_size // len(line) + 1))[:prefix_size] + DPAPI_B64_SIGNATURE


def build_yara_marker(token: bytes) -> bytes:
    """A small binary file that a condition-only rule can match by its first 12 bytes and exact size."""
    assert len(token) == 12
    return token + b"\x00\x01\x02\x03" * 61


def condition_only_yara_rule(rule_name: str, marker: bytes) -> str:
    """A YARA rule with no strings section; it matches `marker` (from build_yara_marker) by condition alone."""
    words = struct.unpack(">III", marker[:12])
    return (
        f"rule {rule_name}\n"
        "{\n"
        '    meta:\n        description = "Nemesis smoke test: condition-only rule"\n'
        "    condition:\n"
        f"        filesize == {len(marker)} and uint32be(0) == {words[0]:#010x} and "
        f"uint32be(4) == {words[1]:#010x} and uint32be(8) == {words[2]:#010x}\n"
        "}\n"
    )
