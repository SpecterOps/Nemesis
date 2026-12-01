"""OLE SummaryInformation strings are decoded with the document's codepage (audit #134)."""

import struct

import olefile
import pytest
from file_enrichment_modules.office_doc import parsing
from file_enrichment_modules.office_doc.parsing import decode_ole_string

from tests.test_office_doc_untrusted import build_ole, write

FMTID_SUMMARY_INFORMATION = bytes.fromhex("e0859ff2f94f6810ab9108002b27b3d9")
VT_I2 = 2
VT_LPSTR = 0x1E
PID_CODEPAGE, PID_TITLE, PID_SUBJECT, PID_AUTHOR, PID_LASTAUTHOR = 1, 2, 3, 4, 8


def _summary_information(codepage: int | None, strings: dict[int, bytes]) -> bytes:
    """A SummaryInformation property set with an optional codepage and VT_LPSTR properties, padded to 4096 bytes."""
    props = []
    if codepage is not None:
        props.append(
            (PID_CODEPAGE, struct.pack("<IhH", VT_I2, codepage if codepage < 0x8000 else codepage - 0x10000, 0))
        )
    for pid, raw in strings.items():
        data = raw + b"\0"
        data += b"\0" * (-len(data) % 4)
        props.append((pid, struct.pack("<II", VT_LPSTR, len(raw) + 1) + data))

    header_len = 8 + 8 * len(props)
    offsets, body = [], b""
    for _, value in props:
        offsets.append(header_len + len(body))
        body += value
    section = struct.pack("<II", header_len + len(body), len(props))
    section += b"".join(struct.pack("<II", pid, off) for (pid, _), off in zip(props, offsets, strict=True))
    section += body

    stream = struct.pack("<HHI16sI", 0xFFFE, 0, 0x00020006, b"\0" * 16, 1)
    stream += FMTID_SUMMARY_INFORMATION + struct.pack("<I", 48) + section
    return stream.ljust(0x1000, b"\0")


def _ole_doc(tmp_path, codepage, strings) -> str:
    return write(tmp_path, "meta.doc", build_ole("\x05SummaryInformation", _summary_information(codepage, strings)))


def test_cp1252_metadata_decoded(tmp_path):
    path = _ole_doc(tmp_path, 1252, {PID_TITLE: "Café plan".encode("cp1252"), PID_AUTHOR: "José".encode("cp1252")})
    with olefile.OleFileIO(path) as ole:
        assert ole.get_metadata().codepage == 1252  # sanity check of the synthetic file
    result = parsing.parse_office_ole_file(path)
    assert result["title"] == "Café plan"
    assert result["creator"] == "José"


def test_cyrillic_codepage(tmp_path):
    path = _ole_doc(tmp_path, 1251, {PID_AUTHOR: "Иван".encode("cp1251"), PID_LASTAUTHOR: b"admin"})
    result = parsing.parse_office_ole_file(path)
    assert result["creator"] == "Иван"
    assert result["last_modified_by"] == "admin"


def test_utf8_codepage_stored_as_negative_int16(tmp_path):
    path = _ole_doc(tmp_path, 65001, {PID_SUBJECT: "Résumé ✓".encode()})
    assert parsing.parse_office_ole_file(path)["subject"] == "Résumé ✓"


def test_missing_codepage_falls_back_to_cp1252(tmp_path):
    path = _ole_doc(tmp_path, None, {PID_TITLE: "Señor".encode("cp1252")})
    assert parsing.parse_office_ole_file(path)["title"] == "Señor"


def test_empty_string_is_none(tmp_path):
    path = _ole_doc(tmp_path, 1252, {PID_TITLE: b""})
    assert parsing.parse_office_ole_file(path)["title"] is None


@pytest.mark.parametrize(
    ("value", "codepage", "expected"),
    [
        (None, 1252, None),
        ("already text", 1252, "already text"),
        (b"plain", None, "plain"),
        ("Jos\xe9".encode("latin-1"), 1252, "José"),
        ("é".encode(), 65001, "é"),
        ("é".encode(), -535, "é"),
        ("hi".encode("utf-16-le"), 1200, "hi"),
        (b"\x81\x8d", 1252, "\x81\x8d"),  # undefined in cp1252: latin-1 keeps every byte
        (b"Jos\xe9", 99999, "José"),  # unknown codepage: cp1252 fallback
        (b"\xff\xfe", 65001, "ÿþ"),  # invalid for the declared codepage: cp1252 fallback
        (b"x", True, "x"),
        (42, 1252, "42"),
    ],
)
def test_decode_ole_string(value, codepage, expected):
    assert decode_ole_string(value, codepage) == expected
