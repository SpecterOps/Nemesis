"""MIT keytab parsing: holes, unsigned lengths, 32-bit KVNO and SHA-2 enctypes (audit #44, #142).

Keytabs are built here byte by byte.
"""

import struct
from unittest.mock import patch

import pytest
from file_enrichment_modules.keytab.analyzer import KeytabAnalyzer


def counted(value: bytes) -> bytes:
    return struct.pack(">H", len(value)) + value


def entry(
    principal: str = "host/web.example",
    realm: str = "EXAMPLE.COM",
    enctype: int = 18,
    key: bytes = b"\x11" * 32,
    kvno8: int = 2,
    kvno32: int | None = None,
) -> bytes:
    components = principal.split("/")
    body = struct.pack(">H", len(components)) + counted(realm.encode())
    body += b"".join(counted(c.encode()) for c in components)
    body += struct.pack(">IIB", 1, 1_700_000_000, kvno8)
    body += struct.pack(">H", enctype) + counted(key)
    if kvno32 is not None:
        body += struct.pack(">I", kvno32)
    return struct.pack(">i", len(body)) + body


def hole(size: int) -> bytes:
    return struct.pack(">i", -size) + b"\x00" * size


def keytab(*records: bytes) -> bytes:
    return b"\x05\x02" + b"".join(records)


@pytest.fixture
def analyzer():
    with patch("file_enrichment_modules.keytab.analyzer.StorageMinio"):
        return KeytabAnalyzer()


def test_entries_after_a_hole_are_parsed(analyzer):
    data = keytab(entry("host/a"), hole(40), entry("host/b"))
    assert [e["principal"] for e in analyzer._parse_keytab(data)] == ["host/a", "host/b"]


def test_hole_at_start_and_end(analyzer):
    data = keytab(hole(8), entry("host/a"), hole(16))
    assert [e["principal"] for e in analyzer._parse_keytab(data)] == ["host/a"]


def test_hole_past_end_stops_cleanly(analyzer):
    data = keytab(entry("host/a"), struct.pack(">i", -(2**31)))
    assert [e["principal"] for e in analyzer._parse_keytab(data)] == ["host/a"]


def test_32bit_kvno_overrides_8bit(analyzer):
    [e] = analyzer._parse_keytab(keytab(entry(kvno8=44, kvno32=300)))
    assert e["kvno"] == 300


def test_zero_32bit_kvno_keeps_8bit(analyzer):
    [e] = analyzer._parse_keytab(keytab(entry(kvno8=7, kvno32=0)))
    assert e["kvno"] == 7


def test_8bit_kvno_without_trailer(analyzer):
    [e] = analyzer._parse_keytab(keytab(entry(kvno8=9)))
    assert e["kvno"] == 9


def test_long_principal_component_uses_unsigned_length(analyzer):
    long_name = "x" * 40000  # > 32767: a signed length would go negative
    [e] = analyzer._parse_keytab(keytab(entry(f"host/{long_name}")))
    assert e["principal"] == f"host/{long_name}"


@pytest.mark.parametrize(
    ("enctype", "name"),
    [(19, "AES-128-CTS-HMAC-SHA256-128"), (20, "AES-256-CTS-HMAC-SHA384-192"), (99, "Unknown (99)")],
)
def test_enctype_names(analyzer, enctype, name):
    [e] = analyzer._parse_keytab(keytab(entry(enctype=enctype)))
    assert e["key_type_name"] == name


def test_truncated_entry_is_skipped(analyzer):
    good = entry("host/a")
    truncated_body = b"\x00\x01" + counted(b"R")  # missing component and key
    data = keytab(good, struct.pack(">i", len(truncated_body)) + truncated_body)
    assert [e["principal"] for e in analyzer._parse_keytab(data)] == ["host/a"]


def test_entry_size_past_end_stops(analyzer):
    data = keytab(entry("host/a"), struct.pack(">i", 1000) + b"\x00" * 10)
    assert [e["principal"] for e in analyzer._parse_keytab(data)] == ["host/a"]


def test_wrong_version(analyzer):
    assert analyzer._parse_keytab(b"\x05\x01" + entry())[0]["error"].startswith("Unexpected keytab version")
