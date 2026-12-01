"""CNG key file detection matches the header structure, not one key-name length (audit #144)."""

import io
import struct

import pytest
import yara_x
from file_enrichment_modules.cng_file.analyzer import CNG_KEY_FILE_RULE
from file_enrichment_modules.cng_file.cng_parser import parse_cng_stream

DPAPI_PROVIDER = bytes.fromhex("d08c9ddf0115d1118c7a00c04fc297eb")
RULES = yara_x.compile(CNG_KEY_FILE_RULE)


def dpapi_blob(description: str, payload: bytes = b"\xaa" * 64) -> bytes:
    desc = (description + "\0").encode("utf-16-le")
    return (
        struct.pack("<I", 1)
        + DPAPI_PROVIDER
        + struct.pack("<I", 1)
        + b"\x11" * 16  # master key GUID
        + struct.pack("<II", 0, len(desc))
        + desc
        + payload
    )


def cng_file(
    name: str = "Google Chromekey1",
    public: bytes = b"\x00" * 40,
    privprop: bytes | None = None,
    privkey: bytes | None = None,
    version: int = 1,
    trailer: bytes = b"",
    lengths: tuple[int, int, int] | None = None,
) -> bytes:
    privprop = dpapi_blob("Private Key Properties") if privprop is None else privprop
    privkey = dpapi_blob("Private Key") if privkey is None else privkey
    name_bytes = name.encode("utf-16-le")
    pub_len, prop_len, key_len = lengths or (len(public), len(privprop), len(privkey))
    header = struct.pack("<IIIIIII", version, 0, len(name_bytes), 0, pub_len, prop_len, key_len) + b"\0" * 16
    return header + name_bytes + public + privprop + privkey + trailer


def matches(data: bytes) -> bool:
    return len(yara_x.Scanner(RULES).scan(data).matching_rules) > 0


@pytest.mark.parametrize(
    "name",
    ["Google Chromekey1", "k", "Microsoft Connected Devices Platform device certificate", "x" * 200],
)
def test_any_key_name_length_matches(name):
    data = cng_file(name=name)
    assert matches(data)
    parsed = parse_cng_stream(io.BytesIO(data))
    assert parsed is not None and parsed.name == name


def test_private_key_only():
    assert matches(cng_file(privprop=b""))


def test_private_properties_only():
    assert matches(cng_file(privkey=b""))


def test_trailing_bytes_allowed():
    assert matches(cng_file(trailer=b"\0" * 32))


@pytest.mark.parametrize(
    "data",
    [
        cng_file(version=2),
        cng_file(name=""),  # no name
        cng_file(privprop=b"", privkey=b""),  # nothing protected
        cng_file(lengths=(40, 5000, 5000)),  # sections larger than the file
        cng_file(lengths=(44, 0, 200)),  # DPAPI blob not where the header says
        cng_file(privprop=b"\x00" * 100, privkey=b"\x00" * 100),  # no DPAPI blobs at all
        cng_file(privprop=dpapi_blob("Something"), privkey=dpapi_blob("Else")),  # not a CNG private key
        b"\x01\x00\x00\x00" + b"\x00" * 40 + "Private Key".encode("utf-16-le") + DPAPI_PROVIDER,
        b"",
        b"\x01\x00\x00\x00",
    ],
    ids=[
        "version",
        "empty-name",
        "no-private-sections",
        "oversized-sections",
        "misplaced-blob",
        "no-dpapi",
        "other-descriptions",
        "strings-only",
        "empty",
        "short",
    ],
)
def test_non_cng_data_does_not_match(data):
    assert not matches(data)
