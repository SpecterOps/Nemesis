"""Chromekey extraction from a decrypted CNG private key (BCRYPT_KEY_DATA_BLOB).

The DPAPI layer authenticates the bytes; the layout check makes sure only a version 1 AES-256 key blob becomes a
chromekey, and that malformed data gives None instead of a key cut out of it (or an exception).
"""

import struct

import pytest
from file_enrichment_modules.cng_file import cng_parser

KEY = bytes(range(32))


def kdbm(key: bytes = KEY, *, magic: int = cng_parser.BCRYPT_KEY_DATA_BLOB_MAGIC, version: int = 1, length=None):
    return struct.pack("<III", magic, version, len(key) if length is None else length) + key


def test_version1_aes256_blob_gives_the_key():
    assert cng_parser.extract_final_key_material(kdbm()) == KEY
    assert cng_parser.check_bcrypt_key_blob(kdbm()) is not None


@pytest.mark.parametrize(
    "data",
    [
        kdbm(version=2),
        kdbm(b"k" * 16),
        kdbm(b"k" * 48),
        kdbm(length=32)[:-1],
        kdbm(magic=0x31415352),
        b"KDB",
        b"",
    ],
    ids=["version2", "aes128", "longer-key", "truncated", "wrong-magic", "short", "empty"],
)
def test_other_blobs_give_no_key(data):
    assert cng_parser.extract_final_key_material(data) is None


@pytest.mark.parametrize("data", [b"", b"\x01", b"\x01\x02\x03"])
def test_check_on_short_data_returns_none(data):
    assert cng_parser.check_bcrypt_key_blob(data) is None
