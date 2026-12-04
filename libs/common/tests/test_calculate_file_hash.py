"""calculate_file_hash matches hashlib for every supported algorithm and size, and rejects unknown ones."""

import hashlib
import os

import pytest
from common.helpers import calculate_file_hash


@pytest.mark.parametrize("size", [0, 5, 4096, (1 << 20) + 7])
@pytest.mark.parametrize("hash_type", ["md5", "sha1", "sha256", "SHA256"])
def test_matches_hashlib(tmp_path, size, hash_type):
    data = os.urandom(size)
    path = tmp_path / "f.bin"
    path.write_bytes(data)
    assert calculate_file_hash(str(path), hash_type) == hashlib.new(hash_type.lower(), data).hexdigest()


def test_unsupported_hash_type(tmp_path):
    path = tmp_path / "f.bin"
    path.write_bytes(b"x")
    with pytest.raises(ValueError, match="Unsupported hash type"):
        calculate_file_hash(str(path), "crc32")


def test_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        calculate_file_hash(str(tmp_path / "missing"), "md5")
