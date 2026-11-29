"""Tests for DPAPI blob carving (raw and base64) from bytes and files."""

import asyncio
import base64

import pytest
from file_enrichment_modules.dpapi_blob.dpapi_helpers import (
    DPAPI_B64_SIGNATURES,
    carve_dpapi_blobs_from_bytes,
    carve_dpapi_blobs_from_file,
)

# A real DPAPI blob (from libs/nemesis_dpapi tests)
BLOB_B64 = (
    "AQAAANCMnd8BFdERjHoAwE/Cl+sBAAAAT2mT7W1a4ka4ISGfLA7NTQAAAAACAAAAAAAQZgAAAAEAACAAAACaiwIebFUs33w09ku7t4/Du5Uq"
    "IHgZYWB5wlb0ZVbAUQAAAAAOgAAAAAIAACAAAADlEO+UC16KILnjeGsNQeNKSA3rkgH143oMqetquuJKrhAAAAAgdVgTUj+tOxXBNhzgaet9"
    "QAAAAPgAbyIprGNvJeerbviVODBFa9R0rpBTZ/cV0Ca9geQ8xTIoizQnEFZo8vg5wfK111UtBt+FJOmZL18JIy+r1io="
)
BLOB_RAW = base64.b64decode(BLOB_B64)
MASTERKEY_GUID = "ed93694f-5a6d-46e2-b821-219f2c0ecd4d"

TIMEOUT = 10


def run(coro):
    # A private loop: asyncio.run() would clear the thread's current loop, and pytest-asyncio then creates one
    # for the next async test that it never closes (an "unclosed event loop" warning, an error here)
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(asyncio.wait_for(coro, TIMEOUT))
    finally:
        loop.close()


def carve(data: bytes, **kwargs):
    return run(carve_dpapi_blobs_from_bytes(data, **kwargs))


def carve_file(path, **kwargs):
    return run(carve_dpapi_blobs_from_file(str(path), **kwargs))


class TestCarveFromBytes:
    def test_raw_blob_found(self):
        blobs = carve(b"junk" * 10 + BLOB_RAW + b"trailer")
        assert len(blobs) == 1
        assert blobs[0].dpapi_blob_raw == BLOB_RAW
        assert blobs[0].dpapi_master_key_guid == MASTERKEY_GUID
        assert blobs[0].blob_offset == 40

    def test_base64_blob_found(self):
        blobs = carve(b"secret: " + BLOB_B64.encode() + b"\n")
        assert len(blobs) == 1
        assert blobs[0].dpapi_blob_raw == BLOB_RAW
        assert blobs[0].blob_offset == 8

    @pytest.mark.parametrize("prefix", [b"x", b"xy"])
    def test_base64_blob_at_other_alignments_found(self, prefix):
        # base64 of (prefix + blob) puts the DPAPI header at a different base64 alignment
        encoded = base64.b64encode(prefix + BLOB_RAW)
        blobs = carve(b"value=" + encoded + b";")
        assert len(blobs) == 1
        assert blobs[0].dpapi_blob_raw == BLOB_RAW

    def test_base64_blob_at_end_of_buffer_terminates(self):
        # Regression: base64 running to the end of the buffer used to loop forever
        blobs = carve(b"secret: " + BLOB_B64.encode())
        assert len(blobs) == 1
        assert blobs[0].dpapi_blob_raw == BLOB_RAW

    @pytest.mark.parametrize("signature", DPAPI_B64_SIGNATURES)
    def test_bare_base64_signature_at_end_of_buffer_terminates(self, signature):
        # The exploit from the audit: only the signature (plus a little) with no terminator
        assert carve(b"text " + signature + b"AAAA") == []
        assert carve(signature) == []

    def test_truncated_raw_blob_terminates(self):
        assert carve(b"abc" + BLOB_RAW[:30]) == []

    def test_many_bad_signatures_terminate(self):
        data = (b"AQAAANCMnd8BFdERjHoAwE/Cl+!" + b"\x01\x00\x00\x00\xd0\x8c\x9d\xdf\x01\x15\xd1\x11") * 2000
        assert carve(data) == []

    def test_no_blob(self):
        assert carve(b"nothing to see here" * 100) == []

    def test_duplicates_reported_once(self):
        blobs = carve(BLOB_RAW + b"\n" + BLOB_RAW + b"\n" + BLOB_B64.encode() + b"\n")
        assert len(blobs) == 1

    def test_scan_limit_excludes_later_blobs(self):
        data = b"A" * 100 + BLOB_RAW
        assert carve(data, scan_limit=100) == []
        assert len(carve(data, scan_limit=101)) == 1


class TestCarveFromFile:
    CHUNK = 4096
    OVERLAP = 1024

    @pytest.mark.parametrize("straddle", [1, 20, len(BLOB_RAW) // 2, len(BLOB_RAW) - 1])
    def test_raw_blob_straddling_chunk_boundary_found_once(self, tmp_path, straddle):
        start = self.CHUNK - straddle
        data = b"\xaa" * start + BLOB_RAW + b"\xbb" * (self.CHUNK * 2)
        path = tmp_path / "blob.bin"
        path.write_bytes(data)
        blobs = carve_file(path, chunk_size=self.CHUNK, overlap=self.OVERLAP)
        assert len(blobs) == 1
        assert blobs[0]["blob_offset"] == start
        assert base64.b64decode(blobs[0]["dpapi_data_b64"]) == BLOB_RAW

    @pytest.mark.parametrize("straddle", [5, 30, len(BLOB_B64) // 2, len(BLOB_B64) - 2])
    def test_b64_blob_straddling_chunk_boundary_found_once(self, tmp_path, straddle):
        start = self.CHUNK - straddle
        data = b" " * start + BLOB_B64.encode() + b"\n" + b" " * (self.CHUNK * 2)
        path = tmp_path / "blob.txt"
        path.write_bytes(data)
        blobs = carve_file(path, chunk_size=self.CHUNK, overlap=self.OVERLAP)
        assert len(blobs) == 1
        assert blobs[0]["blob_offset"] == start
        assert base64.b64decode(blobs[0]["dpapi_data_b64"]) == BLOB_RAW

    def test_file_ending_in_base64_signature_terminates(self, tmp_path):
        path = tmp_path / "evil.txt"
        path.write_bytes(b"x" * (self.CHUNK * 3 + 17) + b"AQAAANCMnd8BFdERjHoAwE/Cl+AAAA")
        assert carve_file(path, chunk_size=self.CHUNK, overlap=self.OVERLAP) == []

    def test_long_base64_run_across_many_chunks_terminates(self, tmp_path):
        path = tmp_path / "b64.txt"
        path.write_bytes(b"AQAAANCMnd8BFdERjHoAwE/Cl+" + b"A" * (self.CHUNK * 5))
        assert carve_file(path, chunk_size=self.CHUNK, overlap=self.OVERLAP) == []

    def test_blobs_in_several_chunks_and_max_blobs(self, tmp_path):
        # same blob repeated in each chunk is deduplicated across chunks
        path = tmp_path / "multi.bin"
        path.write_bytes((BLOB_RAW + b"\x00" * self.CHUNK) * 4)
        assert len(carve_file(path, chunk_size=self.CHUNK, overlap=self.OVERLAP)) == 1
        assert carve_file(path, chunk_size=self.CHUNK, overlap=self.OVERLAP, max_blobs=0) == []

    def test_default_chunking(self, tmp_path):
        path = tmp_path / "big.bin"
        path.write_bytes(b"\x00" * (512000 - 50) + BLOB_RAW + b"\x00" * 100)
        blobs = carve_file(path)
        assert len(blobs) == 1
        assert blobs[0]["blob_offset"] == 512000 - 50

    def test_empty_file(self, tmp_path):
        path = tmp_path / "empty.bin"
        path.write_bytes(b"")
        assert carve_file(path) == []

    def test_overlap_must_be_smaller_than_chunk(self, tmp_path):
        path = tmp_path / "x.bin"
        path.write_bytes(b"x")
        with pytest.raises(ValueError):
            carve_file(path, chunk_size=10, overlap=10)
