"""read_file's byte formats (hex, base64, strings) and its storage-decoded text, on a real PostgreSQL: which ids are
accepted (a file's or a transform's object, as row-level security shows them to the caller), that the row check comes
before storage, that byte formats return the bytes of exactly the id given, and that walking with next_offset
reproduces an object byte for byte. Object storage is the harness's fake (mcp_pg.FakeStorage).

Skipped unless NEMESIS_TEST_POSTGRES_URL and NEMESIS_TEST_POSTGRES_API_URL are set (mcp_pg.py says how).
"""

import base64
import hashlib
import random
import uuid

import mcp_pg
import pytest
from mcp_pg import NASTY, needs_postgres

pytestmark = needs_postgres

PDF = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n" + random.Random(7).randbytes(30_000) + b"\n%%EOF\n"


def hive(mark: str) -> bytes:
    """A binary with strings in it: one ASCII, one UTF-16LE, and the project's mark."""
    rng = random.Random(mark)
    filler = bytes([*range(1, 32), *range(127, 256)])
    noise = bytes(rng.choice(filler) for _ in range(20_000))
    return (
        b"regf\x00\x00\x00\x01"
        + noise
        + f"\x01ASCII secret of {mark}\x01".encode()
        + noise
        + "\\Users\\Administrator\\NTUSER.DAT".encode("utf-16-le")
        + noise
    )


@pytest.fixture(scope="module")
def pg():
    with mcp_pg.harness() as h:
        for p in h.world.projects:
            h.storage.objects[p.oid("report")] = PDF + p.mark.encode()
            h.storage.objects[p.oid("sam")] = hive(p.mark)
            h.storage.objects[p.oid("zip")] = b"PK\x03\x04" + p.mark.encode() + bytes(64)
            h.storage.objects[str(p.transforms["markdown"])] = f"# markdown of {p.mark}\n{NASTY}\n".encode()
            h.storage.objects[str(p.transforms["summary_text"])] = b"\xff\xfe" + f"summary {p.mark}".encode("utf-16-le")
        yield h


@pytest.fixture(scope="module")
def A(pg):
    return pg.world.a


def decode(out, fmt: str) -> bytes:
    if fmt == "base64":
        return base64.b64decode(out.data)
    data = b""
    for line in out.data.split("\n") if out.data else []:
        offset, digits = line.split(": ")
        assert int(offset) == int(out.meta["offset"]) + len(data)
        data += bytes.fromhex(digits)
    return data


def walk(pg, who: str, object_id: str, fmt: str) -> tuple[bytes, int]:
    data, offset, calls = b"", 0, 0
    while True:
        out = pg.ok(who, "read_file", object_id=object_id, format=fmt, offset=offset)
        calls += 1
        assert out.meta["offset"] == str(offset) and "[truncated" not in out.text
        data += decode(out, fmt)
        if "next_offset" not in out.meta:
            return data, calls
        offset = int(out.meta["next_offset"])


@pytest.mark.parametrize("fmt", ["hex", "base64"])
@pytest.mark.parametrize("budget", ["1000", "4000", "20000"])
def test_walking_a_pdf_reproduces_the_pdf_not_its_extracted_text(pg, A, monkeypatch, fmt, budget):
    monkeypatch.setenv("MCP_OUTPUT_CHAR_BUDGET", budget)
    data, calls = walk(pg, "a", A.oid("report"), fmt)
    expected = pg.storage.objects[A.oid("report")]
    assert hashlib.sha256(data).hexdigest() == hashlib.sha256(expected).hexdigest() and calls > 1
    # format=text of the same file still follows its extracted_text transform
    out = pg.ok("a", "read_file", object_id=A.oid("report"))
    assert out.meta["text_source"].startswith("extracted_text transform ")


@pytest.mark.parametrize("fmt", ["hex", "base64", "strings"])
def test_byte_formats_accept_a_transform_object_and_read_exactly_it(pg, A, fmt):
    markdown = str(A.transforms["markdown"])
    out = pg.ok("a", "read_file", object_id=markdown, format=fmt)
    stored = pg.storage.objects[markdown]
    assert out.meta["total_length"] == str(len(stored)) and NASTY not in out.outside_blocks()
    if fmt == "strings":
        assert f"markdown of {A.mark}" in out.data
    else:
        assert decode(out, fmt) == stored


def test_strings_finds_ascii_and_utf16_in_a_binary(pg, A):
    out = pg.ok("a", "read_file", object_id=A.oid("sam"), format="strings")
    lines = [line.split("\t", 2) for line in out.data.split("\n")]
    assert ["a", f"ASCII secret of {A.mark}"] in [line[1:] for line in lines]
    assert ["u", "\\Users\\Administrator\\NTUSER.DAT"] in [line[1:] for line in lines]
    sam = pg.storage.objects[A.oid("sam")]
    for offset, enc, text in lines:
        raw = text.encode("utf-16-le") if enc == "u" else text.encode()
        assert sam[int(offset) : int(offset) + len(raw)] == raw  # the offset is where the string is


def test_the_no_text_error_points_to_strings_which_works(pg, A):
    out = pg.call("a", "read_file", object_id=A.oid("sam"))
    assert out.error and "format='strings'" in out.text and "get_file(include=['transforms'])" in out.text
    out = pg.ok("a", "read_file", object_id=A.oid("zip"), format="hex", length=4)
    assert out.data == "00000000: 504b0304"  # a zip is bytes like any other


def test_a_larger_length_is_clamped_and_said(pg, A):
    out = pg.ok("a", "read_file", object_id=A.oid("report"), format="base64", length=10**8)
    assert any("length clamped to" in n for n in out.notes)
    assert int(out.meta["returned"]) == int(out.meta["next_offset"]) < 10**8


def test_storage_text_of_transforms_says_where_it_came_from(pg, A):
    out = pg.ok("a", "read_file", object_id=str(A.transforms["markdown"]))
    assert out.meta["text_source"] == "storage, decoded as utf-8" and out.data.startswith("# markdown of")
    out = pg.ok("a", "read_file", object_id=str(A.transforms["summary_text"]))  # UTF-16 with a byte order mark
    assert out.meta["text_source"] == "storage, decoded as utf-16-le" and out.data == f"summary {A.mark}"


@pytest.mark.parametrize("fmt", ["text", "hex", "base64", "strings"])
def test_another_projects_ids_and_unknown_ids_are_not_found_and_never_reach_storage(pg, fmt):
    other = pg.world.b
    reads = len(pg.storage.reads)
    for object_id in (other.oid("report"), other.oid("sam"), str(other.transforms["markdown"]), str(uuid.uuid4())):
        for who in ("a", "out"):
            out = pg.call(who, "read_file", object_id=object_id, format=fmt)
            assert out.error and out.text.startswith("File not found"), (who, out.text)
            assert other.mark not in out.text
    assert pg.storage.reads[reads:] == []  # the row check failed first: storage was never asked
    # The other project's own operator reads them
    assert pg.ok("b", "read_file", object_id=other.oid("sam"), format="hex", length=8).data.endswith("7265676600000001")
