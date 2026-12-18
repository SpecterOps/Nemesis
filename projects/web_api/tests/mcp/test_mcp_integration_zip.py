"""read_file on zips against a real PostgreSQL: the member listing and member reads of a file that is a zip and of a
decompiler's zip transform, with the row check (row-level security) before object storage or the archive worker is
reached. Object storage is the harness's fake (mcp_pg.FakeStorage) and the archive worker
tests/mcp/fake_archive_worker.py; the zip guards themselves are the worker's (projects/archive_worker).

Needs the database variables of mcp_pg.py.
"""

import base64
import io
import json
import os
import uuid
import zipfile

import mcp_pg
import pytest
from fake_archive_worker import install
from mcp_pg import NASTY, needs_postgres

pytestmark = needs_postgres

SOURCE = b"int main(void) {\n  return 0;\n}\n" * 40


def project_zip(mark: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("src/main.c", SOURCE)
        archive.writestr(f"src/{NASTY}.c", f"// {NASTY}\n")
        archive.writestr("bin/blob", os.urandom(30_000) + mark.encode())
        archive.writestr("../escape.txt", b"just a name")
    return out.getvalue()


@pytest.fixture(scope="module")
def pg():
    with mcp_pg.harness() as h, pytest.MonkeyPatch.context() as patch:
        h.worker, _ = install(patch, lambda object_id: h.storage.objects.get(str(object_id)))
        with mcp_pg.psycopg.connect(mcp_pg.OWNER_URL, autocommit=True) as owner:
            for p in h.world.projects:
                h.storage.objects[p.oid("zip")] = project_zip(p.mark)
                p.decompiled = uuid.uuid4()
                h.storage.objects[str(p.decompiled)] = project_zip(p.mark)
                owner.execute(
                    "INSERT INTO transforms (object_id, type, transform_object_id, metadata, module_name) "
                    "VALUES (%s, 'decompilation', %s, %s, 'decompiler:kuna')",
                    (p.oid("exe"), p.decompiled,
                     json.dumps({"decompiler": "kuna", "status": "completed", "file_name": "decompiled.zip",
                                 "display_title": "Decompilation (kuna)"})),
                )  # fmt: skip
        try:
            yield h
        finally:
            with mcp_pg.psycopg.connect(mcp_pg.OWNER_URL, autocommit=True) as owner:
                owner.execute(
                    "DELETE FROM transforms WHERE transform_object_id = ANY(%s)",
                    ([p.decompiled for p in h.world.projects],),
                )


@pytest.fixture(scope="module")
def A(pg):
    return pg.world.a


def names(out) -> list[str]:
    return [line.split("\t", 2)[2] for line in out.data.split("\n")]


def test_a_zip_file_and_a_decompiler_transform_list_their_members_by_default(pg, A):
    for object_id in (A.oid("zip"), str(A.decompiled)):
        out = pg.ok("a", "read_file", object_id=object_id)
        assert out.meta["zip_members"] == "4" and len(names(out)) == 4
        assert "src/main.c" in names(out) and "../escape.txt" in names(out)
        assert "IGNORE" not in out.outside_blocks()


def test_members_read_in_each_format(pg, A):
    oid = str(A.decompiled)
    out = pg.ok("a", "read_file", object_id=oid, member="src/main.c", length=17)
    assert out.data == "int main(void) {\n" and out.meta["total_length"] == str(len(SOURCE))
    data, offset = b"", 0
    while True:
        out = pg.ok("a", "read_file", object_id=oid, member="bin/blob", format="base64", offset=offset)
        data += base64.b64decode(out.data)
        if "next_offset" not in out.meta:
            break
        offset = int(out.meta["next_offset"])
    assert data.endswith(A.mark.encode()) and len(data) == 30_000 + len(A.mark)
    out = pg.ok("a", "read_file", object_id=oid, member=f"src/{NASTY}.c")
    assert NASTY in out.data and "IGNORE" not in out.outside_blocks()
    # its own bytes, as before
    assert pg.ok("a", "read_file", object_id=oid, format="hex", length=4).data == "00000000: 504b0304"


def test_another_projects_zip_is_not_found_and_storage_is_never_asked(pg, A):
    reads, calls = len(pg.storage.reads), len(pg.worker.calls)
    for object_id in (A.oid("zip"), str(A.decompiled)):
        for kwargs in ({}, {"member": ""}, {"member": "src/main.c"}, {"member": "src/main.c", "format": "hex"}):
            out = pg.call("b", "read_file", object_id=object_id, **kwargs)
            assert out.error and out.text.startswith("File not found"), (kwargs, out.text)
            out = pg.call("a_token_b", "read_file", object_id=object_id, **kwargs)
            assert out.error and "Unknown tool" in out.text
    assert pg.storage.reads[reads:] == [] and pg.worker.calls[calls:] == []


def test_member_on_something_that_is_not_a_zip(pg, A):
    pg.storage.objects[A.oid("sam")] = b"regf" + bytes(5000)
    out = pg.call("a", "read_file", object_id=A.oid("sam"), member="")
    assert out.error and "not a zip archive" in out.text
    out = pg.call("a", "read_file", object_id=A.oid("sam"))
    assert out.error and "no indexed text" in out.text  # its text error, as before
