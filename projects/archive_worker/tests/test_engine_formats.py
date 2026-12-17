"""Extraction batches of 7z, tar and disk-image imports: each format extracts what one pass does across any batch
size, repeats a batch exactly, and reports the members it can't take."""

import io
from datetime import UTC, datetime, timedelta

import py7zr
import pytest
from archive_worker.cursor import decode_cursor
from archive_worker.engine import StagingError
from common.worker_contracts.archive import ArchiveFormat, MemberFailureReason, validate_archive_batch
from conftest import make_job
from images import build_7z, build_fat12, build_mbr_image, build_tar, build_zip

SEVEN_MEMBERS = [("a.txt", b"alpha"), ("dir/b.txt", b"bravo" * 50), ("a.txt", b"again"), ("c.bin", b"\x01" * 999)]


def contents(store, members) -> list[tuple[str, bytes]]:
    return [(m.member_path, store.get(m.object_id)) for m in members]


async def check_batches_match_one_pass(runner, store, expected, **fields):
    outputs, whole = await runner.import_all(**fields)
    assert len(outputs) == 1
    assert contents(store, whole) == expected
    for size in (1, 2):
        outputs, members = await runner.import_all(batch_members=size, **fields)
        assert [m.member_key for m in members] == [m.member_key for m in whole]
        assert contents(store, members) == expected
        # A repeated batch is the same batch
        job = make_job(max_members=size, **fields)
        assert await runner.batch(job) == outputs[0]
    return whole


@pytest.mark.asyncio
@pytest.mark.parametrize("solid", [True, False])
async def test_7z_solid_and_not(runner, store, solid):
    store.add(build_7z(SEVEN_MEMBERS, solid=solid))
    whole = await check_batches_match_one_pass(runner, store, SEVEN_MEMBERS)
    assert [m.member_key for m in whole] == ["7z:0", "7z:1", "7z:2", "7z:3"]
    assert decode_cursor((await runner.batch(make_job(max_members=1))).next_cursor or "").f == ArchiveFormat.SEVEN_ZIP


@pytest.mark.asyncio
async def test_7z_with_an_encrypted_folder_reports_its_members(runner, store):
    store.add(build_7z([("s.txt", b"secret")], password="pw"))
    out = await runner.batch(make_job())
    assert out.members == [] and [f.reason for f in out.failures] == [MemberFailureReason.ENCRYPTED]


@pytest.mark.asyncio
async def test_a_7z_with_an_encrypted_header_ends_the_import(runner, store):
    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, "w", password="pw", header_encryption=True) as archive:
        archive.writestr(b"x", "s.txt")
    store.add(buf.getvalue())
    out = await runner.batch(make_job())
    assert out.done and out.archive_failure == MemberFailureReason.ENCRYPTED


@pytest.mark.asyncio
async def test_7z_deadline_while_decompressing_a_solid_folder(runner, store):
    store.add(build_7z(SEVEN_MEMBERS))
    job = make_job(deadline=datetime(2030, 1, 1, tzinfo=UTC))
    calls = iter(range(10_000))
    # The selection pass asks four times, then each writer as it opens: past the deadline from the third writer
    runner.now = lambda: datetime(2030, 1, 1, tzinfo=UTC) + timedelta(seconds=next(calls) - 6)
    out = await runner.batch(job)
    validate_archive_batch(job, out)
    assert out.stopped_at_deadline and [m.member_path for m in out.members] == ["a.txt", "dir/b.txt"]
    runner.now = None
    rest = await runner.batch(job.next_batch(out, deadline=job.job.deadline.replace(year=2099)))
    assert contents(store, out.members + rest.members) == SEVEN_MEMBERS


@pytest.mark.asyncio
async def test_7z_upload_failure_fails_the_batch(runner, store):
    store.add(build_7z(SEVEN_MEMBERS))
    store.fail_puts = True
    with pytest.raises(StagingError):
        await runner.batch(make_job())


@pytest.mark.asyncio
async def test_damaged_data_in_a_7z_fails_members_not_the_batch(runner, store):
    members = [("a.txt", b"A" * 300), ("b.txt", b"B" * 300), ("c.txt", b"C" * 300)]
    data = bytearray(build_7z(members, solid=False))
    start = data.find(b"B" * 50)
    data[start + 10 : start + 20] = b"\x00" * 10
    store.add(bytes(data))
    out = await runner.batch(make_job())
    assert out.done and out.archive_failure is None
    assert contents(store, out.members) == [("a.txt", b"A" * 300)]
    # py7zr writes one folder; c.txt is behind the damaged b.txt in it, and the CRC check fails it too
    assert [(f.member_path, f.reason) for f in out.failures] == [
        ("b.txt", MemberFailureReason.CORRUPT),
        ("c.txt", MemberFailureReason.CORRUPT),
    ]


TAR_MEMBERS = [("a.txt", b"alpha"), ("dir/b.txt", b"bravo" * 300), ("a.txt", b"again"), ("e", b""), ("c", b"c")]
TAR_EXTRACTED = [m for m in TAR_MEMBERS if m[1]]


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["w", "w:gz", "w:bz2", "w:xz"])
async def test_tar_plain_and_compressed(runner, store, mode):
    store.add(build_tar(TAR_MEMBERS, mode=mode, links={"link": "/etc/passwd"}))
    whole = await check_batches_match_one_pass(runner, store, TAR_EXTRACTED)
    assert all(m.member_key.startswith("tar:") for m in whole)
    security = whole[0].security_info
    assert security is not None and (security.owner, security.group, security.mode & 0o777) == ("alice", "staff", 0o640)
    out = await runner.batch(make_job())
    assert out.skipped_empty == 1
    assert [(f.member_path, f.reason) for f in out.failures] == [("link", MemberFailureReason.UNSAFE_TYPE)]


@pytest.mark.asyncio
async def test_a_tar_cut_short_ends_the_import_after_what_it_could_read(runner, store):
    data = build_tar([("a.txt", b"a" * 600), ("b.txt", b"b" * 6000)])
    store.add(data[:5000])  # b.txt's data stops part way
    out = await runner.batch(make_job(archive_format=ArchiveFormat.TAR))
    assert out.done
    assert [m.member_path for m in out.members] == ["a.txt"]
    assert out.archive_failure == MemberFailureReason.CORRUPT


@pytest.mark.asyncio
async def test_traversal_names_in_a_tar_are_refused(runner, store):
    store.add(build_tar([("../../etc/x", b"x"), ("/abs", b"y"), ("ok", b"z")]))
    out = await runner.batch(make_job())
    assert [m.member_path for m in out.members] == ["ok"]
    assert {f.reason for f in out.failures} == {MemberFailureReason.UNSAFE_PATH}


@pytest.mark.asyncio
async def test_a_fat_image_with_a_subdirectory(runner, store):
    store.add(build_fat12({"HELLO.TXT": b"hello", "EMPTY.TXT": b""}, subdirs={"SUB": {"IN.TXT": b"in" * 400}}))
    whole = await check_batches_match_one_pass(
        runner, store, [("HELLO.TXT", b"hello"), ("SUB/IN.TXT", b"in" * 400)], archive_format=ArchiveFormat.DISK_IMAGE
    )
    assert all(m.member_key.startswith("tsk:0:") for m in whole)


@pytest.mark.asyncio
async def test_a_partitioned_disk_resumes_across_partitions(runner, store):
    store.add(build_mbr_image([{"ONE.TXT": b"one"}, {"TWO.TXT": b"two", "TRI.TXT": b"tri"}, None]))
    # pytsk3 numbers the table entries after the MBR itself; an unreadable partition is passed over
    expected = [("partition2/ONE.TXT", b"one"), ("partition3/TWO.TXT", b"two"), ("partition3/TRI.TXT", b"tri")]
    whole = await check_batches_match_one_pass(runner, store, expected, archive_format=ArchiveFormat.DISK_IMAGE)
    assert len({m.member_key for m in whole}) == 3


@pytest.mark.asyncio
async def test_data_that_is_no_filesystem_ends_the_import(runner, store):
    store.add(b"\x00" * 4096)
    out = await runner.batch(make_job(archive_format=ArchiveFormat.DISK_IMAGE))
    assert out.done and out.archive_failure == MemberFailureReason.NOT_AN_ARCHIVE and out.members == []


@pytest.mark.asyncio
@pytest.mark.parametrize("data", [b"# README\nnothing to extract here\n", b"", b"\x01" * 4096])
async def test_a_file_of_no_format_is_reported_as_not_an_archive(runner, store, data):
    """A mounted file whose name says nothing (archive_format None) and whose content is no format the worker reads:
    the import ends at once with not_an_archive, and the output is a valid answer to the job."""
    store.add(data)
    job = make_job()
    out = await runner.batch(job)
    assert out.done and out.archive_failure == MemberFailureReason.NOT_AN_ARCHIVE and out.members == []
    validate_archive_batch(job, out)


@pytest.mark.asyncio
async def test_a_zip_whose_name_says_nothing_is_extracted_by_its_content(runner, store):
    store.add(build_zip([("a.txt", b"alpha")]))
    out = await runner.batch(make_job())
    assert out.done and out.archive_failure is None
    assert contents(store, out.members) == [("a.txt", b"alpha")]
