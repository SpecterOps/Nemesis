"""Extraction batches of ZIP imports: batching and resuming, repeatability, the checks on each member, and the
limits, filters and deadline (the engine with the ZIP format, against an in-memory store)."""

import hashlib
import stat
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from archive_worker.cursor import CursorError, decode_cursor
from archive_worker.engine import SourceReadFailed, StagingError
from common.models2.api import FileFilters
from common.worker_contracts.archive import (
    ArchiveFormat,
    ExtractionLimits,
    MemberFailureReason,
    MountedClaimSource,
    validate_archive_batch,
)
from common.worker_contracts.identity import archive_member_object_id, archive_submission_id
from conftest import FAR, IMPORT, make_job
from images import build_zip, zip_with_infos

MEMBERS = [
    ("top.txt", b"top"),
    ("dir/a.txt", b"alpha"),
    ("dir/sub/b.bin", b"\x00\x01" * 300),
    ("dir/", b""),
    ("dup.txt", b"first"),
    ("dup.txt", b"second"),
    ("empty.txt", b""),
    ("../escape.txt", b"bad"),
    ("/abs.txt", b"bad"),
    ("C:/drive.txt", b"bad"),
    ("last.txt", b"last"),
]
GOOD_PATHS = ["top.txt", "dir/a.txt", "dir/sub/b.bin", "dup.txt", "dup.txt", "last.txt"]


def contents(store, members) -> list[tuple[str, bytes]]:
    return [(m.member_path, store.get(m.object_id)) for m in members]


@pytest.fixture
def zip_archive(store):
    with pytest.warns(UserWarning, match="Duplicate name"):
        store.add(build_zip(MEMBERS))


@pytest.mark.asyncio
async def test_one_batch_extracts_every_safe_member_in_order(runner, store, zip_archive):
    job = make_job()
    out = await runner.batch(job)
    validate_archive_batch(job, out)
    assert out.done and out.next_cursor is None
    assert contents(store, out.members) == [
        ("top.txt", b"top"),
        ("dir/a.txt", b"alpha"),
        ("dir/sub/b.bin", b"\x00\x01" * 300),
        ("dup.txt", b"first"),
        ("dup.txt", b"second"),
        ("last.txt", b"last"),
    ]
    # Duplicate names are two members with their own keys and submission IDs
    dups = [m for m in out.members if m.member_path == "dup.txt"]
    assert len({m.member_key for m in dups}) == 2 and len({m.submission_id for m in dups}) == 2
    assert all(m.submission_id == archive_submission_id(IMPORT, m.member_key) for m in out.members)
    assert [m.slot for m in out.members] == list(range(6)) and out.slots_used == 6
    assert all(m.object_id == archive_member_object_id(job.job.job_id, m.slot) for m in out.members)
    assert out.skipped_empty == 1
    assert out.failed == 3 and {f.reason for f in out.failures} == {MemberFailureReason.UNSAFE_PATH}
    assert out.members[0].modification_time is not None


@pytest.mark.asyncio
async def test_several_batches_equal_one_pass(runner, store, zip_archive):
    whole = (await runner.batch(make_job())).members
    for size in (1, 2, 4):
        outputs, members = await runner.import_all(batch_members=size)
        assert [m.member_key for m in members] == [m.member_key for m in whole]
        assert [m.submission_id for m in members] == [m.submission_id for m in whole]
        assert contents(store, members) == contents(store, whole)
        assert all(len(o.members) <= size for o in outputs)
        assert sum(o.failed for o in outputs) == 3 and sum(o.skipped_empty for o in outputs) == 1
        # Cursors carry the running totals
        last_cursor = outputs[-2].next_cursor
        assert last_cursor is not None and decode_cursor(last_cursor).m == len(members) - len(outputs[-1].members)


@pytest.mark.asyncio
async def test_repeating_a_batch_gives_the_same_output_and_slots(runner, store, zip_archive):
    job = make_job(max_members=3)
    first = await runner.batch(job)
    staged = {m.object_id: store.get(m.object_id) for m in first.members}
    again = await runner.batch(job)
    assert again == first
    assert {m.object_id: store.get(m.object_id) for m in again.members} == staged
    following = job.next_batch(first, deadline=FAR)
    assert await runner.batch(following) == await runner.batch(following)


@pytest.mark.asyncio
async def test_a_batch_that_died_part_way_is_redone_the_same(runner, store, zip_archive, tmp_path):
    job = make_job()
    clean = await runner.batch(job)
    store.objects = {k: v for k, v in store.objects.items() if k[1] not in {m.object_id for m in clean.members}}

    # The first attempt dies on its third upload: what it staged stays behind
    real_put = store.put_file
    calls = {"n": 0}

    async def dying_put(project_id, object_id, path):
        calls["n"] += 1
        if calls["n"] == 3:
            raise ConnectionError("killed")
        await real_put(project_id, object_id, path)

    store.put_file = dying_put
    with pytest.raises(StagingError):
        await runner.batch(job)
    store.put_file = real_put
    retried = await runner.batch(job)
    assert retried == clean
    assert contents(store, retried.members) == contents(store, clean.members)
    # Nothing is left in scratch, after the failure or the retry
    assert not any(p.is_file() for p in Path(runner.scratch).rglob("*"))


@pytest.mark.asyncio
async def test_resuming_reads_no_member_data_before_the_cursor(runner, store):
    big = [(f"m{i}.bin", bytes([i]) * 200_000) for i in range(6)]
    store.add(build_zip(big, compression=zipfile.ZIP_STORED))
    job = make_job(max_members=1)
    first = await runner.batch(job, block_bytes=64 * 1024)
    store.ranged_reads = 0
    # Jump straight to the last member: only the directory and that member are read
    cursor = decode_cursor(first.next_cursor or "").model_copy(update={"p": 5}).encode()
    last = make_job(sequence=1, cursor=cursor, max_members=1)
    out = await runner.batch(last, block_bytes=64 * 1024)
    assert [m.member_path for m in out.members] == ["m5.bin"] and out.done
    assert store.ranged_reads * 64 * 1024 < 2 * 200_000 + 3 * 64 * 1024


@pytest.mark.asyncio
async def test_filters(runner, store, zip_archive):
    # Includes are exceptions to the excludes
    globs = FileFilters(include=["dup.txt"], exclude=["*.txt"])
    out = await runner.batch(make_job(file_filters=globs))
    assert [m.member_path for m in out.members] == ["dir/sub/b.bin", "dup.txt", "dup.txt"]

    only_include = FileFilters(include=["dir/*.txt", "*.bin"])
    out = await runner.batch(make_job(file_filters=only_include))
    assert [m.member_path for m in out.members] == ["dir/a.txt", "dir/sub/b.bin"]

    only_exclude = FileFilters(exclude=["*.bin", "dup.txt"])
    out = await runner.batch(make_job(file_filters=only_exclude))
    assert [m.member_path for m in out.members] == ["top.txt", "dir/a.txt", "last.txt"]
    assert out.skipped_by_filter == 3

    regex = FileFilters(include=[r"^dir/.*\.(bin|TXT)$"], pattern_type="regex")
    out = await runner.batch(make_job(file_filters=regex))
    assert [m.member_path for m in out.members] == ["dir/a.txt", "dir/sub/b.bin"]


@pytest.mark.asyncio
async def test_a_regex_that_backtracks_forever_fails_the_member_not_the_worker(runner, store):
    store.add(build_zip([("a" * 200 + "!", b"x"), ("ok.txt", b"y")]))
    hostile = FileFilters(include=[r"^(a|aa)+$"], exclude=["zzz"], pattern_type="regex")
    started = datetime.now(UTC)
    out = await runner.batch(make_job(file_filters=hostile), filter_match_seconds=0.05)
    assert datetime.now(UTC) - started < timedelta(seconds=5)
    assert [m.member_path for m in out.members] == ["ok.txt"]
    assert [f.reason for f in out.failures] == [MemberFailureReason.OTHER]


@pytest.mark.asyncio
async def test_encrypted_symlink_and_unsupported_members_are_reported(runner, store):
    encrypted = zipfile.ZipInfo("secret.txt")
    link = zipfile.ZipInfo("link")
    link.create_system = 3
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    odd = zipfile.ZipInfo("odd.bin")
    store.add(zip_with_infos([(encrypted, b"xx"), (link, b"/etc/passwd"), (odd, b"zz"), (zipfile.ZipInfo("ok"), b"k")]))
    # An unknown compression method: patch odd.bin's method in its central directory record
    data = bytearray(store.get(store_key := next(iter(store.objects))[1]))
    central = data.rfind(b"PK\x01\x02", 0, data.rfind(b"odd.bin"))
    data[central + 10 : central + 12] = (99).to_bytes(2, "little")
    # zipfile clears the flags it is given; set secret.txt's encrypted bit in its central directory record
    secret = data.rfind(b"PK\x01\x02", 0, data.rfind(b"secret.txt"))
    data[secret + 8] |= 0x1
    store.add(bytes(data), object_id=store_key)
    out = await runner.batch(make_job())
    assert [m.member_path for m in out.members] == ["ok"]
    assert [(f.member_path, f.reason) for f in out.failures] == [
        ("secret.txt", MemberFailureReason.ENCRYPTED),
        ("link", MemberFailureReason.UNSAFE_TYPE),
        ("odd.bin", MemberFailureReason.UNSUPPORTED),
    ]


@pytest.mark.asyncio
async def test_a_bomb_like_member_is_not_decompressed(runner, store):
    zeros = b"\x00" * (4 * 1024 * 1024)
    store.add(build_zip([("bomb.bin", zeros), ("ok.txt", b"fine")]))
    out = await runner.batch(make_job(limits=ExtractionLimits(max_compression_ratio=100)))
    assert [m.member_path for m in out.members] == ["ok.txt"]
    assert [(f.member_path, f.reason) for f in out.failures] == [("bomb.bin", MemberFailureReason.TOO_LARGE)]
    # Zeros deflate past the default ratio too; with no ratio limit the member goes through
    out = await runner.batch(make_job())
    assert out.failures[0].reason == MemberFailureReason.TOO_LARGE
    out = await runner.batch(make_job(limits=ExtractionLimits(max_compression_ratio=None)))
    assert [m.member_path for m in out.members] == ["bomb.bin", "ok.txt"]


@pytest.mark.asyncio
async def test_member_and_batch_size_limits(runner, store):
    store.add(build_zip([("small.txt", b"s" * 10), ("big.bin", b"b" * 5000), ("tail.txt", b"t" * 10)]))
    # A member over the member limit is reported, never read
    out = await runner.batch(make_job(limits=ExtractionLimits(max_member_bytes=1000)))
    assert [m.member_path for m in out.members] == ["small.txt", "tail.txt"]
    assert out.failures[0].reason == MemberFailureReason.TOO_LARGE
    # A member larger than the batch's bytes goes alone
    outputs, members = await runner.import_all(batch_bytes=100)
    assert [[m.member_path for m in o.members] for o in outputs] == [["small.txt"], ["big.bin"], ["tail.txt"]]
    assert [m.size for m in members] == [10, 5000, 10]


@pytest.mark.asyncio
async def test_import_totals_end_the_import(runner, store):
    store.add(build_zip([(f"f{i}.txt", b"x" * 10) for i in range(5)]))
    outputs, members = await runner.import_all(batch_members=2, limits=ExtractionLimits(max_total_members=3))
    assert len(members) == 3 and outputs[-1].done and outputs[-1].limit_reached == "members"
    outputs, members = await runner.import_all(batch_members=2, limits=ExtractionLimits(max_total_bytes=25))
    assert len(members) == 2 and outputs[-1].limit_reached == "bytes"


@pytest.mark.asyncio
async def test_the_deadline_stops_new_members_and_the_cursor_resumes_there(runner, store, zip_archive):
    job = make_job(deadline=datetime(2030, 1, 1, tzinfo=UTC))
    ticks = iter(range(10_000))

    def clock():
        # Past the deadline from the fifth question on
        return datetime(2030, 1, 1, tzinfo=UTC) + timedelta(seconds=next(ticks) - 4)

    runner.now = clock
    out = await runner.batch(job)
    validate_archive_batch(job, out)
    assert out.stopped_at_deadline and not out.done and out.next_cursor
    assert [m.member_path for m in out.members] == ["top.txt", "dir/a.txt", "dir/sub/b.bin", "dup.txt"]
    runner.now = None
    rest = await runner.batch(job.next_batch(out, deadline=FAR))
    assert [m.member_path for m in out.members + rest.members] == GOOD_PATHS


@pytest.mark.asyncio
async def test_a_batch_started_after_its_deadline_returns_at_once_where_it_started(runner, store, zip_archive):
    first = await runner.batch(make_job(max_members=2))
    late = make_job(sequence=1, cursor=first.next_cursor, deadline=datetime(2020, 1, 1, tzinfo=UTC))
    out = await runner.batch(late)
    validate_archive_batch(late, out)
    assert out.members == [] and out.stopped_at_deadline and out.next_cursor == first.next_cursor


@pytest.mark.asyncio
async def test_a_member_that_is_the_archive_itself_is_not_extracted(runner, store):
    inner = build_zip([("x.txt", b"x")])
    store.add(build_zip([("copy.zip", inner), ("y.txt", b"y")]))
    out = await runner.batch(make_job(archive_sha256=hashlib.sha256(inner).hexdigest()))
    assert [m.member_path for m in out.members] == ["y.txt"]
    assert out.failures[0].reason == MemberFailureReason.SELF_COPY
    assert out.slots_used == 2  # the copy was written to its slot before it was recognised


@pytest.mark.asyncio
async def test_an_unreadable_or_missing_archive_ends_the_import(runner, store):
    store.add(b"this is not a zip at all")
    out = await runner.batch(make_job(archive_format=ArchiveFormat.ZIP))
    assert out.done and out.archive_failure == MemberFailureReason.CORRUPT and out.members == []
    store.objects.clear()
    out = await runner.batch(make_job())
    assert out.done and out.archive_failure == MemberFailureReason.OTHER


@pytest.mark.asyncio
async def test_failing_reads_and_uploads_fail_the_batch_for_a_retry(runner, store, zip_archive):
    store.fail_reads = True
    with pytest.raises(SourceReadFailed):
        await runner.batch(make_job())
    store.fail_reads = False
    store.fail_puts = True
    with pytest.raises(StagingError):
        await runner.batch(make_job())


@pytest.mark.asyncio
async def test_a_cursor_this_worker_did_not_write_is_refused(runner, store, zip_archive):
    with pytest.raises(CursorError):
        await runner.batch(make_job(sequence=1, cursor="zip:2"))
    bad_position = '{"v":1,"f":"zip","p":"x","m":0,"b":0}'
    with pytest.raises(CursorError):
        await runner.batch(make_job(sequence=1, cursor=bad_position))
    other_format = '{"v":1,"f":"tar","p":[0,0],"m":0,"b":0}'
    with pytest.raises(CursorError):
        await runner.batch(make_job(sequence=1, cursor=other_format, archive_format=ArchiveFormat.ZIP))


@pytest.mark.asyncio
async def test_a_mounted_claim_is_read_in_place_and_only_under_the_claims_folder(runner, store, tmp_path):
    claimed = runner.claims / "imp1"
    claimed.mkdir()
    (claimed / "case.zip").write_bytes(build_zip([("a.txt", b"a")]))
    job = make_job(object_id=None, source=MountedClaimSource(claim_path="imp1/case.zip"))
    out = await runner.batch(job)
    assert contents(store, out.members) == [("a.txt", b"a")]

    outside = tmp_path / "outside.zip"
    outside.write_bytes(build_zip([("b.txt", b"b")]))
    (claimed / "link.zip").symlink_to(outside)
    out = await runner.batch(make_job(object_id=None, source=MountedClaimSource(claim_path="imp1/link.zip")))
    assert out.done and out.archive_failure == MemberFailureReason.OTHER and out.members == []
