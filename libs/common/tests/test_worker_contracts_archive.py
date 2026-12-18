"""worker_contracts: archive import batches, child references and interactive ZIP reads."""

import base64
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import pytest
from common.models2.api import FileFilters
from common.worker_contracts.archive import (
    ArchiveBatchInput,
    ArchiveBatchOutput,
    ArchiveCallError,
    ArchiveFormat,
    ArchiveLineage,
    ArchiveMember,
    ExtractionLimits,
    MemberFailure,
    MemberFailureReason,
    MemberSecurityInfo,
    MountedClaimSource,
    StoredObjectSource,
    ZipListEntry,
    ZipListRequest,
    ZipListResponse,
    ZipReadRequest,
    ZipReadResponse,
    archive_format_from_name,
    child_file,
    member_objects_of_discarded_batch,
    unreferenced_member_objects,
    validate_archive_batch,
    validate_zip_list,
    validate_zip_read,
)
from common.worker_contracts.base import ContractViolation, ViolationCode, parse_output
from common.worker_contracts.identity import WorkerActivity, archive_member_object_id, archive_submission_id
from common.worker_contracts.jobs import JobEnvelope
from common.worker_contracts.limits import MAX_BATCHES_PER_IMPORT
from pydantic import ValidationError

PROJECT = UUID("11111111-1111-1111-1111-111111111111")
ARCHIVE = UUID("22222222-2222-2222-2222-222222222222")
IMPORT = UUID("33333333-3333-3333-3333-333333333333")
DEADLINE = datetime(2026, 12, 16, tzinfo=UTC)


def make_job(sequence: int = 0, object_id: UUID | None = ARCHIVE, **overrides: Any) -> JobEnvelope:
    fields: dict[str, Any] = {
        "workflow_id": "import.wf",
        "activity": WorkerActivity.EXTRACT_ARCHIVE_BATCH,
        "project_id": PROJECT,
        "object_id": object_id,
        "deadline": DEADLINE,
        "sequence": sequence,
    }
    return JobEnvelope.create(**(fields | overrides))


def make_batch(sequence: int = 0, cursor: str | None = None, **overrides: Any) -> ArchiveBatchInput:
    fields: dict[str, Any] = {
        "job": make_job(sequence),
        "import_id": IMPORT,
        "source": StoredObjectSource(object_id=ARCHIVE),
        "cursor": cursor,
        "max_members": 4,
        "max_bytes": 1000,
    }
    return ArchiveBatchInput(**(fields | overrides))


BATCH = make_batch()


def member(slot: int, key: str, path: str = "dir/a.txt", size: int = 10, job: ArchiveBatchInput = BATCH, **extra):
    return ArchiveMember(
        slot=slot,
        object_id=archive_member_object_id(job.job.job_id, slot),
        member_key=key,
        submission_id=archive_submission_id(job.import_id, key),
        member_path=path,
        size=size,
        **extra,
    )


def batch_output(members: list[ArchiveMember], **overrides: Any) -> ArchiveBatchOutput:
    fields: dict[str, Any] = {
        "job_id": BATCH.job.job_id,
        "project_id": PROJECT,
        "import_id": IMPORT,
        "members": members,
        "slots_used": len(members),
        "next_cursor": "zip:2",
        "done": False,
    }
    return ArchiveBatchOutput(**(fields | overrides))


def refused(output: ArchiveBatchOutput, job: ArchiveBatchInput = BATCH) -> set[ViolationCode]:
    with pytest.raises(ContractViolation) as caught:
        validate_archive_batch(job, output)
    return caught.value.codes


class TestBatchInput:
    def test_round_trips_with_filters(self):
        batch = make_batch(file_filters=FileFilters(include=["*.txt"]))
        assert ArchiveBatchInput.model_validate(batch.model_dump()) == batch

    def test_mounted_claim_has_no_object(self):
        batch = make_batch(job=make_job(object_id=None), source=MountedClaimSource(claim_path="claimed/imp/disk.dd"))
        assert batch.job.object_id is None
        with pytest.raises(ValidationError, match="stored archive"):
            make_batch(source=MountedClaimSource(claim_path="claimed/imp/disk.dd"))

    @pytest.mark.parametrize("path", ["../etc/passwd", "/abs/path", "a//b", "a/./b", "a\\b", "a/\x00"])
    def test_claim_paths_stay_under_the_claims_folder(self, path):
        with pytest.raises(ValidationError):
            MountedClaimSource(claim_path=path)

    def test_stored_source_must_be_the_jobs_object(self):
        with pytest.raises(ValidationError, match="stored archive"):
            make_batch(source=StoredObjectSource(object_id=uuid4()))

    def test_only_the_first_batch_starts_without_a_cursor(self):
        with pytest.raises(ValidationError, match="cursor"):
            make_batch(cursor="zip:2")
        with pytest.raises(ValidationError, match="cursor"):
            make_batch(job=make_job(1))

    def test_other_activities_are_refused(self):
        with pytest.raises(ValidationError, match="extraction batch"):
            make_batch(job=make_job(activity=WorkerActivity.RUN_MODULES))

    def test_next_batch_moves_on(self):
        output = batch_output([member(0, "zip:0")])
        following = BATCH.next_batch(output, deadline=DEADLINE)
        assert following.job.sequence == 1 and following.cursor == "zip:2"
        assert following.job.job_id != BATCH.job.job_id
        # A replayed workflow builds the same next batch
        assert BATCH.next_batch(output, deadline=DEADLINE) == following
        with pytest.raises(ValueError, match="done"):
            BATCH.next_batch(batch_output([], done=True, next_cursor=None), deadline=DEADLINE)


class TestBatchOutput:
    def test_valid_batch(self):
        validate_archive_batch(BATCH, batch_output([member(0, "zip:0"), member(1, "zip:1", path="dir/a.txt")]))

    def test_last_batch(self):
        validate_archive_batch(BATCH, batch_output([], done=True, next_cursor=None, skipped_by_filter=7))

    def test_a_retry_reports_the_same_ids(self):
        assert member(0, "zip:0") == member(0, "zip:0")

    def test_object_must_be_the_slots(self):
        bad = member(0, "zip:0").model_copy(update={"object_id": uuid4()})
        assert refused(batch_output([bad])) == {ViolationCode.UNDECLARED_OBJECT}

    def test_submission_id_must_derive_from_the_key(self):
        bad = member(0, "zip:0").model_copy(update={"submission_id": archive_submission_id(IMPORT, "zip:9")})
        assert refused(batch_output([bad])) == {ViolationCode.INCONSISTENT}

    def test_members_are_distinct(self):
        assert refused(batch_output([member(0, "zip:0"), member(1, "zip:0")])) == {ViolationCode.DUPLICATE_ENTRY}
        assert refused(batch_output([member(0, "zip:0"), member(0, "zip:1")])) == {ViolationCode.DUPLICATE_ENTRY}

    def test_slot_past_slots_used(self):
        assert refused(batch_output([member(1, "zip:1")], slots_used=1)) == {ViolationCode.UNDECLARED_OBJECT}

    def test_batch_limits(self):
        members = [member(i, f"zip:{i}") for i in range(5)]
        assert ViolationCode.LIMIT_EXCEEDED in refused(batch_output(members))
        big = [member(0, "zip:0", size=600), member(1, "zip:1", size=600)]
        assert refused(batch_output(big)) == {ViolationCode.LIMIT_EXCEEDED}
        # One member larger than the batch budget still goes, alone
        validate_archive_batch(BATCH, batch_output([member(0, "zip:0", size=5000)]))

    def test_cursor_must_move_on_until_done(self):
        assert refused(batch_output([], next_cursor=None)) == {ViolationCode.INCONSISTENT}
        assert refused(batch_output([], done=True)) == {ViolationCode.INCONSISTENT}
        later = make_batch(sequence=1, cursor="zip:2")
        output = batch_output([], job_id=later.job.job_id, next_cursor="zip:2")
        assert refused(output, later) == {ViolationCode.INCONSISTENT}

    def test_an_import_never_done_is_stopped(self):
        last = make_batch(sequence=MAX_BATCHES_PER_IMPORT - 1, cursor="c")
        output = batch_output([], job_id=last.job.job_id, next_cursor="d")
        assert refused(output, last) == {ViolationCode.LIMIT_EXCEEDED}

    def test_wrong_import_or_job(self):
        assert refused(batch_output([], import_id=uuid4())) == {ViolationCode.WRONG_JOB}
        assert refused(batch_output([], job_id=uuid4())) == {ViolationCode.WRONG_JOB}

    def test_failures_are_counted(self):
        failure = {"member_path": "x", "reason": "encrypted"}
        output = parse_output(ArchiveBatchOutput, batch_output([]).model_dump() | {"failures": [failure], "failed": 0})
        assert refused(output) == {ViolationCode.INCONSISTENT}

    @pytest.mark.parametrize(
        "change",
        [
            {"next_cursor": "x" * 2000},
            {"members": [{"slot": 0}]},
            {"failures": [{"member_path": "x", "reason": "because"}]},
            {"slots_used": -1},
        ],
    )
    def test_malformed_output_does_not_parse(self, change):
        with pytest.raises(ContractViolation) as caught:
            parse_output(ArchiveBatchOutput, batch_output([]).model_dump() | change)
        assert caught.value.codes == {ViolationCode.MALFORMED}

    def test_cleanup(self):
        output = batch_output([member(0, "zip:0"), member(2, "zip:2")], slots_used=3)
        # Slot 3 too: an earlier attempt of the job may have got further before it died
        assert unreferenced_member_objects(BATCH, output) == [
            archive_member_object_id(BATCH.job.job_id, s) for s in (1, 3)
        ]
        assert len(set(member_objects_of_discarded_batch(BATCH))) == BATCH.max_members

    def test_a_batch_stopped_by_its_deadline_may_end_where_it_started(self):
        later = make_batch(sequence=1, cursor="zip:2")
        output = batch_output([], job_id=later.job.job_id, next_cursor="zip:2", stopped_at_deadline=True)
        validate_archive_batch(later, output)
        assert refused(batch_output([], done=True, next_cursor=None, stopped_at_deadline=True)) == {
            ViolationCode.INCONSISTENT
        }

    def test_an_unreadable_archive_ends_the_import(self):
        validate_archive_batch(
            BATCH, batch_output([], done=True, next_cursor=None, archive_failure="corrupt", archive_error="bad")
        )
        assert refused(batch_output([], archive_failure="encrypted")) == {ViolationCode.INCONSISTENT}

    def test_not_an_archive_is_said_by_the_first_batch_only_and_never_of_a_member(self):
        done = {"done": True, "next_cursor": None, "archive_failure": "not_an_archive"}
        validate_archive_batch(BATCH, batch_output([], **done))
        # A batch that extracted members was reading an archive
        assert refused(batch_output([member(0, "k0")], **done)) == {ViolationCode.INCONSISTENT}
        later = make_batch(sequence=1, cursor="zip:2")
        assert refused(batch_output([], job_id=later.job.job_id, **done), later) == {ViolationCode.INCONSISTENT}
        failure = MemberFailure(member_path="a.txt", reason=MemberFailureReason.NOT_AN_ARCHIVE)
        assert refused(batch_output([], failed=1, failures=[failure])) == {ViolationCode.INCONSISTENT}

    def test_an_import_limit_ends_the_import(self):
        validate_archive_batch(BATCH, batch_output([], done=True, next_cursor=None, limit_reached="bytes"))
        assert refused(batch_output([], limit_reached="members")) == {ViolationCode.INCONSISTENT}

    def test_members_over_the_member_limit_are_refused(self):
        job = make_batch(limits=ExtractionLimits(max_member_bytes=100))
        out = batch_output([member(0, "zip:0", size=101, job=job)], job_id=job.job.job_id)
        assert refused(out, job) == {ViolationCode.LIMIT_EXCEEDED}


class TestFormatsAndLimits:
    @pytest.mark.parametrize(
        ("name", "expected"),
        [
            ("Evidence.ZIP", ArchiveFormat.ZIP),
            ("a.7z", ArchiveFormat.SEVEN_ZIP),
            ("logs.tar.gz", ArchiveFormat.TAR),
            ("logs.tgz", ArchiveFormat.TAR),
            ("disk.E01", ArchiveFormat.DISK_IMAGE),
            ("disk.dd", ArchiveFormat.DISK_IMAGE),
            ("notes.txt", None),
            ("archive", None),
        ],
    )
    def test_format_from_name(self, name, expected):
        assert archive_format_from_name(name) is expected

    def test_limits_round_trip_and_are_bounded(self):
        batch = make_batch(
            archive_format=ArchiveFormat.ZIP,
            limits=ExtractionLimits(max_member_bytes=10, max_total_members=5, max_compression_ratio=None),
            archive_sha256="ab" * 32,
        )
        assert ArchiveBatchInput.model_validate(batch.model_dump(mode="json")) == batch
        with pytest.raises(ValidationError):
            ExtractionLimits(max_member_bytes=0)
        with pytest.raises(ValidationError):
            make_batch(archive_sha256="AB" * 32)


class TestChildFile:
    def test_child_inherits_the_imports_lineage(self):
        lineage = ArchiveLineage(
            import_id=IMPORT,
            project_id=PROJECT,
            agent_id="agent",
            source="host://ws01",
            timestamp=DEADLINE,
            container_path="/uploads/evidence.zip",
            originating_object_id=ARCHIVE,
            nesting_level=1,
        )
        modified = datetime(2025, 1, 2, tzinfo=UTC)
        security = MemberSecurityInfo(mode=0o644)
        child = member(0, "zip:0", path="dir/a.txt", modification_time=modified, security_info=security)
        file = child_file(lineage, child)
        assert file.path == "/uploads/evidence.zip!/dir/a.txt"
        assert (file.object_id, file.originating_container_id, file.originating_object_id) == (
            child.object_id,
            IMPORT,
            ARCHIVE,
        )
        assert file.nesting_level == 2 and file.is_extracted_from_archive()
        assert file.modification_time == modified
        assert file.security_info is not None and file.security_info.mode == 0o644
        # Admission on new_file dedupes by it: the same member of the same import is the same submission
        assert file.submission_id == child.submission_id == archive_submission_id(IMPORT, "zip:0")

    @pytest.mark.parametrize(
        ("container_path", "member_path", "expected"),
        [
            ("/C:/collect.zip", "Users/itadmin/notes.txt", "/C:/collect.zip!/Users/itadmin/notes.txt"),
            ("collect.zip", "a.txt", "collect.zip!/a.txt"),  # a container with no folder
            ("/C:/outer.zip!/inner.7z", "file.txt", "/C:/outer.zip!/inner.7z!/file.txt"),  # nested
            (
                "/images/disk.dd",
                "partition2/Windows/System32/config/SAM",
                "/images/disk.dd!/partition2/Windows/System32/config/SAM",
            ),
            ("/x/a.zip", "name!/b.txt", "/x/a.zip!/name!/b.txt"),  # a real folder may end in "!"
        ],
    )
    def test_member_path_follows_the_containers(self, container_path, member_path, expected):
        lineage = ArchiveLineage(
            import_id=IMPORT,
            project_id=PROJECT,
            agent_id="agent",
            source="host://ws01",
            timestamp=DEADLINE,
            container_path=container_path,
        )
        assert child_file(lineage, member(0, "zip:0", path=member_path)).path == expected

    def test_two_archives_in_one_folder_keep_their_members_apart(self):
        def lineage(path):
            return ArchiveLineage(
                import_id=IMPORT, project_id=PROJECT, agent_id="a", source="s", timestamp=DEADLINE, container_path=path
            )

        child = member(0, "zip:0", path="Users/bob/notes.txt")
        assert child_file(lineage("/C:/a.zip"), child).path != child_file(lineage("/C:/b.zip"), child).path

    @pytest.mark.parametrize("path", ["", "/", "//", "a\x00b"])
    def test_lineage_needs_a_container_path(self, path):
        with pytest.raises(ValidationError):
            ArchiveLineage(
                import_id=IMPORT, project_id=PROJECT, agent_id="a", source="s", timestamp=DEADLINE, container_path=path
            )

    @pytest.mark.parametrize(
        "path", ["/etc/passwd", "../escape.txt", "a/../../b", "a//b", "./a", "a/", "a\\b", "C:\\x"]
    )
    def test_member_path_must_stay_below_the_container(self, path):
        # The worker refuses these (unsafe_path); a member that names one anyway fails the batch's contract
        with pytest.raises(ValidationError):
            member(0, "zip:0", path=path)

    def test_member_security_info_has_no_free_form_part(self):
        with pytest.raises(ValidationError):
            MemberSecurityInfo.model_validate({"owner": "root", "extra": {"anything": 1}})


class TestZipReads:
    def test_listing_page(self):
        request = ZipListRequest(project_id=PROJECT, object_id=ARCHIVE, offset=2, limit=2)
        entries = [ZipListEntry(index=i, path=f"m{i}", size=1, kind="deflate") for i in (2, 3)]
        more = ZipListResponse(object_id=ARCHIVE, total_members=5, offset=2, entries=entries, next_offset=4)
        validate_zip_list(request, more)
        validate_zip_list(request, ZipListResponse(object_id=ARCHIVE, total_members=4, offset=2, entries=entries))

    @pytest.mark.parametrize(
        "change",
        [
            {"object_id": uuid4()},
            {"offset": 0},
            {"next_offset": None},
            {"total_members": 3},
            {"entries": [ZipListEntry(index=i, path="m", size=1, kind="stored") for i in (2, 4)]},
            {"entries": [ZipListEntry(index=i, path="m", size=1, kind="stored") for i in (2, 3, 4)], "next_offset": 5},
        ],
    )
    def test_bad_listing_is_refused(self, change):
        request = ZipListRequest(project_id=PROJECT, object_id=ARCHIVE, offset=2, limit=2)
        entries = [ZipListEntry(index=i, path=f"m{i}", size=1, kind="deflate") for i in (2, 3)]
        fields: dict[str, Any] = {"object_id": ARCHIVE, "total_members": 5, "offset": 2, "entries": entries}
        fields |= {"next_offset": 4} | change
        with pytest.raises(ContractViolation):
            validate_zip_list(request, ZipListResponse(**fields))

    def test_member_read_round_trips_as_base64(self):
        request = ZipReadRequest(project_id=PROJECT, object_id=ARCHIVE, member="a.txt", offset=0, length=10)
        response = ZipReadResponse(
            object_id=ARCHIVE, member_size=5, declared_size=5, offset=0, data=base64.b64encode(b"hello")
        )
        assert response.data == b"hello"
        assert ZipReadResponse.model_validate_json(response.model_dump_json()) == response
        validate_zip_read(request, response)

    def test_bad_member_read_is_refused(self):
        request = ZipReadRequest(project_id=PROJECT, object_id=ARCHIVE, member="a.txt", offset=0, length=3)
        response = ZipReadResponse(
            object_id=ARCHIVE, member_size=4, declared_size=4, offset=0, data=base64.b64encode(b"hello")
        )
        with pytest.raises(ContractViolation) as caught:
            validate_zip_read(request, response)
        assert caught.value.codes == {ViolationCode.LIMIT_EXCEEDED, ViolationCode.INCONSISTENT}
        over = ZipReadResponse(object_id=ARCHIVE, member_size=9, declared_size=5, offset=0, data=b"")
        with pytest.raises(ContractViolation, match="member_size"):
            validate_zip_read(request, over)

    def test_listing_entries_may_have_empty_or_cut_names(self):
        assert ZipListEntry(index=0, path="", size=0, kind="stored").path == ""
        assert ZipListEntry(index=0, path="a", path_truncated=True, size=0, kind="stored").path_truncated
        with pytest.raises(ValidationError):
            ZipListEntry(index=0, path="a" * 5000, size=0, kind="stored")

    def test_read_length_is_bounded(self):
        with pytest.raises(ValidationError):
            ZipReadRequest(project_id=PROJECT, object_id=ARCHIVE, member="a", length=10**9)

    @pytest.mark.parametrize(
        "body",
        [
            {"code": "too_large", "reason": "archive_bytes", "max_archive_bytes": 209_715_200},
            {"code": "too_large", "reason": "directory", "members": 2**64 - 1, "directory_bytes": 17_000_000},
            {"code": "too_large", "reason": "directory", "members": 100_001},
            {"code": "too_large", "reason": "fetch_bytes"},
            {"code": "too_large"},
            {"code": "unsupported", "reason": "compression_method", "method": 99},
            {"code": "unsupported", "reason": "directory_member"},
            {"code": "timed_out", "call_seconds": 30},
            {"code": "busy"},
        ],
    )
    def test_refusals_carry_typed_facts(self, body):
        assert ArchiveCallError.model_validate(body).model_dump(exclude_none=True) == body

    @pytest.mark.parametrize(
        "body",
        [
            {"code": "corrupt", "detail": "free text from the worker"},  # no text field at all
            {"code": "too_large", "reason": "compression_method"},  # a reason of another code
            {"code": "corrupt", "reason": "directory"},
            {"code": "too_large", "reason": "fetch_bytes", "max_archive_bytes": 5},  # a number of another reason
            {"code": "too_large", "reason": "archive_bytes", "max_archive_bytes": 2**32 + 1},  # out of range
            {"code": "too_large", "reason": "directory", "members": -1},
            {"code": "too_large", "reason": "directory", "members": 2**64},
            {"code": "unsupported", "reason": "compression_method", "method": 70_000},
            {"code": "unsupported", "reason": "compression_method", "method": "deflate64"},
            {"code": "corrupt", "call_seconds": 30},
            {"code": "timed_out", "call_seconds": 51},
            {"code": "timed_out", "call_seconds": 0},
        ],
    )
    def test_refusals_with_text_or_misplaced_numbers_are_refused(self, body):
        with pytest.raises(ValidationError):
            ArchiveCallError.model_validate(body)
