"""archive-worker: extraction batches of an archive import, and the bounded interactive ZIP reads for MCP.

**Imports.** A coordinator workflow owns each import and calls EXTRACT_ARCHIVE_BATCH once per batch: batch 0 starts
with no cursor, and each next batch passes the cursor the previous one returned, until one reports ``done``. A
crash resumes at the last batch the workflow recorded. The worker stages each extracted member at
archive_member_object_id(job, slot), slots numbered from 0 in extraction order, and returns the members' references
(ArchiveBatchOutput). Each member carries a stable submission ID derived from the import ID and the member's identity
in its archive (``member_key``: e.g. its central-directory index and header offset, or a disk image's partition and
inode), not its name, which two members can share. A retried batch extracts the same members in the same order, so
it reports the same slots, object IDs and submission IDs.

The coordinator validates the batch (validate_archive_batch), builds each child's File message with ``child_file``
from the lineage it holds for the import (the worker never sees it), and publishes the children to new_file, where
admission is deduplicated on the submission ID.

A stored archive's listing (the container_analyzer module) is a module run on this worker: module_run.py's contract
with WorkerActivity.LIST_ARCHIVE.

**Interactive ZIP reads** are Dapr service invocations (ZIP_LIST_METHOD, ZIP_READ_METHOD) that answer within the
MCP request: a page of the member listing, or a byte range of one member.
"""

from enum import StrEnum
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import AfterValidator, Base64Bytes, Field, model_validator

from ..container_paths import join_container_path
from ..models import File
from ..models2.api import AgentId, FileFilters, SecurityInfo, SourceName, UTCDatetime
from .base import NonNegativeInt, ShortError, StrictModel, Violation, ViolationCode, no_nul, raise_if_any
from .identity import WorkerActivity, archive_member_object_id, archive_submission_id
from .jobs import JobEnvelope
from .limits import (
    DEFAULT_BATCH_BYTES,
    DEFAULT_BATCH_MEMBERS,
    DEFAULT_MAX_COMPRESSION_RATIO,
    DEFAULT_MAX_MEMBER_BYTES,
    MAX_BATCH_BYTES,
    MAX_BATCH_MEMBERS,
    MAX_BATCHES_PER_IMPORT,
    MAX_CLAIM_PATH_CHARS,
    MAX_CURSOR_CHARS,
    MAX_MEMBER_BYTES,
    MAX_MEMBER_KEY_CHARS,
    MAX_MEMBER_PATH_CHARS,
    MAX_OWNER_CHARS,
    MAX_REPORTED_MEMBER_FAILURES,
    MAX_ZIP_MEMBER_KIND_CHARS,
    ZIP_LIST_MAX,
    ZIP_MAX_ARCHIVE_BYTES_LIMIT,
    ZIP_MAX_CALL_SECONDS,
    ZIP_MAX_MEMBERS,
    ZIP_MAX_RECORD_VALUE,
    ZIP_READ_MAX_BYTES,
)


def _relative_path(value: str) -> str:
    """A path below a folder (the claims folder, an archive's root): no way out of it."""
    no_nul(value)
    parts = value.split("/")
    if value.startswith("/") or "\\" in value or any(part in ("", ".", "..") for part in parts):
        raise ValueError("must be a relative path of plain components separated by /")
    return value


def _container_path(value: str) -> str:
    no_nul(value)
    if not value.rstrip("/"):
        raise ValueError("a container needs a path")
    return value


Cursor = Annotated[str, Field(min_length=1, max_length=MAX_CURSOR_CHARS), AfterValidator(no_nul)]
MemberPath = Annotated[str, Field(min_length=1, max_length=MAX_MEMBER_PATH_CHARS), AfterValidator(no_nul)]
# An extracted member's path, appended to its container's (child_file): relative, plain components, so it stays
# below the container's separator. A component may still end in "!" (a real name can): see common.container_paths
ExtractedMemberPath = Annotated[MemberPath, AfterValidator(_relative_path)]


# --- import batches ---


class StoredObjectSource(StrictModel):
    """An archive stored in the project (an upload, or a stored file extracted from the File Viewer)."""

    kind: Literal["stored_object"] = "stored_object"
    object_id: UUID


class MountedClaimSource(StrictModel):
    """A file the folder watcher claimed on the mounted intake, read in place."""

    kind: Literal["mounted_claim"] = "mounted_claim"
    claim_path: Annotated[str, Field(min_length=1, max_length=MAX_CLAIM_PATH_CHARS), AfterValidator(_relative_path)]


ArchiveSource = Annotated[StoredObjectSource | MountedClaimSource, Field(discriminator="kind")]


class ArchiveFormat(StrEnum):
    ZIP = "zip"
    SEVEN_ZIP = "7z"
    TAR = "tar"  # plain, gzip, bzip2 or xz
    DISK_IMAGE = "disk_image"  # a partition table or a filesystem The Sleuth Kit reads


# What a disk image's name ends with: raw images and the forensic formats (today's large-container detection)
_DISK_IMAGE_SUFFIXES = (
    ".dd",
    ".raw",
    ".img",
    ".image",
    ".bin",
    ".dmg",
    ".e01",
    ".ex01",
    ".l01",
    ".lx01",
    ".ewf",
    ".s01",
)
_TAR_SUFFIXES = (".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz", ".tbz2", ".tar.xz", ".txz")


def archive_format_from_name(name: str) -> ArchiveFormat | None:
    """The format NAME's extension stands for, or None (the worker then decides by content). The coordinator passes
    it with each batch: decided by content alone, a disk image that happens to end in ZIP-like bytes reads as a ZIP."""
    lower = name.lower()
    if lower.endswith(".zip"):
        return ArchiveFormat.ZIP
    if lower.endswith(".7z"):
        return ArchiveFormat.SEVEN_ZIP
    if lower.endswith(_TAR_SUFFIXES):
        return ArchiveFormat.TAR
    if lower.endswith(_DISK_IMAGE_SUFFIXES):
        return ArchiveFormat.DISK_IMAGE
    return None


class ExtractionLimits(StrictModel):
    """Bounds on what an import extracts, beyond the batch's. ``max_member_bytes`` and ``max_compression_ratio``
    apply to each member (checked from the archive's own records before a member is decompressed, and again on the
    bytes actually written). The totals apply to the whole import: the worker carries the running counts in its
    cursor and reports ``limit_reached`` when one stops it; None is no limit."""

    max_member_bytes: Annotated[int, Field(ge=1, le=MAX_MEMBER_BYTES)] = DEFAULT_MAX_MEMBER_BYTES
    max_compression_ratio: Annotated[int, Field(ge=1)] | None = DEFAULT_MAX_COMPRESSION_RATIO
    max_total_members: Annotated[int, Field(ge=1)] | None = None
    max_total_bytes: Annotated[int, Field(ge=1)] | None = None


class ArchiveBatchInput(StrictModel):
    """Extract the next batch of an import: at most ``max_members`` members and ``max_bytes`` bytes (a single larger
    member goes alone), skipping members the import's filters exclude. The job's sequence is the batch number."""

    job: JobEnvelope
    import_id: UUID
    source: ArchiveSource
    cursor: Cursor | None = None  # None: start at the beginning
    max_members: Annotated[int, Field(ge=1, le=MAX_BATCH_MEMBERS)] = DEFAULT_BATCH_MEMBERS
    max_bytes: Annotated[int, Field(ge=1, le=MAX_BATCH_BYTES)] = DEFAULT_BATCH_BYTES
    file_filters: FileFilters | None = None
    # None: the worker decides by content (archive_format_from_name gives it from the file's name)
    archive_format: ArchiveFormat | None = None
    limits: ExtractionLimits = Field(default_factory=ExtractionLimits)
    # The archive's own SHA-256 (lower-case hex), when known: a member with the same content is not extracted, so an
    # archive that contains itself (a ZIP quine) is not imported forever
    archive_sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")] | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.job.activity != WorkerActivity.EXTRACT_ARCHIVE_BATCH:
            raise ValueError("the job is not an extraction batch")
        source_object = self.source.object_id if isinstance(self.source, StoredObjectSource) else None
        if self.job.object_id != source_object:
            raise ValueError("the job's object must be the stored archive (none for a mounted claim)")
        if (self.job.sequence == 0) != (self.cursor is None):
            raise ValueError("only the first batch starts without a cursor")
        if self.job.sequence >= MAX_BATCHES_PER_IMPORT:
            raise ValueError("too many batches for one import")
        return self

    def next_batch(self, output: "ArchiveBatchOutput", *, deadline: UTCDatetime) -> "ArchiveBatchInput":
        """The input of the batch after OUTPUT (a validated, unfinished batch of this one)."""
        if output.done or output.next_cursor is None:
            raise ValueError("the import is done")
        job = JobEnvelope.create(
            workflow_id=self.job.workflow_id,
            activity=self.job.activity,
            project_id=self.job.project_id,
            object_id=self.job.object_id,
            sequence=self.job.sequence + 1,
            deadline=deadline,
        )
        return self.model_copy(update={"job": job, "cursor": output.next_cursor})


class MemberSecurityInfo(StrictModel):
    """A member's owner, group and mode as its archive records them (common.file_details)."""

    owner: Annotated[str, Field(max_length=MAX_OWNER_CHARS), AfterValidator(no_nul)] | None = None
    group: Annotated[str, Field(max_length=MAX_OWNER_CHARS), AfterValidator(no_nul)] | None = None
    mode: Annotated[int, Field(ge=0, le=0o177777)] | None = None


class ArchiveMember(StrictModel):
    slot: Annotated[int, Field(ge=0, lt=MAX_BATCH_MEMBERS)]
    object_id: UUID  # archive_member_object_id(job, slot)
    member_key: Annotated[str, Field(min_length=1, max_length=MAX_MEMBER_KEY_CHARS), AfterValidator(no_nul)]
    submission_id: UUID  # archive_submission_id(import, member_key)
    # The member's path inside the archive, "/"-separated (a disk image's starts with its partition)
    member_path: ExtractedMemberPath
    size: NonNegativeInt
    creation_time: UTCDatetime | None = None
    access_time: UTCDatetime | None = None
    modification_time: UTCDatetime | None = None
    security_info: MemberSecurityInfo | None = None


class MemberFailureReason(StrEnum):
    ENCRYPTED = "encrypted"
    CORRUPT = "corrupt"
    UNSUPPORTED = "unsupported"  # a compression method the worker can't read, or a directory nested too deep
    TOO_LARGE = "too_large"  # over max_member_bytes, or decompresses past max_compression_ratio
    UNSAFE_PATH = "unsafe_path"  # absolute, with "..", a drive, a NUL or a name over 255 characters
    UNSAFE_TYPE = "unsafe_type"  # a link, device, FIFO or other entry that isn't a regular file
    SELF_COPY = "self_copy"  # the archive's own content (archive_sha256)
    STAGING_FAILED = "staging_failed"  # read, but could not be stored
    OTHER = "other"
    # archive_failure only: no format the worker reads (not a ZIP, 7z or tar, and neither a filesystem nor a partition
    # table), e.g. a stray file of the mounted folder whose name says nothing
    NOT_AN_ARCHIVE = "not_an_archive"


class MemberFailure(StrictModel):
    member_path: MemberPath
    reason: MemberFailureReason
    error: ShortError | None = None


class ArchiveBatchOutput(StrictModel):
    """One batch's members, how far the worker got and what it skipped.

    ``slots_used``: slots the worker staged into, members or not (a member that failed after it was written still
    used one), so the coordinator knows what to delete. ``failed`` counts every member that could not be extracted;
    ``failures`` names the first few. ``skipped_empty`` counts empty members (not extracted: nothing to enrich).

    ``stopped_at_deadline``: the job's deadline passed before the batch was full; ``next_cursor`` is where it stopped
    (the batch's own cursor when it got nowhere). ``limit_reached``: an import total of ExtractionLimits stopped the
    import (``done`` is then set although members are left). ``archive_failure``: the archive itself can't be read
    (not the format it was taken for, damaged, encrypted headers, no readable filesystem); ``done`` is then set.
    """

    job_id: UUID
    project_id: UUID
    import_id: UUID
    members: Annotated[list[ArchiveMember], Field(max_length=MAX_BATCH_MEMBERS)] = Field(default_factory=list)
    slots_used: Annotated[int, Field(ge=0, le=MAX_BATCH_MEMBERS)] = 0
    next_cursor: Cursor | None = None
    done: bool
    skipped_by_filter: NonNegativeInt = 0
    skipped_empty: NonNegativeInt = 0
    failed: NonNegativeInt = 0
    failures: Annotated[list[MemberFailure], Field(max_length=MAX_REPORTED_MEMBER_FAILURES)] = Field(
        default_factory=list
    )
    stopped_at_deadline: bool = False
    limit_reached: Literal["members", "bytes"] | None = None
    archive_failure: MemberFailureReason | None = None
    archive_error: ShortError | None = None


def validate_archive_batch(job: ArchiveBatchInput, output: ArchiveBatchOutput) -> None:
    """Raises ContractViolation unless OUTPUT answers JOB: its members sit in the job's slots under the IDs derived
    for them, are distinct, fit the batch's limits, and the cursor either moves on or the import is done."""
    violations = []
    if output.job_id != job.job.job_id:
        violations.append(Violation(ViolationCode.WRONG_JOB, "job_id", "not this job"))
    if output.project_id != job.job.project_id:
        violations.append(Violation(ViolationCode.WRONG_JOB, "project_id", "not this job's project"))
    if output.import_id != job.import_id:
        violations.append(Violation(ViolationCode.WRONG_JOB, "import_id", "not this job's import"))
    if output.slots_used > job.max_members or len(output.members) > job.max_members:
        violations.append(Violation(ViolationCode.LIMIT_EXCEEDED, "members", f"over {job.max_members} members"))
    total = sum(member.size for member in output.members)
    if total > job.max_bytes and len(output.members) > 1:
        violations.append(Violation(ViolationCode.LIMIT_EXCEEDED, "members", f"over {job.max_bytes} bytes"))

    slots: set[int] = set()
    keys: set[str] = set()
    for i, member in enumerate(output.members):
        where = f"members[{i}]"
        if member.slot >= output.slots_used:
            violations.append(Violation(ViolationCode.UNDECLARED_OBJECT, f"{where}.slot", "past slots_used"))
        if member.object_id != archive_member_object_id(job.job.job_id, member.slot):
            violations.append(Violation(ViolationCode.UNDECLARED_OBJECT, f"{where}.object_id", "not the slot's object"))
        if member.submission_id != archive_submission_id(job.import_id, member.member_key):
            violations.append(Violation(ViolationCode.INCONSISTENT, f"{where}.submission_id", "not derived from key"))
        if member.slot in slots:
            violations.append(Violation(ViolationCode.DUPLICATE_ENTRY, f"{where}.slot"))
        if member.member_key in keys:
            violations.append(Violation(ViolationCode.DUPLICATE_ENTRY, f"{where}.member_key"))
        if member.size > job.limits.max_member_bytes:
            violations.append(Violation(ViolationCode.LIMIT_EXCEEDED, f"{where}.size", "over max_member_bytes"))
        slots.add(member.slot)
        keys.add(member.member_key)

    if output.done and output.next_cursor is not None:
        violations.append(Violation(ViolationCode.INCONSISTENT, "next_cursor", "set although done"))
    if output.done and output.stopped_at_deadline:
        violations.append(Violation(ViolationCode.INCONSISTENT, "stopped_at_deadline", "set although done"))
    if output.limit_reached is not None and not output.done:
        violations.append(Violation(ViolationCode.INCONSISTENT, "limit_reached", "set although not done"))
    if output.archive_failure is not None and not output.done:
        violations.append(Violation(ViolationCode.INCONSISTENT, "archive_failure", "set although not done"))
    if output.archive_failure == MemberFailureReason.NOT_AN_ARCHIVE and (job.job.sequence != 0 or output.members):
        # Only the first batch decides the format: one that extracted something was an archive
        violations.append(Violation(ViolationCode.INCONSISTENT, "archive_failure", "not an archive after members"))
    if any(failure.reason == MemberFailureReason.NOT_AN_ARCHIVE for failure in output.failures):
        violations.append(Violation(ViolationCode.INCONSISTENT, "failures", "not_an_archive is the archive's"))
    if not output.done:
        # Only a batch cut short by its deadline may end where it started
        stuck = output.next_cursor == job.cursor and not output.stopped_at_deadline
        if output.next_cursor is None or stuck:
            violations.append(Violation(ViolationCode.INCONSISTENT, "next_cursor", "does not move on"))
        if job.job.sequence + 1 >= MAX_BATCHES_PER_IMPORT:
            violations.append(Violation(ViolationCode.LIMIT_EXCEEDED, "done", f"{MAX_BATCHES_PER_IMPORT} batches"))
    if len(output.failures) > output.failed:
        violations.append(Violation(ViolationCode.INCONSISTENT, "failures", "more than failed"))
    raise_if_any(violations)


def unreferenced_member_objects(job: ArchiveBatchInput, output: ArchiveBatchOutput) -> list[UUID]:
    """Slots of a validated batch that no member refers to: delete them. Every slot the batch may have written, not
    only those below ``slots_used``: an earlier attempt of the same job that got further (and then died) wrote slots
    past the ones the attempt that answered used."""
    kept = {member.slot for member in output.members}
    return [archive_member_object_id(job.job.job_id, s) for s in range(job.max_members) if s not in kept]


def member_objects_of_discarded_batch(job: ArchiveBatchInput) -> list[UUID]:
    """Every object a batch may have written, for a batch whose output is not used."""
    return [archive_member_object_id(job.job.job_id, s) for s in range(job.max_members)]


class ArchiveLineage(StrictModel):
    """What the coordinator holds for an import to build its children's File messages."""

    import_id: UUID  # the children's originating_container_id
    project_id: UUID
    agent_id: AgentId
    source: SourceName
    timestamp: UTCDatetime
    # The archive's path; each member's path is appended to it after CONTAINER_SEPARATOR (common.container_paths)
    container_path: Annotated[str, AfterValidator(_container_path)]
    # The archive's own object when it is a stored file (File Viewer extraction), else None
    originating_object_id: UUID | None = None
    # The archive's nesting level; its members are one deeper
    nesting_level: NonNegativeInt = 0


def child_file(lineage: ArchiveLineage, member: ArchiveMember) -> File:
    """The new_file message for MEMBER of the import LINEAGE describes."""
    return File(
        object_id=member.object_id,
        agent_id=lineage.agent_id,
        source=lineage.source,
        project_id=lineage.project_id,
        timestamp=lineage.timestamp,
        path=join_container_path(lineage.container_path, member.member_path),
        originating_object_id=lineage.originating_object_id,
        originating_container_id=lineage.import_id,
        nesting_level=lineage.nesting_level + 1,
        creation_time=member.creation_time,
        access_time=member.access_time,
        modification_time=member.modification_time,
        security_info=SecurityInfo(**member.security_info.model_dump()) if member.security_info else None,
        submission_id=member.submission_id,
    )


# --- interactive ZIP reads (MCP) ---


class ZipListRequest(StrictModel):
    project_id: UUID
    object_id: UUID
    offset: NonNegativeInt = 0
    limit: Annotated[int, Field(ge=1, le=ZIP_LIST_MAX)] = ZIP_LIST_MAX


class ZipListEntry(StrictModel):
    index: NonNegativeInt  # position in the central directory
    # As stored, control characters escaped (a ZIP may store an empty name); cut to MAX_MEMBER_PATH_CHARS when longer,
    # with ``path_truncated`` set (such a member can't be read by name)
    path: Annotated[str, Field(max_length=MAX_MEMBER_PATH_CHARS), AfterValidator(no_nul)]
    path_truncated: bool = False
    size: NonNegativeInt  # uncompressed
    kind: Annotated[str, Field(min_length=1, max_length=MAX_ZIP_MEMBER_KIND_CHARS, pattern=r"^[a-z0-9_]+$")]


class ZipListResponse(StrictModel):
    object_id: UUID
    total_members: Annotated[int, Field(ge=0, le=ZIP_MAX_MEMBERS)]
    offset: NonNegativeInt
    entries: Annotated[list[ZipListEntry], Field(max_length=ZIP_LIST_MAX)] = Field(default_factory=list)
    next_offset: NonNegativeInt | None = None


class ZipReadRequest(StrictModel):
    project_id: UUID
    object_id: UUID
    member: MemberPath
    offset: NonNegativeInt = 0
    length: Annotated[int, Field(ge=1, le=ZIP_READ_MAX_BYTES)] = ZIP_READ_MAX_BYTES


class ZipReadResponse(StrictModel):
    object_id: UUID
    member_size: NonNegativeInt  # what can be read of the member in all
    # The member's uncompressed size as the central directory states it: more than member_size when only the first
    # part of a compressed member may be decompressed in one call
    declared_size: NonNegativeInt
    offset: NonNegativeInt
    data: Annotated[Base64Bytes, Field(max_length=ZIP_READ_MAX_BYTES)]  # base64 in JSON
    same_name_count: Annotated[int, Field(ge=1)] = 1  # members with this path; the last one is read


ZipRefusalReason = Literal["archive_bytes", "directory", "fetch_bytes", "directory_member", "compression_method"]
# The reasons each code may carry
_ZIP_REASONS: dict[str, frozenset[str]] = {
    "too_large": frozenset({"archive_bytes", "directory", "fetch_bytes"}),
    "unsupported": frozenset({"directory_member", "compression_method"}),
}
RecordValue = Annotated[int, Field(ge=0, le=ZIP_MAX_RECORD_VALUE)]


class ArchiveCallError(StrictModel):
    """Why an interactive read was refused (the HTTP status says it failed; this says why).

    No text: web-api words the message itself, from the code and these typed, bounded facts (a compromised worker
    can at worst state a wrong number). ``reason`` says which bound or member kind refused the call:
    archive_bytes (the ZIP is over ``max_archive_bytes``), directory (``members`` entries and ``directory_bytes``
    bytes, as the ZIP states them, over the shared ZIP_MAX_* limits), fetch_bytes (the call would read more than
    ZIP_MAX_FETCH_BYTES from storage); directory_member, or compression_method (``method``, the ZIP's method number).
    ``call_seconds``: the worker's time limit for one call, for timed_out."""

    # unsupported: a directory or a compression method the worker can't read; out_of_range: an offset past what one
    # call may decompress; timed_out: the call ran out of time (a slow store or decompressor)
    code: Literal[
        "not_a_zip",
        "corrupt",
        "encrypted",
        "not_found",
        "too_large",
        "unsupported",
        "out_of_range",
        "timed_out",
        "busy",
    ]
    reason: ZipRefusalReason | None = None
    max_archive_bytes: Annotated[int, Field(ge=1, le=ZIP_MAX_ARCHIVE_BYTES_LIMIT)] | None = None
    members: RecordValue | None = None
    directory_bytes: RecordValue | None = None
    method: Annotated[int, Field(ge=0, le=0xFFFF)] | None = None
    call_seconds: Annotated[int, Field(ge=1, le=ZIP_MAX_CALL_SECONDS)] | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.reason is not None and self.reason not in _ZIP_REASONS.get(self.code, frozenset()):
            raise ValueError(f"reason {self.reason} does not go with {self.code}")
        facts = {
            "max_archive_bytes": (self.max_archive_bytes, self.reason == "archive_bytes"),
            "members": (self.members, self.reason == "directory"),
            "directory_bytes": (self.directory_bytes, self.reason == "directory"),
            "method": (self.method, self.reason == "compression_method"),
            "call_seconds": (self.call_seconds, self.code == "timed_out"),
        }
        for name, (value, allowed) in facts.items():
            if value is not None and not allowed:
                raise ValueError(f"{name} does not go with this refusal")
        return self


def validate_zip_list(request: ZipListRequest, response: ZipListResponse) -> None:
    violations = []
    if response.object_id != request.object_id:
        violations.append(Violation(ViolationCode.WRONG_JOB, "object_id", "not the requested object"))
    if response.offset != request.offset:
        violations.append(Violation(ViolationCode.INCONSISTENT, "offset", "not the requested offset"))
    if len(response.entries) > request.limit:
        violations.append(Violation(ViolationCode.LIMIT_EXCEEDED, "entries", f"over {request.limit} entries"))
    if [entry.index for entry in response.entries] != list(
        range(request.offset, request.offset + len(response.entries))
    ):
        violations.append(Violation(ViolationCode.INCONSISTENT, "entries", "not consecutive from the offset"))
    end = request.offset + len(response.entries)
    if end > response.total_members:
        violations.append(Violation(ViolationCode.INCONSISTENT, "total_members", "fewer than listed"))
    if response.next_offset != (end if end < response.total_members else None):
        violations.append(Violation(ViolationCode.INCONSISTENT, "next_offset", "not where the page ends"))
    raise_if_any(violations)


def validate_zip_read(request: ZipReadRequest, response: ZipReadResponse) -> None:
    violations = []
    if response.object_id != request.object_id:
        violations.append(Violation(ViolationCode.WRONG_JOB, "object_id", "not the requested object"))
    if response.offset != request.offset:
        violations.append(Violation(ViolationCode.INCONSISTENT, "offset", "not the requested offset"))
    if len(response.data) > request.length:
        violations.append(Violation(ViolationCode.LIMIT_EXCEEDED, "data", f"over {request.length} bytes"))
    if response.offset + len(response.data) > response.member_size:
        violations.append(Violation(ViolationCode.INCONSISTENT, "data", "past the member's end"))
    if response.member_size > response.declared_size:
        violations.append(Violation(ViolationCode.INCONSISTENT, "member_size", "more than declared_size"))
    raise_if_any(violations)
