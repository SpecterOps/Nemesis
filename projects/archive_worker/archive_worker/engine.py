"""One extraction batch of an archive import (common.worker_contracts.archive): open the source, resume at the
cursor, extract up to the batch's limits, stage each member at its slot, and say where the next batch starts.

Each format (formats/*.py) walks its members from a position in a fixed order and asks the BatchContext about each
one (``consider``): a directory or a member the batch doesn't take is skipped (counted, with failures named), and
the first member that doesn't fit (batch full, an import total reached, the job's deadline passed) stops the batch
at that member's position. The rest are extracted into the next slot, in order: a retry of the same batch makes the
same decisions in the same order, so it stages the same members in the same slots under the same IDs, and the
coordinator sees the same output. Only the deadline can stop a retry earlier or later; the members it staged are
then a prefix of the other attempt's.

Members are written to a temporary file in the job's scratch directory (one per slot, the bytes counted against
the member's declared size and hashed as they are written), then uploaded while the next one is extracted, a few
at a time (Uploader). A failure to read the source or to store a member fails the whole batch (the coordinator
retries it); a member the archive can't give (damaged, encrypted, too large, unsafe) is counted and the batch goes
on.
"""

import hashlib
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import IO, TYPE_CHECKING, Any, Literal, Protocol

from common.logger import get_logger
from common.worker_contracts.archive import (
    ArchiveBatchInput,
    ArchiveBatchOutput,
    ArchiveFormat,
    ArchiveMember,
    MemberFailure,
    MemberFailureReason,
)
from common.worker_contracts.identity import archive_member_object_id, archive_submission_id
from common.worker_contracts.limits import (
    MAX_ERROR_CHARS,
    MAX_MEMBER_PATH_CHARS,
    MAX_REPORTED_MEMBER_FAILURES,
    RATIO_CHECK_MIN_BYTES,
)

from .cursor import CursorError, CursorState, decode_cursor
from .filters import FilterTimeout, MemberFilter
from .members import Entry, MemberError, member_times_and_security, normalize_member_path, unsafe_path_reason
from .scratch import job_scratch
from .source import ClaimNotFound, Source, open_source
from .store import ObjectMissing, SyncStore

if TYPE_CHECKING:
    from concurrent.futures import Future

logger = get_logger(__name__)

_LIMITS: dict[str, Literal["members", "bytes"]] = {"limit_members": "members", "limit_bytes": "bytes"}


class Action(Enum):
    SKIP = "skip"
    EXTRACT = "extract"
    STOP = "stop"


class BatchCancelled(BaseException):
    """The activity was cancelled (shutdown): stop at once. A BaseException, so parsers' handlers don't swallow it."""


class StagingError(Exception):
    """A member could not be written to scratch or uploaded: the batch fails and is retried."""


class SourceReadFailed(Exception):
    """Reading the archive's bytes failed (object storage, the mounted file): the batch fails and is retried."""


class ArchiveUnreadable(Exception):
    """The archive itself can't be read as its format. The message is fixed text, never data from the archive."""

    def __init__(self, reason: MemberFailureReason, message: str) -> None:
        super().__init__(message)
        self.reason = reason


class MemberSink:
    """A member's temporary file: counts and hashes what is written and refuses bytes past BUDGET (the member's
    declared size: no format may produce more than its records say)."""

    def __init__(self, path: Path, slot: int, budget: int, cancelled: threading.Event) -> None:
        self.path = path
        self.slot = slot
        self.budget = budget
        self.written = 0
        self.sha256 = hashlib.sha256()
        self._cancelled = cancelled
        try:
            self._file: IO[bytes] = open(path, "wb")  # noqa: SIM115 - closed by close()
        except OSError as e:
            raise StagingError("could not create a scratch file") from e

    def write(self, data: bytes | bytearray | memoryview) -> int:
        if self._cancelled.is_set():
            raise BatchCancelled
        n = len(data)
        if self.written + n > self.budget:
            raise MemberError(MemberFailureReason.CORRUPT, "member is longer than its declared size")
        self.sha256.update(data)
        try:
            self._file.write(data)
        except OSError as e:
            raise StagingError("could not write a scratch file") from e
        self.written += n
        return n

    def close(self) -> None:
        if not self._file.closed:
            try:
                self._file.close()
            except OSError as e:
                raise StagingError("could not write a scratch file") from e

    def discard(self) -> None:
        try:
            self._file.close()
        except OSError:
            pass
        self.path.unlink(missing_ok=True)


class Uploader:
    """Uploads staged members on the event loop while the extraction thread goes on: at most MAX_INFLIGHT at once and
    MAX_BYTES together (a single larger member goes alone), so scratch holds a bounded amount. Each temporary file is
    removed once its upload ends. ``drain`` waits for all and raises the first failure."""

    def __init__(self, sync: SyncStore, project_id: Any, max_inflight: int, max_bytes: int) -> None:
        self._sync = sync
        self._project_id = project_id
        self._max_inflight = max_inflight
        self._max_bytes = max_bytes
        self._inflight: list[tuple[Future[None], int]] = []

    async def _upload(self, object_id: Any, path: Path) -> None:
        try:
            await self._sync.store.put_file(self._project_id, object_id, str(path))
        finally:
            # A scratch file on local disk: removing it doesn't wait on anything worth a thread
            path.unlink(missing_ok=True)  # noqa: ASYNC240

    def _wait_oldest(self) -> None:
        future, _ = self._inflight.pop(0)
        try:
            future.result()
        except Exception as e:
            raise StagingError(f"could not store a member ({type(e).__name__})") from e

    def put(self, object_id: Any, path: Path, size: int) -> None:
        while self._inflight and (
            len(self._inflight) >= self._max_inflight or sum(n for _, n in self._inflight) + size > self._max_bytes
        ):
            self._wait_oldest()
        self._inflight.append((self._sync.submit(self._upload(object_id, path)), size))

    def drain(self) -> None:
        while self._inflight:
            self._wait_oldest()

    def abort(self) -> None:
        for future, _ in self._inflight:
            future.cancel()
        self._inflight.clear()


@dataclass
class _Event:
    ordinal: int
    kind: str  # "filter", "empty" or "fail"
    failure: MemberFailure | None = None


def _reportable_path(name: str) -> str:
    """A member's name as a failure may report it (MemberPath: non-empty, no NUL, bounded)."""
    shown = normalize_member_path(name.replace("\x00", "\\x00")) or "<unnamed>"
    return shown[:MAX_MEMBER_PATH_CHARS]


class BatchContext:
    """What a format asks while it walks one batch's members (see the module docstring)."""

    def __init__(
        self,
        job: ArchiveBatchInput,
        member_filter: MemberFilter,
        scratch: Path,
        uploader: Uploader,
        state: CursorState | None,
        cancelled: threading.Event,
        source_failed: Callable[[], BaseException | None] = lambda: None,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.job = job
        self.filter = member_filter
        self.scratch = scratch
        self.uploader = uploader
        self.cancelled = cancelled
        self.source_failed = source_failed
        self.now = now
        self.total_members = state.m if state else 0
        self.total_bytes = state.b if state else 0
        self.members: list[ArchiveMember] = []
        self.slots_used = 0
        self.stop_reason: str | None = None
        self._events: list[_Event] = []
        self._ordinal = 0
        self._planned_members = 0
        self._planned_bytes = 0

    # --- decisions ---

    def deadline_passed(self) -> bool:
        return self.now() >= self.job.job.deadline

    def consider(self, entry: Entry) -> Action:
        """Whether ENTRY is extracted (the batch takes it), skipped (counted), or stops the batch here."""
        if self.cancelled.is_set():
            raise BatchCancelled
        entry.ordinal = self._ordinal
        self._ordinal += 1
        if entry.is_dir:
            return Action.SKIP
        if self.deadline_passed():
            self.stop_reason = "deadline"
            return Action.STOP
        if (unsafe := unsafe_path_reason(entry.path)) is not None:
            return self._skip_failed(entry, MemberFailureReason.UNSAFE_PATH, unsafe)
        try:
            kept = self.filter.keeps(normalize_member_path(entry.filter_path))
        except FilterTimeout:
            return self._skip_failed(entry, MemberFailureReason.OTHER, "file filter took too long on this path")
        if not kept:
            self._events.append(_Event(entry.ordinal, "filter"))
            return Action.SKIP
        if not entry.is_regular:
            return self._skip_failed(entry, MemberFailureReason.UNSAFE_TYPE, "not a regular file")
        if entry.size == 0:
            self._events.append(_Event(entry.ordinal, "empty"))
            return Action.SKIP
        if entry.encrypted:
            return self._skip_failed(entry, MemberFailureReason.ENCRYPTED, "encrypted")
        if entry.unsupported:
            return self._skip_failed(entry, MemberFailureReason.UNSUPPORTED, "compression method not supported")
        limits = self.job.limits
        if entry.size > limits.max_member_bytes:
            return self._skip_failed(entry, MemberFailureReason.TOO_LARGE, "larger than the member size limit")
        if limits.max_compression_ratio is not None and entry.size >= RATIO_CHECK_MIN_BYTES:
            compressed = entry.compressed_size
            if compressed is not None and (compressed <= 0 or entry.size / compressed > limits.max_compression_ratio):
                return self._skip_failed(entry, MemberFailureReason.TOO_LARGE, "compression ratio over the limit")
        if limits.max_total_members is not None and (
            self.total_members + self._planned_members >= limits.max_total_members
        ):
            self.stop_reason = "limit_members"
            return Action.STOP
        if limits.max_total_bytes is not None and (
            self.total_bytes + self._planned_bytes + entry.size > limits.max_total_bytes
        ):
            self.stop_reason = "limit_bytes"
            return Action.STOP
        if self._planned_members >= self.job.max_members or (
            self._planned_members and self._planned_bytes + entry.size > self.job.max_bytes
        ):
            self.stop_reason = "batch_full"
            return Action.STOP
        self._planned_members += 1
        self._planned_bytes += entry.size
        return Action.EXTRACT

    def _skip_failed(self, entry: Entry, reason: MemberFailureReason, message: str) -> Action:
        self.fail(entry, reason, message)
        return Action.SKIP

    def fail(self, entry: Entry, reason: MemberFailureReason, message: str) -> None:
        failure = MemberFailure(
            member_path=_reportable_path(entry.path), reason=reason, error=message[:MAX_ERROR_CHARS]
        )
        self._events.append(_Event(entry.ordinal, "fail", failure))

    def fail_path(self, path: str, reason: MemberFailureReason, message: str) -> None:
        """A failure that is no member's (a filesystem of a disk image that can't be read)."""
        self._events.append(
            _Event(
                self._ordinal, "fail", MemberFailure(member_path=_reportable_path(path), reason=reason, error=message)
            )
        )
        self._ordinal += 1

    def stop_at_deadline(self, entry: Entry) -> None:
        """A format that extracts after deciding (7z) found the deadline passed when ENTRY was about to start: drop
        what was decided from ENTRY on (the next batch decides it again)."""
        self._events = [e for e in self._events if e.ordinal < entry.ordinal]
        self.stop_reason = "deadline"

    # --- extraction ---

    def open_slot(self, entry: Entry) -> MemberSink:
        """The next slot's temporary file for ENTRY (the slot counts as used from now on)."""
        if self.cancelled.is_set():
            raise BatchCancelled
        slot = self.slots_used
        self.slots_used += 1
        return MemberSink(self.scratch / f"slot-{slot}", slot, entry.size, self.cancelled)

    def finish_slot(self, entry: Entry, sink: MemberSink) -> None:
        """ENTRY's bytes are all in SINK: stage it (or count it as empty or a copy of the archive)."""
        sink.close()
        slot = sink.slot
        if sink.written == 0:
            sink.discard()
            self._events.append(_Event(entry.ordinal, "empty"))
            return
        if self.job.archive_sha256 is not None and sink.sha256.hexdigest() == self.job.archive_sha256:
            sink.discard()
            self.fail(entry, MemberFailureReason.SELF_COPY, "the member is a copy of the archive itself")
            return
        object_id = archive_member_object_id(self.job.job.job_id, slot)
        self.uploader.put(object_id, sink.path, sink.written)
        self.members.append(
            ArchiveMember(
                slot=slot,
                object_id=object_id,
                member_key=entry.key,
                submission_id=archive_submission_id(self.job.import_id, entry.key),
                member_path=normalize_member_path(entry.path),
                size=sink.written,
                **member_times_and_security(entry.details),
            )
        )

    def abandon(self, entry: Entry, sink: MemberSink, error: BaseException) -> None:
        """Writing ENTRY failed: count it, or re-raise when the batch itself can't go on."""
        sink.discard()
        if isinstance(error, BatchCancelled | StagingError | SourceReadFailed):
            raise error
        if (failed := self.source_failed()) is not None:
            raise SourceReadFailed("reading the archive failed") from failed
        if isinstance(error, MemberError):
            self.fail(entry, error.reason, str(error))
        else:
            self.fail(entry, MemberFailureReason.CORRUPT, f"could not be read ({type(error).__name__})")

    def extract(self, entry: Entry) -> None:
        """Extract ENTRY through its ``write`` (a pulling format: ZIP, tar, disk images)."""
        if entry.write is None:
            raise RuntimeError("a member to extract has no reader")
        sink = self.open_slot(entry)
        try:
            entry.write(sink, entry.size)
        except BaseException as e:  # noqa: BLE001 - abandon re-raises what must stop the batch
            self.abandon(entry, sink, e)
            return
        self.finish_slot(entry, sink)

    # --- the answer ---

    def output(
        self,
        archive_format: ArchiveFormat,
        position: Any | None,
        failure: ArchiveUnreadable | None = None,
    ) -> ArchiveBatchOutput:
        stop = self.stop_reason
        done = failure is not None or stop in ("limit_members", "limit_bytes") or (stop is None and position is None)
        next_cursor = None
        if not done:
            next_cursor = CursorState(
                f=archive_format,
                p=position,
                m=self.total_members + len(self.members),
                b=self.total_bytes + sum(m.size for m in self.members),
            ).encode()
        failures = [e.failure for e in self._events if e.failure is not None]
        return ArchiveBatchOutput(
            job_id=self.job.job.job_id,
            project_id=self.job.job.project_id,
            import_id=self.job.import_id,
            members=self.members,
            slots_used=self.slots_used,
            next_cursor=next_cursor,
            done=done,
            skipped_by_filter=sum(1 for e in self._events if e.kind == "filter"),
            skipped_empty=sum(1 for e in self._events if e.kind == "empty"),
            failed=len(failures),
            failures=failures[:MAX_REPORTED_MEMBER_FAILURES],
            stopped_at_deadline=stop == "deadline" and not done,
            limit_reached=_LIMITS.get(stop or "") if not failure else None,
            archive_failure=failure.reason if failure else None,
            archive_error=str(failure)[:MAX_ERROR_CHARS] if failure else None,
        )


class Format(Protocol):
    kind: ArchiveFormat

    def run(self, ctx: BatchContext, source: Source, position: Any | None) -> Any | None:
        """Walk members from POSITION (None: the start), consulting CTX; returns the position the batch stopped at
        (when CTX has a stop reason) or None when the archive has no more members. Raises ArchiveUnreadable."""
        ...


def formats() -> dict[ArchiveFormat, Format]:
    from .formats.disk import DiskImageFormat
    from .formats.sevenzip import SevenZipFormat
    from .formats.tar import TarFormat
    from .formats.zip import ZipFormat

    return {f.kind: f for f in (ZipFormat(), SevenZipFormat(), TarFormat(), DiskImageFormat())}


def detect_format(source: Source) -> ArchiveFormat:
    """The format by content, for an import that didn't say (archive_format None): 7z's signature, then a ZIP's
    end of central directory, then a tar header; anything else may be a disk image (its format then decides)."""
    from .formats.sevenzip import looks_like_7z
    from .formats.tar import looks_like_tar
    from .formats.zip import looks_like_zip

    for kind, check in (
        (ArchiveFormat.SEVEN_ZIP, looks_like_7z),
        (ArchiveFormat.ZIP, looks_like_zip),
        (ArchiveFormat.TAR, looks_like_tar),
    ):
        source.file.seek(0)
        try:
            if check(source.file):
                return kind
        except Exception:  # noqa: BLE001, S112 - not this format
            continue
        finally:
            source.file.seek(0)
    if (failed := source.failed()) is not None:
        raise SourceReadFailed("reading the archive failed") from failed
    return ArchiveFormat.DISK_IMAGE


@dataclass(frozen=True)
class BatchDeps:
    sync: SyncStore
    scratch_root: Path
    claims_dir: Path
    upload_concurrency: int = 4
    upload_window_bytes: int = 1024 * 1024 * 1024
    block_bytes: int = 4 * 1024 * 1024
    cached_blocks: int = 8
    filter_match_seconds: float = 0.25
    now: Callable[[], datetime] = lambda: datetime.now(UTC)


def run_batch(job: ArchiveBatchInput, deps: BatchDeps, cancelled: threading.Event | None = None) -> ArchiveBatchOutput:
    """(blocking) Run one extraction batch. Raises CursorError for a cursor this worker did not write, and
    SourceReadFailed / StagingError when the batch must be retried."""
    cancelled = cancelled or threading.Event()
    state = decode_cursor(job.cursor) if job.cursor is not None else None
    if state is not None and job.archive_format is not None and state.f != job.archive_format:
        raise CursorError("the cursor is for another format")
    member_filter = MemberFilter(job.file_filters, deps.filter_match_seconds)
    with job_scratch(deps.scratch_root, job.job.project_id, job.job.job_id) as scratch:
        uploader = Uploader(deps.sync, job.job.project_id, deps.upload_concurrency, deps.upload_window_bytes)
        sources: list[Source] = []
        ctx = BatchContext(
            job,
            member_filter,
            scratch,
            uploader,
            state,
            cancelled,
            source_failed=lambda: sources[0].failed() if sources else None,
            now=deps.now,
        )
        try:
            source = open_source(job, deps)
        except (ObjectMissing, ClaimNotFound) as e:
            missing = ArchiveUnreadable(MemberFailureReason.OTHER, f"the archive is gone ({type(e).__name__})")
            return ctx.output(state.f if state else job.archive_format or ArchiveFormat.ZIP, None, missing)
        sources.append(source)
        try:
            kind = state.f if state is not None else job.archive_format or detect_format(source)
            fmt = formats()[kind]
            try:
                position = fmt.run(ctx, source, state.p if state is not None else None)
            except ArchiveUnreadable as e:
                if (failed := source.failed()) is not None:
                    raise SourceReadFailed("reading the archive failed") from failed
                uploader.drain()
                logger.info("Archive can't be read", job_id=job.job.job_id, reason=e.reason.value)
                return ctx.output(kind, None, e)
            uploader.drain()
            output = ctx.output(kind, position)
        except BaseException:
            uploader.abort()
            raise
        finally:
            source.close()
    logger.info(
        "Extraction batch done",
        job_id=job.job.job_id,
        sequence=job.job.sequence,
        members=len(output.members),
        failed=output.failed,
        skipped_by_filter=output.skipped_by_filter,
        done=output.done,
        stopped_at_deadline=output.stopped_at_deadline,
    )
    return output
