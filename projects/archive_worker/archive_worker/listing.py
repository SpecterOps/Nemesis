"""A stored archive's listing: WorkerActivity.LIST_ARCHIVE, the module-run contract (module_run.py) with the
container_analyzer module only.

What it produces is today's container_analyzer result (file_enrichment_modules/container/analyzer.py): a markdown
transform ("container_contents") with a summary and a table of the members' paths and sizes, for ZIP (every entry),
7z (every entry) and tar (regular files) archives, by content. Unlike today it is bounded: the table holds at most
MAX_LISTED rows and MAX_REPORT_BYTES of markdown (the summary still counts every member), names are shown with
control characters escaped so a name can't break the table, and the job's deadline stops a slow listing (TIMED_OUT).

The module-run bookkeeping is the contract's: a progress record marks the module started before it runs and holds
its outcome after, so a retry after a crash reports it INTERRUPTED instead of parsing the same file again.
"""

import tarfile
import time
from collections.abc import Awaitable, Callable, Iterator
from datetime import UTC, datetime
from typing import IO, Any

import py7zr
from common.helpers import is_container
from common.logger import get_logger
from common.worker_contracts.base import parse_staged_json
from common.worker_contracts.identity import module_output_object_id, module_result_object_id, progress_object_id
from common.worker_contracts.limits import MAX_ERROR_CHARS, MAX_PROGRESS_BYTES, ZIP_MAX_MEMBERS
from common.worker_contracts.module_run import (
    ModuleEntry,
    ModuleOutcome,
    ModuleRunInput,
    ModuleRunManifest,
    ModuleRunProgress,
    StagedModuleResult,
    StagedTransform,
    plan_module_run,
)

from .formats.sevenzip import looks_like_7z
from .formats.tar import looks_like_tar
from .formats.zip import looks_like_zip, open_zip
from .zipread import shown_name

logger = get_logger(__name__)

LISTING_MODULE = "container_analyzer"
MAX_LISTED = ZIP_MAX_MEMBERS
MAX_REPORT_BYTES = 16 * 1024 * 1024


class ListingTimedOut(Exception):
    """The job's deadline passed while the archive was being listed."""


class NotAnArchive(Exception):
    """The file is none of the formats the listing reads."""


def _zip_members(file: IO[bytes]) -> Iterator[tuple[str, int]]:
    archive = open_zip(file)
    try:
        for info in archive.filelist:
            yield info.filename, int(info.file_size)
    finally:
        archive.close()


def _7z_members(file: IO[bytes]) -> Iterator[tuple[str, int]]:
    file.seek(0)
    with py7zr.SevenZipFile(file) as archive:
        for entry in archive.files:
            yield entry.filename, int(entry.uncompressed or 0)


def _tar_members(file: IO[bytes]) -> Iterator[tuple[str, int]]:
    file.seek(0)
    with tarfile.open(fileobj=file, mode="r|*") as tf:
        while (info := tf.next()) is not None:
            tf.members.clear()  # ty: ignore[missing-attribute]  # a long tar doesn't grow memory
            if info.isfile():
                yield info.name, int(info.size)


def archive_members(file: IO[bytes]) -> Iterator[tuple[str, int]]:
    """(name, uncompressed size) of each member, in archive order; NotAnArchive for another kind of file."""
    for check, members in (
        (looks_like_zip, _zip_members),
        (looks_like_7z, _7z_members),
        (looks_like_tar, _tar_members),
    ):
        file.seek(0)
        try:
            matches = check(file)
        except Exception:  # noqa: BLE001 - not this format
            matches = False
        file.seek(0)
        if matches:
            return members(file)
    raise NotAnArchive


def format_size(size_in_bytes: int) -> str:
    size = float(size_in_bytes)
    for unit in ["B", "KB", "MB", "GB"]:
        if size < 1024:
            return f"{size:.2f} {unit}"
        size /= 1024
    return f"{size:.2f} TB"


def render_listing(
    file_name: str, members: Iterator[tuple[str, int]], check_time: Callable[[], None] = lambda: None
) -> str:
    """Today's report: title, timestamp, summary (count, total size, .git repositories) and a table sorted by path."""
    rows: list[tuple[str, int]] = []
    count = total = git_repos = 0
    for i, (name, size) in enumerate(members):
        if i % 1000 == 0:
            check_time()
        count += 1
        total += size
        if name.endswith((".git/config", ".git\\config")):
            git_repos += 1
        if len(rows) < MAX_LISTED:
            rows.append((name, size))

    lines = [
        f"# Container Contents: {shown_name(file_name)}",
        f"\nAnalysis timestamp: {datetime.now(UTC).isoformat()}",
        "\n## Summary",
        f"- Total files: {count}",
        f"- Total size: {format_size(total)}",
    ]
    if git_repos:
        lines.append(f"- Contains {git_repos} .git repos")
    lines += ["\n## File Listing", "\n| File Path | Size |", "| --------- | ---- |"]
    used = sum(len(line) + 1 for line in lines)
    shown = 0
    for name, size in sorted(rows):
        escaped = shown_name(name).replace("|", "\\|")
        line = f"| {escaped} | {format_size(size)} |"
        if used + len(line.encode()) + 1 > MAX_REPORT_BYTES:
            break
        lines.append(line)
        used += len(line.encode()) + 1
        shown += 1
    if shown < count:
        lines.append(f"\n*The table shows {shown} of the {count} members.*")
    return "\n".join(lines)


def listing_report(file: IO[bytes], file_name: str, deadline: datetime) -> str:
    """(blocking) The listing of the archive in FILE. Raises NotAnArchive, ListingTimedOut."""

    def check_time() -> None:
        if datetime.now(UTC) >= deadline:
            raise ListingTimedOut

    return render_listing(file_name, archive_members(file), check_time)


def transform_metadata(file_name: str) -> dict:
    return {"file_name": f"{file_name}_contents.md", "display_type_in_dashboard": "markdown", "default_display": True}


async def run_listing(
    job: ModuleRunInput,
    store,
    run_blocking: Callable[..., Awaitable[Any]],
    open_file: Callable[[], IO[bytes]],
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> ModuleRunManifest:
    """The module run of JOB (its only module: container_analyzer). RUN_BLOCKING(fn, *args) runs a parser on a worker
    thread; OPEN_FILE (blocking) opens the stored file."""
    project_id, job_id = job.job.project_id, job.job.job_id
    progress_id = progress_object_id(job_id)
    raw = await store.read_small(project_id, progress_id, MAX_PROGRESS_BYTES)
    earlier = parse_staged_json(ModuleRunProgress, raw, max_bytes=MAX_PROGRESS_BYTES) if raw is not None else None
    plan = plan_module_run(job, earlier)
    record = ModuleRunProgress(job_id=job_id)
    for entry in plan.carried:
        record = record.record(entry)

    async def save(progress: ModuleRunProgress) -> None:
        await store.put_bytes(project_id, progress_id, progress.model_dump_json().encode())

    for module in plan.to_run:
        if now() >= job.job.deadline:
            record = record.record(ModuleEntry(module_name=module, outcome=ModuleOutcome.NOT_STARTED))
            continue
        if not is_container(job.file.mime_type):
            record = record.record(ModuleEntry(module_name=module, outcome=ModuleOutcome.NOT_APPLICABLE))
            continue
        record = record.record(ModuleEntry(module_name=module, outcome=ModuleOutcome.STARTED))
        await save(record)
        started = time.monotonic()
        slots_used = 0
        try:
            report = await run_blocking(_list_file, open_file, job.file.file_name, job.job.deadline)
            output_id = module_output_object_id(job_id, module, 0)
            slots_used = 1
            await store.put_bytes(project_id, output_id, report.encode())
            result = StagedModuleResult(
                job_id=job_id,
                object_id=job.file.object_id,
                module_name=module,
                transforms=[
                    StagedTransform(
                        type="container_contents", object_id=output_id, metadata=transform_metadata(job.file.file_name)
                    )
                ],
            )
            data = result.model_dump_json().encode()
            await store.put_bytes(project_id, module_result_object_id(job_id, module), data)
            entry = ModuleEntry(
                module_name=module,
                outcome=ModuleOutcome.SUCCEEDED,
                result_bytes=len(data),
                output_slots_used=1,
                output_slots=[0],
                transform_count=1,
            )
        except NotAnArchive:
            entry = ModuleEntry(module_name=module, outcome=ModuleOutcome.NO_RESULT)
        except ListingTimedOut:
            entry = ModuleEntry(module_name=module, outcome=ModuleOutcome.TIMED_OUT, output_slots_used=slots_used)
        except Exception as e:  # noqa: BLE001 - a damaged archive fails the module, as today's module returned nothing
            logger.warning("Archive listing failed", job_id=job_id, error=type(e).__name__)
            entry = ModuleEntry(
                module_name=module,
                outcome=ModuleOutcome.FAILED,
                error=f"listing failed: {type(e).__name__}"[:MAX_ERROR_CHARS],
                output_slots_used=slots_used,
            )
        record = record.record(entry.model_copy(update={"duration_ms": int((time.monotonic() - started) * 1000)}))
        await save(record)
    return record.to_manifest(job)


def _list_file(open_file: Callable[[], IO[bytes]], file_name: str, deadline: datetime) -> str:
    file = open_file()
    try:
        return listing_report(file, file_name, deadline)
    finally:
        file.close()
