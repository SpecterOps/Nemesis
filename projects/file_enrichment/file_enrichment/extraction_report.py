"""The report of a stored file's extraction (the File Viewer's "Extract / Process Container Contents"): the
container_contents enrichment row and its extraction_summary markdown transform on the file, as the module that
extracted stored files in-process wrote them. The File Viewer hides its extraction button once the row exists.

The coordinator builds it from the batches it validated: each committed batch adds a BatchReport to the tally the
import workflow carries, and the finish activity renders and stores it. Member paths are the worker's text: they are
cut, escaped for markdown and capped (with "... and N more"). The worker's free-text errors (failures[].error,
archive_error) are never used, only their bounded reasons.
"""

import posixpath
import re
import unicodedata
from typing import Annotated
from uuid import UUID, uuid5

from common.models import EnrichmentResult, Transform
from common.models2.base import NemesisModel
from common.worker_contracts.archive import ArchiveBatchOutput, MemberFailureReason
from pydantic import Field

REPORT_MODULE = "container_contents"
REPORT_TRANSFORM = "extraction_summary"
REPORT_FILE_NAME = "container_contents.md"

# What the report lists by name; the counts cover every member. The tally travels in the workflow's state, so these
# bound it too (about 150 KB at most)
MAX_PATHS = 500
MAX_FAILED_PATHS = 100
MAX_PATH_CHARS = 256
# The paths listed are inside the container (common.container_paths)
EXTRACTED_PATHS_NOTE = (
    "Paths inside this file: each extracted file's path is this file's path, `!/`, then the path below."
)
MAX_EXTENSIONS = 50
_EXTENSION = re.compile(r"^\.[a-z0-9]{1,10}$")
OTHER_EXTENSIONS = "other"

REASON_LABELS = {
    MemberFailureReason.ENCRYPTED: "encrypted",
    MemberFailureReason.CORRUPT: "damaged",
    MemberFailureReason.UNSUPPORTED: "compression method or nesting not supported",
    MemberFailureReason.TOO_LARGE: "over the size or compression ratio limit",
    MemberFailureReason.UNSAFE_PATH: "unsafe path",
    MemberFailureReason.UNSAFE_TYPE: "not a regular file (link, device, ...)",
    MemberFailureReason.SELF_COPY: "a copy of the archive itself",
    MemberFailureReason.STAGING_FAILED: "could not be stored",
    MemberFailureReason.OTHER: "other error",
    MemberFailureReason.NOT_AN_ARCHIVE: "not an archive",
}

Count = Annotated[int, Field(ge=0)]


class FailedPath(NemesisModel):
    path: str
    reason: MemberFailureReason


class BatchReport(NemesisModel):
    """What one committed batch adds to the report (commit_archive_batch's answer)."""

    members: Count = 0
    member_bytes: Count = 0
    failed: Count = 0
    failure_reasons: dict[MemberFailureReason, Count] = Field(default_factory=dict)  # of the failures the worker named
    skipped_by_filter: Count = 0
    skipped_empty: Count = 0
    extensions: dict[str, Count] = Field(default_factory=dict)
    paths: list[str] = Field(default_factory=list)
    failed_paths: list[FailedPath] = Field(default_factory=list)


def cut(path: str) -> str:
    return path if len(path) <= MAX_PATH_CHARS else path[: MAX_PATH_CHARS - 1] + "…"


def extension_of(path: str) -> str:
    """The member's extension when it is a short plain one, else "other": the table holds no worker text."""
    ext = posixpath.splitext(posixpath.basename(path))[1].lower()
    return ext if _EXTENSION.match(ext) else OTHER_EXTENSIONS


def batch_report(output: ArchiveBatchOutput, *, path_room: int, failure_room: int) -> BatchReport:
    """OUTPUT's (a validated batch) contribution, naming at most PATH_ROOM members and FAILURE_ROOM failures."""
    reasons: dict[MemberFailureReason, int] = {}
    for failure in output.failures:
        reasons[failure.reason] = reasons.get(failure.reason, 0) + 1
    extensions: dict[str, int] = {}
    for member in output.members:
        ext = extension_of(member.member_path)
        extensions[ext] = extensions.get(ext, 0) + 1
    return BatchReport(
        members=len(output.members),
        member_bytes=sum(member.size for member in output.members),
        failed=output.failed,
        failure_reasons=reasons,
        skipped_by_filter=output.skipped_by_filter,
        skipped_empty=output.skipped_empty,
        extensions=extensions,
        paths=[cut(member.member_path) for member in output.members[: max(path_room, 0)]],
        failed_paths=[
            FailedPath(path=cut(failure.member_path), reason=failure.reason)
            for failure in output.failures[: max(failure_room, 0)]
        ],
    )


class ExtractionTally(NemesisModel):
    """The report so far: the sum of the import's committed batches."""

    members: Count = 0
    member_bytes: Count = 0
    failed: Count = 0
    failure_reasons: dict[MemberFailureReason, Count] = Field(default_factory=dict)
    skipped_by_filter: Count = 0
    skipped_empty: Count = 0
    extensions: dict[str, Count] = Field(default_factory=dict)
    paths: list[str] = Field(default_factory=list)
    failed_paths: list[FailedPath] = Field(default_factory=list)

    @property
    def path_room(self) -> int:
        return max(MAX_PATHS - len(self.paths), 0)

    @property
    def failure_room(self) -> int:
        return max(MAX_FAILED_PATHS - len(self.failed_paths), 0)

    def add(self, batch: BatchReport) -> "ExtractionTally":
        reasons = dict(self.failure_reasons)
        for reason, count in batch.failure_reasons.items():
            reasons[reason] = reasons.get(reason, 0) + count
        extensions = dict(self.extensions)
        for ext, count in batch.extensions.items():
            key = ext if ext in extensions or len(extensions) < MAX_EXTENSIONS else OTHER_EXTENSIONS
            extensions[key] = extensions.get(key, 0) + count
        return ExtractionTally(
            members=self.members + batch.members,
            member_bytes=self.member_bytes + batch.member_bytes,
            failed=self.failed + batch.failed,
            failure_reasons=reasons,
            skipped_by_filter=self.skipped_by_filter + batch.skipped_by_filter,
            skipped_empty=self.skipped_empty + batch.skipped_empty,
            extensions=extensions,
            paths=(self.paths + [cut(p) for p in batch.paths])[:MAX_PATHS],
            failed_paths=(self.failed_paths + batch.failed_paths)[:MAX_FAILED_PATHS],
        )


# ASCII punctuation but "/", which starts nothing (":" escaped breaks autolinks)
_MARKDOWN_PUNCTUATION = re.compile(r"([!-.:-@\[-`{-~])")


def escape_markdown(text: str) -> str:
    """TEXT as literal markdown in a table cell: control and format characters (newlines, bidi overrides) shown as
    \\uXXXX, and ASCII punctuation backslash-escaped (CommonMark), so no markup, link, autolink or HTML."""
    shown = "".join(f"\\u{ord(char):04x}" if unicodedata.category(char).startswith("C") else char for char in text)
    return _MARKDOWN_PUNCTUATION.sub(r"\\\1", shown)


def _size(value: int) -> str:
    if value < 1024:
        return f"{value:,} bytes"
    size, units = value / 1024, ["KiB", "MiB", "GiB", "TiB"]
    while size >= 1024 and len(units) > 1:
        size, units = size / 1024, units[1:]
    return f"{value:,} bytes ({size:.1f} {units[0]})"


def render_report(tally: ExtractionTally, *, message: str | None) -> str:
    """The markdown report. MESSAGE is the import's error message (the coordinator's fixed text and numbers)."""
    lines = ["# Container Contents Summary", "", f"Total files extracted: {tally.members:,}"]
    lines.append(f"\nTotal size extracted: {_size(tally.member_bytes)}")
    if message:
        lines.append(f"\n**{escape_markdown(message)}**")

    not_extracted = [(REASON_LABELS[reason], count) for reason, count in sorted(tally.failure_reasons.items()) if count]
    unnamed = tally.failed - sum(tally.failure_reasons.values())
    if unnamed > 0:
        not_extracted.append(("failed (not itemized)", unnamed))
    if tally.skipped_by_filter:
        not_extracted.append(("excluded by the file filters", tally.skipped_by_filter))
    if tally.skipped_empty:
        not_extracted.append(("empty", tally.skipped_empty))
    if not_extracted:
        lines += ["\n## Not Extracted", "", "| Reason | Count |", "| ------ | ----- |"]
        lines += [f"| {label} | {count:,} |" for label, count in not_extracted]
    if tally.failed_paths:
        lines += ["\n### Files That Could Not Be Extracted", "", "| Path | Reason |", "| ---- | ------ |"]
        lines += [
            f"| {escape_markdown(f.path)} | {REASON_LABELS[f.reason]} |"
            for f in sorted(tally.failed_paths, key=lambda f: f.path)
        ]
        if tally.failed > len(tally.failed_paths):
            lines.append(f"\n… and {tally.failed - len(tally.failed_paths):,} more")

    if tally.extensions:
        lines += ["\n## File Types", "", "| Extension | Count |", "| --------- | ----- |"]
        ordered = sorted(tally.extensions.items(), key=lambda item: (-item[1], item[0]))
        lines += [f"| {escape_markdown(ext)} | {count:,} |" for ext, count in ordered]

    if tally.members:
        lines += ["\n## Extracted Files", "", EXTRACTED_PATHS_NOTE, "", "| Path |", "| ---- |"]
        lines += [f"| {escape_markdown(path)} |" for path in sorted(tally.paths)]
        if tally.members > len(tally.paths):
            lines.append(f"\n… and {tally.members - len(tally.paths):,} more")
    return "\n".join(lines) + "\n"


def summary_object_id(import_id: UUID) -> UUID:
    """The report file's object ID: one per import, so storing the report again overwrites it."""
    return uuid5(import_id, REPORT_TRANSFORM)


def report_result(tally: ExtractionTally, *, import_id: UUID, outcome: str, summary_id: UUID) -> EnrichmentResult:
    """The container_contents result: the counts (no worker text) and the report transform."""
    return EnrichmentResult(
        module_name=REPORT_MODULE,
        results={
            "import_id": str(import_id),
            "outcome": outcome,
            "files_extracted": tally.members,
            "bytes_extracted": tally.member_bytes,
            "files_failed": tally.failed,
            "files_skipped_by_filter": tally.skipped_by_filter,
            "files_skipped_empty": tally.skipped_empty,
        },
        transforms=[
            Transform(
                type=REPORT_TRANSFORM,
                object_id=summary_id,
                metadata={
                    "file_name": REPORT_FILE_NAME,
                    "display_type_in_dashboard": "markdown",
                    "default_display": True,
                },
            )
        ],
    )
