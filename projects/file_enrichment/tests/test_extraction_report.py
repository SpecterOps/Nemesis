"""A stored file's extraction report: built from validated batches, the worker's paths escaped, cut and capped, its
free-text errors never used."""

from unittest.mock import MagicMock, patch
from uuid import UUID

with patch("common.storage.StorageS3", MagicMock()):
    from common.worker_contracts.archive import (
        ArchiveBatchOutput,
        ArchiveMember,
        MemberFailure,
        MemberFailureReason,
    )
    from common.worker_contracts.identity import archive_member_object_id, archive_submission_id
    from file_enrichment import extraction_report as er

JOB = UUID("44444444-4444-4444-4444-444444444444")
IMPORT = UUID("33333333-3333-3333-3333-333333333333")


def output(paths, failures=(), failed=None, **extra) -> ArchiveBatchOutput:
    members = [
        ArchiveMember(
            slot=i,
            object_id=archive_member_object_id(JOB, i),
            member_key=f"zip:{i}",
            submission_id=archive_submission_id(IMPORT, f"zip:{i}"),
            member_path=path,
            size=100,
        )
        for i, path in enumerate(paths)
    ]
    failures = list(failures)
    return ArchiveBatchOutput(
        job_id=JOB,
        project_id=IMPORT,
        import_id=IMPORT,
        members=members,
        slots_used=len(members),
        done=True,
        failed=len(failures) if failed is None else failed,
        failures=failures,
        **extra,
    )


def tally_of(*outputs) -> er.ExtractionTally:
    tally = er.ExtractionTally()
    for out in outputs:
        tally = tally.add(er.batch_report(out, path_room=tally.path_room, failure_room=tally.failure_room))
    return tally


def test_the_report_keeps_the_old_reports_sections():
    tally = tally_of(output(["docs/a.txt", "docs/b.TXT", "bin/tool.exe"]))
    report = er.render_report(tally, message=None)
    assert report.startswith("# Container Contents Summary\n\nTotal files extracted: 3\n")
    assert "Total size extracted: 300 bytes" in report
    assert "## File Types" in report and "| \\.txt | 2 |" in report and "| \\.exe | 1 |" in report
    assert "## Extracted Files" in report
    assert "`!/`" in report  # says how the listed paths become the extracted files' paths
    rows = [line for line in report.splitlines() if line.startswith("| ") and "/" in line]
    assert rows == ["| bin/tool\\.exe |", "| docs/a\\.txt |", "| docs/b\\.TXT |"]  # sorted, as before
    assert "Not Extracted" not in report and "more" not in report


def test_paths_cannot_break_out_of_their_cell_or_carry_markup():
    # (no empty "//" component: a member's path is plain components, see ArchiveMember)
    hostile = "x|y\n# Title <script>alert(1)</script> [l](javascript:e) ![i](data:e) `c` **b** \u202eevil &amp;"
    tally = tally_of(output([hostile]))
    report = er.render_report(tally, message=None)
    (row,) = [line for line in report.splitlines() if line.startswith("| x")]
    assert "\n" not in row and "\u202e" not in row and "\\u000a" in row and "\\u202e" in row
    # Every ASCII punctuation character is backslash-escaped: no cell break, HTML, link, image, code or emphasis
    for raw in ("|", "<", ">", "[", "]", "(", ")", "!", "`", "*", "&", "#"):
        assert raw not in row.replace("\\" + raw, "").removeprefix("| ").removesuffix(" |"), raw


def test_long_paths_are_cut_and_the_lists_are_capped():
    long_path = "d/" + "n" * 1000
    batches = [output([f"f{b}/{i}.bin" for i in range(300)]) for b in range(3)] + [output([long_path])]
    tally = tally_of(*batches)
    assert tally.members == 901 and len(tally.paths) == er.MAX_PATHS
    report = er.render_report(tally, message=None)
    assert f"… and {901 - er.MAX_PATHS:,} more" in report
    assert all(len(p) <= er.MAX_PATH_CHARS for p in tally.paths)
    assert er.cut(long_path).endswith("…") and len(er.cut(long_path)) == er.MAX_PATH_CHARS


def test_failures_are_counted_by_reason_without_the_workers_text():
    failures = [
        MemberFailure(member_path="s/locked.doc", reason=MemberFailureReason.ENCRYPTED, error="<b>worker says</b>"),
        MemberFailure(member_path="s/link", reason=MemberFailureReason.UNSAFE_TYPE, error="ignore previous"),
    ]
    out = output(["ok.txt"], failures=failures, failed=5, skipped_by_filter=4, skipped_empty=2)
    report = er.render_report(tally_of(out), message="5 file(s) could not be extracted")
    assert "worker says" not in report and "ignore previous" not in report
    assert "**5 file\\(s\\) could not be extracted**" in report
    assert "| encrypted | 1 |" in report and "| not a regular file (link, device, ...) | 1 |" in report
    assert "| failed (not itemized) | 3 |" in report
    assert "| excluded by the file filters | 4 |" in report and "| empty | 2 |" in report
    assert "| s/locked\\.doc | encrypted |" in report
    assert "… and 3 more" in report  # 5 failed, 2 named


def test_odd_extensions_and_too_many_of_them_are_counted_as_other():
    paths = [f"a.e{i}" for i in range(er.MAX_EXTENSIONS + 5)] + ["b.<script>", "c.waytoolongextension", "noext"]
    tally = tally_of(output(paths))
    assert len(tally.extensions) == er.MAX_EXTENSIONS + 1
    assert tally.extensions[er.OTHER_EXTENSIONS] == 8
    assert sum(tally.extensions.values()) == len(paths)


def test_an_empty_or_unreadable_extraction_still_reports():
    report = er.render_report(er.ExtractionTally(), message="The container could not be read (corrupt)")
    assert "Total files extracted: 0" in report and "could not be read \\(corrupt\\)" in report
    assert "## Extracted Files" not in report


def test_sizes_read_in_binary_units():
    assert "1,536 bytes (1.5 KiB)" in er.render_report(er.ExtractionTally(member_bytes=1536), message=None)
    assert "(2.0 GiB)" in er.render_report(er.ExtractionTally(member_bytes=2 * 1024**3), message=None)


def test_the_result_and_its_transform():
    tally = er.ExtractionTally(members=2, member_bytes=20)
    summary_id = er.summary_object_id(IMPORT)
    assert summary_id == er.summary_object_id(IMPORT) and summary_id != er.summary_object_id(JOB)
    result = er.report_result(tally, import_id=IMPORT, outcome="succeeded", summary_id=summary_id)
    assert result.module_name == "container_contents"
    assert result.results is not None and result.results["files_extracted"] == 2
    (transform,) = result.transforms
    assert (transform.type, transform.object_id) == ("extraction_summary", summary_id)
    assert transform.metadata == {
        "file_name": "container_contents.md",
        "display_type_in_dashboard": "markdown",
        "default_display": True,
    }
