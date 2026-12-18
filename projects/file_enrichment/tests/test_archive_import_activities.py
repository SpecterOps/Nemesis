"""The coordinator's import activities (commit is safe to repeat and never deletes what may be published), the
outcome rules, the deadline sweeper and the /imports routes."""

import asyncio
import json
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import UUID

import asyncpg
import pytest
from fastapi import HTTPException
from fastapi.responses import JSONResponse

with patch("common.storage.StorageS3", MagicMock()):
    import common.workflows.setup as wf_setup
    import file_enrichment.activities.archive_import as acts
    import file_enrichment.archive_import as ai
    import file_enrichment.global_vars as global_vars
    from common.worker_contracts.archive import (
        ArchiveBatchInput,
        ArchiveBatchOutput,
        ArchiveLineage,
        ArchiveMember,
        MemberFailure,
        MemberFailureReason,
        StoredObjectSource,
        member_objects_of_discarded_batch,
    )
    from common.worker_contracts.identity import WorkerActivity, archive_member_object_id, archive_submission_id
    from common.worker_contracts.jobs import JobEnvelope
    from file_enrichment.extraction_report import ExtractionTally, summary_object_id
    from file_enrichment.routes import imports

PROJECT = UUID("11111111-1111-1111-1111-111111111111")
ARCHIVE = UUID("22222222-2222-2222-2222-222222222222")
IMPORT = UUID("33333333-3333-3333-3333-333333333333")
DEADLINE = datetime(2026, 12, 16, tzinfo=UTC)


class ClosedProject(Exception):
    sqlstate = "NM001"


def batch_job(sequence=0, cursor=None) -> ArchiveBatchInput:
    job = JobEnvelope.create(
        workflow_id="archive_import.wf",
        activity=WorkerActivity.EXTRACT_ARCHIVE_BATCH,
        project_id=PROJECT,
        object_id=ARCHIVE,
        deadline=DEADLINE,
        sequence=sequence,
    )
    return ArchiveBatchInput(
        job=job, import_id=IMPORT, source=StoredObjectSource(object_id=ARCHIVE), max_members=4, cursor=cursor
    )


def output(job: ArchiveBatchInput, members=2, slots_used=3, **extra) -> ArchiveBatchOutput:
    found = [
        ArchiveMember(
            slot=i,
            object_id=archive_member_object_id(job.job.job_id, i),
            member_key=f"zip:{i}",
            submission_id=archive_submission_id(IMPORT, f"zip:{i}"),
            member_path=f"dir/m{i}.txt",
            size=10,
        )
        for i in range(members)
    ]
    fields = {
        "job_id": job.job.job_id,
        "project_id": PROJECT,
        "import_id": IMPORT,
        "members": found,
        "slots_used": slots_used,
        "next_cursor": "zip:9",
        "done": False,
    }
    return ArchiveBatchOutput(**(fields | extra))


LINEAGE = ArchiveLineage(
    import_id=IMPORT,
    project_id=PROJECT,
    agent_id="agent",
    source="host://ws01",
    timestamp=DEADLINE,
    container_path="/uploads/evidence.zip",
)


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setattr(wf_setup, "workflow_loop", None)
    pool = MagicMock()
    conn = MagicMock()
    acquire = MagicMock()
    acquire.__aenter__ = AsyncMock(return_value=conn)
    acquire.__aexit__ = AsyncMock(return_value=False)
    pool.acquire.return_value = acquire
    pool.fetchrow = AsyncMock()
    monkeypatch.setattr(global_vars, "asyncpg_pool", pool)
    storage = MagicMock(delete_objects=AsyncMock(), delete_object=AsyncMock(), upload=AsyncMock())
    monkeypatch.setattr(global_vars, "storage", storage)
    client = MagicMock(publish_event=AsyncMock())
    monkeypatch.setattr(global_vars, "get_dapr_client", lambda: client)
    calls = SimpleNamespace(
        project_state=AsyncMock(return_value="active"),
        batches_committed=AsyncMock(return_value=0),
        record_batch=AsyncMock(return_value=True),
        finish_import=AsyncMock(return_value=True),
        mark_started=AsyncMock(return_value=True),
        store_result=AsyncMock(),
    )
    for name, mock in vars(calls).items():
        monkeypatch.setattr(acts, name, mock)
    return SimpleNamespace(pool=pool, conn=conn, storage=storage, client=client, **vars(calls))


async def run(activity, data):
    wf_setup.workflow_loop = asyncio.get_running_loop()
    return await activity()(MagicMock(workflow_id="archive_import.wf"), data)


def commit_input(job, out):
    return {
        "job": job.model_dump(mode="json"),
        "output": out.model_dump(mode="json"),
        "lineage": LINEAGE.model_dump(mode="json"),
    }


# --- commit_archive_batch ---


@pytest.mark.asyncio
async def test_commit_publishes_each_member_counts_the_batch_and_deletes_unused_slots(env):
    job = batch_job()
    out = output(job)
    result = await run(acts.commit_archive_batch, commit_input(job, out))
    assert result == {
        "status": "ok",
        "done": False,
        "next_cursor": "zip:9",
        "limit_reached": None,
        "archive_failure": None,
    }
    published = [c.kwargs for c in env.client.publish_event.await_args_list]
    assert [p["topic_name"] for p in published] == ["new_file", "new_file"]
    assert all('"submission_id"' in p["data"] for p in published)
    # Each child's path is the container's, "!/", then its path inside it
    assert [json.loads(p["data"])["path"] for p in published] == [
        "/uploads/evidence.zip!/dir/m0.txt",
        "/uploads/evidence.zip!/dir/m1.txt",
    ]
    assert env.record_batch.await_args.args[1:] == (IMPORT, 0)
    assert env.record_batch.await_args.kwargs == {"members": 2, "member_bytes": 20, "failed": 0, "skipped": 0}
    # Slots 2 and 3 hold no member (an earlier attempt may have written them): never published, so deleted
    (deleted,) = env.storage.delete_objects.await_args_list
    assert deleted.args[0] == [archive_member_object_id(job.job.job_id, s) for s in (2, 3)]


@pytest.mark.asyncio
async def test_a_stored_files_commit_returns_its_part_of_the_report(env):
    job = batch_job()
    failures = [MemberFailure(member_path="x/locked.doc", reason=MemberFailureReason.ENCRYPTED, error="worker text")]
    out = output(job, members=3, slots_used=4, failed=2, failures=failures, skipped_empty=1)
    data = commit_input(job, out) | {"report_room": {"paths": 2, "failures": 5}}
    report = (await run(acts.commit_archive_batch, data))["report"]
    assert report["members"] == 3 and report["member_bytes"] == 30 and report["failed"] == 2
    assert report["paths"] == ["dir/m0.txt", "dir/m1.txt"]  # the room left: the counts still cover every member
    assert report["extensions"] == {".txt": 3}
    assert report["failure_reasons"] == {"encrypted": 1} and report["skipped_empty"] == 1
    assert report["failed_paths"] == [{"path": "x/locked.doc", "reason": "encrypted"}]
    assert "worker text" not in str(report)
    # Without room asked for (not a stored file's extraction) there is no report
    assert "report" not in await run(acts.commit_archive_batch, commit_input(job, out))


@pytest.mark.asyncio
async def test_a_repeated_commit_publishes_and_counts_nothing_again(env):
    env.batches_committed.return_value = 1  # this batch (0) was counted by an earlier attempt
    job = batch_job()
    result = await run(acts.commit_archive_batch, commit_input(job, output(job)))
    assert result["status"] == "ok"
    env.client.publish_event.assert_not_awaited()
    env.record_batch.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_publish_failure_fails_the_commit_and_deletes_nothing(env):
    env.client.publish_event.side_effect = [None, RuntimeError("broker away")]
    job = batch_job()
    with pytest.raises(RuntimeError):
        await run(acts.commit_archive_batch, commit_input(job, output(job)))
    env.record_batch.assert_not_awaited()
    env.storage.delete_objects.assert_not_awaited()


@pytest.mark.asyncio
async def test_refused_output_deletes_every_object_the_batch_may_have_staged(env):
    job = batch_job()
    bad = output(job).model_dump(mode="json") | {"import_id": str(ARCHIVE)}  # not this import
    data = commit_input(job, output(job)) | {"output": bad}
    result = await run(acts.commit_archive_batch, data)
    assert result["status"] == "violation" and result["error"]
    env.client.publish_event.assert_not_awaited()
    assert env.storage.delete_objects.await_args.args[0] == member_objects_of_discarded_batch(job)


@pytest.mark.asyncio
async def test_a_closed_project_publishes_nothing(env):
    env.project_state.return_value = "deleting"
    job = batch_job()
    assert await run(acts.commit_archive_batch, commit_input(job, output(job))) == {"status": "closed"}
    env.client.publish_event.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_project_closed_during_the_commit_is_reported_closed(env):
    env.record_batch.side_effect = ClosedProject()
    job = batch_job()
    assert await run(acts.commit_archive_batch, commit_input(job, output(job))) == {"status": "closed"}


@pytest.mark.asyncio
async def test_a_batch_ahead_of_the_count_is_an_error(env):
    env.batches_committed.return_value = 0
    job = batch_job(sequence=2, cursor="zip:8")
    with pytest.raises(RuntimeError):
        await run(acts.commit_archive_batch, commit_input(job, output(job)))
    env.client.publish_event.assert_not_awaited()


@pytest.mark.asyncio
async def test_discard_deletes_the_batch_slots(env):
    job = batch_job()
    await run(acts.discard_archive_batch, {"job": job.model_dump(mode="json")})
    assert env.storage.delete_objects.await_args.args[0] == member_objects_of_discarded_batch(job)


# --- start and finish ---


@pytest.mark.asyncio
async def test_start_marks_the_import_processing(env):
    data = {"import_id": str(IMPORT), "project_id": str(PROJECT), "row_deadline": "2026-12-16T13:00:00+00:00"}
    assert await run(acts.start_archive_import, data) == {"status": "ok"}
    assert env.mark_started.await_args.args[2] == datetime(2026, 12, 16, 13, tzinfo=UTC)


@pytest.mark.asyncio
async def test_start_of_a_closed_project_changes_nothing(env):
    env.project_state.return_value = "deleting"
    data = {"import_id": str(IMPORT), "project_id": str(PROJECT), "row_deadline": "2026-12-16T13:00:00+00:00"}
    assert await run(acts.start_archive_import, data) == {"status": "closed"}
    env.mark_started.assert_not_awaited()


@pytest.mark.asyncio
async def test_start_of_a_deleted_import_is_gone(env, monkeypatch):
    env.mark_started.return_value = False
    env.batches_committed.return_value = None
    data = {"import_id": str(IMPORT), "project_id": str(PROJECT), "row_deadline": "2026-12-16T13:00:00+00:00"}
    assert await run(acts.start_archive_import, data) == {"status": "gone"}


def finish_input(**extra):
    return {
        "import_id": str(IMPORT),
        "project_id": str(PROJECT),
        "kind": "upload",
        "source_object_id": str(ARCHIVE),
        "outcome": None,
        "error_message": None,
    } | extra


@pytest.mark.asyncio
async def test_finish_deletes_the_upload_before_recording_the_outcome(env):
    order = []
    env.storage.delete_object.side_effect = lambda *a, **k: order.append("delete")
    env.finish_import.side_effect = lambda *a, **k: order.append("finish")
    env.pool.fetchrow.return_value = {"total_files_extracted": 3, "members_failed": 0}
    assert await run(acts.finish_archive_import, finish_input()) == {"outcome": "succeeded"}
    assert order == ["delete", "finish"]
    assert env.finish_import.await_args.args[2:] == (ai.ImportOutcome.SUCCEEDED, None)


@pytest.mark.asyncio
async def test_finish_keeps_a_stored_file(env):
    data = finish_input(kind="stored_object", outcome="failed", error_message="x")
    assert await run(acts.finish_archive_import, data) == {"outcome": "failed"}
    env.storage.delete_object.assert_not_awaited()


def stored_finish(**extra):
    report = ExtractionTally(members=2, member_bytes=20, paths=["a|b.txt", "c.txt"], extensions={".txt": 2})
    return finish_input(kind="stored_object", report=report.model_dump(mode="json")) | extra


@pytest.mark.asyncio
async def test_finishing_a_stored_file_writes_its_report_on_the_file(env):
    env.pool.fetchrow.side_effect = [
        {"total_files_extracted": 2, "members_failed": 0},
        {"outcome": "succeeded", "error_message": None},
    ]
    assert await run(acts.finish_archive_import, stored_finish()) == {"outcome": "succeeded"}
    env.storage.delete_object.assert_not_awaited()  # the stored file is kept
    upload = env.storage.upload.await_args
    assert upload.kwargs == {"project_id": PROJECT, "object_id": summary_object_id(IMPORT)}
    markdown = upload.args[0].decode()
    assert "Total files extracted: 2" in markdown and "| a\\|b\\.txt |" in markdown
    args, kwargs = env.store_result.await_args.args, env.store_result.await_args.kwargs
    assert args[2:4] == (ARCHIVE, "container_contents")
    result = args[4]
    assert result.results["outcome"] == "succeeded" and result.results["files_extracted"] == 2
    (transform,) = result.transforms
    assert transform.type == "extraction_summary" and transform.object_id == summary_object_id(IMPORT)
    assert transform.metadata["file_name"] == "container_contents.md" and transform.metadata["default_display"]
    assert kwargs["project_id"] == PROJECT


@pytest.mark.asyncio
async def test_a_repeated_finish_writes_the_same_report_again(env):
    env.finish_import.return_value = False  # the first call recorded the outcome
    env.pool.fetchrow.return_value = {"outcome": "partial", "error_message": "1 file(s) could not be extracted"}
    for _ in range(2):
        await run(acts.finish_archive_import, stored_finish(outcome="partial"))
    uploads = env.storage.upload.await_args_list
    assert len(uploads) == 2 and {u.kwargs["object_id"] for u in uploads} == {summary_object_id(IMPORT)}
    assert "1 file\\(s\\) could not be extracted" in uploads[0].args[0].decode()


@pytest.mark.asyncio
@pytest.mark.parametrize("recorded", ["failed", "timed_out", None])
async def test_a_failed_or_timed_out_extraction_writes_no_report(env, recorded):
    """The File Viewer then offers the extraction again, as it did after a failed run of the module."""
    env.pool.fetchrow.return_value = {"outcome": recorded, "error_message": "x"}
    await run(acts.finish_archive_import, stored_finish(outcome="failed", error_message="x"))
    env.storage.upload.assert_not_awaited()
    env.store_result.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("recorded", ["unreadable", "not_archive", "refused", "empty"])
async def test_extractions_that_asking_again_would_repeat_are_reported(env, recorded):
    env.pool.fetchrow.return_value = {"outcome": recorded, "error_message": "The container could not be read"}
    await run(acts.finish_archive_import, stored_finish(outcome=recorded))
    assert env.store_result.await_args.args[4].results["outcome"] == recorded


@pytest.mark.asyncio
async def test_the_recorded_outcome_decides_not_the_one_asked_for(env):
    """A late finish (the sweeper timed the import out first) reports nothing, though it asked for success."""
    env.finish_import.return_value = False
    env.pool.fetchrow.side_effect = [
        {"total_files_extracted": 2, "members_failed": 0},
        {"outcome": "timed_out", "error_message": "late"},
    ]
    await run(acts.finish_archive_import, stored_finish())
    env.store_result.assert_not_awaited()


@pytest.mark.asyncio
async def test_uploads_and_mounted_files_get_no_report(env):
    env.pool.fetchrow.return_value = {"total_files_extracted": 2, "members_failed": 0}
    await run(acts.finish_archive_import, stored_finish(kind="upload"))
    await run(acts.finish_archive_import, finish_input(kind="stored_object"))  # no report given
    env.store_result.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [ClosedProject(), asyncpg.ForeignKeyViolationError("file gone")])
async def test_a_report_for_a_closed_project_or_a_deleted_file_is_dropped(env, error):
    env.pool.fetchrow.return_value = {"outcome": "succeeded", "error_message": None}
    env.store_result.side_effect = error
    assert await run(acts.finish_archive_import, stored_finish(outcome="succeeded")) == {"outcome": "succeeded"}


@pytest.mark.asyncio
async def test_a_report_that_could_not_be_stored_fails_the_activity_for_a_retry(env):
    env.pool.fetchrow.return_value = {"outcome": "succeeded", "error_message": None}
    env.store_result.side_effect = ConnectionError("database away")
    with pytest.raises(ConnectionError):
        await run(acts.finish_archive_import, stored_finish(outcome="succeeded"))


@pytest.mark.asyncio
async def test_finishing_a_closed_projects_import_writes_no_report(env):
    env.finish_import.side_effect = ClosedProject()
    await run(acts.finish_archive_import, stored_finish(outcome="succeeded"))
    env.store_result.assert_not_awaited()


@pytest.mark.asyncio
async def test_finish_of_a_closed_project_is_quiet(env):
    env.finish_import.side_effect = ClosedProject()
    assert await run(acts.finish_archive_import, finish_input(outcome="timed_out")) == {"outcome": "timed_out"}


@pytest.mark.asyncio
async def test_finish_of_a_deleted_import_records_nothing(env):
    env.pool.fetchrow.return_value = None
    assert await run(acts.finish_archive_import, finish_input()) == {"outcome": None}
    env.finish_import.assert_not_awaited()


# --- outcome rules ---


@pytest.mark.parametrize(
    ("members", "failed", "limit", "archive_failure", "expected"),
    [
        (3, 0, None, None, ai.ImportOutcome.SUCCEEDED),
        (0, 0, None, None, ai.ImportOutcome.EMPTY),
        (3, 1, None, None, ai.ImportOutcome.PARTIAL),
        (3, 0, "bytes", None, ai.ImportOutcome.PARTIAL),
        (3, 0, None, "corrupt", ai.ImportOutcome.UNREADABLE),
        (0, 0, None, "not_an_archive", ai.ImportOutcome.NOT_ARCHIVE),
    ],
)
def test_outcome_of(members, failed, limit, archive_failure, expected):
    outcome, message = ai.outcome_of(
        members=members, failed=failed, limit_reached=limit, archive_failure=archive_failure
    )
    assert outcome == expected
    assert (message is None) == (expected == ai.ImportOutcome.SUCCEEDED)


def test_an_import_request_names_exactly_one_project_and_its_source():
    base = {
        "import_id": str(IMPORT),
        "agent_id": "agent",
        "path": "/x/a.zip",
        "original_filename": "a.zip",
        "original_size": 1,
    }
    ai.ImportRequest.model_validate(base | {"kind": "upload", "project_id": str(PROJECT), "object_id": str(ARCHIVE)})
    ai.ImportRequest.model_validate(base | {"kind": "mounted", "project": "Op", "claim_path": "c/a.zip"})
    for bad in (
        {"kind": "upload", "object_id": str(ARCHIVE)},  # no project
        {"kind": "upload", "project_id": str(PROJECT), "project": "Op", "object_id": str(ARCHIVE)},
        {"kind": "upload", "project_id": str(PROJECT), "claim_path": "c/a.zip"},
        {"kind": "mounted", "project_id": str(PROJECT), "object_id": str(ARCHIVE)},
        {"kind": "stored_object", "project_id": str(PROJECT), "object_id": str(ARCHIVE)},
    ):
        with pytest.raises(ValueError):
            ai.ImportRequest.model_validate(base | bad)


# --- the deadline sweeper ---


@pytest.mark.asyncio
async def test_the_sweeper_ends_overdue_imports_and_deletes_only_uploads(monkeypatch):
    rows = [
        {
            "container_id": IMPORT,
            "project_id": PROJECT,
            "import_kind": "upload",
            "source_object_id": ARCHIVE,
            "workflow_id": "wf1",
        },
        {
            "container_id": ARCHIVE,
            "project_id": PROJECT,
            "import_kind": "stored_object",
            "source_object_id": IMPORT,
            "workflow_id": None,
        },
    ]
    pool = MagicMock(fetch=AsyncMock(return_value=rows))
    client = MagicMock(terminate_workflow=AsyncMock(side_effect=RuntimeError("gone")))
    storage = MagicMock(delete_object=AsyncMock(), delete_objects=AsyncMock())
    finish = AsyncMock(side_effect=[True, ClosedProject()])
    monkeypatch.setattr(ai, "finish_import", finish)
    assert await ai.ImportDeadlineSweeper(pool, client, storage).sweep() == 1
    client.terminate_workflow.assert_awaited_once_with("wf1")
    storage.delete_object.assert_awaited_once_with(ARCHIVE, project_id=PROJECT)
    storage.delete_objects.assert_not_called()  # staged members may be published
    assert finish.await_args_list[0].args[1:] == (IMPORT, ai.ImportOutcome.TIMED_OUT, ai.TIMED_OUT_MESSAGE)


# --- the /imports routes ---


def request(**overrides):
    fields = {
        "import_id": str(IMPORT),
        "kind": "upload",
        "project_id": str(PROJECT),
        "agent_id": "agent",
        "path": "/uploads/evidence.zip",
        "original_filename": "evidence.zip",
        "original_size": 10,
        "object_id": str(ARCHIVE),
    }
    return ai.ImportRequest.model_validate(fields | overrides)


def status(state="submitted", project=PROJECT, kind="upload"):
    return ai.ImportStatus(import_id=IMPORT, project_id=project, kind=ai.ImportKind(kind), status=state)


@pytest.fixture
def routes(monkeypatch):
    pool = MagicMock()
    monkeypatch.setattr(global_vars, "asyncpg_pool", pool)
    client = MagicMock(schedule_new_workflow=AsyncMock(), get_workflow_state=AsyncMock(return_value=None))
    monkeypatch.setattr(global_vars, "async_workflow_client", client)
    mocks = SimpleNamespace(
        resolve_project=AsyncMock(return_value=(PROJECT, "active")),
        create_import=AsyncMock(return_value=True),
        get_import=AsyncMock(return_value=status()),
        project_state=AsyncMock(return_value="active"),
    )
    for name, mock in vars(mocks).items():
        monkeypatch.setattr(imports, name, mock)
    return SimpleNamespace(client=client, **vars(mocks))


async def submit(req):
    try:
        result = await imports.submit_import(req)
    except HTTPException as e:
        return e.status_code, e.detail
    if isinstance(result, JSONResponse):
        return result.status_code, json.loads(result.body)
    return 200, result


@pytest.mark.asyncio
async def test_an_import_is_created_and_its_workflow_scheduled(routes):
    code, result = await submit(request())
    assert code == 200 and result.status == "submitted"
    kwargs = routes.create_import.await_args.kwargs
    assert kwargs["workflow_id"] == f"archive_import.{PROJECT}.{IMPORT.hex}"
    assert kwargs["workflow_input"].archive_format.value == "zip"
    scheduled = routes.client.schedule_new_workflow.await_args.kwargs
    assert scheduled["instance_id"] == kwargs["workflow_id"]


@pytest.mark.asyncio
async def test_a_repeated_request_for_a_running_import_schedules_nothing(routes):
    routes.get_import.return_value = status("extracting")
    code, result = await submit(request())
    assert code == 200 and result.status == "extracting"
    routes.client.schedule_new_workflow.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_workflow_already_scheduled_is_that_import(routes):
    routes.client.schedule_new_workflow.side_effect = RuntimeError("exists")
    routes.client.get_workflow_state.return_value = object()
    assert (await submit(request()))[0] == 200


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("setup", "code"),
    [
        (lambda r: setattr(r.resolve_project, "return_value", None), 404),
        (lambda r: setattr(r.resolve_project, "return_value", (PROJECT, "deleting")), 409),
        (lambda r: setattr(r.create_import, "side_effect", ClosedProject()), 409),
        (lambda r: setattr(r.get_import, "return_value", status(project=ARCHIVE)), 409),
        (lambda r: setattr(r.get_import, "return_value", status(kind="mounted")), 409),
        (lambda r: setattr(r.client.schedule_new_workflow, "side_effect", RuntimeError("sidecar")), 503),
        (lambda r: setattr(r.get_import, "return_value", None), 503),
    ],
)
async def test_refused_imports(routes, setup, code):
    setup(routes)
    assert (await submit(request()))[0] == code


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "setup",
    [
        lambda r: setattr(r.resolve_project, "return_value", (PROJECT, "deleting")),
        lambda r: setattr(r.create_import, "side_effect", ClosedProject()),
    ],
)
async def test_a_closed_project_refusal_names_the_project_for_the_watchers_failed_folder(routes, setup):
    setup(routes)
    code, body = await submit(request(kind="mounted", project_id=None, project="Op", object_id=None, claim_path="c/a"))
    assert code == 409 and body == {"detail": "The project takes no new data", "project_id": str(PROJECT)}


@pytest.mark.asyncio
async def test_no_such_project_names_none(routes):
    routes.resolve_project.return_value = None
    assert await submit(request()) == (404, "No such project")


@pytest.mark.asyncio
async def test_a_mounted_import_names_its_project_by_name(routes):
    routes.get_import.return_value = status(kind="mounted")
    req = request(
        kind="mounted", project_id=None, project="Op", object_id=None, claim_path="c/a.7z", original_filename="a.7z"
    )
    assert (await submit(req))[0] == 200
    assert routes.resolve_project.await_args.args[1:] == (None, "Op")
    wf_input = routes.create_import.await_args.kwargs["workflow_input"]
    assert wf_input.source.claim_path == "c/a.7z" and wf_input.archive_format.value == "7z"


@pytest.mark.asyncio
async def test_import_status_and_project_state(routes):
    assert (await imports.import_status(IMPORT)).status == "submitted"
    routes.get_import.return_value = None
    with pytest.raises(HTTPException) as caught:
        await imports.import_status(IMPORT)
    assert caught.value.status_code == 404
    routes.project_state.return_value = None
    assert (await imports.import_project_state(PROJECT)).state is None


@pytest.mark.asyncio
async def test_a_stored_file_is_imported_with_its_lineage(routes, monkeypatch):
    routes.get_import.side_effect = lambda pool, import_id: status(kind="stored_object")
    routes.get_import.return_value = None
    global_vars.asyncpg_pool.fetchval = AsyncMock(return_value=1)
    file = SimpleNamespace(
        project_id=PROJECT,
        agent_id="agent",
        source="host://ws01",
        timestamp=DEADLINE,
        path="/loot/a.zip",
        nesting_level=1,
        file_name="a.zip",
        size=5,
        hashes=SimpleNamespace(sha256="A" * 64),
    )
    monkeypatch.setattr(imports, "get_file_enriched_async", AsyncMock(return_value=file))
    monkeypatch.setattr(imports, "get_active_stored_import", AsyncMock(return_value=None))
    _, started = await imports.start_stored_import(ARCHIVE)
    assert started
    wf_input = routes.create_import.await_args.kwargs["workflow_input"]
    assert wf_input.kind == ai.ImportKind.STORED_OBJECT and wf_input.source.object_id == ARCHIVE
    assert wf_input.lineage.originating_object_id == ARCHIVE and wf_input.lineage.nesting_level == 1
    assert wf_input.archive_sha256 == "a" * 64 and wf_input.limits.max_total_bytes is not None
    assert wf_input.report == ExtractionTally()
    assert wf_input.lineage.container_path == "/loot/a.zip"


@pytest.mark.asyncio
async def test_a_stored_file_without_a_path_is_its_members_container_by_name(routes, stored, monkeypatch):
    routes.get_import.side_effect = lambda pool, import_id: status(kind="stored_object")
    file = (await imports.get_file_enriched_async(ARCHIVE, None)).__dict__ | {"path": ""}
    monkeypatch.setattr(imports, "get_file_enriched_async", AsyncMock(return_value=SimpleNamespace(**file)))
    await imports.start_stored_import(ARCHIVE)
    assert routes.create_import.await_args.kwargs["workflow_input"].lineage.container_path == "a.zip"


@pytest.fixture
def stored(routes, monkeypatch):
    global_vars.asyncpg_pool.fetchval = AsyncMock(return_value=1)
    file = SimpleNamespace(
        project_id=PROJECT,
        agent_id="agent",
        source="host://ws01",
        timestamp=DEADLINE,
        path="/loot/a.zip",
        nesting_level=0,
        file_name="a.zip",
        size=5,
        hashes=None,
    )
    monkeypatch.setattr(imports, "get_file_enriched_async", AsyncMock(return_value=file))
    active = AsyncMock(return_value=None)
    monkeypatch.setattr(imports, "get_active_stored_import", active)
    return active


def unique_violation(constraint):
    error = asyncpg.UniqueViolationError("duplicate key")
    error.constraint_name = constraint
    return error


@pytest.mark.asyncio
async def test_asking_again_while_a_stored_file_is_extracted_returns_that_extraction(routes, stored):
    stored.return_value = status("extracting", kind="stored_object")
    running, started = await imports.start_stored_import(ARCHIVE)
    assert running.status == "extracting" and not started
    routes.create_import.assert_not_awaited()
    routes.client.schedule_new_workflow.assert_not_awaited()


@pytest.mark.asyncio
async def test_two_requests_at_once_start_one_extraction(routes, stored):
    """The other request inserted its row between the lookup and this insert: the unique index refuses this one."""
    stored.side_effect = [None, status("submitted", kind="stored_object")]
    routes.create_import.side_effect = unique_violation(imports.STORED_ACTIVE_INDEX)
    running, started = await imports.start_stored_import(ARCHIVE)
    assert running.kind == ai.ImportKind.STORED_OBJECT and not started
    routes.client.schedule_new_workflow.assert_not_awaited()


@pytest.mark.asyncio
async def test_an_extraction_that_ended_in_between_asks_to_try_again(routes, stored):
    routes.create_import.side_effect = unique_violation(imports.STORED_ACTIVE_INDEX)
    with pytest.raises(imports.ImportUnavailable):
        await imports.start_stored_import(ARCHIVE)


@pytest.mark.asyncio
async def test_another_unique_violation_is_not_taken_for_a_running_extraction(routes, stored):
    routes.create_import.side_effect = unique_violation("some_other_index")
    with pytest.raises(asyncpg.UniqueViolationError):
        await imports.start_stored_import(ARCHIVE)


@pytest.mark.asyncio
async def test_an_unknown_stored_file_is_not_imported(routes):
    global_vars.asyncpg_pool.fetchval = AsyncMock(return_value=None)
    with pytest.raises(LookupError):
        await imports.start_stored_import(ARCHIVE)
