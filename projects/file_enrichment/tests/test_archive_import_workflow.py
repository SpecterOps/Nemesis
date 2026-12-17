"""The archive import workflow (import_workflow.archive_import), driven as a generator with fake tasks: batches,
continue_as_new, the deadline, and every way a batch can fail."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from uuid import UUID

import dapr.ext.workflow._durabletask.internal.protos as pb
import pytest
from dapr.ext.workflow import TaskFailedError

with patch("common.storage.StorageS3", MagicMock()):
    import file_enrichment.import_workflow as iw
    from common.worker_contracts.archive import ArchiveLineage, StoredObjectSource
    from file_enrichment.archive_import import ImportKind, ImportWorkflowInput
    from file_enrichment.extraction_report import ExtractionTally

PROJECT = UUID("11111111-1111-1111-1111-111111111111")
ARCHIVE = UUID("22222222-2222-2222-2222-222222222222")
IMPORT = UUID("33333333-3333-3333-3333-333333333333")
START = datetime(2026, 12, 16, 12, 0, 0, tzinfo=UTC).replace(tzinfo=None)  # the workflow clock: naive UTC


def failure(name="boom"):
    return TaskFailedError(name, pb.TaskFailureDetails(errorMessage=name, errorType="Boom"))


class Task:
    def __init__(self, kind, name, data=None):
        self.kind, self.name, self.input = kind, name, data
        self.result = None
        self.error = None

    def get_result(self):
        if self.error is not None:
            raise self.error
        return self.result


class Ctx:
    def __init__(self, now=START):
        self.current_utc_datetime = now
        self.is_replaying = False
        self.instance_id = f"archive_import.{PROJECT}.{IMPORT.hex}"
        self.calls: list[Task] = []
        self.continued = None

    def call_activity(self, fn, *, input=None, app_id=None, retry_policy=None):  # noqa: A002 - Dapr's name
        task = Task("activity", fn if isinstance(fn, str) else fn.__name__, input)
        task.app_id = app_id
        self.calls.append(task)
        return task

    def create_timer(self, fire_at):
        task = Task("timer", "timer", fire_at)
        self.calls.append(task)
        return task

    def continue_as_new(self, new_input, save_events=False):
        self.continued = new_input

    def names(self):
        return [t.name for t in self.calls if t.kind == "activity"]


def settings(**overrides):
    values = {
        "archive_import_max_seconds": 3600,
        "archive_import_batches_per_run": 3,
        "archive_listing_timeout_seconds": 60,
    }
    return SimpleNamespace(**(values | overrides))


def workflow_input(nesting_level=0, **overrides):
    lineage = ArchiveLineage(
        import_id=IMPORT,
        project_id=PROJECT,
        agent_id="agent",
        source="host://ws01",
        timestamp=datetime(2026, 12, 1, tzinfo=UTC),
        container_path="/uploads/evidence.zip",
        nesting_level=nesting_level,
    )
    state = ImportWorkflowInput(
        import_id=IMPORT, kind=ImportKind.UPLOAD, lineage=lineage, source=StoredObjectSource(object_id=ARCHIVE)
    )
    return state.model_copy(update=overrides).model_dump(mode="json")


def committed(done=False, cursor="zip:1", **extra):
    return {"status": "ok", "done": done, "next_cursor": cursor, "limit_reached": None, "archive_failure": None} | extra


def drive(ctx, data, answer, conf=None):
    """Run the workflow; ANSWER(task) gives what an awaited activity returns (an exception is thrown in) and, for a
    when_any, the winning task. Returns the workflow's return value."""
    with (
        patch.object(iw, "get_settings", return_value=conf or settings()),
        patch.object(iw.wf, "when_any", side_effect=lambda tasks: Task("when_any", "when_any", tasks)),
    ):
        gen = iw.archive_import(ctx, data)
        try:
            step = next(gen)
            while True:
                value = answer(step)
                step = gen.throw(value) if isinstance(value, BaseException) else gen.send(value)
        except StopIteration as stop:
            return stop.value


def scripted(batches, *, start="ok", commit=None, finish=None):
    """An ANSWER for DRIVE: BATCHES is, per batch, "ok" (the worker answers), "late" (the timer wins) or an exception
    (the worker failed); COMMIT(sequence) gives the commit's answer."""
    sequence = {"n": 0}

    def answer(step):
        if step.kind == "when_any":
            batch, timer = step.input
            plan = batches[sequence["n"]]
            if plan == "late":
                return timer
            if isinstance(plan, BaseException):
                batch.error = plan
            else:
                batch.result = {"batch": sequence["n"]}
            return batch
        if step.name == "start_archive_import":
            return {"status": start}
        if step.name == "commit_archive_batch":
            n = sequence["n"]
            sequence["n"] += 1
            return commit(n) if commit else committed(done=n == len(batches) - 1, cursor=f"zip:{n + 1}")
        if step.name == "finish_archive_import":
            return finish if finish is not None else {"outcome": step.input.get("outcome") or "succeeded"}
        return None

    return answer


def test_batches_run_until_one_is_done_then_the_import_finishes():
    ctx = Ctx()
    result = drive(ctx, workflow_input(), scripted(["ok", "ok"]))
    assert result == {"outcome": "succeeded"}
    assert ctx.names() == [
        "start_archive_import",
        "worker_extract_archive_batch",
        "commit_archive_batch",
        "worker_extract_archive_batch",
        "commit_archive_batch",
        "finish_archive_import",
    ]
    batches = [t for t in ctx.calls if t.name == "worker_extract_archive_batch"]
    assert all(t.app_id == "archive-worker" for t in batches)
    assert [b.input["cursor"] for b in batches] == [None, "zip:1"]
    assert [b.input["job"]["sequence"] for b in batches] == [0, 1]
    # The deadline is the workflow clock's, the same for both batches
    deadline = datetime(2026, 12, 16, 13, 0, tzinfo=UTC)
    assert {datetime.fromisoformat(b.input["job"]["deadline"]) for b in batches} == {deadline}
    start = ctx.calls[0].input
    assert datetime.fromisoformat(start["row_deadline"]) > deadline
    finish = ctx.calls[-1].input
    assert finish["outcome"] is None and finish["kind"] == "upload" and finish["source_object_id"] == str(ARCHIVE)


def test_timers_wait_until_the_deadline_plus_grace():
    ctx = Ctx()
    drive(ctx, workflow_input(), scripted(["ok"]))
    (timer,) = [t for t in ctx.calls if t.kind == "timer"]
    assert timer.input == START + timedelta(hours=1) + iw.DEADLINE_GRACE
    assert timer.input.tzinfo is None


def test_a_long_import_continues_as_new_with_its_position():
    ctx = Ctx()
    result = drive(ctx, workflow_input(), scripted(["ok"] * 5, commit=lambda n: committed(cursor=f"zip:{n + 1}")))
    assert result is None
    assert ctx.names().count("worker_extract_archive_batch") == 3
    assert ctx.continued["sequence"] == 3 and ctx.continued["cursor"] == "zip:3"
    assert ctx.continued["deadline"] is not None
    assert "finish_archive_import" not in ctx.names()


def test_a_continued_run_does_not_start_again_and_keeps_its_deadline():
    ctx = Ctx()
    deadline = datetime(2026, 12, 16, 12, 30, tzinfo=UTC)
    data = workflow_input(deadline=deadline, sequence=3, cursor="zip:3")
    result = drive(ctx, data, scripted(["ok"]))
    assert result == {"outcome": "succeeded"}
    assert "start_archive_import" not in ctx.names()
    batch = next(t for t in ctx.calls if t.name == "worker_extract_archive_batch")
    assert batch.input["job"]["sequence"] == 3 and batch.input["cursor"] == "zip:3"
    assert datetime.fromisoformat(batch.input["job"]["deadline"]) == deadline


def test_a_continued_run_past_its_deadline_times_out_without_asking_the_worker():
    ctx = Ctx(now=START + timedelta(hours=2))
    data = workflow_input(deadline=datetime(2026, 12, 16, 13, 0, tzinfo=UTC), sequence=4, cursor="zip:4")
    result = drive(ctx, data, scripted([]))
    assert result == {"outcome": "timed_out"}
    assert ctx.names() == ["finish_archive_import"]
    assert ctx.calls[-1].input["outcome"] == "timed_out"


def test_a_worker_that_does_not_answer_in_time_is_discarded_and_times_out():
    ctx = Ctx()
    result = drive(ctx, workflow_input(), scripted(["ok", "late"]))
    assert result == {"outcome": "timed_out"}
    assert ctx.names()[-2:] == ["discard_archive_batch", "finish_archive_import"]
    discarded = next(t for t in ctx.calls if t.name == "discard_archive_batch")
    assert discarded.input["job"]["job"]["sequence"] == 1


def test_a_batch_the_worker_failed_is_discarded_and_fails_the_import():
    ctx = Ctx()
    result = drive(ctx, workflow_input(), scripted([failure("worker: secret path")]))
    assert result == {"outcome": "failed"}
    assert ctx.names()[-2:] == ["discard_archive_batch", "finish_archive_import"]
    # The worker's text is not stored
    assert ctx.calls[-1].input["error_message"] == iw.WORKER_FAILED


def test_a_failed_commit_fails_the_import_without_discarding():
    ctx = Ctx()

    def answer(step):
        if step.kind == "activity" and step.name == "commit_archive_batch":
            return failure()
        return scripted(["ok"])(step)

    result = drive(ctx, workflow_input(), answer)
    assert result == {"outcome": "failed"}
    assert "discard_archive_batch" not in ctx.names()
    assert ctx.calls[-1].input["error_message"] == iw.COMMIT_FAILED


def test_refused_output_fails_the_import_with_the_contracts_reason():
    ctx = Ctx()
    result = drive(
        ctx, workflow_input(), scripted(["ok"], commit=lambda n: {"status": "violation", "error": "slot reused"})
    )
    assert result == {"outcome": "failed"}
    assert ctx.calls[-1].input["error_message"] == f"{iw.OUTPUT_REFUSED}: slot reused"
    assert "discard_archive_batch" not in ctx.names()  # the commit deleted the refused batch's members


def test_a_closed_project_stops_the_import_without_writing_it():
    ctx = Ctx()
    result = drive(ctx, workflow_input(), scripted(["ok"], commit=lambda n: {"status": "closed"}))
    assert result == {"outcome": "closed"}
    assert "finish_archive_import" not in ctx.names()


@pytest.mark.parametrize("status", ["closed", "gone"])
def test_an_import_that_cannot_start_asks_nothing_of_the_worker(status):
    ctx = Ctx()
    result = drive(ctx, workflow_input(), scripted([], start=status))
    assert result == {"outcome": status}
    assert ctx.names() == ["start_archive_import"]


def test_an_archive_nested_too_deeply_is_refused():
    ctx = Ctx()
    result = drive(ctx, workflow_input(nesting_level=100), scripted([]))
    assert result == {"outcome": "refused"}
    assert ctx.names() == ["finish_archive_import"]
    assert ctx.calls[0].input["outcome"] == "refused"


def test_the_last_batch_passes_its_limit_and_failure_to_finish():
    ctx = Ctx()
    drive(
        ctx,
        workflow_input(),
        scripted(["ok"], commit=lambda n: committed(done=True, limit_reached="bytes", archive_failure="corrupt")),
    )
    finish = ctx.calls[-1].input
    assert (finish["limit_reached"], finish["archive_failure"]) == ("bytes", "corrupt")


# --- a stored file's report ---


def batch_part(n):
    return {"members": 2, "member_bytes": 10 * (n + 1), "paths": [f"b{n}/one", f"b{n}/two"], "extensions": {}}


def stored_commit(n, last=1):
    return committed(done=n == last, cursor=None if n == last else f"zip:{n + 1}", report=batch_part(n))


def test_a_stored_files_extraction_sums_its_report_across_batches_and_hands_it_to_finish():
    ctx = Ctx()
    data = workflow_input(kind=ImportKind.STORED_OBJECT, report=ExtractionTally())
    assert drive(ctx, data, scripted(["ok", "ok"], commit=stored_commit)) == {"outcome": "succeeded"}
    commits = [t for t in ctx.calls if t.name == "commit_archive_batch"]
    assert commits[0].input["report_room"] == {"paths": 500, "failures": 100}
    assert commits[1].input["report_room"] == {"paths": 498, "failures": 100}
    report = ExtractionTally.model_validate(ctx.calls[-1].input["report"])
    assert (report.members, report.member_bytes) == (4, 30)
    assert report.paths == ["b0/one", "b0/two", "b1/one", "b1/two"]


def test_the_report_travels_across_continue_as_new():
    ctx = Ctx()
    data = workflow_input(kind=ImportKind.STORED_OBJECT, report=ExtractionTally())
    drive(ctx, data, scripted(["ok"] * 5, commit=lambda n: stored_commit(n, last=99)))
    carried = ctx.continued
    assert ExtractionTally.model_validate(carried["report"]).members == 6
    # The next run adds to it
    ctx = Ctx()
    drive(ctx, carried, scripted(["ok"], commit=lambda n: stored_commit(n, last=0)))
    assert ExtractionTally.model_validate(ctx.calls[-1].input["report"]).members == 8


def test_imports_without_a_report_ask_for_none():
    ctx = Ctx()
    drive(ctx, workflow_input(), scripted(["ok"], commit=lambda n: committed(done=True, report=batch_part(n))))
    commit = next(t for t in ctx.calls if t.name == "commit_archive_batch")
    assert "report_room" not in commit.input
    assert ctx.calls[-1].input["report"] is None


def test_a_refused_stored_file_finishes_with_an_empty_report():
    ctx = Ctx()
    data = workflow_input(nesting_level=100, kind=ImportKind.STORED_OBJECT, report=ExtractionTally())
    assert drive(ctx, data, scripted([])) == {"outcome": "refused"}
    assert ExtractionTally.model_validate(ctx.calls[0].input["report"]).members == 0


# --- the listing child workflow ---


def drive_listing(ctx, answer):
    with (
        patch.object(iw, "get_settings", return_value=settings()),
        patch.object(iw.wf, "when_any", side_effect=lambda tasks: Task("when_any", "when_any", tasks)),
    ):
        gen = iw.archive_listing(ctx, {"object_id": str(ARCHIVE), "parent_workflow_id": "file_enrichment.parent"})
        try:
            step = next(gen)
            while True:
                step = gen.send(answer(step))
        except StopIteration as stop:
            return stop.value


def listing_answer(worker):
    def answer(step):
        if step.kind == "when_any":
            listing, timer = step.input
            if worker == "late":
                return timer
            if isinstance(worker, BaseException):
                listing.error = worker
            else:
                listing.result = {"manifest": True}
            return listing
        if step.name == "prepare_archive_listing":
            return {"job": "listing"}
        if step.name == "store_archive_listing":
            return {"status": "stored"}
        return None

    return answer


def test_a_listing_is_stored():
    ctx = Ctx()
    assert drive_listing(ctx, listing_answer("ok")) == {"status": "stored"}
    assert ctx.names() == ["prepare_archive_listing", "worker_list_archive", "store_archive_listing"]
    store = ctx.calls[-1].input
    assert store["manifest"] == {"manifest": True} and store["parent_workflow_id"] == "file_enrichment.parent"
    prepare = ctx.calls[0].input
    assert datetime.fromisoformat(prepare["deadline"]) == datetime(2026, 12, 16, 12, 1, tzinfo=UTC)


@pytest.mark.parametrize(("worker", "reason"), [("late", "timed out"), (failure(), "failed")])
def test_a_listing_the_worker_did_not_deliver_is_discarded(worker, reason):
    ctx = Ctx()
    assert drive_listing(ctx, listing_answer(worker)) == {"status": "failed"}
    assert ctx.names()[-1] == "discard_archive_listing"
    assert reason in ctx.calls[-1].input["reason"]


def test_a_file_that_is_not_an_archive_needs_no_worker():
    ctx = Ctx()

    def answer(step):
        return None

    assert drive_listing(ctx, answer) == {"status": "not_applicable"}
    assert ctx.names() == ["prepare_archive_listing"]
