"""Enrichment workflow ordering and failure tolerance.

The workflow must finish publishing before it finalizes (also when replaying), and one failed activity must not skip
the other activities, the publishing steps, or finalization (#76).
"""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import dapr.ext.workflow._durabletask.internal.protos as pb
import pytest
from dapr.ext.workflow import TaskFailedError

with patch("common.storage.StorageS3", MagicMock()):
    import file_enrichment.workflow as workflow


class _Ctx:
    def __init__(self, replaying):
        self.is_replaying = replaying
        self.current_utc_datetime = __import__("datetime").datetime(2026, 1, 1)
        self.instance_id = "file_enrichment.test"
        self.scheduled = []

    def call_activity(self, fn, **kwargs):
        name = getattr(fn, "__name__", str(fn))
        self.scheduled.append(name)
        return ("activity", name, kwargs.get("input"))

    def call_child_workflow(self, fn, **kwargs):
        name = getattr(fn, "__name__", str(fn))
        self.scheduled.append(name)
        self.child = _Child(("child", name, kwargs.get("input")))
        self.child_instance_id = kwargs.get("instance_id")
        return self.child

    def create_timer(self, fire_at):
        self.scheduled.append("timer")
        return ("timer", "timer", fire_at)


class _Child(tuple):
    """The listing child's task: indexable like the other fakes, with the result the driver gives it."""

    error: Exception | None = None

    def get_result(self):
        if self.error is not None:
            raise self.error
        return {"status": "stored"}


@pytest.fixture(autouse=True)
def _when_any():
    """wf.when_any as a fake task named after the listing it waits for; the driver sends the winner."""
    with patch.object(workflow.wf, "when_any", side_effect=lambda tasks: ("when_any", "archive_listing", tasks)):
        yield


@pytest.fixture(autouse=True)
def _settings():
    with patch(
        "file_enrichment.import_workflow.get_settings",
        return_value=SimpleNamespace(archive_listing_timeout_seconds=120),
    ):
        yield


def _failure(name):
    return TaskFailedError(f"{name} failed", pb.TaskFailureDetails(errorMessage=f"{name} failed", errorType="Boom"))


def _run(replaying=False, failing=()):
    """Drive the workflow generator; tasks named in ``failing`` raise TaskFailedError when awaited.

    Returns (awaited task names in order, scheduled activity names in order, workflow return value).
    """
    ctx = _Ctx(replaying)
    awaited = []
    with patch.object(workflow, "File", MagicMock(model_validate=lambda d: SimpleNamespace(object_id="obj-1"))):
        gen = workflow.enrichment_pipeline_workflow()(ctx, {"object_id": "obj-1", "path": "/a.txt"})
        step = next(gen)
        try:
            while True:
                name = step[1]
                awaited.append(name)
                step = gen.throw(_failure(name)) if name in failing else gen.send(None)
        except StopIteration as stop:
            return awaited, ctx.scheduled, stop.value
    raise AssertionError("unreachable")


ENRICHMENT = ["run_enrichment_modules", "check_file_linkings", "handle_file_if_plaintext"]
FINAL = ["publish_enriched_file", "publish_findings_alerts"]


@pytest.mark.parametrize("replaying", [False, True])
def test_final_tasks_are_awaited_before_finalize(replaying):
    awaited, _, result = _run(replaying)
    assert awaited == ["get_basic_analysis", *ENRICHMENT, *FINAL, "finalize_workflow_success"]
    assert result == {}


def test_enrichment_tasks_are_scheduled_together_before_any_is_awaited():
    ctx_order = _run()[1]
    # All three are scheduled before the first is awaited, so they run in parallel.
    assert ctx_order[1:4] == ENRICHMENT


@pytest.mark.parametrize("failed", ENRICHMENT)
def test_one_enrichment_failure_still_runs_everything_else(failed):
    awaited, _, result = _run(failing={failed})
    # The other enrichment tasks are still awaited and the publishing steps still run.
    for name in ENRICHMENT + FINAL:
        assert name in awaited
    assert awaited[-1] == "finalize_workflow_failure"
    assert "finalize_workflow_success" not in awaited
    assert result == {"failed_activities": [failed]}


def test_failure_message_names_failed_activities():
    ctx = _Ctx(False)
    with patch.object(workflow, "File", MagicMock(model_validate=lambda d: SimpleNamespace(object_id="obj-1"))):
        gen = workflow.enrichment_pipeline_workflow()(ctx, {"object_id": "obj-1"})
        step = next(gen)
        failing = {"handle_file_if_plaintext", "publish_findings_alerts"}
        try:
            while step[1] != "finalize_workflow_failure":
                step = gen.throw(_failure(step[1])) if step[1] in failing else gen.send(None)
        except StopIteration:
            pytest.fail("finalize_workflow_failure was not called")
    assert step[2]["error_message"] == "activities failed: handle_file_if_plaintext, publish_findings_alerts"


def test_publish_failure_does_not_skip_the_other_publish_step():
    awaited, _, result = _run(failing={"publish_enriched_file"})
    assert "publish_findings_alerts" in awaited
    assert result == {"failed_activities": ["publish_enriched_file"]}


def test_basic_analysis_failure_still_fails_the_workflow():
    with pytest.raises(TaskFailedError):
        _run(failing={"get_basic_analysis"})


# --- single_enrichment_workflow (manual and bulk runs of one module) ---

OBJECT_ID = "00000000-0000-0000-0000-000000000001"


def _run_single(failing=()):
    ctx = _Ctx(False)
    awaited = []
    gen = workflow.single_enrichment_workflow()(ctx, {"enrichment_name": "yara", "object_id": OBJECT_ID})
    step = next(gen)
    try:
        while True:
            awaited.append(step[1])
            step = gen.throw(_failure(step[1])) if step[1] in failing else gen.send(None)
    except StopIteration:
        return awaited, ctx


def test_single_run_alerts_new_findings_before_finalizing():
    awaited, _ = _run_single()
    assert awaited == ["run_enrichment_modules", "publish_findings_alerts", "finalize_workflow_success"]


def test_single_run_alert_failure_still_finalizes_success():
    awaited, _ = _run_single(failing={"publish_findings_alerts"})
    assert awaited[-1] == "finalize_workflow_success"


def test_single_run_module_failure_finalizes_failure_without_alerting():
    with pytest.raises(TaskFailedError):
        _run_single(failing={"run_enrichment_modules"})


def _run_container(winner="child", child_error=None):
    """Drive the enrichment workflow of a container: the listing's wait ends with WINNER ("child" or "timer")."""
    ctx = _Ctx(False)
    awaited = []
    with patch.object(workflow, "File", MagicMock(model_validate=lambda d: SimpleNamespace(object_id="obj-1"))):
        gen = workflow.enrichment_pipeline_workflow()(ctx, {"object_id": "obj-1", "path": "/a.zip"})
        step = next(gen)
        try:
            while True:
                awaited.append(step[1])
                if step[0] == "when_any":
                    ctx.child.error = child_error
                    step = gen.send(step[2][0] if winner == "child" else step[2][1])
                else:
                    step = gen.send({"is_container": True} if step[1] == "get_basic_analysis" else None)
        except StopIteration as stop:
            return awaited, ctx, stop.value
    raise AssertionError("unreachable")


def test_a_container_gets_its_listing_as_a_child_workflow():
    awaited, ctx, result = _run_container()
    listing = [s for s in ctx.scheduled if s == "archive_listing"]
    assert listing == ["archive_listing"]
    assert ctx.child_instance_id == "file_enrichment.test:archive_listing"
    assert "archive_listing" in awaited
    assert "abandon_archive_listing" not in awaited
    assert awaited[-1] == "finalize_workflow_success"
    assert result == {}


def test_the_listing_is_raced_against_the_parents_own_timer():
    """While no archive worker runs, Dapr can't commit the child's own timer: the parent bounds the wait itself."""
    _, ctx, _ = _run_container()
    assert ctx.scheduled.index("timer") == ctx.scheduled.index("archive_listing") + 1


def test_a_listing_failure_fails_the_workflow_like_any_module():
    awaited, _, result = _run_container(child_error=_failure("archive_listing"))
    assert awaited[-1] == "finalize_workflow_failure"
    assert result == {"failed_activities": ["archive_listing"]}


def test_a_listing_that_does_not_end_in_time_is_abandoned_and_the_workflow_goes_on():
    awaited, _, result = _run_container(winner="timer")
    assert "abandon_archive_listing" in awaited
    assert awaited.index("abandon_archive_listing") < awaited.index("publish_enriched_file")
    assert awaited[-1] == "finalize_workflow_success"
    assert result == {}


def _run_single_container(winner="child"):
    ctx = _Ctx(False)
    awaited = []
    gen = workflow.single_enrichment_workflow()(ctx, {"enrichment_name": "container", "object_id": OBJECT_ID})
    step = next(gen)
    try:
        while True:
            awaited.append(step[1])
            if step[0] == "when_any":
                step = gen.send(step[2][0] if winner == "child" else step[2][1])
            else:
                step = gen.send(None)
    except StopIteration:
        return awaited


def test_a_single_container_run_uses_the_listing_workflow():
    awaited = _run_single_container()
    assert awaited[0] == "archive_listing"
    assert "run_enrichment_modules" not in awaited
    assert "abandon_archive_listing" not in awaited


def test_a_single_container_run_abandons_a_listing_that_does_not_end_in_time():
    awaited = _run_single_container(winner="timer")
    assert awaited[:2] == ["archive_listing", "abandon_archive_listing"]
    assert awaited[-1] == "finalize_workflow_success"
