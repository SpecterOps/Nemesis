"""One failed extraction no longer discards the others (audit #83); encrypted files get strings only (#82)."""

import datetime
import importlib
import sys
from unittest.mock import MagicMock, patch

import dapr.ext.workflow._durabletask.internal.protos as pb
import pytest
from dapr.ext.workflow import TaskFailedError

# test_workflow_manager puts a stand-in document_conversion.workflow in sys.modules; import the real one beside it
_stand_in = sys.modules.pop("document_conversion.workflow", None)
try:
    with patch("common.storage.StorageS3", MagicMock()):
        workflow = importlib.import_module("document_conversion.workflow")
finally:
    if _stand_in is not None:
        sys.modules["document_conversion.workflow"] = _stand_in

EXTRACTION = {"extract_text", "extract_strings", "convert_to_pdf"}


class _Ctx:
    is_replaying = False
    # naive, like Dapr's own current_utc_datetime
    current_utc_datetime = datetime.datetime(2026, 1, 1)  # noqa: DTZ001 - mirrors Dapr's naive UTC value
    instance_id = "document_conversion.test"

    def call_activity(self, fn, **kwargs):
        return (fn.__name__, kwargs.get("input"))


def _workflow_generator(workflow_input):
    # The registered workflow is a factory returning the generator function
    return workflow.document_conversion_workflow()(_Ctx(), workflow_input)


def run(workflow_input, *, failing=()):
    """Drive the workflow; returns (activity names in call order, final value or raised exception)."""
    gen = _workflow_generator(workflow_input)
    called = []
    step = next(gen)
    try:
        while True:
            name, payload = step
            called.append((name, payload))
            if name in failing or (name, (payload or {}).get("transform", {}).get("type")) in failing:
                details = pb.TaskFailureDetails(errorMessage=f"{name} exploded", errorType="Boom")
                step = gen.throw(TaskFailedError(f"{name} exploded", details))
            elif name in EXTRACTION:
                step = gen.send({"type": name})
            else:
                step = gen.send(None)
    except StopIteration as stop:
        return called, stop.value
    except Exception as e:
        return called, e


def names(called):
    return [n for n, _ in called]


def outputs(called, activity):
    return sorted(p["transform"]["type"] for n, p in called if n == activity)


def test_all_steps_succeed():
    called, result = run({"object_id": "o1"})
    assert result["transforms_count"] == 3 and result["failed_steps"] == []
    assert outputs(called, "store_transform") == sorted(EXTRACTION)
    assert outputs(called, "publish_file_message") == sorted(EXTRACTION)
    assert names(called)[-1] == "finalize_workflow_success"


def test_failed_pdf_keeps_text_and_strings():
    called, result = run({"object_id": "o1"}, failing={"convert_to_pdf"})
    assert result["failed_steps"] == ["convert_to_pdf"]
    assert outputs(called, "store_transform") == ["extract_strings", "extract_text"]
    assert names(called)[-1] == "finalize_workflow_success"


def test_every_step_failing_fails_the_workflow():
    called, result = run({"object_id": "o1"}, failing=EXTRACTION)
    assert isinstance(result, RuntimeError)
    assert "finalize_workflow_failure" in names(called)
    assert "store_transform" not in names(called)


def test_one_failed_store_does_not_drop_the_rest():
    called, result = run({"object_id": "o1"}, failing={("store_transform", "extract_text")})
    assert result["status"] == "completed"
    assert outputs(called, "publish_file_message") == sorted(EXTRACTION)
    assert outputs(called, "store_transform") == sorted(EXTRACTION)  # all attempted


def test_encrypted_documents_only_get_strings():
    called, result = run({"object_id": "o1", "strings_only": True})
    assert [n for n in names(called) if n in EXTRACTION] == ["extract_strings"]
    assert result["transforms_count"] == 1


@pytest.mark.parametrize("workflow_input", [{"object_id": "o1"}, {"object_id": "o1", "strings_only": False}])
def test_default_runs_every_step(workflow_input):
    called, _ = run(workflow_input)
    assert {n for n in names(called) if n in EXTRACTION} == EXTRACTION
