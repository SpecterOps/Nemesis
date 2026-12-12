"""Bulk enrichment: single_enrichment_workflow re-runs one module through run_enrichment_modules.

It used to look up a per-module `enrich_<name>` activity that no longer exists (removed when all modules moved into
run_enrichment_modules), so every bulk task failed with a KeyError.
"""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import dapr.ext.workflow._durabletask.internal.protos as pb
import pytest
from dapr.ext.workflow import TaskFailedError

with patch("common.storage.StorageS3", MagicMock()):
    import common.workflows.setup as wf_setup
    import file_enrichment.activities.enrichment_modules as enrichment_modules
    import file_enrichment.global_vars as global_vars
    import file_enrichment.workflow as workflow
    from file_enrichment.module_runner import ModuleRunner

OBJECT_ID = "00000000-0000-0000-0000-000000000001"

# --- the workflow ---


class _Ctx:
    is_replaying = False
    current_utc_datetime = __import__("datetime").datetime(2026, 1, 1)
    instance_id = "file_enrichment.bulk-test"

    def call_activity(self, fn, **kwargs):
        return (getattr(fn, "__name__", str(fn)), kwargs.get("input"))


def _drive(fail_modules: bool = False):
    """Run the workflow generator; returns (awaited (name, input) pairs, return value or raised exception)."""
    gen = workflow.single_enrichment_workflow()(_Ctx(), {"enrichment_name": "yara", "object_id": OBJECT_ID})
    awaited = []
    step = next(gen)
    try:
        while True:
            awaited.append(step)
            if fail_modules and step[0] == "run_enrichment_modules":
                details = pb.TaskFailureDetails(errorMessage="yara exploded", errorType="Boom")
                step = gen.throw(TaskFailedError("yara exploded", details))
            else:
                step = gen.send(
                    [["yara", {"status": "success", "module": "yara"}]] if step[0] == "run_enrichment_modules" else None
                )
    except StopIteration as stop:
        return awaited, stop.value
    except TaskFailedError as e:
        return awaited, e


def test_runs_only_the_requested_module_alerts_then_finalizes():
    awaited, result = _drive()
    assert [name for name, _ in awaited] == [
        "run_enrichment_modules",
        "publish_findings_alerts",
        "finalize_workflow_success",
    ]
    assert awaited[1][1] == OBJECT_ID
    assert awaited[0][1] == {"object_id": OBJECT_ID, "modules": ["yara"]}
    assert result == [["yara", {"status": "success", "module": "yara"}]]


def test_failed_module_run_marks_the_workflow_failed():
    awaited, result = _drive(fail_modules=True)
    assert [name for name, _ in awaited] == ["run_enrichment_modules", "finalize_workflow_failure"]
    assert "yara exploded" in awaited[1][1]["error_message"]
    assert isinstance(result, TaskFailedError)


# --- the module activity ---


class _Module:
    def __init__(self, applies: bool = True):
        self.applies = applies
        self.processed = 0

    async def should_process(self, object_id, path):
        return self.applies

    async def process(self, object_id, path):
        self.processed += 1
        return SimpleNamespace(transforms=[], findings=[])


@pytest.fixture
def modules(monkeypatch, tmp_path):
    """Three loaded modules, a fake downloaded file, and recorded result storage/tracking."""
    # "on_request" is loaded but not part of the default workflow (like container_contents)
    loaded = {"yara": _Module(), "pe": _Module(), "office": _Module(applies=False), "on_request": _Module()}
    monkeypatch.setattr(global_vars, "global_module_map", loaded)
    monkeypatch.setattr(global_vars, "module_execution_order", ["yara", "pe", "office"])

    path = tmp_path / "file.bin"
    path.write_bytes(b"MZ")
    temp_file = MagicMock()
    temp_file.name = str(path)
    download = MagicMock()  # the `async with storage.download(...)` context manager
    download.__aenter__.return_value = temp_file
    monkeypatch.setattr(global_vars, "storage", SimpleNamespace(download=MagicMock(return_value=download)))

    tracking = SimpleNamespace(record_module_outcome=AsyncMock(), mark_module_started=AsyncMock())
    monkeypatch.setattr(enrichment_modules, "record_module_outcome", tracking.record_module_outcome)
    monkeypatch.setattr(enrichment_modules, "mark_module_started", tracking.mark_module_started)
    monkeypatch.setattr(global_vars, "asyncpg_pool", None)
    monkeypatch.setattr(enrichment_modules, "project_of", AsyncMock(return_value=uuid4()))
    stored = []
    monkeypatch.setattr(
        enrichment_modules, "store_enrichment_results", AsyncMock(side_effect=lambda o, m, r, p: stored.append(m))
    )
    loaded_state = SimpleNamespace(
        loaded=loaded, stored=stored, tracking=tracking, temp_file=temp_file, download=download
    )
    return loaded_state


async def _run_activity(monkeypatch, activity_input):
    monkeypatch.setattr(wf_setup, "workflow_loop", asyncio.get_running_loop())
    ctx = SimpleNamespace(workflow_id="file_enrichment.bulk-test")
    runner = ModuleRunner()
    monkeypatch.setattr(global_vars, "module_runner", runner)
    try:
        return await enrichment_modules.run_enrichment_modules()(ctx, activity_input)
    finally:
        await runner.aclose()


@pytest.mark.asyncio
async def test_selected_module_is_the_only_one_run(modules, monkeypatch):
    results = await _run_activity(monkeypatch, {"object_id": OBJECT_ID, "modules": ["pe"]})
    assert results == [("pe", {"status": "success", "module": "pe"})]
    assert modules.stored == ["pe"]
    assert modules.loaded["yara"].processed == 0
    modules.tracking.mark_module_started.assert_awaited_once_with("file_enrichment.bulk-test", "pe")
    modules.tracking.record_module_outcome.assert_awaited_once_with("file_enrichment.bulk-test", "pe", success=["pe"])
    modules.download.__aexit__.assert_awaited_once()  # the download is cleaned up


@pytest.mark.asyncio
async def test_selected_module_still_decides_whether_the_file_applies(modules, monkeypatch):
    assert await _run_activity(monkeypatch, {"object_id": OBJECT_ID, "modules": ["office"]}) == []
    assert modules.loaded["office"].processed == 0
    assert modules.stored == []


@pytest.mark.asyncio
async def test_without_a_selection_every_applicable_module_runs(modules, monkeypatch):
    results = await _run_activity(monkeypatch, {"object_id": OBJECT_ID})
    assert [name for name, _ in results] == ["yara", "pe"]


@pytest.mark.asyncio
async def test_unknown_module_fails_the_activity(modules, monkeypatch):
    with pytest.raises(ValueError, match="Unknown enrichment module\\(s\\): nope"):
        await _run_activity(monkeypatch, {"object_id": OBJECT_ID, "modules": ["nope", "pe"]})
    assert modules.stored == []
    global_vars.storage.download.assert_not_called()


@pytest.mark.asyncio
async def test_module_outside_the_default_workflow_runs_when_selected(modules, monkeypatch):
    """A manual run of a module that only runs on request (container_contents) goes through the same activity."""
    results = await _run_activity(monkeypatch, {"object_id": OBJECT_ID, "modules": ["on_request", "pe"]})
    assert [name for name, _ in results] == ["pe", "on_request"]  # default-workflow modules first, in their order
    assert modules.stored == ["pe", "on_request"]


@pytest.mark.asyncio
async def test_on_request_module_does_not_run_without_a_selection(modules, monkeypatch):
    await _run_activity(monkeypatch, {"object_id": OBJECT_ID})
    assert modules.loaded["on_request"].processed == 0
