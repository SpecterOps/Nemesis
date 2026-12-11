"""Enrichment modules run off the service event loop, with a timeout per call.

A module that blocks (most call synchronous parsers) used to freeze every workflow, /healthz and pub/sub intake
of the replica, and a hung one did so for good.
"""

import asyncio
import contextvars
import threading
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest
import pytest_asyncio

with patch("common.storage.StorageS3", MagicMock()):
    import common.workflows.setup as wf_setup
    import file_enrichment.activities.enrichment_modules as enrichment_modules
    import file_enrichment.global_vars as global_vars
    from file_enrichment.module_runner import (
        LoopLocalPool,
        MainLoopProxy,
        ModuleRunner,
        ModuleRunnerSaturatedError,
        ModuleTimeoutError,
    )
    from file_enrichment.routes import health

OBJECT_ID = "00000000-0000-0000-0000-000000000001"
PROJECT_ID = uuid4()
WORKFLOW_ID = "file_enrichment.runner-test"


async def _wait_until(predicate) -> None:
    deadline = time.monotonic() + 5.0
    while not predicate():
        if time.monotonic() > deadline:
            raise AssertionError("condition not met in time")
        await asyncio.sleep(0.01)


@pytest_asyncio.fixture
async def runner():
    runner = ModuleRunner(workers=4, max_stuck=4)
    yield runner
    await _wait_until(lambda: runner.stuck == 0)  # let abandoned threads finish before the next test
    await runner.aclose()


# --- the runner ---


@pytest.mark.asyncio
async def test_blocking_module_does_not_block_the_service_loop(runner):
    ticks = 0

    async def ticker():
        nonlocal ticks
        while True:
            ticks += 1
            await asyncio.sleep(0.01)

    async def blocking_module():
        time.sleep(0.3)  # noqa: ASYNC251  # a synchronous parser
        return "parsed"

    ticker_task = asyncio.create_task(ticker())
    try:
        assert await runner.run("blocking.process", blocking_module, timeout=5) == "parsed"
    finally:
        ticker_task.cancel()
    assert ticks >= 10  # the loop kept serving while the module blocked


@pytest.mark.asyncio
async def test_module_runs_on_a_worker_thread_with_its_own_loop(runner):
    main_loop = asyncio.get_running_loop()

    async def where():
        return threading.current_thread(), asyncio.get_running_loop()

    thread, loop = await runner.run("where.process", where, timeout=5)
    assert thread is not threading.current_thread()
    assert loop is not main_loop


@pytest.mark.asyncio
async def test_blocking_module_over_the_timeout_is_abandoned_then_retired(runner):
    async def hung_module():
        time.sleep(0.5)  # noqa: ASYNC251  # simulates a module blocking its worker loop
        return "too late"

    with pytest.raises(ModuleTimeoutError, match=r"hung\.process timed out after 0\.1s"):
        await runner.run("hung.process", hung_module, timeout=0.1)
    assert runner.stuck == 1  # the thread can't be killed, it is counted

    async def quick():
        return "ok"

    assert await runner.run("quick.process", quick, timeout=5) == "ok"  # other modules still run
    await _wait_until(lambda: runner.stuck == 0)  # the abandoned worker retires once the module returns


@pytest.mark.asyncio
async def test_awaiting_module_over_the_timeout_is_cancelled(runner):
    cancelled = threading.Event()

    async def waits_forever():
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            cancelled.set()
            raise

    with pytest.raises(ModuleTimeoutError):
        await runner.run("waits.process", waits_forever, timeout=0.1)
    await _wait_until(cancelled.is_set)
    await _wait_until(lambda: runner.stuck == 0)


@pytest.mark.asyncio
async def test_module_errors_propagate(runner):
    async def broken():
        raise ValueError("bad header")

    with pytest.raises(ValueError, match="bad header"):
        await runner.run("broken.process", broken, timeout=5)
    assert runner.stuck == 0


@pytest.mark.asyncio
async def test_too_many_stuck_calls_fail_fast_and_fail_the_healthcheck(monkeypatch):
    runner = ModuleRunner(workers=2, max_stuck=1)
    monkeypatch.setattr(global_vars, "module_runner", runner)
    release = threading.Event()

    async def hung_module():
        release.wait(5)

    try:
        with pytest.raises(ModuleTimeoutError):
            await runner.run("hung.process", hung_module, timeout=0.05)
        assert runner.saturated

        with pytest.raises(ModuleRunnerSaturatedError):
            await runner.run("next.process", AsyncMock(), timeout=5)
        response = await health.healthcheck()
        assert response.status_code == 503
    finally:
        release.set()
    await _wait_until(lambda: not runner.saturated)
    assert await health.healthcheck() == {"status": "healthy"}
    await runner.aclose()


@pytest.mark.asyncio
async def test_calls_are_limited_to_the_worker_count():
    runner = ModuleRunner(workers=2, max_stuck=4)
    running = 0
    peak = 0
    lock = threading.Lock()

    async def module():
        nonlocal running, peak
        with lock:
            running += 1
            peak = max(peak, running)
        time.sleep(0.05)  # noqa: ASYNC251  # simulates a module blocking its worker loop
        with lock:
            running -= 1

    await asyncio.gather(*(runner.run(f"m{i}.process", module, timeout=5) for i in range(6)))
    assert peak == 2
    await runner.aclose()


@pytest.mark.asyncio
async def test_context_variables_reach_the_module(runner):
    request_id = contextvars.ContextVar("request_id", default=None)
    request_id.set("abc")

    async def read():
        return request_id.get()

    assert await runner.run("ctx.process", read, timeout=5) == "abc"


@pytest.mark.asyncio
async def test_closed_runner_refuses_calls():
    runner = ModuleRunner(workers=1)
    await runner.aclose()
    with pytest.raises(RuntimeError, match="closed"):
        await runner.run("late.process", AsyncMock(), timeout=5)


# --- loop-bound resources ---


@pytest.mark.asyncio
async def test_modules_get_the_pool_of_the_loop_they_run_on():
    main_pool = SimpleNamespace(name="main")
    runner = ModuleRunner(workers=1)
    runner.pool_proxy = LoopLocalPool(main_pool, runner.main_loop)  # ty: ignore[invalid-argument-type]
    created = []

    async def worker_pool():
        pool = SimpleNamespace(name="worker", close=AsyncMock())
        created.append(pool)
        return pool

    runner._pool_factory = worker_pool
    proxy = runner.pool_proxy

    async def module():
        return proxy.name

    # the worker reuses its pool across calls
    assert await runner.run("db.process", module, timeout=5) == "worker"
    assert await runner.run("db.process", module, timeout=5) == "worker"
    assert len(created) == 1
    assert proxy.name == "main"  # on the service loop
    await runner.aclose()
    created[0].close.assert_awaited_once()


@pytest.mark.asyncio
async def test_pool_proxy_refuses_a_loop_without_a_pool():
    proxy = LoopLocalPool(None, asyncio.get_running_loop())
    with pytest.raises(RuntimeError, match="No database pool"):
        proxy.fetchrow  # noqa: B018


@pytest.mark.asyncio
async def test_main_loop_proxy_runs_coroutines_on_the_service_loop(runner):
    main_loop = asyncio.get_running_loop()

    class Manager:
        label = "dpapi"

        async def decrypt_blob(self, blob, *, project_id):
            return asyncio.get_running_loop(), blob, project_id

    proxy = MainLoopProxy(Manager(), main_loop)

    async def module():
        return await proxy.decrypt_blob(b"blob", project_id="p"), proxy.label

    (loop, blob, project), label = await runner.run("dpapi.process", module, timeout=5)
    assert (loop, blob, project, label) == (main_loop, b"blob", "p", "dpapi")
    assert (await proxy.decrypt_blob(b"x", project_id="q"))[0] is main_loop  # direct call on the service loop


@pytest.mark.asyncio
async def test_main_loop_proxy_propagates_errors(runner):
    class Manager:
        async def upsert_masterkey(self, mk, *, project_id):
            raise LookupError("no such key")

    proxy = MainLoopProxy(Manager(), asyncio.get_running_loop())

    async def module():
        await proxy.upsert_masterkey("mk", project_id="p")

    with pytest.raises(LookupError, match="no such key"):
        await runner.run("dpapi.process", module, timeout=5)


# --- the activity ---


class _Module:
    def __init__(self, applies=True, sleep=0.0, should_sleep=0.0, error=None):
        self.applies = applies
        self.sleep = sleep
        self.should_sleep = should_sleep
        self.error = error
        self.processed = 0

    async def should_process(self, object_id, path):
        time.sleep(self.should_sleep)  # noqa: ASYNC251  # simulates a module blocking its worker loop
        return self.applies

    async def process(self, object_id, path):
        self.processed += 1
        time.sleep(self.sleep)  # noqa: ASYNC251  # simulates a module blocking its worker loop
        if self.error:
            raise self.error
        return SimpleNamespace(transforms=[], findings=[])


@pytest.fixture
def activity(monkeypatch, tmp_path):
    path = tmp_path / "file.bin"
    path.write_bytes(b"MZ")
    temp_file = MagicMock()
    temp_file.name = str(path)
    download = MagicMock()  # the `async with storage.download(...)` context manager
    download.__aenter__.return_value = temp_file
    monkeypatch.setattr(global_vars, "storage", SimpleNamespace(download=MagicMock(return_value=download)))
    monkeypatch.setattr(global_vars, "asyncpg_pool", None)
    monkeypatch.setattr(enrichment_modules, "project_of", AsyncMock(return_value=PROJECT_ID))
    record = AsyncMock()
    mark = AsyncMock()
    earlier = AsyncMock(return_value=set())
    monkeypatch.setattr(enrichment_modules, "record_module_outcome", record)
    monkeypatch.setattr(enrichment_modules, "mark_module_started", mark)
    monkeypatch.setattr(enrichment_modules, "load_modules_finished_in_earlier_attempt", earlier)
    stored = []
    monkeypatch.setattr(
        enrichment_modules, "store_enrichment_results", AsyncMock(side_effect=lambda o, m, r, p: stored.append(m))
    )
    monkeypatch.setattr(enrichment_modules, "PROCESS_TIMEOUT_SECONDS", 0.2)
    monkeypatch.setattr(enrichment_modules, "SHOULD_PROCESS_TIMEOUT_SECONDS", 0.2)

    async def run(modules: dict):
        monkeypatch.setattr(global_vars, "global_module_map", modules)
        monkeypatch.setattr(global_vars, "module_execution_order", list(modules))
        monkeypatch.setattr(wf_setup, "workflow_loop", asyncio.get_running_loop())
        runner = ModuleRunner(workers=4, max_stuck=4)
        monkeypatch.setattr(global_vars, "module_runner", runner)
        try:
            ctx = SimpleNamespace(workflow_id=WORKFLOW_ID)
            return await enrichment_modules.run_enrichment_modules()(ctx, {"object_id": OBJECT_ID})
        finally:
            await _wait_until(lambda: runner.stuck == 0)
            await runner.aclose()

    return SimpleNamespace(
        run=run, record=record, mark=mark, earlier=earlier, stored=stored, temp_file=temp_file, download=download
    )


@pytest.mark.asyncio
async def test_normal_modules_produce_results(activity):
    results = await activity.run({"yara": _Module(), "pe": _Module(), "office": _Module(applies=False)})
    assert results == [
        ("yara", {"status": "success", "module": "yara"}),
        ("pe", {"status": "success", "module": "pe"}),
    ]
    assert activity.stored == ["yara", "pe"]
    assert [c.args for c in activity.mark.await_args_list] == [(WORKFLOW_ID, "yara"), (WORKFLOW_ID, "pe")]
    activity.record.assert_any_await(WORKFLOW_ID, "pe", success=["pe"])


@pytest.mark.asyncio
async def test_timed_out_module_is_reported_and_the_others_still_run(activity):
    slow = _Module(sleep=0.6)
    results = await activity.run({"yara": _Module(), "evtx": slow, "pe": _Module()})
    assert results == [
        ("yara", {"status": "success", "module": "yara"}),
        ("evtx", None),
        ("pe", {"status": "success", "module": "pe"}),
    ]
    assert activity.stored == ["yara", "pe"]
    failure = next(c for c in activity.record.await_args_list if c.args[1:] == ("evtx",))
    assert failure.kwargs == {"failure": ["evtx:evtx.process timed out after 0.2s"]}
    activity.download.__aexit__.assert_awaited_once()
    # The download names the file's project: its object is stored and encrypted under it
    assert global_vars.storage.download.call_args.kwargs == {"project_id": PROJECT_ID}


@pytest.mark.asyncio
async def test_failing_module_is_reported_and_the_others_still_run(activity):
    results = await activity.run({"pe": _Module(error=ValueError("bad PE")), "yara": _Module()})
    assert results == [("pe", None), ("yara", {"status": "success", "module": "yara"})]
    activity.record.assert_any_await(WORKFLOW_ID, "pe", failure=["pe:bad PE"])


@pytest.mark.asyncio
async def test_timed_out_should_process_skips_the_module(activity):
    hung = _Module(should_sleep=0.6)
    results = await activity.run({"lnk": hung, "yara": _Module()})
    assert results == [("yara", {"status": "success", "module": "yara"})]
    assert hung.processed == 0
    activity.record.assert_any_await(WORKFLOW_ID, failure=["lnk:lnk.should_process timed out after 0.2s"])


class _AwaitingModule(_Module):
    async def should_process(self, object_id, path):
        await asyncio.sleep(self.should_sleep)
        return self.applies


class _ErrorCheckModule(_Module):
    async def should_process(self, object_id, path):
        raise RuntimeError("bad header")


@pytest.mark.asyncio
async def test_should_process_checks_run_in_one_worker_call(activity, monkeypatch):
    calls = []
    original = ModuleRunner.run

    async def counting_run(self, label, *args, **kwargs):
        calls.append(label)
        return await original(self, label, *args, **kwargs)

    monkeypatch.setattr(ModuleRunner, "run", counting_run)
    modules = {f"m{i}": _Module(applies=i % 2 == 0) for i in range(10)}
    results = await activity.run(modules)
    assert [name for name, _ in results] == ["m0", "m2", "m4", "m6", "m8"]
    assert calls.count("should_process") == 1


@pytest.mark.asyncio
async def test_blocking_check_times_out_and_later_checks_still_run(activity):
    hung = _Module(should_sleep=0.6)
    after = _Module()
    results = await activity.run({"yara": _Module(), "lnk": hung, "pe": after})
    assert [name for name, _ in results] == ["yara", "pe"]
    assert hung.processed == 0 and after.processed == 1
    activity.record.assert_any_await(WORKFLOW_ID, failure=["lnk:lnk.should_process timed out after 0.2s"])


@pytest.mark.asyncio
async def test_awaiting_check_times_out_without_abandoning_the_worker(activity):
    results = await activity.run({"lnk": _AwaitingModule(should_sleep=5), "pe": _Module()})
    assert [name for name, _ in results] == ["pe"]
    assert global_vars.module_runner.stuck == 0
    activity.record.assert_any_await(WORKFLOW_ID, failure=["lnk:lnk.should_process timed out after 0.2s"])


@pytest.mark.asyncio
async def test_checks_that_each_fit_their_deadline_are_not_timed_out_together(activity):
    # 4 x 0.12 s is past one 0.2 s timeout, but each check is within its own
    modules = {f"m{i}": _Module(should_sleep=0.12) for i in range(4)}
    results = await activity.run(modules)
    assert [name for name, _ in results] == ["m0", "m1", "m2", "m3"]


@pytest.mark.asyncio
async def test_failing_check_skips_only_that_module(activity):
    results = await activity.run({"lnk": _ErrorCheckModule(), "pe": _Module()})
    assert [name for name, _ in results] == ["pe"]


@pytest.mark.asyncio
async def test_replay_skips_modules_an_earlier_attempt_started(activity):
    activity.earlier.return_value = {"evtx", "yara"}
    evtx, yara, pe = _Module(), _Module(), _Module()
    results = await activity.run({"yara": yara, "evtx": evtx, "pe": pe})
    assert results == [("pe", {"status": "success", "module": "pe"})]
    assert (evtx.processed, yara.processed, pe.processed) == (0, 0, 1)


# --- the poison-file guard ---


class _Pool:
    def __init__(self, row=None, error=None):
        self.row = row
        self.error = error
        self.executed = []

    async def fetchrow(self, query, *args):
        if self.error:
            raise self.error
        return self.row

    async def execute(self, query, *args):
        if self.error:
            raise self.error
        self.executed.append((query, args))


@pytest.mark.asyncio
async def test_first_attempt_runs_every_module(monkeypatch):
    # Without a started marker this is the first attempt, even if something else listed a module already
    pool = _Pool({"enrichments_success": ["yara"], "enrichments_failure": ["titus_submit"]})
    monkeypatch.setattr(global_vars, "asyncpg_pool", pool)
    assert await enrichment_modules.load_modules_finished_in_earlier_attempt(WORKFLOW_ID) == set()


@pytest.mark.asyncio
async def test_replay_finds_the_interrupted_and_finished_modules(monkeypatch):
    marker = f"evtx:{enrichment_modules.INTERRUPTED_MARKER}"
    pool = _Pool({"enrichments_success": ["yara"], "enrichments_failure": [marker, "pe:bad PE"]})
    monkeypatch.setattr(global_vars, "asyncpg_pool", pool)
    assert await enrichment_modules.load_modules_finished_in_earlier_attempt(WORKFLOW_ID) == {"yara", "evtx", "pe"}


@pytest.mark.asyncio
async def test_guard_errors_never_fail_the_activity(monkeypatch):
    monkeypatch.setattr(global_vars, "asyncpg_pool", _Pool(error=OSError("db down")))
    assert await enrichment_modules.load_modules_finished_in_earlier_attempt(WORKFLOW_ID) == set()
    await enrichment_modules.mark_module_started(WORKFLOW_ID, "pe")
    await enrichment_modules.record_module_outcome(WORKFLOW_ID, "pe", success=["pe"])

    monkeypatch.setattr(global_vars, "asyncpg_pool", _Pool(row=None))
    assert await enrichment_modules.load_modules_finished_in_earlier_attempt(WORKFLOW_ID) == set()


@pytest.mark.asyncio
async def test_marker_is_set_then_cleared_with_the_outcome(monkeypatch):
    pool = _Pool()
    monkeypatch.setattr(global_vars, "asyncpg_pool", pool)
    await enrichment_modules.mark_module_started(WORKFLOW_ID, "pe")
    await enrichment_modules.record_module_outcome(WORKFLOW_ID, "pe", failure=["pe:boom"])
    marker = f"pe:{enrichment_modules.INTERRUPTED_MARKER}"
    assert pool.executed[0][1] == (WORKFLOW_ID, marker)
    assert "array_remove" in pool.executed[1][0]
    assert pool.executed[1][1] == (WORKFLOW_ID, [], marker, ["pe:boom"])
