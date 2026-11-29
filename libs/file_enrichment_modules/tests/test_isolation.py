"""Tests for run_isolated and its pool of reusable worker processes."""

import asyncio
import os
import threading
import time

import pytest
from file_enrichment_modules import isolation
from file_enrichment_modules.isolation import IsolatedCallError, run_isolated


@pytest.fixture(autouse=True)
def fresh_pool(monkeypatch):
    """Each test gets its own pool, with settings from the environment it sets."""
    isolation.shutdown()
    yield monkeypatch
    isolation.shutdown()


def configure(monkeypatch, workers: int = 3, max_calls: int = 200) -> None:
    isolation.shutdown()
    monkeypatch.setenv("ISOLATED_PARSER_WORKERS", str(workers))
    monkeypatch.setenv("ISOLATED_PARSER_MAX_CALLS", str(max_calls))


def gone(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    return False


async def worker_pid() -> int:
    return await run_isolated("os", "getpid")


class TestResults:
    @pytest.mark.asyncio
    async def test_returns_value(self):
        assert await run_isolated("os.path", "basename", "/a/b.doc") == "b.doc"

    @pytest.mark.asyncio
    async def test_runs_in_another_process(self):
        assert await worker_pid() != os.getpid()

    @pytest.mark.asyncio
    async def test_parser_output_does_not_corrupt_result(self):
        assert await run_isolated("builtins", "print", "noise") is None
        # fd 1 of the worker and of anything it starts is stderr
        assert await run_isolated("os", "system", "echo noise; echo more noise") == 0
        assert await run_isolated("os.path", "basename", "/a/b.doc") == "b.doc"

    @pytest.mark.asyncio
    async def test_unknown_module_reported(self):
        with pytest.raises(IsolatedCallError, match="ModuleNotFoundError"):
            await run_isolated("no_such_module_here", "parse")

    @pytest.mark.asyncio
    async def test_unserializable_value_is_stringified(self):
        assert await run_isolated("builtins", "frozenset", []) == "frozenset()"


class TestWorkerReuse:
    @pytest.mark.asyncio
    async def test_second_call_reuses_worker(self):
        first = await worker_pid()
        assert await worker_pid() == first
        assert isolation.get_pool().worker_pids() == {first}

    @pytest.mark.asyncio
    async def test_exception_keeps_worker(self):
        first = await worker_pid()
        with pytest.raises(IsolatedCallError, match="ValueError"):
            await run_isolated("builtins", "int", "not a number")
        assert await worker_pid() == first

    @pytest.mark.asyncio
    async def test_worker_recycled_after_max_calls(self, fresh_pool):
        configure(fresh_pool, workers=1, max_calls=2)
        pids = [await worker_pid() for _ in range(5)]
        assert pids[0] == pids[1] != pids[2] == pids[3] != pids[4]
        assert gone(pids[0])
        assert gone(pids[2])


class TestFailures:
    @pytest.mark.asyncio
    async def test_timeout_kills_and_replaces_worker(self):
        first = await worker_pid()
        start = time.monotonic()
        with pytest.raises(TimeoutError):
            await run_isolated("time", "sleep", 30, timeout=1)
        assert time.monotonic() - start < 5
        assert gone(first)
        assert await worker_pid() not in (first, None)

    @pytest.mark.asyncio
    async def test_memory_limit_enforced_and_worker_replaced(self):
        first = await worker_pid()
        with pytest.raises(IsolatedCallError, match="MemoryError"):
            await run_isolated("builtins", "bytearray", 2 * 1024**3, memory_limit=512 * 1024**2)
        assert gone(first)
        assert await worker_pid() != first

    @pytest.mark.asyncio
    async def test_memory_limit_is_on_top_of_what_the_worker_already_maps(self):
        # Every call gets its full budget, however much earlier calls imported
        await run_isolated("importlib", "import_module", "cryptography.x509")
        for _ in range(3):
            buffer = await run_isolated("ctypes", "create_string_buffer", 400 * 1024**2, memory_limit=512 * 1024**2)
            assert "c_char_Array" in buffer
        with pytest.raises(IsolatedCallError, match="MemoryError"):
            await run_isolated("ctypes", "create_string_buffer", 700 * 1024**2, memory_limit=512 * 1024**2)

    @pytest.mark.asyncio
    async def test_output_cap_kills_worker(self):
        first = await worker_pid()
        with pytest.raises(IsolatedCallError, match="output exceeds"):
            await run_isolated("builtins", "str", "x" * 4096, max_output=1024)
        assert gone(first)
        assert await run_isolated("builtins", "str", "x" * 100, max_output=1024) == "x" * 100

    @pytest.mark.asyncio
    async def test_crash_reported_and_worker_replaced(self):
        first = await worker_pid()
        with pytest.raises(IsolatedCallError, match="exited with code 3"):
            await run_isolated("os", "_exit", 3)
        assert await worker_pid() != first

    @pytest.mark.asyncio
    async def test_system_exit_retires_worker(self):
        first = await worker_pid()
        with pytest.raises(IsolatedCallError, match="SystemExit"):
            await run_isolated("sys", "exit", 1)
        assert await worker_pid() != first


class TestConcurrency:
    def test_calls_from_threads_with_their_own_event_loops(self, fresh_pool):
        configure(fresh_pool, workers=2)
        results, errors = [], []

        def call():
            try:
                results.append(asyncio.run(run_isolated("time", "sleep", 1)))
            except BaseException as e:  # pragma: no cover - reported below
                errors.append(e)

        threads = [threading.Thread(target=call) for _ in range(2)]
        start = time.monotonic()
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        assert not errors
        assert results == [None, None]
        assert time.monotonic() - start < 1.8  # ran side by side
        assert len(isolation.get_pool().worker_pids()) == 2

    @pytest.mark.asyncio
    async def test_calls_beyond_pool_size_wait_and_timeout_starts_with_the_call(self, fresh_pool):
        configure(fresh_pool, workers=1)
        start = time.monotonic()
        results = await asyncio.gather(*(run_isolated("time", "sleep", 0.6, timeout=1) for _ in range(2)))
        assert results == [None, None]
        assert time.monotonic() - start >= 1.2
        assert len(isolation.get_pool().worker_pids()) == 1

    @pytest.mark.asyncio
    async def test_cancelled_waiting_call_never_runs(self, fresh_pool, tmp_path):
        configure(fresh_pool, workers=1)
        marker = tmp_path / "ran"
        busy = asyncio.create_task(run_isolated("time", "sleep", 0.5))
        await asyncio.sleep(0.1)
        waiting = asyncio.create_task(run_isolated("os", "mkdir", str(marker)))
        await asyncio.sleep(0.1)
        waiting.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiting
        await busy
        await worker_pid()  # the slot is free again and the cancelled call was skipped
        assert not marker.exists()

    @pytest.mark.asyncio
    async def test_cancelled_running_call_is_still_bounded(self, fresh_pool):
        configure(fresh_pool, workers=1)
        first = await worker_pid()
        task = asyncio.create_task(run_isolated("time", "sleep", 30, timeout=1))
        await asyncio.sleep(0.3)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        start = time.monotonic()
        second = await worker_pid()  # waits for the abandoned call to time out
        assert time.monotonic() - start < 5
        assert second != first
        assert gone(first)


class TestShutdown:
    @pytest.mark.asyncio
    async def test_shutdown_kills_idle_workers(self):
        pids = set(await asyncio.gather(*(worker_pid() for _ in range(3))))
        assert pids
        isolation.shutdown()
        assert all(gone(pid) for pid in pids)

    @pytest.mark.asyncio
    async def test_shutdown_fails_call_in_progress(self):
        task = asyncio.create_task(run_isolated("time", "sleep", 30, timeout=60))
        await asyncio.sleep(0.5)
        pids = isolation.get_pool().worker_pids()
        start = time.monotonic()
        isolation.shutdown()
        with pytest.raises(IsolatedCallError):
            await task
        assert time.monotonic() - start < 5
        assert all(gone(pid) for pid in pids)

    @pytest.mark.asyncio
    async def test_new_pool_after_shutdown(self):
        first = await worker_pid()
        isolation.shutdown()
        assert await worker_pid() != first

    @pytest.mark.asyncio
    async def test_closed_pool_refuses_calls(self):
        pool = isolation.get_pool()
        pool.shutdown()
        with pytest.raises(IsolatedCallError, match="shut down"):
            await asyncio.wrap_future(pool.submit("os.getpid", b"{}\n", 5, 1024))
