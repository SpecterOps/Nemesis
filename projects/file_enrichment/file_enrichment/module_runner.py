"""Run enrichment modules off the service event loop, with a timeout per call.

Modules are `async def`, but most call blocking parsers (pefile, evtx, registry, sqlite, yara, pypykatz, ...)
directly. Awaited on the service loop, one slow or hung parser stalls every workflow, /healthz and pub/sub intake.

Each call to `should_process`/`process` therefore runs on a worker thread that has its own event loop, and the
service loop only waits on it, with `asyncio.wait_for`. A worker runs one call at a time, so a hung module cannot
stall another module. A thread cannot be killed: on a timeout the call is cancelled (which stops a module that
is stuck in an `await`), and the worker is abandoned. It shuts itself down when the module returns. Abandoned
workers that are still running are counted, and when there are too many, module calls fail fast and /healthz
reports the service unhealthy.

Modules share resources that are bound to the service loop, so they cannot be awaited from a worker loop as is:
- the asyncpg pool: modules get a `LoopLocalPool`, which resolves to the pool of the running loop. Each worker
  loop has a small pool of its own, with the main pool's connection settings.
- the DPAPI manager (asyncpg pool, Dapr aio publisher, background decrypt tasks): modules get a `MainLoopProxy`,
  which runs each of its coroutine methods on the service loop.
Everything else modules use is loop-independent: StorageS3 runs its calls on its own thread pool, from any loop,
Dapr aio clients are opened per call, and yara/pii keep their scanners in thread-locals.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextvars
import functools
import inspect
import threading
import time
from typing import TYPE_CHECKING, Any, cast

import asyncpg
from common.db import skip_session_reset
from common.logger import get_logger
from file_enrichment.settings import get_settings

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Coroutine

logger = get_logger(__name__)


# Per-call limits. The workflow is terminated after MAX_WORKFLOW_EXECUTION_TIME (300 s by default), so a single
# module must give up well before that for the rest of the workflow to finish.
_settings = get_settings()
PROCESS_TIMEOUT_SECONDS: float = _settings.enrichment_module_timeout_seconds
SHOULD_PROCESS_TIMEOUT_SECONDS: float = _settings.enrichment_module_should_process_timeout_seconds
# Module calls that run at the same time (one worker thread and event loop each)
WORKERS: int = _settings.enrichment_module_workers
# Timed-out calls whose thread is still running. At this many, module calls fail and /healthz reports unhealthy.
MAX_STUCK_WORKERS: int = _settings.enrichment_module_max_stuck_workers
# Connections in each worker loop's database pool
WORKER_DB_POOL_MAX_SIZE: int = _settings.enrichment_module_db_pool_max_size


class ModuleTimeoutError(TimeoutError):
    """A module call did not finish in time. Its thread may still be running."""

    def __init__(self, label: str, timeout: float):
        super().__init__(f"{label} timed out after {timeout:g}s")
        self.label = label
        self.timeout = timeout


class ModuleRunnerSaturatedError(RuntimeError):
    """Too many timed-out module calls are still running, so no new call is started."""


def _run_on_loop(
    loop: asyncio.AbstractEventLoop,
    coro_factory: Callable[[], Coroutine[Any, Any, Any]],
    context: contextvars.Context,
    on_done: Callable[[], None] | None = None,
) -> concurrent.futures.Future:
    """Start `coro_factory()` as a task on `loop` (in `context`) and return a future for its result.

    Unlike `run_coroutine_threadsafe`, the task runs in the caller's context (tracing spans, bound log fields).
    Cancelling the returned future cancels the task.
    """
    future: concurrent.futures.Future = concurrent.futures.Future()

    def start() -> None:
        if future.cancelled():
            if on_done:
                on_done()
            return
        try:
            task = loop.create_task(coro_factory())
        except BaseException as e:
            if on_done:
                on_done()
            future.set_exception(e)
            return

        def finished(t: asyncio.Task) -> None:
            if on_done:
                on_done()
            if future.done():
                return
            try:
                if t.cancelled():
                    future.cancel()
                elif (exc := t.exception()) is not None:
                    future.set_exception(exc)
                else:
                    future.set_result(t.result())
            except concurrent.futures.InvalidStateError:
                pass  # cancelled from the other side meanwhile

        def cancel_task(f: concurrent.futures.Future) -> None:
            if f.cancelled() and not task.done():
                try:
                    loop.call_soon_threadsafe(task.cancel)
                except RuntimeError:
                    pass  # loop closed

        task.add_done_callback(finished)
        future.add_done_callback(cancel_task)

    loop.call_soon_threadsafe(start, context=context)
    return future


class LoopLocalPool:
    """asyncpg pool stand-in for modules: every attribute resolves to the pool bound to the running event loop."""

    def __init__(self, main_pool: asyncpg.Pool | None, main_loop: asyncio.AbstractEventLoop):
        self._main_pool = main_pool
        self._main_loop = main_loop
        self._pools: dict[asyncio.AbstractEventLoop, asyncpg.Pool] = {}

    def register(self, loop: asyncio.AbstractEventLoop, pool: asyncpg.Pool) -> None:
        self._pools[loop] = pool

    def unregister(self, loop: asyncio.AbstractEventLoop) -> None:
        self._pools.pop(loop, None)

    def current(self) -> asyncpg.Pool:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        if loop is None or loop is self._main_loop:
            pool = self._main_pool
        else:
            pool = self._pools.get(loop)
        if pool is None:
            raise RuntimeError("No database pool for the running event loop")
        return pool

    def __getattr__(self, name: str) -> Any:
        return getattr(self.current(), name)


class MainLoopProxy:
    """Wraps an object bound to the service loop: its coroutine methods always run on that loop."""

    def __init__(self, target: Any, loop: asyncio.AbstractEventLoop):
        self._target = target
        self._loop = loop

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._target, name)
        if not inspect.iscoroutinefunction(attr):
            return attr

        loop = self._loop

        @functools.wraps(attr)
        async def call_on_main_loop(*args, **kwargs):
            if asyncio.get_running_loop() is loop:
                return await attr(*args, **kwargs)
            future = _run_on_loop(loop, lambda: attr(*args, **kwargs), contextvars.copy_context())
            return await asyncio.wrap_future(future)

        return call_on_main_loop


class _Worker:
    """A thread running an event loop that runs one module call at a time."""

    def __init__(
        self,
        index: int,
        pool_factory: Callable[[], Awaitable[asyncpg.Pool]] | None,
        pool_proxy: LoopLocalPool,
        lock: threading.Lock,
        on_retired: Callable[[_Worker], None],
    ):
        self.name = f"enrichment-module-{index}"
        self.loop = asyncio.new_event_loop()
        self.busy = False
        self.abandoned = False
        self._pool: asyncpg.Pool | None = None
        self._pool_factory = pool_factory
        self._pool_proxy = pool_proxy
        self._lock = lock
        self._on_retired = on_retired
        self._stopping = False
        self.thread = threading.Thread(target=self._run, name=self.name, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        asyncio.set_event_loop(self.loop)
        try:
            self.loop.run_forever()
        finally:
            try:
                self.loop.run_until_complete(self.loop.shutdown_asyncgens())
                self.loop.run_until_complete(self.loop.shutdown_default_executor())
            finally:
                self.loop.close()

    async def _call(self, coro_factory: Callable[[], Awaitable[Any]]) -> Any:
        if self._pool is None and self._pool_factory is not None:
            self._pool = await self._pool_factory()
            self._pool_proxy.register(self.loop, self._pool)
        return await coro_factory()

    def submit(self, coro_factory: Callable[[], Awaitable[Any]], context: contextvars.Context):
        self.busy = True
        return _run_on_loop(self.loop, lambda: self._call(coro_factory), context, on_done=self._finished)

    def _finished(self) -> None:
        with self._lock:
            self.busy = False
            retire = self.abandoned
        if retire:
            self.stop()
            self._on_retired(self)

    def stop(self) -> concurrent.futures.Future | None:
        """Close the worker's pool and stop its loop. Returns a future that completes when the pool is closed."""
        if self._stopping:
            return None
        self._stopping = True

        async def close_pool() -> None:
            self._pool_proxy.unregister(self.loop)
            if self._pool is not None:
                try:
                    await asyncio.wait_for(self._pool.close(), 10)
                except Exception:
                    self._pool.terminate()

        def stop_loop() -> None:
            self.loop.stop()

        try:
            future = _run_on_loop(self.loop, close_pool, contextvars.copy_context())
            future.add_done_callback(lambda _: self.loop.call_soon_threadsafe(stop_loop))
            return future
        except RuntimeError:
            return None  # loop already closed


class ModuleRunner:
    """Runs module calls on worker threads with their own event loops, each call with a timeout."""

    def __init__(
        self,
        main_pool: asyncpg.Pool | None = None,
        *,
        workers: int = WORKERS,
        max_stuck: int = MAX_STUCK_WORKERS,
        worker_pool_max_size: int = WORKER_DB_POOL_MAX_SIZE,
    ):
        self.main_loop = asyncio.get_running_loop()
        self.pool_proxy = LoopLocalPool(main_pool, self.main_loop)
        self._pool_factory = _pool_factory_like(main_pool, worker_pool_max_size) if main_pool is not None else None
        self._slots = asyncio.Semaphore(workers)
        self._max_stuck = max_stuck
        self._idle: list[_Worker] = []
        self._workers: set[_Worker] = set()
        self._lock = threading.Lock()
        self._stuck = 0
        self._count = 0
        self._closed = False

    @property
    def stuck(self) -> int:
        """Timed-out calls whose thread is still running."""
        return self._stuck

    @property
    def saturated(self) -> bool:
        return self._stuck >= self._max_stuck

    @property
    def module_pool(self) -> asyncpg.Pool:
        """The pool to give modules; LoopLocalPool forwards every attribute, so it stands in for an asyncpg.Pool."""
        return cast(asyncpg.Pool, self.pool_proxy)

    def main_loop_proxy[T](self, target: T) -> T:
        """`target` with its coroutine methods run on the service loop; MainLoopProxy forwards every attribute."""
        return cast(T, MainLoopProxy(target, self.main_loop))

    def _new_worker(self) -> _Worker:
        self._count += 1
        worker = _Worker(self._count, self._pool_factory, self.pool_proxy, self._lock, self._retired)
        self._workers.add(worker)
        return worker

    def _retired(self, worker: _Worker) -> None:
        with self._lock:
            self._stuck -= 1
            self._workers.discard(worker)
        logger.warning("Timed-out enrichment module call finished; its worker is retired", worker=worker.name)

    def _release(self, worker: _Worker, label: str) -> None:
        with self._lock:
            if worker.busy:
                worker.abandoned = True
                self._stuck += 1
                stuck = self._stuck
            else:
                stuck = None
        if stuck is None:
            if self._closed:
                worker.stop()
            else:
                self._idle.append(worker)
            return
        logger.error(
            "Enrichment module call is still running after it was abandoned; its thread cannot be killed",
            call=label,
            worker=worker.name,
            stuck_workers=stuck,
            max_stuck_workers=self._max_stuck,
        )

    async def run(
        self,
        label: str,
        coro_factory: Callable[[], Awaitable[Any]],
        timeout: float,  # noqa: ASYNC109  # also reported in ModuleTimeoutError, and overridden by `deadline`
        deadline: Callable[[], float] | None = None,
    ) -> Any:
        """Run `coro_factory()` on a worker loop and return its result.

        Raises ModuleTimeoutError after `timeout` seconds (the time waiting for a free worker is not counted), and
        ModuleRunnerSaturatedError when too many timed-out calls are still running.

        `deadline`, if given, replaces the fixed timeout: it returns the current deadline (time.monotonic()), and is
        re-read whenever it passes, so a call that runs several steps can move it forward as each step starts.
        """
        if self._closed:
            raise RuntimeError("Module runner is closed")
        if self.saturated:
            raise ModuleRunnerSaturatedError(
                f"{label} not started: {self._stuck} timed-out module calls are still running"
            )
        async with self._slots:
            worker = self._idle.pop() if self._idle else self._new_worker()
            try:
                future = worker.submit(coro_factory, contextvars.copy_context())
                if deadline is None:
                    try:
                        return await asyncio.wait_for(asyncio.wrap_future(future), timeout)
                    except TimeoutError:
                        raise ModuleTimeoutError(label, timeout) from None
                return await _wait_until(asyncio.wrap_future(future), deadline, label, timeout)
            finally:
                self._release(worker, label)

    async def aclose(self, timeout: float = 10) -> None:  # noqa: ASYNC109  # per wait, not for the whole call
        """Stop the idle workers. Abandoned workers are daemon threads and stop on their own."""
        self._closed = True
        futures = [f for worker in self._idle if (f := worker.stop()) is not None]
        threads = [worker.thread for worker in self._idle]
        self._idle.clear()
        if futures:
            await asyncio.wait([asyncio.wrap_future(f) for f in futures], timeout=timeout)
        for thread in threads:
            await asyncio.to_thread(thread.join, timeout)


async def _wait_until(
    waiter: asyncio.Future,
    deadline: Callable[[], float],
    label: str,
    timeout: float,  # noqa: ASYNC109  # only reported in ModuleTimeoutError; `deadline` sets the time limit
) -> Any:
    """Await `waiter` until `deadline()` passes (re-read each time it does); cancel it then, or when cancelled."""
    try:
        while True:
            remaining = deadline() - time.monotonic()
            if remaining <= 0:
                waiter.cancel()
                raise ModuleTimeoutError(label, timeout)
            done, _ = await asyncio.wait({waiter}, timeout=remaining)
            if done:
                return waiter.result()
    except asyncio.CancelledError:
        waiter.cancel()
        raise


def _pool_factory_like(main_pool: asyncpg.Pool, max_size: int) -> Callable[[], Awaitable[asyncpg.Pool]]:
    """A factory for small pools with the main pool's connection settings (created on the calling loop). With RDS IAM
    authentication those hold common.db's password callable, not a token: every new connection still gets a fresh one."""
    connect_args = main_pool._connect_args
    connect_kwargs = main_pool._connect_kwargs

    async def create() -> asyncpg.Pool:
        pool = await asyncpg.create_pool(
            *connect_args, min_size=0, max_size=max_size, reset=skip_session_reset, **connect_kwargs
        )
        assert pool is not None
        return pool

    return create
