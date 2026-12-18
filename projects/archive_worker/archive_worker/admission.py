"""Admission inside one replica: extraction batches and interactive ZIP reads have separate slots and separate
threads, so a replica busy with batches still answers an MCP read at once, and a burst of reads never holds up the
batches.

- Batches: ``archive_batch_slots`` at once (default 3). A batch over the cap waits for a slot: it is a workflow
  activity, and waiting is cheaper than failing it into a retry.
- Interactive reads: ``archive_interactive_slots`` at once (default 1). A read waits at most
  ``archive_interactive_wait_seconds`` for its slot, then is refused as busy (the caller's request is short).

A slot is held until its thread ends, not until the caller stops waiting: a cancelled call whose parser is still
running keeps its slot, so the cap holds for the work actually running.
"""

import asyncio
import contextvars
import functools
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any


class Busy(Exception):
    """No interactive slot came free in time."""


class Admission:
    def __init__(self, batch_slots: int, interactive_slots: int, interactive_wait_seconds: float) -> None:
        self.batch_slots = batch_slots
        self.interactive_slots = interactive_slots
        self.interactive_wait_seconds = interactive_wait_seconds
        self._batch = asyncio.Semaphore(batch_slots)
        self._interactive = asyncio.Semaphore(interactive_slots)
        self._batch_threads = ThreadPoolExecutor(batch_slots, thread_name_prefix="archive-batch")
        self._interactive_threads = ThreadPoolExecutor(interactive_slots, thread_name_prefix="archive-interactive")

    @property
    def batches_running(self) -> int:
        return self.batch_slots - self._batch._value  # noqa: SLF001

    async def _run(self, semaphore: asyncio.Semaphore, threads: ThreadPoolExecutor, fn: Callable[..., Any], *args):
        loop = asyncio.get_running_loop()
        try:
            future = threads.submit(functools.partial(contextvars.copy_context().run, fn, *args))
        except BaseException:
            semaphore.release()
            raise
        future.add_done_callback(lambda _: loop.call_soon_threadsafe(semaphore.release))
        return await asyncio.wrap_future(future)

    async def run_batch(self, fn: Callable[..., Any], *args: Any) -> Any:
        """FN(*ARGS) on a batch thread, once a batch slot is free."""
        await self._batch.acquire()
        return await self._run(self._batch, self._batch_threads, fn, *args)

    async def run_interactive(self, fn: Callable[..., Any], *args: Any) -> Any:
        """FN(*ARGS) on the interactive thread(s); Busy when no slot comes free within the wait."""
        try:
            await asyncio.wait_for(self._interactive.acquire(), self.interactive_wait_seconds)
        except TimeoutError:
            raise Busy from None
        return await self._run(self._interactive, self._interactive_threads, fn, *args)

    def shutdown(self) -> None:
        self._batch_threads.shutdown(wait=False, cancel_futures=True)
        self._interactive_threads.shutdown(wait=False, cancel_futures=True)
