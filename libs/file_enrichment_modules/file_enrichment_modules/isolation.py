"""Run a parser function on untrusted input in a separate Python process with a timeout and memory cap.

Use it for third-party parsers that can hang or exhaust memory on crafted files: the service survives, the
parser process is killed. The function is looked up by module and name in that process, takes JSON-serializable
arguments and must return a JSON-serializable value.

Starting an interpreter and importing a parser costs far more than parsing a typical file, so calls run in a
small pool of reusable worker processes. Each worker runs one call at a time; one that times out, runs out of
memory, crashes or returns too much output is killed and replaced, and every worker is replaced after
ISOLATED_PARSER_MAX_CALLS calls (see _settings_from_env). Calls beyond the pool size wait for a free worker;
their timeout starts when a worker takes them.

The pool uses threads and blocking pipes only, no event-loop objects, so `run_isolated` can be awaited from any
event loop (file-enrichment runs each module call on its own thread and loop).
"""

import asyncio
import atexit
import concurrent.futures
import json
import os
import select
import signal
import struct
import subprocess
import sys
import threading
import time

DEFAULT_TIMEOUT_SECONDS = 120.0
DEFAULT_MEMORY_LIMIT_BYTES = 1024 * 1024 * 1024
DEFAULT_MAX_OUTPUT_BYTES = 64 * 1024 * 1024


def _settings_from_env() -> dict[str, int]:
    return {
        # Worker processes that run calls at the same time
        "size": int(os.getenv("ISOLATED_PARSER_WORKERS", "3")),
        # Calls a worker runs before it is replaced
        "max_calls": int(os.getenv("ISOLATED_PARSER_MAX_CALLS", "200")),
        # Hard address-space limit of a worker. A call may use its memory_limit on top of what the worker
        # already maps, up to this.
        "max_memory": int(os.getenv("ISOLATED_PARSER_MAX_MEMORY_BYTES", str(4 * 1024**3))),
        # A worker whose resident memory is above this after a call is replaced rather than kept idle.
        "max_idle_rss": int(os.getenv("ISOLATED_PARSER_MAX_IDLE_RSS_BYTES", str(512 * 1024**2))),
    }


# Response: result length, resident memory after the call, retire flag, then the JSON result.
_HEADER = struct.Struct(">QQ?")

# argv: response fd, hard address-space limit, parent pid. Requests are JSON lines on stdin; responses go to the
# response fd. fd 1 is pointed at stderr and fd 0 at /dev/null so the parser can neither corrupt a response nor
# read the next request. Before each call the soft address-space limit is set to what the worker maps now plus the
# call's memory_limit, so imports done by earlier calls do not eat into the parser's budget.
_WORKER = r"""
import importlib, json, os, resource, struct, sys, threading, time

responses = os.fdopen(int(sys.argv[1]), "wb")
hard = int(sys.argv[2])
parent = int(sys.argv[3])
header = struct.Struct(">QQ?")

def watch_parent():
    while os.getppid() == parent:
        time.sleep(1)
    os._exit(1)

if os.getppid() != parent:
    os._exit(1)
threading.Thread(target=watch_parent, daemon=True).start()

requests = os.fdopen(os.dup(0), "rb")
devnull = os.open(os.devnull, os.O_RDONLY)
os.dup2(devnull, 0)
os.close(devnull)
os.dup2(2, 1)
resource.setrlimit(resource.RLIMIT_AS, (hard, hard))

def status(field):
    with open("/proc/self/status") as f:
        for line in f:
            if line.startswith(field + ":"):
                return int(line.split()[1]) * 1024
    return 0

functions = {}
for line in requests:
    retire = False
    try:
        request = json.loads(line)
        key = (request["module"], request["function"])
        if key not in functions:
            functions[key] = getattr(importlib.import_module(key[0]), key[1])
        soft = min(status("VmSize") + request["memory_limit"], hard)
        resource.setrlimit(resource.RLIMIT_AS, (soft, hard))
        try:
            body = json.dumps({"ok": True, "value": functions[key](*request["args"])}, default=str).encode()
        finally:
            resource.setrlimit(resource.RLIMIT_AS, (hard, hard))
    except BaseException as e:
        retire = isinstance(e, MemoryError) or not isinstance(e, Exception)
        try:
            error = f"{type(e).__name__}: {e}"
        except BaseException:
            error = type(e).__name__
        body = json.dumps({"ok": False, "error": error}).encode()
    responses.write(header.pack(len(body), status("VmRSS"), retire) + body)
    responses.flush()
"""


class IsolatedCallError(RuntimeError):
    """The isolated function raised, crashed, ran out of memory or produced unusable output."""


class _Worker:
    """One worker process. Only the thread that holds it calls `call` and `close`; `kill` is safe from any thread."""

    def __init__(self, max_memory: int):
        read_fd, write_fd = os.pipe()
        try:
            self.process = subprocess.Popen(
                [sys.executable, "-P", "-c", _WORKER, str(write_fd), str(max_memory), str(os.getpid())],
                stdin=subprocess.PIPE,
                pass_fds=(write_fd,),
                start_new_session=True,  # own process group, so anything it spawns is killed with it
            )
        except BaseException:
            os.close(read_fd)
            raise
        finally:
            os.close(write_fd)
        self._responses = read_fd
        self.calls = 0
        self._closed = False

    @property
    def pid(self) -> int:
        return self.process.pid

    def alive(self) -> bool:
        # WNOWAIT: do not reap it, so the process group id cannot be reused before `kill`
        try:
            return os.waitid(os.P_PID, self.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None
        except ChildProcessError:
            return False

    def call(self, label: str, request: bytes, timeout: float, max_output: int) -> tuple[dict, int, bool]:
        """Send one request and return (result, resident memory after the call, retire flag)."""
        self.calls += 1
        deadline = time.monotonic() + timeout
        try:
            assert self.process.stdin is not None
            self.process.stdin.write(request)
            self.process.stdin.flush()
        except OSError:
            raise IsolatedCallError(f"{label}: worker process exited") from None
        length, rss, retire = _HEADER.unpack(self._read(label, _HEADER.size, deadline, timeout))
        if length > max_output:
            raise IsolatedCallError(f"{label}: output exceeds {max_output} bytes")
        body = self._read(label, length, deadline, timeout)
        try:
            return json.loads(body), rss, retire
        except ValueError:
            raise IsolatedCallError(f"{label}: unreadable result") from None

    def _read(self, label: str, size: int, deadline: float, timeout: float) -> bytes:
        chunks = []
        poller = select.poll()
        poller.register(self._responses, select.POLLIN)
        while size:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not poller.poll(remaining * 1000):
                raise TimeoutError(f"{label} timed out after {timeout:g}s")
            chunk = os.read(self._responses, min(size, 1024 * 1024))
            if not chunk:
                self.kill()
                raise IsolatedCallError(f"{label} exited with code {self.process.returncode} and no result")
            chunks.append(chunk)
            size -= len(chunk)
        return b"".join(chunks)

    def kill(self) -> None:
        try:
            os.killpg(self.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        self.process.wait()

    def close(self) -> None:
        self.kill()
        if not self._closed:
            self._closed = True
            os.close(self._responses)
            try:
                self.process.stdin.close()  # type: ignore[union-attr]
            except OSError:
                pass


class WorkerPool:
    """Reusable worker processes; `submit` runs a call on one of them and returns a concurrent future."""

    def __init__(self, size: int, max_calls: int, max_memory: int, max_idle_rss: int):
        self.size = max(1, size)
        self.max_calls = max(1, max_calls)
        self.max_memory = max_memory
        self.max_idle_rss = max_idle_rss
        self._slots = threading.BoundedSemaphore(self.size)
        self._lock = threading.Lock()
        self._idle: list[_Worker] = []
        self._workers: set[_Worker] = set()
        self._closed = False

    def worker_pids(self) -> set[int]:
        with self._lock:
            return {worker.pid for worker in self._workers}

    def submit(self, label: str, request: bytes, timeout: float, max_output: int) -> concurrent.futures.Future:
        # A thread per call, waiting for a slot: a call cancelled while waiting never starts, and daemon threads
        # do not hold up interpreter exit the way executor threads would.
        future: concurrent.futures.Future = concurrent.futures.Future()
        threading.Thread(
            target=self._run, args=(future, label, request, timeout, max_output), name="isolated-call", daemon=True
        ).start()
        return future

    def _run(self, future: concurrent.futures.Future, label: str, request: bytes, timeout: float, max_output: int):
        with self._slots:
            if not future.set_running_or_notify_cancel():
                return
            try:
                future.set_result(self._call(label, request, timeout, max_output))
            except BaseException as e:
                future.set_exception(e)

    def _call(self, label: str, request: bytes, timeout: float, max_output: int):
        worker = self._acquire()
        keep = False
        try:
            result, rss, retire = worker.call(label, request, timeout, max_output)
            keep = not retire and rss <= self.max_idle_rss
        finally:
            self._release(worker, keep)
        if not result.get("ok"):
            raise IsolatedCallError(f"{label} failed: {result.get('error')}")
        return result.get("value")

    def _acquire(self) -> _Worker:
        dead = []
        try:
            with self._lock:
                if self._closed:
                    raise IsolatedCallError("isolated worker pool is shut down")
                while self._idle:
                    worker = self._idle.pop()
                    if worker.alive():
                        return worker
                    self._workers.discard(worker)
                    dead.append(worker)
                worker = _Worker(self.max_memory)
                self._workers.add(worker)
                return worker
        finally:
            for worker in dead:
                worker.close()

    def _release(self, worker: _Worker, keep: bool) -> None:
        with self._lock:
            if keep and not self._closed and worker.calls < self.max_calls and worker.alive():
                self._idle.append(worker)
                return
            self._workers.discard(worker)
        worker.close()

    def shutdown(self) -> None:
        """Kill every worker. Calls in progress fail with IsolatedCallError, later calls are refused."""
        with self._lock:
            self._closed = True
            idle, self._idle = self._idle, []
            busy = self._workers.difference(idle)
            self._workers.clear()
        for worker in idle:
            worker.close()
        for worker in busy:
            worker.kill()  # the thread running its call sees the exit and closes it


_pool: WorkerPool | None = None
_pool_lock = threading.Lock()


def get_pool() -> WorkerPool:
    global _pool
    with _pool_lock:
        if _pool is None:
            _pool = WorkerPool(**_settings_from_env())
        return _pool


def shutdown() -> None:
    """Kill the shared pool's workers. The next call starts a new pool (reading the settings from the environment)."""
    global _pool
    with _pool_lock:
        pool, _pool = _pool, None
    if pool is not None:
        pool.shutdown()


def _forget_pool_in_child() -> None:
    # A forked process must not share its parent's workers (or their pipes); it starts its own pool if it needs one.
    global _pool, _pool_lock
    _pool = None
    _pool_lock = threading.Lock()


atexit.register(shutdown)
os.register_at_fork(after_in_child=_forget_pool_in_child)


async def run_isolated(
    module: str,
    function: str,
    *args,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    memory_limit: int = DEFAULT_MEMORY_LIMIT_BYTES,
    max_output: int = DEFAULT_MAX_OUTPUT_BYTES,
):
    """Call module.function(*args) in an isolated worker process and return its result.

    Raises TimeoutError if it runs longer than timeout (counted from when a worker takes the call) and
    IsolatedCallError if it fails. If the awaiting task is cancelled, a call that has not started is dropped and
    one that has started still ends within its timeout.
    """
    request = json.dumps({"module": module, "function": function, "args": args, "memory_limit": memory_limit})
    future = get_pool().submit(f"{module}.{function}", request.encode() + b"\n", timeout, max_output)
    return await asyncio.wrap_future(future)
