"""Run a parser function on untrusted input in a separate Python process with a timeout and memory cap.

Use it for third-party parsers that can hang or exhaust memory on crafted files: the worker survives,
the child is killed. The function is looked up by module and name in the child, takes JSON-serializable
arguments and must return a JSON-serializable value.
"""

import asyncio
import json
import os
import signal
import sys

DEFAULT_TIMEOUT_SECONDS = 120.0
DEFAULT_MEMORY_LIMIT_BYTES = 1024 * 1024 * 1024
DEFAULT_MAX_OUTPUT_BYTES = 64 * 1024 * 1024

# argv: module, function, address-space limit, JSON args. The result is written as JSON to the original
# stdout; fd 1 is pointed at stderr so anything the parser prints cannot corrupt it.
_CHILD = r"""
import importlib, json, os, resource, sys
limit = int(sys.argv[3])
resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
out = os.fdopen(os.dup(1), "w", encoding="utf-8")
os.dup2(2, 1)
try:
    func = getattr(importlib.import_module(sys.argv[1]), sys.argv[2])
    result = {"ok": True, "value": func(*json.loads(sys.argv[4]))}
except BaseException as e:
    result = {"ok": False, "error": f"{type(e).__name__}: {e}"}
json.dump(result, out, default=str)
out.flush()
"""


class IsolatedCallError(RuntimeError):
    """The isolated function raised, crashed, ran out of memory or produced unusable output."""


async def _read_capped(stream: asyncio.StreamReader, max_bytes: int) -> bytes:
    chunks = []
    total = 0
    while chunk := await stream.read(65536):
        total += len(chunk)
        if total > max_bytes:
            raise IsolatedCallError(f"output exceeds {max_bytes} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


async def run_isolated(
    module: str,
    function: str,
    *args,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    memory_limit: int = DEFAULT_MEMORY_LIMIT_BYTES,
    max_output: int = DEFAULT_MAX_OUTPUT_BYTES,
):
    """Call module.function(*args) in a fresh interpreter and return its result.

    Raises TimeoutError if it runs longer than timeout and IsolatedCallError if it fails.
    """
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-P",  # do not put the working directory on sys.path
        "-c",
        _CHILD,
        module,
        function,
        str(memory_limit),
        json.dumps(args),
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        start_new_session=True,  # own process group, so anything it spawns is killed with it
    )

    async def collect() -> bytes:
        assert process.stdout is not None
        output = await _read_capped(process.stdout, max_output)
        await process.wait()
        return output

    try:
        stdout = await asyncio.wait_for(collect(), timeout)
    finally:
        if process.returncode is None:  # timed out, output too large, or cancelled
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            await process.wait()

    try:
        result = json.loads(stdout)
    except ValueError:
        raise IsolatedCallError(f"{module}.{function} exited with code {process.returncode} and no result") from None
    if not result.get("ok"):
        raise IsolatedCallError(f"{module}.{function} failed: {result.get('error')}")
    return result["value"]
