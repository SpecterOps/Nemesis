"""kuna (https://github.com/noelo-Lab/kuna): `kuna decompile-project` writes <name>.c/.h/.asm and README.md.

With --progress it keeps a `.streaming` JSON file in the output folder while it runs (phase, functions done/total),
which is polled for the run's progress.

The PDB is passed in the `kuna_pdb_path` environment variable; kuna applies it only when its GUID/age match the PE's
CodeView record, so a wrong PDB is never used.
"""

import asyncio
import contextlib
import json
import os
import signal
from functools import cache
from pathlib import Path

from common.logger import get_logger
from common.models import DecompilationProgress
from pydantic import ValidationError

from . import BinaryFormat, DecompileError, DecompileOutput, Limits, OutputFile, OutputKind, ProgressCallback

logger = get_logger(__name__)

PDB_ENV = "kuna_pdb_path"
PROGRESS_FILE = ".streaming"
PROGRESS_POLL_SECONDS = 1.0
LOG_LIMIT_BYTES = 256 * 1024
_KINDS: dict[str, OutputKind] = {".c": "source", ".h": "header", ".asm": "asm"}


class KunaBackend:
    name = "kuna"
    display_name = "kuna"
    formats: frozenset[BinaryFormat] = frozenset({"pe", "elf", "macho"})

    def __init__(self, executable: str | None = None) -> None:
        self.executable = executable or os.getenv("KUNA_PATH", "/usr/local/bin/kuna")

    def available(self) -> bool:
        return os.path.isfile(self.executable) and os.access(self.executable, os.X_OK)

    def version(self) -> str | None:
        return _version(self.executable)

    def command(self, binary: Path, out_dir: Path, limits: Limits) -> list[str]:
        cmd = [self.executable, "decompile-project", str(binary), "-o", str(out_dir), "--jobs", str(limits.jobs)]
        cmd.append("--progress")
        if limits.max_function_seconds is not None:
            cmd += ["--max-fn-seconds", str(limits.max_function_seconds)]
        if limits.max_function_memory_mb is not None:
            cmd += ["--max-fn-memory", str(limits.max_function_memory_mb)]
        return cmd

    @staticmethod
    def environment(pdb: Path | None) -> dict[str, str]:
        """A minimal environment: the service's own (proxy settings, secrets) is not handed to the decompiler."""
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/tmp", "LANG": "C.UTF-8"}
        if pdb is not None:
            env[PDB_ENV] = str(pdb)
        return env

    async def decompile(
        self,
        binary: Path,
        pdb: Path | None,
        out_dir: Path,
        limits: Limits,
        on_progress: ProgressCallback | None = None,
    ) -> DecompileOutput:
        cmd = self.command(binary, out_dir, limits)
        logger.info("Running kuna", binary=binary.name, with_pdb=pdb is not None, jobs=limits.jobs)
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            env=self.environment(pdb),
            cwd=str(out_dir.parent),
            start_new_session=True,  # its own process group: --jobs workers are killed with it
        )
        poller = asyncio.create_task(poll_progress(out_dir, on_progress)) if on_progress is not None else None
        try:
            output, _ = await asyncio.wait_for(process.communicate(), timeout=limits.timeout_seconds)
        except TimeoutError:
            _kill_group(process)
            await process.wait()
            raise DecompileError(f"kuna did not finish within {limits.timeout_seconds:.0f}s") from None
        except asyncio.CancelledError:
            _kill_group(process)
            raise
        finally:
            if poller is not None:
                poller.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await poller
        log = output[-LOG_LIMIT_BYTES:].decode("utf-8", errors="replace")

        files = collect_outputs(out_dir)
        if process.returncode != 0 or not any(f.kind == "source" for f in files):
            raise DecompileError(f"kuna exited with code {process.returncode}", log)
        return DecompileOutput(files=files, log=log)


def read_progress(out_dir: Path) -> DecompilationProgress | None:
    """kuna's progress file, when there is one and it parses (it is rewritten as the run goes)."""
    try:
        raw = json.loads((out_dir / PROGRESS_FILE).read_bytes())
    except (OSError, ValueError):
        return None  # not written yet, removed at the end, or caught mid-write
    if not isinstance(raw, dict):
        return None
    try:
        return DecompilationProgress(
            phase="finalizing" if raw.get("phase") == "finalizing" else "decompiling",
            functions_done=raw.get("functions_done"),
            functions_total=raw.get("functions_total"),
            functions_failed=raw.get("functions_failed"),
        )
    except ValidationError:
        return None


async def poll_progress(out_dir: Path, on_progress: ProgressCallback) -> None:
    """Report kuna's progress file whenever it changes, until cancelled."""
    last: DecompilationProgress | None = None
    while True:
        progress = await asyncio.to_thread(read_progress, out_dir)
        if progress is not None and progress != last:
            on_progress(progress)
            last = progress
        await asyncio.sleep(PROGRESS_POLL_SECONDS)


def collect_outputs(out_dir: Path) -> list[OutputFile]:
    """The project files kuna wrote (one .c/.h/.asm and README.md), in a stable order."""
    files: list[OutputFile] = []
    if not out_dir.is_dir():
        return files
    for path in sorted(out_dir.iterdir()):
        if not path.is_file() or path.is_symlink():
            continue
        if path.name == "README.md":
            files.append(OutputFile("readme", path))
        elif kind := _KINDS.get(path.suffix):
            files.append(OutputFile(kind, path))
    return files


def _kill_group(process: asyncio.subprocess.Process) -> None:
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


@cache
def _version(executable: str) -> str | None:
    import subprocess

    try:
        out = subprocess.run([executable, "--version"], capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return out.stdout.strip() or None
