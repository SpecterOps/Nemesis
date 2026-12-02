"""kuna (https://github.com/noelo-Lab/kuna): `kuna decompile-project` writes <name>.c/.h/.asm and README.md.

With --progress it keeps a `.streaming` JSON file in the output folder while it runs (phase, functions done/total),
which is polled for the run's progress.

Options (the Decompile dialog): `mode` is kuna's --mode (effort), `language` how the code is shown. A project export
is C-only, so Rust is a second pass, `kuna decompile-all --json --language rust`, written as <name>.rs next to the C
(the .h and .asm come from the export). `auto` follows kuna's own policy, Rust for a binary it detects as Rust (found
with a quick probe that decompiles nothing) and C otherwise.

The PDB is passed in the `kuna_pdb_path` environment variable; kuna applies it only when its GUID/age match the PE's
CodeView record, so a wrong PDB is never used.
"""

import asyncio
import contextlib
import json
import os
import re
import signal
import time
from collections.abc import Mapping
from functools import cache
from pathlib import Path

from common.logger import get_logger
from common.models import DecompilationProgress, DecompilerOption, DecompilerOptionChoice
from common.settings import load_settings
from pydantic import ValidationError

from decompiler_service.settings import KunaSettings

from . import BinaryFormat, DecompileError, DecompileOutput, Limits, OutputFile, OutputKind, ProgressCallback

logger = get_logger(__name__)

PDB_ENV = "kuna_pdb_path"
PROGRESS_FILE = ".streaming"
PROGRESS_POLL_SECONDS = 1.0
LOG_LIMIT_BYTES = 256 * 1024
_KINDS: dict[str, OutputKind] = {".c": "source", ".rs": "source", ".h": "header", ".asm": "asm"}
# `[kuna --jobs] 163/310 functions (52.6%), ...` on decompile-all's stderr
_JOBS_PROGRESS = re.compile(rb"\[kuna --jobs\] (\d+)/(\d+) functions")
# Records the .rs doesn't use, left out of decompile-all's JSON
_OMIT = "aliases,ranges,line_mappings,variables,types"
PROBE_FUNCTION = "__nemesis_language_probe__"  # matches nothing: the probe only resolves the language

MODE_OPTION = DecompilerOption(
    name="mode",
    label="Effort",
    description="kuna's analysis preset (--mode)",
    choices=[
        DecompilerOptionChoice(
            value="auto",
            label="Auto",
            description="By file size: aggressive below 500 KiB, reliable to 2 MiB, fast above",
        ),
        DecompilerOptionChoice(value="fast", label="Fast", description="Speed first, for large binaries"),
        DecompilerOptionChoice(value="reliable", label="Reliable", description="The well-tested defaults"),
        DecompilerOptionChoice(
            value="aggressive",
            label="Aggressive",
            description="Every recovery pass: most readable, slower and more speculative",
        ),
    ],
    default="auto",
)
LANGUAGE_OPTION = DecompilerOption(
    name="language",
    label="Show code as",
    choices=[
        DecompilerOptionChoice(
            value="auto", label="Auto", description="Rust for a binary kuna detects as Rust, else C"
        ),
        DecompilerOptionChoice(value="c", label="C"),
        DecompilerOptionChoice(
            value="rust",
            label="Rust",
            description="Adds a .rs (a second decompilation pass); paths Rust can't express become panic!()",
        ),
    ],
    default="auto",
)


class KunaBackend:
    name = "kuna"
    display_name = "kuna"
    formats: frozenset[BinaryFormat] = frozenset({"pe", "elf", "macho"})
    options: tuple[DecompilerOption, ...] = (MODE_OPTION, LANGUAGE_OPTION)

    def __init__(self, executable: str | None = None) -> None:
        self.executable = executable or load_settings(KunaSettings).kuna_path

    def available(self) -> bool:
        return os.path.isfile(self.executable) and os.access(self.executable, os.X_OK)

    def version(self) -> str | None:
        return _version(self.executable)

    def _limits_args(self, limits: Limits, mode: str) -> list[str]:
        args = ["--jobs", str(limits.jobs), "--mode", mode]
        if limits.max_function_seconds is not None:
            args += ["--max-fn-seconds", str(limits.max_function_seconds)]
        if limits.max_function_memory_mb is not None:
            args += ["--max-fn-memory", str(limits.max_function_memory_mb)]
        return args

    def command(self, binary: Path, out_dir: Path, limits: Limits, mode: str = "auto") -> list[str]:
        """The project export (C): .c/.h/.asm/README.md into out_dir, progress in its .streaming file."""
        return [
            self.executable, "decompile-project", str(binary), "-o", str(out_dir), "--progress",
            *self._limits_args(limits, mode),
        ]  # fmt: skip

    def language_command(self, binary: Path, limits: Limits, mode: str, language: str) -> list[str]:
        """Every function as JSON, rendered in `language` (its resolved choice in the top-level "language")."""
        return [
            self.executable, "decompile-all", str(binary), "--json", "--language", language, "--omit", _OMIT,
            *self._limits_args(limits, mode),
        ]  # fmt: skip

    def probe_command(self, binary: Path, mode: str) -> list[str]:
        """What `--language auto` resolves to for this binary, without decompiling anything."""
        return [
            self.executable, "decompile-all", str(binary), "--json", "--language", "auto", "--mode", mode,
            "--functions", PROBE_FUNCTION, "--omit", _OMIT,
        ]  # fmt: skip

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
        options: Mapping[str, str],
        on_progress: ProgressCallback | None = None,
    ) -> DecompileOutput:
        mode = options.get("mode", MODE_OPTION.default)
        language = options.get("language", LANGUAGE_OPTION.default)
        deadline = time.monotonic() + limits.timeout_seconds
        env = self.environment(pdb)
        logger.info(
            "Running kuna", binary=binary.name, with_pdb=pdb is not None, jobs=limits.jobs, mode=mode, language=language
        )

        poller = asyncio.create_task(poll_progress(out_dir, on_progress)) if on_progress is not None else None
        try:
            code, output = await _run(self.command(binary, out_dir, limits, mode), env, out_dir.parent, deadline)
        finally:
            if poller is not None:
                poller.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await poller
        log = output.decode("utf-8", errors="replace")
        files = collect_outputs(out_dir)
        if code != 0 or not any(f.kind == "source" for f in files):
            raise DecompileError(f"kuna exited with code {code}", log)

        if language == "auto":
            language = await self._resolve_language(binary, mode, env, out_dir.parent, deadline)
        if language != "c":
            log += await self._render(binary, out_dir, limits, mode, language, env, deadline, on_progress)
            files = collect_outputs(out_dir)
        return DecompileOutput(
            files=files, log=log[-LOG_LIMIT_BYTES:], options_used={"mode": mode, "language": language}
        )

    async def _resolve_language(self, binary: Path, mode: str, env: dict[str, str], cwd: Path, deadline: float) -> str:
        """kuna's auto choice for this binary ("rust" for a detected Rust image, else "c")."""
        out = cwd / "language-probe.json"
        code, _ = await _run(self.probe_command(binary, mode), env, cwd, deadline, stdout_file=out)
        try:
            resolved = json.loads(out.read_bytes()).get("language") if code == 0 else None
        except (OSError, ValueError, AttributeError):
            resolved = None
        return "rust" if resolved == "rust-language" else "c"

    async def _render(
        self,
        binary: Path,
        out_dir: Path,
        limits: Limits,
        mode: str,
        language: str,
        env: dict[str, str],
        deadline: float,
        on_progress: ProgressCallback | None,
    ) -> str:
        """The second pass: every function in `language`, written as <name>.<ext> into out_dir. Returns its log."""
        out = out_dir.parent / f"{language}.json"  # outside out_dir: not an output itself

        def stderr_line(line: bytes) -> None:
            if on_progress is not None and (m := _JOBS_PROGRESS.search(line)):
                done, total = int(m.group(1)), int(m.group(2))
                on_progress(DecompilationProgress(phase="rendering", functions_done=done, functions_total=total))

        if on_progress is not None:
            on_progress(DecompilationProgress(phase="rendering"))
        code, stderr = await _run(
            self.language_command(binary, limits, mode, language),
            env,
            out_dir.parent,
            deadline,
            stdout_file=out,
            on_stderr_line=stderr_line,
        )
        log = stderr.decode("utf-8", errors="replace")
        if code != 0:
            raise DecompileError(f"kuna decompile-all --language {language} exited with code {code}", log)
        try:
            document = await asyncio.to_thread(lambda: json.loads(out.read_bytes()))
        except (OSError, ValueError) as e:
            raise DecompileError(f"kuna's {language} output could not be read: {e}", log) from None
        # kuna's notes about the code (unstructured gotos as panic!()), not the one about --jobs reproducibility
        notes = [line for line in log.splitlines() if line.startswith("note:") and not line.startswith("note: --jobs")]
        await asyncio.to_thread(write_language_file, document, notes, out_dir / f"{binary.name}{_EXTENSIONS[language]}")
        return f"\n--- {language} pass ---\n{log}"


_EXTENSIONS = {"rust": ".rs"}
_LANGUAGE_NAMES = {"rust-language": "Rust", "c-language": "C"}


def write_language_file(document: dict, notes: list[str], path: Path) -> None:
    """decompile-all's JSON as one source file: every function under a `// Function: <name> @ <addr>` header."""
    functions = document.get("functions") or []
    language = str(document.get("language"))
    with path.open("w", encoding="utf-8") as f:
        f.write(
            f"// {path.stem}: {len(functions)} functions decompiled by kuna as {_LANGUAGE_NAMES.get(language, language)}\n"
        )
        for note in notes:
            f.write(f"// {note}\n")
        for function in functions:
            name = function.get("name") or "?"
            address = function.get("address_hex") or hex(function.get("address") or 0)
            error = function.get("error")
            header = f"// Function: {name} @ {address}"
            f.write(f"\n{header}  (error: {error})\n" if error and not function.get("code") else f"\n{header}\n")
            if code := function.get("code"):
                f.write(code if code.endswith("\n") else code + "\n")


async def _run(
    cmd: list[str],
    env: dict[str, str],
    cwd: Path,
    deadline: float,
    stdout_file: Path | None = None,
    on_stderr_line=None,
) -> tuple[int, bytes]:
    """Run kuna in its own process group (its --jobs workers die with it) until `deadline`.

    Returns (exit code, its output: stdout and stderr together, or only stderr when stdout goes to `stdout_file`).
    Raises DecompileError when the deadline passes.
    """
    timeout = max(1.0, deadline - time.monotonic())
    stdout_handle = stdout_file.open("wb") if stdout_file is not None else None
    try:
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=stdout_handle if stdout_handle is not None else asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE if stdout_handle is not None else asyncio.subprocess.STDOUT,
            env=env,
            cwd=str(cwd),
            start_new_session=True,
        )
        stream = process.stderr if stdout_handle is not None else process.stdout
        assert stream is not None
        captured = bytearray()

        async def read() -> None:
            while line := await stream.readline():
                captured.extend(line)
                if len(captured) > 2 * LOG_LIMIT_BYTES:
                    del captured[: len(captured) - LOG_LIMIT_BYTES]
                if on_stderr_line is not None:
                    on_stderr_line(line)
            await process.wait()

        try:
            await asyncio.wait_for(read(), timeout=timeout)
        except TimeoutError:
            _kill_group(process)
            await process.wait()
            raise DecompileError(
                f"kuna did not finish within the run's time limit ({cmd[1]})",
                bytes(captured[-LOG_LIMIT_BYTES:]).decode("utf-8", errors="replace"),
            ) from None
        except asyncio.CancelledError:
            _kill_group(process)
            raise
        return process.returncode or 0, bytes(captured[-LOG_LIMIT_BYTES:])
    finally:
        if stdout_handle is not None:
            stdout_handle.close()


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
