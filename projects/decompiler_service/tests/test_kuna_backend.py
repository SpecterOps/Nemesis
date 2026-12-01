"""The kuna backend: its command, environment, outputs and failure handling (with a fake kuna, and the real one when
built locally)."""

import asyncio
import json
import os
import stat
import time
from pathlib import Path

import pytest
from common.models import DecompilationProgress
from decompiler_service.backends import DecompileError, Limits, Registry
from decompiler_service.backends.kuna import PDB_ENV, PROGRESS_FILE, KunaBackend, collect_outputs, read_progress

LIMITS = Limits(timeout_seconds=30, jobs=2, max_function_seconds=60)


def fake_kuna(tmp_path: Path, body: str) -> KunaBackend:
    """A kuna stand-in: a shell script given `decompile-project <bin> -o <out> ...`."""
    script = tmp_path / "kuna"
    script.write_text('#!/bin/sh\nset -e\nOUT="$4"\nmkdir -p "$OUT"\n' + body)
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return KunaBackend(str(script))


def test_command_and_minimal_environment():
    backend = KunaBackend("/opt/kuna")
    limits = Limits(timeout_seconds=5, jobs=4, max_function_seconds=30, max_function_memory_mb=512)
    assert backend.command(Path("/w/a.exe"), Path("/w/out"), limits) == [
        "/opt/kuna", "decompile-project", "/w/a.exe", "-o", "/w/out", "--jobs", "4", "--progress",
        "--max-fn-seconds", "30", "--max-fn-memory", "512",
    ]  # fmt: skip
    env = backend.environment(Path("/w/a.pdb"))
    assert env[PDB_ENV] == "/w/a.pdb"
    # Nothing of the service's environment (proxy settings, credentials) reaches the decompiler
    assert set(env) == {"PATH", "HOME", "LANG", PDB_ENV}
    assert PDB_ENV not in backend.environment(None)


@pytest.mark.asyncio
async def test_outputs_are_collected(tmp_path):
    backend = fake_kuna(
        tmp_path,
        'echo int main > "$OUT/a.c"; echo "#pragma" > "$OUT/a.h"; echo nop > "$OUT/a.asm"; echo meta > "$OUT/README.md"\n'
        'echo "pdb=${kuna_pdb_path:-none}"\n',
    )
    out = tmp_path / "work" / "out"
    out.mkdir(parents=True)
    result = await backend.decompile(tmp_path / "a", tmp_path / "a.pdb", out, LIMITS)
    # Stable order (sorted by file name)
    assert [(f.kind, f.path.name) for f in result.files] == [
        ("readme", "README.md"),
        ("asm", "a.asm"),
        ("source", "a.c"),
        ("header", "a.h"),
    ]
    assert f"pdb={tmp_path / 'a.pdb'}" in result.log


@pytest.mark.asyncio
async def test_nonzero_exit_is_a_failure_with_the_log(tmp_path):
    backend = fake_kuna(tmp_path, 'echo "cannot load: not an executable" >&2\nexit 3\n')
    out = tmp_path / "out"
    out.mkdir()
    with pytest.raises(DecompileError) as info:
        await backend.decompile(tmp_path / "x", None, out, LIMITS)
    assert "exited with code 3" in str(info.value)
    assert "cannot load" in info.value.log


@pytest.mark.asyncio
async def test_no_source_output_is_a_failure(tmp_path):
    backend = fake_kuna(tmp_path, 'echo nop > "$OUT/a.asm"\n')
    out = tmp_path / "out"
    out.mkdir()
    with pytest.raises(DecompileError):
        await backend.decompile(tmp_path / "x", None, out, LIMITS)


@pytest.mark.asyncio
async def test_timeout_kills_the_process_group(tmp_path):
    marker = tmp_path / "child.pid"
    # A worker child, like --jobs workers: it must die with the run
    backend = fake_kuna(tmp_path, f'sleep 60 & echo $! > "{marker}"\nwait\n')
    out = tmp_path / "out"
    out.mkdir()
    started = time.monotonic()
    with pytest.raises(DecompileError, match="did not finish"):
        await backend.decompile(tmp_path / "x", None, out, Limits(timeout_seconds=1))
    assert time.monotonic() - started < 10
    child = int(marker.read_text())
    for _ in range(50):
        try:
            os.kill(child, 0)
        except ProcessLookupError:
            break
        time.sleep(0.05)
    else:
        pytest.fail("the worker child outlived the timed-out run")


STREAMING = {
    "schema": 1, "phase": "decompiling", "pid": 7, "started_at": 1796162304, "updated_at": 1796162306,
    "elapsed_s": 2, "jobs": 2, "seeds": 0, "functions_total": 310, "functions_done": 62, "functions_failed": 1,
    "seconds_since_last_result": 0, "c_bytes": 0, "asm": "pending", "error": None,
}  # fmt: skip


def test_read_progress_maps_kunas_progress_file(tmp_path):
    (tmp_path / PROGRESS_FILE).write_text(json.dumps(STREAMING))
    assert read_progress(tmp_path) == DecompilationProgress(
        phase="decompiling", functions_done=62, functions_total=310, functions_failed=1
    )
    (tmp_path / PROGRESS_FILE).write_text(json.dumps(STREAMING | {"phase": "finalizing", "functions_done": 310}))
    assert read_progress(tmp_path).phase == "finalizing"
    # A phase this version doesn't know is still a decompilation in progress
    (tmp_path / PROGRESS_FILE).write_text(json.dumps(STREAMING | {"phase": "linking"}))
    assert read_progress(tmp_path).phase == "decompiling"


@pytest.mark.parametrize(
    "content",
    [None, "", '{"phase": "decompiling", "functions_d', "[1, 2]", json.dumps(STREAMING | {"functions_done": -1})],
    ids=["missing", "empty", "mid-write", "not-an-object", "invalid-count"],
)
def test_unreadable_progress_is_ignored(tmp_path, content):
    if content is not None:
        (tmp_path / PROGRESS_FILE).write_text(content)
    assert read_progress(tmp_path) is None


def test_the_progress_file_is_not_an_output(tmp_path):
    (tmp_path / "a.c").write_text("x")
    (tmp_path / PROGRESS_FILE).write_text("{}")
    assert [f.path.name for f in collect_outputs(tmp_path)] == ["a.c"]


@pytest.mark.asyncio
async def test_progress_is_reported_while_kuna_runs(tmp_path, monkeypatch):
    monkeypatch.setattr("decompiler_service.backends.kuna.PROGRESS_POLL_SECONDS", 0.05)
    first = json.dumps(STREAMING | {"functions_done": 10})
    last = json.dumps(STREAMING | {"phase": "finalizing", "functions_done": 310})
    backend = fake_kuna(
        tmp_path,
        f"echo '{first}' > \"$OUT/{PROGRESS_FILE}\"; sleep 0.4\n"
        f"echo '{last}' > \"$OUT/{PROGRESS_FILE}\"; sleep 0.4\n"
        f'rm "$OUT/{PROGRESS_FILE}"; echo int main > "$OUT/a.c"\n',
    )
    out = tmp_path / "out"
    out.mkdir()
    seen: list[DecompilationProgress] = []
    await backend.decompile(tmp_path / "x", None, out, LIMITS, on_progress=seen.append)
    assert [(p.phase, p.functions_done) for p in seen] == [("decompiling", 10), ("finalizing", 310)]  # changes only
    await asyncio.sleep(0.1)
    assert len(seen) == 2  # polling stopped with the run


@pytest.mark.asyncio
async def test_progress_polling_stops_when_kuna_fails(tmp_path, monkeypatch):
    monkeypatch.setattr("decompiler_service.backends.kuna.PROGRESS_POLL_SECONDS", 0.05)
    backend = fake_kuna(tmp_path, "exit 4\n")
    out = tmp_path / "out"
    out.mkdir()
    before = len(asyncio.all_tasks())
    with pytest.raises(DecompileError):
        await backend.decompile(tmp_path / "x", None, out, LIMITS, on_progress=lambda p: None)
    assert len(asyncio.all_tasks()) == before


def test_symlinks_in_the_output_are_ignored(tmp_path):
    (tmp_path / "a.c").write_text("x")
    (tmp_path / "evil.h").symlink_to("/etc/passwd")
    assert [f.path.name for f in collect_outputs(tmp_path)] == ["a.c"]


def test_registry_lists_configured_backends_and_skips_unknown(monkeypatch):
    monkeypatch.setenv("KUNA_PATH", "/nonexistent/kuna")
    registry = Registry.from_config("kuna, ida_pro_typo")
    (info,) = registry.describe()
    assert (info.name, info.available, info.formats) == ("kuna", False, ("elf", "macho", "pe"))
    assert registry.get("kuna") is None  # configured but not installed
    assert registry.get("ida_pro_typo") is None


# The image's kuna, else a local kuna build (KUNA_PATH overrides)
LOCAL_KUNA = next(
    (
        p
        for p in (
            Path(os.getenv("KUNA_PATH", "/usr/local/bin/kuna")),
            Path.home() / "code/kuna/decompiler/target/release/kuna",
        )
        if p.is_file()
    ),
    Path("/nonexistent"),
)


@pytest.mark.asyncio
@pytest.mark.skipif(not LOCAL_KUNA.is_file(), reason="no local kuna build")
async def test_real_kuna_decompiles_an_elf(tmp_path):
    binary = tmp_path / "true"
    binary.write_bytes(Path("/bin/true").read_bytes())
    out = tmp_path / "out"
    out.mkdir()
    seen: list[DecompilationProgress] = []
    result = await KunaBackend(str(LOCAL_KUNA)).decompile(
        binary, None, out, Limits(timeout_seconds=300, jobs=2), on_progress=seen.append
    )
    assert not (out / PROGRESS_FILE).exists()
    assert all(p.functions_total is None or p.functions_total > 0 for p in seen)
    kinds = {f.kind for f in result.files}
    assert {"source", "header", "asm"} <= kinds
    source = next(f.path for f in result.files if f.kind == "source").read_text()
    assert "(" in source and len(source) > 100
