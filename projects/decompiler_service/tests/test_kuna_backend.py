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
C = {"mode": "auto", "language": "c"}  # no language pass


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
        "/opt/kuna", "decompile-project", "/w/a.exe", "-o", "/w/out", "--progress", "--jobs", "4", "--mode", "auto",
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
    result = await backend.decompile(tmp_path / "a", tmp_path / "a.pdb", out, LIMITS, C)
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
        await backend.decompile(tmp_path / "x", None, out, LIMITS, C)
    assert "exited with code 3" in str(info.value)
    assert "cannot load" in info.value.log


@pytest.mark.asyncio
async def test_no_source_output_is_a_failure(tmp_path):
    backend = fake_kuna(tmp_path, 'echo nop > "$OUT/a.asm"\n')
    out = tmp_path / "out"
    out.mkdir()
    with pytest.raises(DecompileError):
        await backend.decompile(tmp_path / "x", None, out, LIMITS, C)


@pytest.mark.asyncio
async def test_timeout_kills_the_process_group(tmp_path):
    marker = tmp_path / "child.pid"
    # A worker child, like --jobs workers: it must die with the run
    backend = fake_kuna(tmp_path, f'sleep 60 & echo $! > "{marker}"\nwait\n')
    out = tmp_path / "out"
    out.mkdir()
    started = time.monotonic()
    with pytest.raises(DecompileError, match="did not finish"):
        await backend.decompile(tmp_path / "x", None, out, Limits(timeout_seconds=1), C)
    assert time.monotonic() - started < 10
    child = int(marker.read_text())
    for _ in range(50):
        try:
            os.kill(child, 0)
        except ProcessLookupError:
            break
        await asyncio.sleep(0.05)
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
    await backend.decompile(tmp_path / "x", None, out, LIMITS, C, on_progress=seen.append)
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
        await backend.decompile(tmp_path / "x", None, out, LIMITS, C, on_progress=lambda p: None)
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
        binary, None, out, Limits(timeout_seconds=300, jobs=2), {"mode": "fast", "language": "auto"}, seen.append
    )
    assert not (out / PROGRESS_FILE).exists()
    assert result.options_used == {"mode": "fast", "language": "c"}  # a C binary: auto is C
    assert all(p.functions_total is None or p.functions_total > 0 for p in seen)
    kinds = {f.kind for f in result.files}
    assert {"source", "header", "asm"} <= kinds
    source = next(f.path for f in result.files if f.kind == "source").read_text()
    assert "(" in source and len(source) > 100


@pytest.mark.asyncio
@pytest.mark.skipif(not LOCAL_KUNA.is_file(), reason="no local kuna build")
async def test_real_kuna_shows_code_as_rust(tmp_path):
    binary = tmp_path / "true"
    binary.write_bytes(Path("/bin/true").read_bytes())
    out = tmp_path / "out"
    out.mkdir()
    seen: list[DecompilationProgress] = []
    result = await KunaBackend(str(LOCAL_KUNA)).decompile(
        binary, None, out, Limits(timeout_seconds=300, jobs=2), {"mode": "fast", "language": "rust"}, seen.append
    )
    names = {f.path.name for f in result.files}
    assert {"true.c", "true.h", "true.asm", "true.rs"} <= names  # the .h/.asm still come from the C export
    rust = (out / "true.rs").read_text()
    assert rust.startswith("// true: ") and "decompiled by kuna as Rust" in rust
    assert "// Function: " in rust and "fn " in rust
    assert any(p.phase == "rendering" and p.functions_total for p in seen)
    assert result.options_used == {"mode": "fast", "language": "rust"}


# --- options: effort and output language (fake kuna) ---


def scripted_kuna(tmp_path: Path, language_json: str, probe_language: str = "c-language", fail_all: bool = False):
    """A kuna stand-in for both subcommands: decompile-project writes a C project; decompile-all prints
    `language_json` (its probe, with --functions, answers `probe_language`) and logs progress on stderr."""
    args_log = tmp_path / "args.log"
    script = tmp_path / "kuna"
    script.write_text(
        "#!/bin/sh\n"
        f'echo "$@" >> "{args_log}"\n'
        'case "$1" in\n'
        "decompile-project)\n"
        '  OUT="$4"; mkdir -p "$OUT"; echo "int main(void);" > "$OUT/a.c"; echo h > "$OUT/a.h"; echo m > "$OUT/a.asm";;\n'
        "decompile-all)\n"
        '  case "$*" in *--functions*) echo \'{"language": "'
        + probe_language
        + '", "count": 0, "functions": []}\'; exit 0;; esac\n'
        + ("  echo 'boom' >&2; exit 5\n" if fail_all else "")
        + "  echo '[kuna --jobs] 1/2 functions (50.0%), 0s elapsed' >&2\n"
        "  echo '[kuna --jobs] 2/2 functions (100.0%), 0s elapsed' >&2\n"
        "  echo 'note: --jobs decompiles without the callee-first order' >&2\n"
        "  echo 'note: 1 unstructured gotos in 1 functions' >&2\n"
        f"  cat <<'JSON'\n{language_json}\nJSON\n"
        "  ;;\n"
        "esac\n"
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return KunaBackend(str(script)), args_log


RUST_JSON = json.dumps(
    {
        "binary": "/tmp/x/a",
        "language": "rust-language",
        "count": 2,
        "functions": [
            {"name": "main", "address": 4096, "address_hex": "0x1000", "code": "unsafe fn main() -> i32\n{\n  0\n}"},
            {"name": "sub_2000", "address": 8192, "address_hex": "0x2000", "code": None, "error": "timeout"},
        ],
    }
)


def test_the_options_kuna_offers():
    by_name = {o.name: o for o in KunaBackend("/k").options}
    assert [c.value for c in by_name["mode"].choices] == ["auto", "fast", "reliable", "aggressive"]
    assert [c.value for c in by_name["language"].choices] == ["auto", "c", "rust"]
    assert (by_name["mode"].default, by_name["language"].default) == ("auto", "auto")
    assert (by_name["mode"].label, by_name["language"].label) == ("Effort", "Show code as")


def test_mode_reaches_every_command():
    backend = KunaBackend("/k")
    assert backend.command(Path("/w/a"), Path("/w/out"), LIMITS, "aggressive")[-6:-2] == [
        "--jobs",
        "2",
        "--mode",
        "aggressive",
    ]
    rust = backend.language_command(Path("/w/a"), LIMITS, "fast", "rust")
    assert rust[:6] == ["/k", "decompile-all", "/w/a", "--json", "--language", "rust"] and "fast" in rust
    probe = backend.probe_command(Path("/w/a"), "reliable")
    assert "--functions" in probe and probe[probe.index("--language") + 1] == "auto"


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["fast", "aggressive"])
async def test_c_runs_only_the_project_export(tmp_path, mode):
    backend, args_log = scripted_kuna(tmp_path, RUST_JSON)
    out = tmp_path / "out"
    out.mkdir()
    result = await backend.decompile(tmp_path / "a", None, out, LIMITS, {"mode": mode, "language": "c"})
    (call,) = args_log.read_text().splitlines()
    assert call.startswith("decompile-project") and f"--mode {mode}" in call
    assert {f.path.name for f in result.files} == {"a.c", "a.h", "a.asm"}
    assert result.options_used == {"mode": mode, "language": "c"}


@pytest.mark.asyncio
async def test_rust_adds_a_rust_file_from_a_second_pass(tmp_path):
    backend, args_log = scripted_kuna(tmp_path, RUST_JSON)
    out = tmp_path / "out"
    out.mkdir()
    seen: list[DecompilationProgress] = []
    result = await backend.decompile(
        tmp_path / "a", None, out, LIMITS, {"mode": "reliable", "language": "rust"}, seen.append
    )
    calls = args_log.read_text().splitlines()
    assert [c.split()[0] for c in calls] == ["decompile-project", "decompile-all"]
    assert "--language rust" in calls[1] and "--mode reliable" in calls[1]
    assert {f.path.name for f in result.files} == {"a.c", "a.h", "a.asm", "a.rs"}
    assert not any(p.name.endswith(".json") for p in out.iterdir())  # kuna's JSON isn't an output
    rust = (out / "a.rs").read_text()
    assert rust.splitlines()[:2] == [
        "// a: 2 functions decompiled by kuna as Rust",
        "// note: 1 unstructured gotos in 1 functions",
    ]
    assert "// Function: main @ 0x1000\nunsafe fn main() -> i32\n{\n  0\n}\n" in rust
    assert "// Function: sub_2000 @ 0x2000  (error: timeout)" in rust
    rendering = [(p.functions_done, p.functions_total) for p in seen if p.phase == "rendering"]
    assert rendering == [(None, None), (1, 2), (2, 2)]
    assert result.options_used == {"mode": "reliable", "language": "rust"}
    assert "--- rust pass ---" in result.log


@pytest.mark.asyncio
@pytest.mark.parametrize(("probe", "used", "rust_file"), [("rust-language", "rust", True), ("c-language", "c", False)])
async def test_auto_follows_kunas_language_choice(tmp_path, probe, used, rust_file):
    backend, args_log = scripted_kuna(tmp_path, RUST_JSON, probe_language=probe)
    out = tmp_path / "out"
    out.mkdir()
    result = await backend.decompile(tmp_path / "a", None, out, LIMITS, {"mode": "auto", "language": "auto"})
    calls = args_log.read_text().splitlines()
    assert "--functions" in calls[1] and "--language auto" in calls[1]  # the probe
    assert len(calls) == (3 if rust_file else 2)
    assert (out / "a.rs").exists() is rust_file
    assert result.options_used == {"mode": "auto", "language": used}


@pytest.mark.asyncio
async def test_a_failed_rust_pass_fails_the_run_with_its_log(tmp_path):
    backend, _ = scripted_kuna(tmp_path, RUST_JSON, fail_all=True)
    out = tmp_path / "out"
    out.mkdir()
    with pytest.raises(DecompileError, match="--language rust exited with code 5") as info:
        await backend.decompile(tmp_path / "a", None, out, LIMITS, {"mode": "auto", "language": "rust"})
    assert "boom" in info.value.log


@pytest.mark.asyncio
async def test_unreadable_rust_output_fails_the_run(tmp_path):
    backend, _ = scripted_kuna(tmp_path, "{not json")
    out = tmp_path / "out"
    out.mkdir()
    with pytest.raises(DecompileError, match="could not be read"):
        await backend.decompile(tmp_path / "a", None, out, LIMITS, {"mode": "auto", "language": "rust"})
