"""A decompilation run: symbols first, then the backend, then the outputs as transforms (fakes for the database,
storage, symbol stores and backend)."""

import asyncio
import io
import json
import tempfile
import uuid
import zipfile
from contextlib import asynccontextmanager
from pathlib import Path
from uuid import UUID

import pytest
from common.helpers import binary_format
from common.models import (
    CodeViewInfo,
    DecompilationProgress,
    DecompilerEnrichmentResult,
    DecompileRequest,
    decompilation_placeholder_id,
)
from decompiler_service import runner as runner_mod
from decompiler_service import symbols
from decompiler_service.backends import DecompileError, DecompileOutput, Limits, OutputFile, Registry
from decompiler_service.backends.kuna import LANGUAGE_OPTION, MODE_OPTION
from decompiler_service.pdb_cache import PdbCache
from pydantic import TypeAdapter

OID = UUID("00000000-0000-0000-0000-0000000000aa")
GUID = "030201000504070608090A0B0C0D0E0F"
CV = CodeViewInfo(guid=GUID, age=1, pdb_name="Gadget.pdb", symbol_key=f"Gadget.pdb/{GUID}1/Gadget.pdb")
PE_MAGIC = "PE32+ executable (DLL) (console) x86-64, for MS Windows"
PROJECT_ID = UUID("00000000-0000-0000-0000-0000000000bb")
SCRATCH = tempfile.mkdtemp(prefix="decompiler-test-")


class FakePool:
    def __init__(self, magic=PE_MAGIC, codeview=CV.model_dump()):
        self.magic = magic
        self.codeview = codeview
        self.heartbeats: list[dict] = []  # the progress patches written to the run's placeholder

    async def execute(self, query, object_id, transform_object_id, patch):
        assert query.lstrip().startswith("UPDATE transforms") and "IN ('queued', 'running')" in query
        assert transform_object_id == decompilation_placeholder_id(object_id, "kuna")
        self.heartbeats.append(json.loads(patch))

    async def fetchrow(self, query, object_id):
        assert "files_enriched" in query
        if self.magic is None:
            return None
        return {"file_name": "Gadget Lib.dll", "magic_type": self.magic, "project_id": PROJECT_ID}

    async def fetchval(self, query, object_id, module):
        assert module == "pe"
        return None if self.codeview is None else json.dumps(self.codeview)


class FakeStorage:
    """StorageS3's async API: the download is a temp file deleted when the block exits; `fail` raises like S3."""

    def __init__(self):
        self.objects: dict[UUID, bytes] = {}
        self.downloaded: list[str] = []
        self.fail: set[str] = set()
        self.uploaded_from: list[str] = []

    @asynccontextmanager
    async def download(self, file_uuid, *, project_id):
        assert project_id == PROJECT_ID
        if "download" in self.fail:
            raise ConnectionError("s3 down")
        with tempfile.NamedTemporaryFile() as f:
            f.write(self.objects.get(file_uuid, b"MZ binary"))
            f.flush()
            self.downloaded.append(f.name)
            yield f

    async def upload_file(self, file_path, *, project_id):
        assert project_id == PROJECT_ID
        self.uploaded_from.append(file_path)
        if "upload" in self.fail:
            raise ConnectionError("s3 down")
        object_id = uuid.uuid4()
        self.objects[object_id] = Path(file_path).read_bytes()
        return object_id


class FakeBackend:
    name = "kuna"
    display_name = "kuna"
    formats = frozenset({"pe", "elf", "macho"})
    options = (MODE_OPTION, LANGUAGE_OPTION)

    def __init__(self, fail=False, options_used=None):
        self.fail = fail
        self.options_used = options_used
        self.calls: list[tuple[Path, Path | None]] = []
        self.options_seen: list[dict] = []

    def available(self):
        return True

    def version(self):
        return "kuna 0.1.0"

    async def decompile(self, binary, pdb, out_dir, limits, options, on_progress=None):
        self.calls.append((binary, pdb))
        self.options_seen.append(dict(options))
        if on_progress is not None:
            on_progress(DecompilationProgress(phase="decompiling", functions_done=3, functions_total=10))
            await asyncio.sleep(0)  # let the heartbeat write it (a phase change is written at once)
        if self.fail:
            raise DecompileError("kuna exited with code 2", "error: unsupported relocation")
        (out_dir / f"{binary.name}.c").write_text("int DllMain(void) { return 1; }\n")
        (out_dir / f"{binary.name}.h").write_text("int DllMain(void);\n")
        (out_dir / f"{binary.name}.asm").write_text("DllMain: ret\n")
        (out_dir / "README.md").write_text("meta\n")
        files = [OutputFile(k, out_dir / n) for k, n in [
            ("source", f"{binary.name}.c"), ("header", f"{binary.name}.h"), ("asm", f"{binary.name}.asm"), ("readme", "README.md"),
        ]]  # fmt: skip
        return DecompileOutput(files=files, log="ok", options_used=self.options_used)


def make(pool=None, backend=None, cache=None):
    storage = FakeStorage()
    backend = backend or FakeBackend()
    run = runner_mod.Runner(
        pool or FakePool(),
        storage,
        Registry([backend]),
        runner_mod.RunConfig(Limits(timeout_seconds=30), workdir=SCRATCH),
        pdb_cache=cache,
    )
    return run, storage, backend


@pytest.fixture
def store(monkeypatch, tmp_path):
    """symbols.resolve stand-in: finds the PDB in "Microsoft" (set .result to change), records calls."""
    pdb = tmp_path / "Gadget.pdb"
    pdb.write_bytes(symbols.MSF7_MAGIC + b"pdb")
    state = {"calls": 0, "result": symbols.ResolvedPdb("Microsoft", pdb)}

    async def resolve(pool, codeview, workdir, client=None):
        state["calls"] += 1
        return state["result"]

    monkeypatch.setattr(runner_mod.symbols, "resolve", resolve)
    return state


def by_type(result):
    return {t.type: t for t in result.transforms}


@pytest.mark.asyncio
async def test_pe_with_pdb_from_a_store(store, tmp_path):
    run, storage, backend = make(cache=PdbCache(tmp_path / "cache", 10 * 1024 * 1024))
    result = await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna"))

    assert result.status == "completed" and store["calls"] == 1
    ((binary, pdb),) = backend.calls
    assert binary.name == "Gadget_Lib.dll" and pdb is not None and pdb.name == "Gadget.pdb"
    # One transform: the zip (its View button opens it in the ZIP Explorer)
    (archive,) = result.transforms
    assert archive.type == "decompilation" and archive.metadata.file_name == "Gadget_Lib.dll.kuna.zip"
    assert archive.metadata.offer_as_download and archive.metadata.display_title == "Decompilation (kuna)"
    assert archive.metadata.symbols == result.symbols
    assert result.symbols.model_dump() == {
        "requested": True, "store": "Microsoft", "cached": False, "pdb_name": "Gadget.pdb", "guid": GUID, "age": 1,
        "lookups": None,
    }  # fmt: skip
    # The PDB is never stored in Nemesis: not uploaded, not in the zip
    assert list(storage.objects) == [archive.object_id]
    with zipfile.ZipFile(io.BytesIO(storage.objects[archive.object_id])) as zf:
        assert not any(n.endswith(".pdb") for n in zf.namelist())
    # What file_enrichment receives validates against the shared contract
    payload = TypeAdapter(DecompilerEnrichmentResult).validate_json(result.model_dump_json())
    assert payload.to_enrichment_result().module_name == "decompiler:kuna"


@pytest.mark.asyncio
async def test_a_cached_pdb_is_used_without_querying_stores(store, tmp_path):
    run, storage, backend = make(cache=PdbCache(tmp_path / "cache", 10 * 1024 * 1024))
    await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna"))
    second = await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna"))
    assert store["calls"] == 1  # not queried again
    assert backend.calls[-1][1] == tmp_path / "cache" / "Gadget.pdb" / f"{GUID}1" / "Gadget.pdb"
    assert second.symbols.cached is True and second.symbols.store == "Microsoft"
    assert all(not data.startswith(symbols.MSF7_MAGIC) for data in storage.objects.values())


@pytest.mark.asyncio
async def test_another_build_is_not_served_from_the_cache(store, tmp_path):
    run, _, _ = make(cache=PdbCache(tmp_path / "cache", 10 * 1024 * 1024))
    await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna"))
    other = CodeViewInfo(guid=GUID, age=2, pdb_name="Gadget.pdb", symbol_key=f"Gadget.pdb/{GUID}2/Gadget.pdb")
    run.pool = FakePool(codeview=other.model_dump())
    result = await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna"))
    assert store["calls"] == 2 and result.symbols.cached is False


@pytest.mark.asyncio
async def test_without_a_cache_every_run_queries_the_stores(store):
    run, _, backend = make()
    await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna"))
    await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna"))
    assert store["calls"] == 2 and all(pdb is not None for _, pdb in backend.calls)


@pytest.mark.asyncio
async def test_symbols_off_queries_and_applies_nothing(store, tmp_path):
    cache = PdbCache(tmp_path / "cache", 10 * 1024 * 1024)
    run, _, backend = make(cache=cache)
    await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna"))
    result = await run.run(
        DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna", resolve_symbols=False)
    )
    assert store["calls"] == 1 and backend.calls[-1][1] is None  # no store, no PDB applied, even a cached one
    assert result.symbols.model_dump()["requested"] is False


@pytest.mark.asyncio
async def test_unresolved_pdb_is_not_an_error(store):
    store["result"] = symbols.Unresolved([("Microsoft", "missing", None)])
    run, _, backend = make()
    result = await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna"))
    assert result.status == "completed" and len(result.transforms) == 1
    assert backend.calls[0][1] is None and result.symbols.store is None and result.symbols.requested


@pytest.mark.asyncio
async def test_pe_without_codeview_skips_stores(store):
    run, _, _ = make(FakePool(codeview=None))
    result = await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna"))
    assert store["calls"] == 0 and result.status == "completed"


@pytest.mark.asyncio
async def test_elf_never_queries_stores(store):
    run, _, _ = make(FakePool(magic="ELF 64-bit LSB pie executable, x86-64"))
    result = await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna"))
    assert store["calls"] == 0 and result.symbols is None and result.status == "completed"


@pytest.mark.asyncio
async def test_backend_failure_is_a_failed_run_with_its_log(store):
    run, storage, _ = make(backend=FakeBackend(fail=True))
    result = await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna"))
    assert result.status == "failed" and "exited with code 2" in result.error
    (log,) = result.transforms
    assert log.type == "decompilation" and log.metadata.status == "failed" and log.metadata.file_name.endswith(".log")
    # Readable on the file page, in a tab of its own (the failure's notice links to downloading it)
    assert log.metadata.display_type_in_dashboard == "monaco" and not log.metadata.offer_as_download
    assert b"unsupported relocation" in storage.objects[log.object_id]
    assert result.derived_files == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("magic", "decompiler", "error"),
    [("ASCII text", "kuna", "does not decompile this file type"), (PE_MAGIC, "ida", "is not available")],
)
async def test_unsupported_requests_are_failed_runs(store, magic, decompiler, error):
    run, _, backend = make(FakePool(magic=magic))
    result = await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler=decompiler))
    assert result.status == "failed" and error in result.error and backend.calls == []
    assert store["calls"] == 0


@pytest.mark.asyncio
async def test_unknown_file_raises_for_redelivery(store):
    run, _, _ = make(FakePool(magic=None))
    with pytest.raises(LookupError):
        await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna"))


@pytest.mark.parametrize(
    ("magic", "fmt"),
    [
        ("PE32 executable (GUI) Intel 80386, for MS Windows", "pe"),
        ("PE32+ executable (DLL) (console) x86-64 Mono/.Net assembly, for MS Windows", "pe"),
        ("ELF 32-bit LSB shared object, ARM", "elf"),
        ("Mach-O 64-bit arm64 executable", "macho"),
        ("Mach-O universal binary with 2 architectures", "macho"),
        ("Zip archive data", None),
        ("", None),
    ],
)
def test_binary_format(magic, fmt):
    assert binary_format(magic) == fmt


@pytest.mark.parametrize(
    ("name", "safe"),
    [
        ("C:\\x\\evil name.exe", "evil_name.exe"),
        ("../../etc/passwd", "passwd"),
        ("...", "binary"),
        ("ok.dll", "ok.dll"),
    ],
)
def test_safe_file_name(name, safe):
    assert runner_mod.safe_file_name(name) == safe


@pytest.mark.asyncio
async def test_the_run_shows_as_running_with_its_progress(store):
    pool = FakePool()
    run, _, _ = make(pool)
    result = await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna"))
    assert result.status == "completed"
    assert all(h["status"] == "running" and h["updated_at"].endswith("Z") for h in pool.heartbeats)
    phases = [h["progress"]["phase"] for h in pool.heartbeats]
    assert phases[0] == "symbols"  # a PE with symbols requested starts by resolving them
    assert "decompiling" in phases
    assert {"phase": "decompiling", "functions_done": 3, "functions_total": 10} in [
        h["progress"] for h in pool.heartbeats
    ]
    assert all("functions_failed" not in h["progress"] for h in pool.heartbeats)  # unknown counts are left out


@pytest.mark.asyncio
async def test_a_run_without_symbols_starts_decompiling(store):
    pool = FakePool(magic="ELF 64-bit LSB executable, x86-64")
    run, _, _ = make(pool)
    await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna"))
    assert pool.heartbeats[0]["progress"] == {"phase": "decompiling"}


@pytest.mark.asyncio
async def test_a_failed_progress_write_does_not_fail_the_run(store):
    import asyncpg

    class BrokenPool(FakePool):
        async def execute(self, *args):
            raise asyncpg.PostgresConnectionError("gone")

    run, _, _ = make(BrokenPool())
    assert (
        await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna"))
    ).status == "completed"


@pytest.mark.asyncio
async def test_unsupported_requests_write_no_progress(store):
    pool = FakePool(magic="ASCII text")
    run, _, _ = make(pool)
    assert (await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna"))).status == "failed"
    assert pool.heartbeats == []


@pytest.mark.asyncio
async def test_the_zip_is_submitted_as_a_file_of_its_own(store):
    run, storage, _ = make(FakePool(magic="ELF 64-bit LSB executable, x86-64"))
    result = await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna"))
    (derived,) = result.derived_files
    archive = by_type(result)["decompilation"]
    assert derived.object_id == archive.object_id  # the transform's View button opens the file's page
    assert derived.path_suffix == archive.metadata.file_name == "Gadget_Lib.dll.kuna.zip"
    with zipfile.ZipFile(io.BytesIO(storage.objects[derived.object_id])) as zf:
        assert sorted(zf.namelist()) == [
            "Gadget_Lib.dll.kuna/Gadget_Lib.dll.asm",
            "Gadget_Lib.dll.kuna/Gadget_Lib.dll.c",
            "Gadget_Lib.dll.kuna/Gadget_Lib.dll.h",
            "Gadget_Lib.dll.kuna/README.md",
        ]


@pytest.mark.asyncio
async def test_a_failed_run_submits_no_file(store):
    run, _, _ = make(backend=FakeBackend(fail=True))
    result = await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna"))
    assert result.status == "failed" and result.derived_files == []


@pytest.mark.asyncio
async def test_options_take_their_defaults_and_are_recorded(store):
    run, _, backend = make(FakePool(magic="ELF 64-bit LSB executable, x86-64"))
    result = await run.run(
        DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna", options={"mode": "fast"})
    )
    assert backend.options_seen == [{"mode": "fast", "language": "auto"}]
    assert result.transforms[0].metadata.options == {"mode": "fast", "language": "auto"}


@pytest.mark.asyncio
async def test_the_options_as_they_took_effect_are_recorded(store):
    backend = FakeBackend(options_used={"mode": "auto", "language": "c"})  # auto resolved to C
    run, _, _ = make(FakePool(magic="ELF 64-bit LSB executable, x86-64"), backend=backend)
    result = await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna"))
    assert result.transforms[0].metadata.options == {"mode": "auto", "language": "c"}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("options", "error"),
    [({"effort": "high"}, "unknown option(s): effort"), ({"language": "go"}, "language must be one of auto, c, rust")],
)
async def test_invalid_options_are_a_failed_run(store, options, error):
    run, _, backend = make(FakePool(magic="ELF 64-bit LSB executable, x86-64"))
    result = await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna", options=options))
    assert result.status == "failed" and error in result.error and backend.calls == []


@pytest.mark.asyncio
async def test_a_failed_run_records_its_options(store):
    run, _, _ = make(backend=FakeBackend(fail=True))
    result = await run.run(
        DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna", options={"language": "rust"})
    )
    assert result.transforms[0].metadata.options == {"mode": "auto", "language": "rust"}


@pytest.mark.asyncio
async def test_each_stores_answer_is_recorded_when_no_pdb_is_found(store):
    store["result"] = symbols.Unresolved(
        [
            ("Corp", "missing", None),
            ("Microsoft", "blocked", "blocked by egress proxy: add msdl.microsoft.com " + "x" * 600),
        ]
    )
    run, _, _ = make()
    result = await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna"))
    corp, microsoft = result.symbols.lookups
    assert (corp.store, corp.status, corp.error) == ("Corp", "missing", None)
    assert (microsoft.store, microsoft.status) == ("Microsoft", "blocked") and len(microsoft.error) == 500
    assert result.transforms[0].metadata.symbols.lookups == result.symbols.lookups  # what the file page reads


@pytest.mark.asyncio
async def test_no_enabled_store_is_recorded_as_no_lookups(store):
    store["result"] = symbols.Unresolved([])
    run, _, _ = make()
    result = await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna"))
    assert result.symbols.lookups == [] and result.symbols.store is None


@pytest.mark.asyncio
async def test_a_found_pdb_records_no_lookups(store):
    run, _, _ = make()
    assert (
        await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna"))
    ).symbols.lookups is None


@pytest.mark.asyncio
async def test_the_binary_is_copied_and_the_download_deleted(store):
    run, storage, backend = make()
    storage.objects[OID] = b"MZ the binary"
    await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna", resolve_symbols=False))
    ((binary, _),) = backend.calls
    assert binary.name == "Gadget_Lib.dll"
    assert storage.downloaded and not any(Path(p).exists() for p in storage.downloaded)


@pytest.mark.asyncio
@pytest.mark.parametrize("step", ["download", "upload"])
async def test_a_storage_failure_raises_for_redelivery(store, step):
    run, storage, backend = make()
    storage.fail.add(step)
    with pytest.raises(ConnectionError):
        await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna"))
    assert bool(backend.calls) == (step == "upload")  # a failed download never reaches the backend


@pytest.mark.asyncio
async def test_a_run_works_in_its_projects_scratch_directory_and_cleans_up(store):
    run, storage, _ = make()
    result = await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna"))
    assert result.project_id == PROJECT_ID
    scratch = Path(SCRATCH) / str(PROJECT_ID)
    assert storage.uploaded_from and all(Path(p).is_relative_to(scratch) for p in storage.uploaded_from)
    assert list(scratch.iterdir()) == []  # the run's directory is removed when it ends


@pytest.mark.asyncio
async def test_a_failed_run_names_its_project(store):
    run, _, _ = make(backend=FakeBackend(fail=True))
    assert (
        await run.run(DecompileRequest(object_id=OID, project_id=PROJECT_ID, decompiler="kuna"))
    ).project_id == PROJECT_ID


@pytest.mark.asyncio
async def test_a_request_naming_another_project_is_refused(store):
    run, storage, backend = make()
    with pytest.raises(runner_mod.WrongProjectError):
        await run.run(DecompileRequest(object_id=OID, project_id=uuid.uuid4(), decompiler="kuna"))
    assert not backend.calls and not storage.downloaded
