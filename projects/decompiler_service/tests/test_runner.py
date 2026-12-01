"""A decompilation run: symbols first, then the backend, then the outputs as transforms (fakes for the database,
storage, symbol stores and backend)."""

import asyncio
import io
import json
import tempfile
import uuid
import zipfile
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
from pydantic import TypeAdapter

OID = UUID("00000000-0000-0000-0000-0000000000aa")
GUID = "030201000504070608090A0B0C0D0E0F"
CV = CodeViewInfo(guid=GUID, age=1, pdb_name="Gadget.pdb", symbol_key=f"Gadget.pdb/{GUID}1/Gadget.pdb")
PE_MAGIC = "PE32+ executable (DLL) (console) x86-64, for MS Windows"


class FakePool:
    def __init__(self, magic=PE_MAGIC, codeview=CV.model_dump(), pdb_rows=()):
        self.magic = magic
        self.codeview = codeview
        self.pdb_rows = list(pdb_rows)
        self.heartbeats: list[dict] = []  # the progress patches written to the run's placeholder

    async def execute(self, query, object_id, transform_object_id, patch):
        assert query.lstrip().startswith("UPDATE transforms") and "IN ('queued', 'running')" in query
        assert transform_object_id == decompilation_placeholder_id(object_id, "kuna")
        self.heartbeats.append(json.loads(patch))

    async def fetchrow(self, query, object_id):
        assert "files_enriched" in query
        return None if self.magic is None else {"file_name": "Gadget Lib.dll", "magic_type": self.magic}

    async def fetchval(self, query, object_id, module):
        assert module == "pe"
        return None if self.codeview is None else json.dumps(self.codeview)

    async def fetch(self, query, object_id):
        assert "type = 'pdb'" in query
        return self.pdb_rows


class FakeStorage:
    def __init__(self):
        self.objects: dict[UUID, bytes] = {}

    def download(self, file_uuid, delete=True):
        f = tempfile.NamedTemporaryFile()
        f.write(self.objects.get(file_uuid, b"MZ binary"))
        f.flush()
        return f

    def upload_file(self, file_path):
        object_id = uuid.uuid4()
        self.objects[object_id] = Path(file_path).read_bytes()
        return object_id


class FakeBackend:
    name = "kuna"
    display_name = "kuna"
    formats = frozenset({"pe", "elf", "macho"})

    def __init__(self, fail=False):
        self.fail = fail
        self.calls: list[tuple[Path, Path | None]] = []

    def available(self):
        return True

    def version(self):
        return "kuna 0.1.0"

    async def decompile(self, binary, pdb, out_dir, limits, on_progress=None):
        self.calls.append((binary, pdb))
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
        return DecompileOutput(files=files, log="ok")


def make(pool=None, backend=None, resolved=None):
    storage = FakeStorage()
    backend = backend or FakeBackend()
    run = runner_mod.Runner(
        pool or FakePool(), storage, Registry([backend]), runner_mod.RunConfig(Limits(timeout_seconds=30))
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
async def test_pe_with_pdb_from_a_store(store):
    run, storage, backend = make()
    result = await run.run(DecompileRequest(object_id=OID, decompiler="kuna"))

    assert result.status == "completed" and store["calls"] == 1
    ((binary, pdb),) = backend.calls
    assert binary.name == "Gadget_Lib.dll" and pdb is not None and pdb.name == "Gadget.pdb"
    t = by_type(result)
    assert set(t) == {"decompiled_source", "decompiled_header", "disassembly", "decompilation", "pdb"}
    assert storage.objects[t["decompiled_source"].object_id].startswith(b"int DllMain")
    assert t["decompiled_source"].metadata.display_title == "Decompiled source (kuna)"
    assert {
        t[k].metadata.display_type_in_dashboard for k in ("decompiled_source", "decompiled_header", "disassembly")
    } == {"monaco"}
    assert t["decompilation"].metadata.display_type_in_dashboard is None
    assert t["decompilation"].metadata.offer_as_download and t["decompilation"].metadata.file_name.endswith(".zip")
    assert t["pdb"].metadata.symbols.store == "Microsoft" and t["pdb"].metadata.symbols.guid == GUID
    assert storage.objects[t["pdb"].object_id].startswith(symbols.MSF7_MAGIC)
    assert result.symbols.model_dump() == {
        "requested": True, "store": "Microsoft", "reused": False, "pdb_name": "Gadget.pdb", "guid": GUID, "age": 1,
    }  # fmt: skip
    # What file_enrichment receives validates against the shared contract
    payload = TypeAdapter(DecompilerEnrichmentResult).validate_json(result.model_dump_json())
    assert payload.to_enrichment_result().module_name == "decompiler:kuna"


@pytest.mark.asyncio
async def test_earlier_pdb_is_reused_without_querying_stores(store):
    run, storage, backend = make()
    first = await run.run(DecompileRequest(object_id=OID, decompiler="kuna"))
    pdb = by_type(first)["pdb"]
    run.pool = FakePool(pdb_rows=[{"transform_object_id": pdb.object_id, "metadata": pdb.metadata.model_dump_json()}])

    second = await run.run(DecompileRequest(object_id=OID, decompiler="kuna"))
    assert store["calls"] == 1  # not queried again
    assert backend.calls[-1][1] is not None
    assert by_type(second)["pdb"].object_id == pdb.object_id
    assert second.symbols.reused is True and second.symbols.store == "Microsoft"


@pytest.mark.asyncio
async def test_pdb_for_another_build_is_not_reused(store):
    run, _, _ = make()
    first = await run.run(DecompileRequest(object_id=OID, decompiler="kuna"))
    pdb = by_type(first)["pdb"]
    other = pdb.metadata.model_copy(update={"symbols": pdb.metadata.symbols.model_copy(update={"age": 2})})
    run.pool = FakePool(pdb_rows=[{"transform_object_id": pdb.object_id, "metadata": other.model_dump_json()}])
    await run.run(DecompileRequest(object_id=OID, decompiler="kuna"))
    assert store["calls"] == 2


@pytest.mark.asyncio
async def test_symbols_off_queries_nothing_but_keeps_an_earlier_pdb(store):
    run, _, backend = make()
    first = await run.run(DecompileRequest(object_id=OID, decompiler="kuna"))
    pdb = by_type(first)["pdb"]
    run.pool = FakePool(pdb_rows=[{"transform_object_id": pdb.object_id, "metadata": pdb.metadata.model_dump_json()}])

    result = await run.run(DecompileRequest(object_id=OID, decompiler="kuna", resolve_symbols=False))
    assert store["calls"] == 1 and backend.calls[-1][1] is None  # no store, no PDB applied
    assert by_type(result)["pdb"].object_id == pdb.object_id  # kept, so the re-run doesn't delete it
    assert result.symbols.model_dump()["requested"] is False


@pytest.mark.asyncio
async def test_unresolved_pdb_is_not_an_error(store):
    store["result"] = symbols.Unresolved([("Microsoft", "missing", None)])
    run, _, backend = make()
    result = await run.run(DecompileRequest(object_id=OID, decompiler="kuna"))
    assert result.status == "completed" and "pdb" not in by_type(result)
    assert backend.calls[0][1] is None and result.symbols.store is None and result.symbols.requested


@pytest.mark.asyncio
async def test_pe_without_codeview_skips_stores(store):
    run, _, _ = make(FakePool(codeview=None))
    result = await run.run(DecompileRequest(object_id=OID, decompiler="kuna"))
    assert store["calls"] == 0 and result.status == "completed"


@pytest.mark.asyncio
async def test_elf_never_queries_stores(store):
    run, _, _ = make(FakePool(magic="ELF 64-bit LSB pie executable, x86-64"))
    result = await run.run(DecompileRequest(object_id=OID, decompiler="kuna"))
    assert store["calls"] == 0 and result.symbols is None and result.status == "completed"


@pytest.mark.asyncio
async def test_backend_failure_is_a_failed_run_with_its_log(store):
    run, storage, _ = make(backend=FakeBackend(fail=True))
    result = await run.run(DecompileRequest(object_id=OID, decompiler="kuna"))
    assert result.status == "failed" and "exited with code 2" in result.error
    t = by_type(result)
    assert set(t) == {"decompilation", "pdb"}  # the resolved PDB is still kept
    assert t["decompilation"].metadata.status == "failed"
    assert b"unsupported relocation" in storage.objects[t["decompilation"].object_id]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("magic", "decompiler", "error"),
    [("ASCII text", "kuna", "does not decompile this file type"), (PE_MAGIC, "ida", "is not available")],
)
async def test_unsupported_requests_are_failed_runs(store, magic, decompiler, error):
    run, _, backend = make(FakePool(magic=magic))
    result = await run.run(DecompileRequest(object_id=OID, decompiler=decompiler))
    assert result.status == "failed" and error in result.error and backend.calls == []
    assert store["calls"] == 0


@pytest.mark.asyncio
async def test_unknown_file_raises_for_redelivery(store):
    run, _, _ = make(FakePool(magic=None))
    with pytest.raises(LookupError):
        await run.run(DecompileRequest(object_id=OID, decompiler="kuna"))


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
    result = await run.run(DecompileRequest(object_id=OID, decompiler="kuna"))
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
    await run.run(DecompileRequest(object_id=OID, decompiler="kuna"))
    assert pool.heartbeats[0]["progress"] == {"phase": "decompiling"}


@pytest.mark.asyncio
async def test_a_failed_progress_write_does_not_fail_the_run(store):
    import asyncpg

    class BrokenPool(FakePool):
        async def execute(self, *args):
            raise asyncpg.PostgresConnectionError("gone")

    run, _, _ = make(BrokenPool())
    assert (await run.run(DecompileRequest(object_id=OID, decompiler="kuna"))).status == "completed"


@pytest.mark.asyncio
async def test_unsupported_requests_write_no_progress(store):
    pool = FakePool(magic="ASCII text")
    run, _, _ = make(pool)
    assert (await run.run(DecompileRequest(object_id=OID, decompiler="kuna"))).status == "failed"
    assert pool.heartbeats == []


@pytest.mark.asyncio
async def test_the_zip_is_submitted_as_a_file_of_its_own(store):
    run, storage, _ = make(FakePool(magic="ELF 64-bit LSB executable, x86-64"))
    result = await run.run(DecompileRequest(object_id=OID, decompiler="kuna"))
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
    result = await run.run(DecompileRequest(object_id=OID, decompiler="kuna"))
    assert result.status == "failed" and result.derived_files == []
