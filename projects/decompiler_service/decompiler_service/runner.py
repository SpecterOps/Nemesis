"""One decompilation run: binary in, one transform out.

1. Symbols first (PE, when requested): the PDB from the service's own cache (pdb_cache), otherwise from the symbol
   stores (then cached). An unresolved PDB is not an error. PDBs are never stored in Nemesis.
2. Run the selected backend.
While it runs, the run's placeholder transform shows it as running, with its progress (progress.Heartbeat).
3. Upload a zip of the decompiled project (.c/.h/.asm and README.md) and return the run's DecompilerEnrichmentResult:
   the zip is the file's `decompilation` transform and is submitted as a file of its own (browsable in the File
   Viewer's ZIP Explorer). A failed run's `decompilation` transform is its log.

Transient failures (storage, database) raise, so the request is redelivered; everything about the binary itself is
recorded as a failed run.
"""

import asyncio
import json
import re
import shutil
import tempfile
import time
import zipfile
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol
from uuid import UUID

import asyncpg
from common.helpers import binary_format
from common.logger import get_logger
from common.models import (
    CodeViewInfo,
    DecompilationMetadata,
    DecompilationProgress,
    DecompilerEnrichmentResult,
    DecompileRequest,
    DecompilerSymbols,
    DecompilerTransform,
    DerivedFile,
    SymbolLookup,
    resolve_decompiler_options,
)
from common.scratch import SCRATCH_ROOT, project_scratch_dir
from pydantic import ValidationError

from . import symbols
from .backends import BinaryFormat, DecompileError, DecompilerBackend, Limits, OutputFile, Registry
from .pdb_cache import PdbCache
from .progress import Heartbeat

logger = get_logger(__name__)

PE_MODULE = "pe"  # the pe enrichment module's key: its results carry "codeview"


class Storage(Protocol):
    def download(self, file_uuid: UUID, *, project: str) -> AbstractAsyncContextManager[Any]: ...
    async def upload_file(self, file_path: str, *, project: str) -> UUID: ...


@dataclass(frozen=True)
class RunConfig:
    limits: Limits
    # Where runs keep their files: each run in a temporary directory under the project's scratch directory
    # (<workdir>/<project id>/, common.scratch), which expunging the project removes. Default: /tmp/nemesis
    workdir: str | None = None

    @property
    def scratch_root(self) -> Path:
        return Path(self.workdir) if self.workdir else SCRATCH_ROOT


def safe_file_name(name: str) -> str:
    """A local file name for the binary (the decompiler names its outputs after it)."""
    cleaned = re.sub(r"[^A-Za-z0-9._+-]", "_", name.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]).lstrip(".")
    return cleaned[:120] or "binary"


class WrongProjectError(ValueError):
    """The request names another project than the file's: it can never succeed."""


async def _file_info(pool: asyncpg.Pool, object_id: UUID) -> asyncpg.Record | None:
    """The file's name, type and project (name and ID); None until the file is enriched."""
    return await pool.fetchrow(
        "SELECT fe.file_name, fe.magic_type, fe.project, p.id AS project_id FROM files_enriched fe "
        "JOIN projects p ON p.name = fe.project WHERE fe.object_id = $1",
        object_id,
    )


async def _codeview(pool: asyncpg.Pool, object_id: UUID) -> CodeViewInfo | None:
    raw = await pool.fetchval(
        "SELECT result_data->'results'->'codeview' FROM enrichments WHERE object_id = $1 AND module_name = $2",
        object_id,
        PE_MODULE,
    )
    if raw is None:
        return None
    try:
        return CodeViewInfo.model_validate(json.loads(raw) if isinstance(raw, str) else raw)
    except (ValidationError, ValueError):
        return None  # no RSDS record, or a name no store can serve


class Runner:
    def __init__(
        self,
        pool: asyncpg.Pool,
        storage: Storage,
        registry: Registry,
        config: RunConfig,
        pdb_cache: PdbCache | None = None,
    ) -> None:
        self.pool = pool
        self.storage = storage
        self.registry = registry
        self.config = config
        self.pdb_cache = pdb_cache or PdbCache(None, 0)

    async def run(self, request: DecompileRequest) -> DecompilerEnrichmentResult:
        started = time.monotonic()
        name = request.decompiler
        info = await _file_info(self.pool, request.object_id)
        if info is None:
            raise LookupError(f"file {request.object_id} is not enriched yet")
        if info["project"] != request.project:
            raise WrongProjectError("the request names another project than the file's")
        scratch = await asyncio.to_thread(project_scratch_dir, info["project_id"], self.config.scratch_root)
        with tempfile.TemporaryDirectory(prefix="decompile-", dir=scratch) as tmp:
            workdir = Path(tmp)
            file_name = safe_file_name(info["file_name"] or str(request.object_id))

            backend = self.registry.get(name)
            if backend is None:
                return await self._failed(request, file_name, f"decompiler {name!r} is not available", "", workdir)
            fmt = binary_format(info["magic_type"])
            if fmt is None or fmt not in backend.formats:
                return await self._failed(
                    request, file_name, f"{name} does not decompile this file type ({info['magic_type']})", "", workdir
                )

            try:
                options = resolve_decompiler_options(list(backend.options), request.options)
            except ValueError as e:
                return await self._failed(request, file_name, f"invalid {name} options: {e}", "", workdir)

            first_phase = "symbols" if fmt == "pe" and request.resolve_symbols else "decompiling"
            async with Heartbeat(self.pool, request, DecompilationProgress(phase=first_phase)) as heartbeat:
                binary = workdir / file_name
                await self._download(request, binary)

                pdb_path, symbols_info = await self._symbols(request, fmt, workdir)

                heartbeat.update(DecompilationProgress(phase="decompiling"))
                out_dir = workdir / "out"
                out_dir.mkdir()
                try:
                    output = await backend.decompile(
                        binary, pdb_path, out_dir, self.config.limits, options, on_progress=heartbeat.update
                    )
                except DecompileError as e:
                    logger.warning(
                        "Decompilation failed", decompiler=name, object_id=request.object_id, error=type(e).__name__
                    )
                    return await self._failed(request, file_name, str(e), e.log, workdir, symbols_info, options)
                heartbeat.update(DecompilationProgress(phase="finalizing"))
                archive = await self._upload_archive(
                    request.project,
                    backend,
                    output.files,
                    out_dir,
                    file_name,
                    symbols_info,
                    output.options_used or options,
                    time.monotonic() - started,
                )
            return DecompilerEnrichmentResult(
                object_id=request.object_id,
                project=request.project,
                module_name="decompiler",
                decompiler=name,
                status="completed",
                symbols=symbols_info,
                transforms=[archive],
                # The zip also becomes a file of its own, so it can be browsed in the File Viewer (ZIP Explorer)
                derived_files=[DerivedFile(object_id=archive.object_id, path_suffix=archive.metadata.file_name)],
            )

    async def _download(self, request: DecompileRequest, dest: Path) -> None:
        async with self.storage.download(request.object_id, project=request.project) as temp:
            await asyncio.to_thread(shutil.copyfile, temp.name, dest)

    async def _symbols(
        self, request: DecompileRequest, fmt: BinaryFormat, workdir: Path
    ) -> tuple[Path | None, DecompilerSymbols | None]:
        """(PDB to apply, what symbol resolution did)."""
        if fmt != "pe":
            return None, None
        if not request.resolve_symbols:
            return None, DecompilerSymbols(requested=False)
        codeview = await _codeview(self.pool, request.object_id)
        if codeview is None:
            return None, DecompilerSymbols(requested=True)
        base = DecompilerSymbols(requested=True, pdb_name=codeview.pdb_name, guid=codeview.guid, age=codeview.age)

        cached = await asyncio.to_thread(self.pdb_cache.get, codeview)
        if cached is not None:
            return cached.path, base.model_copy(update={"store": cached.store, "cached": True})

        resolved = await symbols.resolve(self.pool, codeview, workdir / "symbols")
        if isinstance(resolved, symbols.Unresolved):
            logger.info(
                "No PDB found",
                object_id=request.object_id,
                tried=[(store, status) for store, status, _error in resolved.tried],
            )
            lookups = [
                SymbolLookup(store=store, status=status, error=error[:500] if error else None)
                for store, status, error in resolved.tried
                if status != "found"
            ]
            return None, base.model_copy(update={"lookups": lookups})
        path = await asyncio.to_thread(self.pdb_cache.put, codeview, resolved.path, resolved.store)
        return path, base.model_copy(update={"store": resolved.store})

    async def _upload_archive(
        self,
        project: str,
        backend: DecompilerBackend,
        files: list[OutputFile],
        out_dir: Path,
        file_name: str,
        symbols_info: DecompilerSymbols | None,
        options: dict[str, str],
        duration: float,
    ) -> DecompilerTransform:
        """The decompiled project as one zip (`<name>.<backend>/` with the .c/.h/.asm and README.md)."""
        archive = out_dir.parent / f"{file_name}.{backend.name}.zip"
        await asyncio.to_thread(_write_zip, archive, files, f"{file_name}.{backend.name}")
        return DecompilerTransform(
            type="decompilation",
            object_id=await self.storage.upload_file(str(archive), project=project),
            metadata=DecompilationMetadata(
                decompiler=backend.name,
                status="completed",
                file_name=archive.name,
                display_title=f"Decompilation ({backend.display_name})",
                offer_as_download=True,
                symbols=symbols_info,
                options=options or None,
                duration_s=round(duration, 2),
            ),
        )

    async def _failed(
        self,
        request: DecompileRequest,
        file_name: str,
        error: str,
        log: str,
        workdir: Path,
        symbols_info: DecompilerSymbols | None = None,
        options: dict[str, str] | None = None,
    ) -> DecompilerEnrichmentResult:
        """A failed run: one `decompilation` transform with the run log."""
        log_path = workdir / f"{file_name}.{request.decompiler}.log"
        log_path.write_text(f"Decompilation with {request.decompiler} failed: {error}\n\n{log}", encoding="utf-8")
        object_id = await self.storage.upload_file(str(log_path), project=request.project)
        transforms = [
            DecompilerTransform(
                type="decompilation",
                object_id=object_id,
                metadata=DecompilationMetadata(
                    decompiler=request.decompiler,
                    status="failed",
                    file_name=log_path.name,
                    display_title=f"Decompilation failed ({request.decompiler})",
                    # Read in its tab; the failure's notice offers the download
                    display_type_in_dashboard="monaco",
                    symbols=symbols_info,
                    options=options or None,
                    error=error[:2000],
                ),
            )
        ]
        return DecompilerEnrichmentResult(
            object_id=request.object_id,
            project=request.project,
            module_name="decompiler",
            decompiler=request.decompiler,
            status="failed",
            error=error[:2000],
            symbols=symbols_info,
            transforms=transforms,
        )


def _write_zip(archive: Path, files: list[OutputFile], folder: str) -> None:
    """Zip the outputs under `folder/` (compressing a large project takes a while). Blocking."""
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        for output in files:
            zf.write(output.path, f"{folder}/{output.path.name}")
