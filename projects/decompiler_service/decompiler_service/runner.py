"""One decompilation run: binary in, transforms out.

1. Symbols first (PE, when requested): reuse the PDB an earlier run resolved for this PE (its `pdb` transform, matched
   by GUID/age), otherwise query the symbol stores. An unresolved PDB is not an error.
2. Run the selected backend.
While it runs, the run's placeholder transform shows it as running, with its progress (progress.Heartbeat).
3. Upload the outputs and return the run's DecompilerEnrichmentResult: viewable .c/.h/.asm transforms, a downloadable
   zip, and the PDB used. A failed run returns one `decompilation` transform holding the run log.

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
)
from pydantic import ValidationError

from . import symbols
from .backends import BinaryFormat, DecompileError, DecompilerBackend, Limits, OutputKind, Registry
from .progress import Heartbeat

logger = get_logger(__name__)

PE_MODULE = "pe"  # the pe enrichment module's key: its results carry "codeview"
_OUTPUT_TRANSFORMS: dict[OutputKind, tuple[str, str]] = {
    "source": ("decompiled_source", "Decompiled source"),
    "header": ("decompiled_header", "Decompiled header"),
    "asm": ("disassembly", "Disassembly"),
}


class Storage(Protocol):
    def download(self, file_uuid: UUID, delete: bool = True) -> Any: ...
    def upload_file(self, file_path: str) -> UUID: ...


@dataclass(frozen=True)
class RunConfig:
    limits: Limits
    workdir: str | None = None


def safe_file_name(name: str) -> str:
    """A local file name for the binary (the decompiler names its outputs after it)."""
    cleaned = re.sub(r"[^A-Za-z0-9._+-]", "_", name.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]).lstrip(".")
    return cleaned[:120] or "binary"


async def _file_info(pool: asyncpg.Pool, object_id: UUID) -> asyncpg.Record | None:
    return await pool.fetchrow("SELECT file_name, magic_type FROM files_enriched WHERE object_id = $1", object_id)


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


async def _earlier_pdb(
    pool: asyncpg.Pool, object_id: UUID, codeview: CodeViewInfo | None
) -> DecompilerTransform | None:
    """The `pdb` transform an earlier run stored for this PE (matching the PE's GUID/age when it has one)."""
    rows = await pool.fetch(
        "SELECT transform_object_id, metadata FROM transforms WHERE object_id = $1 AND type = 'pdb'", object_id
    )
    for row in rows:
        try:
            meta = DecompilationMetadata.model_validate(
                json.loads(row["metadata"]) if isinstance(row["metadata"], str) else row["metadata"]
            )
        except (ValidationError, ValueError, TypeError):
            continue
        if codeview is None or (
            meta.symbols is not None and meta.symbols.guid == codeview.guid and meta.symbols.age == codeview.age
        ):
            return DecompilerTransform(type="pdb", object_id=row["transform_object_id"], metadata=meta)
    return None


class Runner:
    def __init__(self, pool: asyncpg.Pool, storage: Storage, registry: Registry, config: RunConfig) -> None:
        self.pool = pool
        self.storage = storage
        self.registry = registry
        self.config = config

    async def run(self, request: DecompileRequest) -> DecompilerEnrichmentResult:
        started = time.monotonic()
        name = request.decompiler
        with tempfile.TemporaryDirectory(prefix="decompile-", dir=self.config.workdir) as tmp:
            workdir = Path(tmp)
            info = await _file_info(self.pool, request.object_id)
            if info is None:
                raise LookupError(f"file {request.object_id} is not enriched yet")
            file_name = safe_file_name(info["file_name"] or str(request.object_id))

            backend = self.registry.get(name)
            if backend is None:
                return await self._failed(request, file_name, f"decompiler {name!r} is not available", "", workdir)
            fmt = binary_format(info["magic_type"])
            if fmt is None or fmt not in backend.formats:
                return await self._failed(
                    request, file_name, f"{name} does not decompile this file type ({info['magic_type']})", "", workdir
                )

            first_phase = "symbols" if fmt == "pe" and request.resolve_symbols else "decompiling"
            async with Heartbeat(self.pool, request, DecompilationProgress(phase=first_phase)) as heartbeat:
                binary = workdir / file_name
                await asyncio.to_thread(self._download, request.object_id, binary)

                pdb_path, pdb_transform, symbols_info = await self._symbols(request, fmt, workdir)

                heartbeat.update(DecompilationProgress(phase="decompiling"))
                out_dir = workdir / "out"
                out_dir.mkdir()
                try:
                    output = await backend.decompile(
                        binary, pdb_path, out_dir, self.config.limits, on_progress=heartbeat.update
                    )
                except DecompileError as e:
                    logger.warning("Decompilation failed", decompiler=name, object_id=request.object_id, error=str(e))
                    return await self._failed(request, file_name, str(e), e.log, workdir, pdb_transform, symbols_info)
                heartbeat.update(DecompilationProgress(phase="finalizing"))
                transforms = await asyncio.to_thread(
                    self._upload_outputs,
                    backend,
                    output.files,
                    out_dir,
                    file_name,
                    symbols_info,
                    time.monotonic() - started,
                )
            # The zip also becomes a file of its own, so it can be browsed in the File Viewer (ZIP Explorer)
            derived = [
                DerivedFile(object_id=t.object_id, path_suffix=t.metadata.file_name)
                for t in transforms
                if t.type == "decompilation"
            ]
            if pdb_transform is not None:
                transforms.append(pdb_transform)
            return DecompilerEnrichmentResult(
                object_id=request.object_id,
                module_name="decompiler",
                decompiler=name,
                status="completed",
                symbols=symbols_info,
                transforms=transforms,
                derived_files=derived,
            )

    def _download(self, object_id: UUID, dest: Path) -> None:
        temp = self.storage.download(object_id)
        try:
            shutil.copyfile(temp.name, dest)
        finally:
            temp.close()

    async def _symbols(
        self, request: DecompileRequest, fmt: BinaryFormat, workdir: Path
    ) -> tuple[Path | None, DecompilerTransform | None, DecompilerSymbols | None]:
        """(PDB to apply, the `pdb` transform to keep on the PE, what symbol resolution did)."""
        if fmt != "pe":
            return None, None, None
        codeview = await _codeview(self.pool, request.object_id)
        earlier = await _earlier_pdb(self.pool, request.object_id, codeview)
        if not request.resolve_symbols:
            # Not used, but kept: a re-run replaces this backend's transforms, which would otherwise delete it
            return None, earlier, DecompilerSymbols(requested=False)
        if codeview is None:
            return None, earlier, DecompilerSymbols(requested=True)
        base = DecompilerSymbols(requested=True, pdb_name=codeview.pdb_name, guid=codeview.guid, age=codeview.age)

        if earlier is not None:
            path = workdir / codeview.pdb_name
            await asyncio.to_thread(self._download, earlier.object_id, path)
            store = earlier.metadata.symbols.store if earlier.metadata.symbols else None
            return path, earlier, base.model_copy(update={"store": store, "reused": True})

        resolved = await symbols.resolve(self.pool, codeview, workdir / "symbols")
        if isinstance(resolved, symbols.Unresolved):
            logger.info("No PDB found", object_id=request.object_id, pdb=codeview.pdb_name, tried=resolved.tried)
            return None, None, base
        used = base.model_copy(update={"store": resolved.store})
        pdb_object_id = await asyncio.to_thread(self.storage.upload_file, str(resolved.path))
        transform = DecompilerTransform(
            type="pdb",
            object_id=pdb_object_id,
            metadata=DecompilationMetadata(
                decompiler=request.decompiler,
                status="completed",
                file_name=codeview.pdb_name,
                display_title="PDB symbols",
                offer_as_download=True,
                symbols=used,
            ),
        )
        return resolved.path, transform, used

    def _upload_outputs(
        self,
        backend: DecompilerBackend,
        files: list,
        out_dir: Path,
        file_name: str,
        symbols_info: DecompilerSymbols | None,
        duration: float,
    ) -> list[DecompilerTransform]:
        def meta(output_name: str, title: str, download: bool, viewable: bool) -> DecompilationMetadata:
            return DecompilationMetadata(
                decompiler=backend.name,
                status="completed",
                file_name=output_name,
                display_title=f"{title} ({backend.display_name})",
                offer_as_download=download,
                display_type_in_dashboard="monaco" if viewable else None,
                symbols=symbols_info,
                duration_s=round(duration, 2),
            )

        transforms = []
        for output in files:
            if output.kind not in _OUTPUT_TRANSFORMS:
                continue
            transform_type, title = _OUTPUT_TRANSFORMS[output.kind]
            object_id = self.storage.upload_file(str(output.path))
            transforms.append(
                DecompilerTransform(
                    type=transform_type,  # pyright: ignore[reportArgumentType]
                    object_id=object_id,
                    metadata=meta(f"{file_name}{output.path.suffix}", title, False, True),
                )
            )
        archive = out_dir.parent / f"{file_name}.{backend.name}.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
            for output in files:
                zf.write(output.path, f"{file_name}.{backend.name}/{output.path.name}")
        transforms.append(
            DecompilerTransform(
                type="decompilation",
                object_id=self.storage.upload_file(str(archive)),
                metadata=meta(archive.name, "Decompilation", True, False),
            )
        )
        return transforms

    async def _failed(
        self,
        request: DecompileRequest,
        file_name: str,
        error: str,
        log: str,
        workdir: Path,
        pdb_transform: DecompilerTransform | None = None,
        symbols_info: DecompilerSymbols | None = None,
    ) -> DecompilerEnrichmentResult:
        """A failed run: one `decompilation` transform with the run log (plus the PDB transform to keep)."""
        log_path = workdir / f"{file_name}.{request.decompiler}.log"
        log_path.write_text(f"Decompilation with {request.decompiler} failed: {error}\n\n{log}", encoding="utf-8")
        object_id = await asyncio.to_thread(self.storage.upload_file, str(log_path))
        transforms = [
            DecompilerTransform(
                type="decompilation",
                object_id=object_id,
                metadata=DecompilationMetadata(
                    decompiler=request.decompiler,
                    status="failed",
                    file_name=log_path.name,
                    display_title=f"Decompilation failed ({request.decompiler})",
                    offer_as_download=True,
                    symbols=symbols_info,
                    error=error[:2000],
                ),
            )
        ]
        if pdb_transform is not None:
            transforms.append(pdb_transform)
        return DecompilerEnrichmentResult(
            object_id=request.object_id,
            module_name="decompiler",
            decompiler=request.decompiler,
            status="failed",
            error=error[:2000],
            symbols=symbols_info,
            transforms=transforms,
        )
