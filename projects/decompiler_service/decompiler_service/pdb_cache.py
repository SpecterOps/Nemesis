"""The decompiler service's own cache of PDBs downloaded from symbol stores.

PDBs from symbol servers are never stored in Nemesis (no transform, no object in storage): the service keeps them on
its own disk, in the SYMSRV layout (`<pdb_name>/<GUID><AGE>/<pdb_name>`), so a re-run of the same build doesn't query
the stores again. The cache is bounded (DECOMPILER_PDB_CACHE_MB); the least recently used PDBs are evicted first.
"""

import os
import shutil
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from common.logger import get_logger
from common.models import CodeViewInfo
from common.settings import load_settings

from decompiler_service.settings import PdbCacheSettings

from .symbols import MSF7_MAGIC

logger = get_logger(__name__)

STORE_FILE = "store"  # next to the PDB: the store it came from


@dataclass(frozen=True)
class CachedPdb:
    path: Path
    store: str


class PdbCache:
    def __init__(self, root: Path | None, max_bytes: int, in_use_seconds: float = 0) -> None:
        """A cache in `root` holding at most `max_bytes` of PDBs; disabled when `root` is None or `max_bytes` is 0.

        A PDB used within `in_use_seconds` (the longest a run takes) is never evicted: a run may still be reading it.
        """
        self.root = root
        self.max_bytes = max_bytes
        self.in_use_seconds = in_use_seconds
        if self.enabled:
            assert root is not None
            root.mkdir(parents=True, exist_ok=True)

    @classmethod
    def from_env(cls) -> "PdbCache":
        settings = load_settings(PdbCacheSettings)
        root = settings.decompiler_pdb_cache_dir
        max_mb = settings.decompiler_pdb_cache_mb
        run_seconds = settings.decompiler_timeout_seconds
        return cls(Path(root) if root else None, max_mb * 1024 * 1024, in_use_seconds=run_seconds)

    @property
    def enabled(self) -> bool:
        return self.root is not None and self.max_bytes > 0

    def _dir(self, codeview: CodeViewInfo) -> Path:
        assert self.root is not None
        # pdb_name, GUID and age are validated (one file name, hex), so this stays inside the cache
        return self.root / codeview.pdb_name / f"{codeview.guid}{codeview.age:X}"

    def get(self, codeview: CodeViewInfo) -> CachedPdb | None:
        """The cached PDB of this build, marked as just used; None when not cached (or unreadable)."""
        if not self.enabled:
            return None
        entry = self._dir(codeview)
        path = entry / codeview.pdb_name
        try:
            with path.open("rb") as f:
                if f.read(len(MSF7_MAGIC)) != MSF7_MAGIC:
                    raise ValueError("not an MSF 7 PDB")
            store = (entry / STORE_FILE).read_text(encoding="utf-8").strip() or "cache"
            os.utime(path)  # most recently used: evicted last
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as e:
            logger.warning("Dropping an unreadable cached PDB", pdb=codeview.pdb_name, error=str(e))
            shutil.rmtree(entry, ignore_errors=True)
            return None
        return CachedPdb(path, store)

    def put(self, codeview: CodeViewInfo, pdb: Path, store: str) -> Path:
        """Move a downloaded PDB into the cache and return where it is now (`pdb` itself when the cache is off or the
        PDB alone is larger than the cache). Evicts the least recently used PDBs to stay within the limit."""
        if not self.enabled:
            return pdb
        size = pdb.stat().st_size
        if size > self.max_bytes:
            return pdb
        entry = self._dir(codeview)
        entry.mkdir(parents=True, exist_ok=True)
        (entry / STORE_FILE).write_text(store, encoding="utf-8")
        target = entry / codeview.pdb_name
        partial = entry / f".{uuid.uuid4().hex}.partial"  # then renamed: a concurrent reader never sees half a PDB
        shutil.copyfile(pdb, partial)
        os.replace(partial, target)
        self.evict(keep=target)
        return target

    def evict(self, keep: Path | None = None) -> None:
        """Remove the least recently used PDBs until the cache fits its limit (never `keep`, the one just added, nor one
        a run may still be reading)."""
        if not self.enabled:
            return
        assert self.root is not None
        pdbs = []
        for path in self.root.glob("*/*/*"):
            if path.name == STORE_FILE or path.name.startswith("."):
                continue
            try:
                stat = path.stat()
            except FileNotFoundError:
                continue
            pdbs.append((stat.st_mtime, stat.st_size, path))
        total = sum(size for _, size, _ in pdbs)
        in_use_since = time.time() - self.in_use_seconds
        for used, size, path in sorted(pdbs):
            if total <= self.max_bytes:
                break
            if path == keep or used > in_use_since:
                continue
            shutil.rmtree(path.parent, ignore_errors=True)
            total -= size
            logger.info("Evicted a cached PDB", pdb=path.name)
        # Folders of evicted builds
        for folder in self.root.iterdir():
            if folder.is_dir() and not any(folder.iterdir()):
                folder.rmdir()
