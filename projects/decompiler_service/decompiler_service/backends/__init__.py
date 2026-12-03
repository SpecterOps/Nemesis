"""Decompiler backends: one class per decompiler; the registry exposes the configured, installed ones.

To add a decompiler (IDA, Binary Ninja, Ghidra headless...): implement DecompilerBackend in a module here, register it
in BACKEND_TYPES, install the tool in the image (or mount it, for licensed tools), and add its name to DECOMPILERS.
"""

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Protocol

from common.logger import get_logger
from common.models import DecompilationProgress, DecompilerOption
from common.settings import load_settings

from decompiler_service.settings import RunSettings

logger = get_logger(__name__)

BinaryFormat = Literal["pe", "elf", "macho"]
OutputKind = Literal["source", "header", "asm", "readme"]  # "source" is any language's code (.c, .rs)
# Called with how far a run is, whenever the backend learns more (it must not block: it only records the value)
ProgressCallback = Callable[[DecompilationProgress], None]


@dataclass(frozen=True)
class Limits:
    """Resource limits for one decompilation."""

    timeout_seconds: float
    jobs: int = 1
    max_function_seconds: int | None = None
    max_function_memory_mb: int | None = None


@dataclass(frozen=True)
class OutputFile:
    kind: OutputKind
    path: Path


@dataclass
class DecompileOutput:
    files: list[OutputFile]
    log: str = ""
    # The options as they took effect, when the backend resolves one ("auto" output language -> "c" or "rust")
    options_used: dict[str, str] | None = None


class DecompileError(Exception):
    """The decompiler ran and failed; `log` is what it printed (for the run's failure log)."""

    def __init__(self, message: str, log: str = "") -> None:
        super().__init__(message)
        self.log = log


@dataclass(frozen=True)
class BackendInfo:
    name: str
    display_name: str
    formats: tuple[BinaryFormat, ...]
    available: bool
    version: str | None = field(default=None)
    # The settings the Decompile dialog offers for this decompiler
    options: tuple[DecompilerOption, ...] = ()

    def as_json(self) -> dict:
        """GET /decompilers' entry (web_api's DecompilerInfo)."""
        return {
            "name": self.name,
            "display_name": self.display_name,
            "formats": list(self.formats),
            "available": self.available,
            "version": self.version,
            "options": [option.model_dump(mode="json") for option in self.options],
        }


class DecompilerBackend(Protocol):
    name: str
    display_name: str
    formats: frozenset[BinaryFormat]
    # Offered in the Decompile dialog; decompile() gets every one of them (defaults filled in)
    options: tuple[DecompilerOption, ...]

    def available(self) -> bool:
        """Whether the decompiler is installed and runnable."""
        ...

    def version(self) -> str | None: ...

    async def decompile(
        self,
        binary: Path,
        pdb: Path | None,
        out_dir: Path,
        limits: Limits,
        options: Mapping[str, str],
        on_progress: ProgressCallback | None = None,
    ) -> DecompileOutput:
        """Decompile `binary` into `out_dir`, applying `pdb` when given and the user's `options` (validated against
        `self.options`, defaults filled in); raise DecompileError on failure.

        A backend that can tell how far it is reports it through `on_progress` (optional: the run shows as running
        without counts otherwise).
        """
        ...


def _backend_types() -> Mapping[str, type]:
    from .kuna import KunaBackend

    return {"kuna": KunaBackend}


class Registry:
    def __init__(self, backends: Iterable[DecompilerBackend]) -> None:
        self._backends = {backend.name: backend for backend in backends}

    @classmethod
    def from_config(cls, names: str | None = None) -> "Registry":
        """Backends named in DECOMPILERS (comma-separated, default "kuna"); unknown names are logged and skipped."""
        types = _backend_types()
        backends: list[DecompilerBackend] = []
        for name in (names if names is not None else load_settings(RunSettings).decompilers).split(","):
            name = name.strip()
            if not name:
                continue
            if name not in types:
                logger.error("Unknown decompiler in DECOMPILERS, skipped", decompiler=name, known=sorted(types))
                continue
            backends.append(types[name]())
        return cls(backends)

    def get(self, name: str) -> DecompilerBackend | None:
        """The backend when it is configured and available."""
        backend = self._backends.get(name)
        return backend if backend is not None and backend.available() else None

    def describe(self) -> list[BackendInfo]:
        return [
            BackendInfo(
                name=b.name,
                display_name=b.display_name,
                formats=tuple(sorted(b.formats)),
                available=b.available(),
                version=b.version() if b.available() else None,
                options=b.options,
            )
            for b in self._backends.values()
        ]
