"""decompiler-service's settings (environment variables). The run limits are read once at import (a bad value stops
the service, naming the variable); the PDB cache, symbol and kuna settings when used. The lifespan logs hints for
mistyped names."""

from typing import Annotated

from common.settings import (
    DaprSettings,
    DbPoolSettings,
    LoggingSettings,
    PositiveInt,
    ServiceSettings,
    StorageSettings,
    TracingSettings,
    cached_settings,
)
from pydantic import Field
from pydantic_settings import SettingsConfigDict


class RunSettings(ServiceSettings):
    decompilers: str = "kuna"  # comma-separated backends to offer
    decompiler_max_concurrent: PositiveInt = 1  # runs at a time (more requests wait in the queue)
    decompiler_timeout_seconds: Annotated[float, Field(gt=0)] = 1200
    decompiler_jobs: PositiveInt = 2  # decompiler worker processes per run
    decompiler_max_function_seconds: PositiveInt = 60
    decompiler_max_function_memory_mb: PositiveInt | None = None  # unset: kuna follows the cgroup limit
    decompiler_workdir: str | None = None


class PdbCacheSettings(ServiceSettings):
    # An empty DECOMPILER_PDB_CACHE_DIR turns the cache off, so empty is a value here
    model_config = SettingsConfigDict(env_ignore_empty=False)

    decompiler_pdb_cache_dir: str = "/var/cache/decompiler/pdb"
    decompiler_pdb_cache_mb: Annotated[int, Field(ge=0)] = 4096  # 0: no cache
    decompiler_timeout_seconds: Annotated[float, Field(gt=0)] = 1200  # a PDB used within this is never evicted


class SymbolSettings(ServiceSettings):
    symbol_max_pdb_mb: PositiveInt = 1024
    # JSON list of stores to seed (parsed by symbols.seed_stores); empty or "[]": none
    symbol_stores: str = (
        '[{"name": "Microsoft", "url": "https://msdl.microsoft.com/download/symbols", "enabled": true, "priority": 10}]'
    )


class KunaSettings(ServiceSettings):
    kuna_path: str = "/usr/local/bin/kuna"


class Settings(
    LoggingSettings,
    TracingSettings,
    DaprSettings,
    DbPoolSettings,
    StorageSettings,
    RunSettings,
    SymbolSettings,
    KunaSettings,
):
    decompiler_pdb_cache_dir: str = "/var/cache/decompiler/pdb"
    decompiler_pdb_cache_mb: Annotated[int, Field(ge=0)] = 4096


def get_settings() -> Settings:
    return cached_settings(Settings)
