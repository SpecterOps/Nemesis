"""decompiler-service's settings (decompiler_service/settings.py)."""

import pytest
from common.env_hints import service_env_hints
from common.settings import SettingsError, load_settings
from decompiler_service.settings import PdbCacheSettings, RunSettings, Settings

NAMES = (
    "DECOMPILERS",
    "DECOMPILER_JOBS",
    "DECOMPILER_PDB_CACHE_DIR",
    "DECOMPILER_MAX_FUNCTION_MEMORY_MB",
    "SYMBOL_STORES",
)


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    for name in NAMES:
        monkeypatch.delenv(name, raising=False)


def test_defaults():
    s = load_settings(Settings)
    assert (s.decompilers, s.decompiler_max_concurrent, s.decompiler_timeout_seconds, s.decompiler_jobs) == (
        "kuna",
        1,
        1200,
        2,
    )
    assert s.decompiler_max_function_memory_mb is None and '"Microsoft"' in s.symbol_stores
    assert (s.decompiler_pdb_cache_dir, s.decompiler_pdb_cache_mb, s.kuna_path) == (
        "/var/cache/decompiler/pdb",
        4096,
        "/usr/local/bin/kuna",
    )


def test_an_empty_cache_dir_turns_the_cache_off(monkeypatch):
    monkeypatch.setenv("DECOMPILER_PDB_CACHE_DIR", "")
    assert load_settings(PdbCacheSettings).decompiler_pdb_cache_dir == ""


def test_an_optional_limit(monkeypatch):
    monkeypatch.setenv("DECOMPILER_MAX_FUNCTION_MEMORY_MB", "512")
    assert load_settings(RunSettings).decompiler_max_function_memory_mb == 512


@pytest.mark.parametrize(("name", "value"), [("DECOMPILER_JOBS", "0"), ("DECOMPILER_MAX_FUNCTION_MEMORY_MB", "big")])
def test_a_bad_value_names_its_variable(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(SettingsError, match=f"{name}='{value}'"):
        load_settings(Settings)


def test_mistyped_names():
    assert service_env_hints(Settings, {"DECOMPILER": "kuna", "SYMBOL_STORE": "[]"}) == [
        "DECOMPILER is not read: did you mean DECOMPILERS?",
        "SYMBOL_STORE is not read: did you mean SYMBOL_STORES?",
    ]
