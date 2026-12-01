"""The service's own PDB cache (PDBs from symbol stores are never stored in Nemesis)."""

import os
import time

from common.models import CodeViewInfo
from decompiler_service.pdb_cache import STORE_FILE, PdbCache
from decompiler_service.symbols import MSF7_MAGIC

GUID = "030201000504070608090A0B0C0D0E0F"


def codeview(name="Gadget.pdb", age=1):
    return CodeViewInfo(guid=GUID, age=age, pdb_name=name, symbol_key=f"{name}/{GUID}{age:X}/{name}")


def pdb(tmp_path, name="Gadget.pdb", size=100):
    path = tmp_path / "dl" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(MSF7_MAGIC + b"x" * (size - len(MSF7_MAGIC)))
    return path


def age_by(path, seconds):
    t = time.time() - seconds
    os.utime(path, (t, t))


def test_put_then_get(tmp_path):
    cache = PdbCache(tmp_path / "c", 10_000)
    assert cache.get(codeview()) is None
    stored = cache.put(codeview(), pdb(tmp_path), "Microsoft")
    # The SYMSRV layout, with the store it came from
    assert stored == tmp_path / "c" / "Gadget.pdb" / f"{GUID}1" / "Gadget.pdb"
    assert (stored.parent / STORE_FILE).read_text() == "Microsoft"
    hit = cache.get(codeview())
    assert hit is not None and (hit.path, hit.store) == (stored, "Microsoft")
    assert cache.get(codeview(age=2)) is None  # another build
    assert not list(stored.parent.glob(".*.partial"))


def test_get_marks_the_pdb_as_just_used(tmp_path):
    cache = PdbCache(tmp_path / "c", 10_000)
    stored = cache.put(codeview(), pdb(tmp_path), "S")
    age_by(stored, 3600)
    cache.get(codeview())
    assert time.time() - stored.stat().st_mtime < 60


def test_least_recently_used_is_evicted_first(tmp_path):
    cache = PdbCache(tmp_path / "c", 250)
    a = cache.put(codeview("A.pdb"), pdb(tmp_path, "A.pdb"), "S")
    b = cache.put(codeview("B.pdb"), pdb(tmp_path, "B.pdb"), "S")
    age_by(a, 200)
    age_by(b, 100)
    cache.get(codeview("A.pdb"))  # A used again: B is now the least recently used
    c = cache.put(codeview("C.pdb"), pdb(tmp_path, "C.pdb"), "S")
    assert a.exists() and c.exists() and not b.exists()
    assert not (tmp_path / "c" / "B.pdb").exists()  # its folders go too


def test_a_pdb_a_run_may_still_read_is_kept(tmp_path):
    cache = PdbCache(tmp_path / "c", 150, in_use_seconds=600)
    a = cache.put(codeview("A.pdb"), pdb(tmp_path, "A.pdb"), "S")  # just used
    b = cache.put(codeview("B.pdb"), pdb(tmp_path, "B.pdb"), "S")
    assert a.exists() and b.exists()  # over the limit for now, rather than pulling A from under a run
    age_by(a, 3600)
    cache.put(codeview("C.pdb"), pdb(tmp_path, "C.pdb"), "S")
    assert not a.exists()


def test_a_pdb_larger_than_the_cache_is_not_cached(tmp_path):
    cache = PdbCache(tmp_path / "c", 50)
    downloaded = pdb(tmp_path, size=100)
    assert cache.put(codeview(), downloaded, "S") == downloaded
    assert cache.get(codeview()) is None


def test_a_corrupt_entry_is_dropped(tmp_path):
    cache = PdbCache(tmp_path / "c", 10_000)
    stored = cache.put(codeview(), pdb(tmp_path), "S")
    stored.write_bytes(b"not a pdb")
    assert cache.get(codeview()) is None
    assert not stored.parent.exists()


def test_disabled_cache(tmp_path):
    for cache in (PdbCache(None, 10_000), PdbCache(tmp_path / "c", 0)):
        downloaded = pdb(tmp_path)
        assert cache.put(codeview(), downloaded, "S") == downloaded
        assert cache.get(codeview()) is None
    assert not (tmp_path / "c").exists()


def test_from_env(monkeypatch, tmp_path):
    monkeypatch.setenv("DECOMPILER_PDB_CACHE_DIR", str(tmp_path / "c"))
    monkeypatch.setenv("DECOMPILER_PDB_CACHE_MB", "2")
    monkeypatch.setenv("DECOMPILER_TIMEOUT_SECONDS", "90")
    cache = PdbCache.from_env()
    assert (cache.root, cache.max_bytes, cache.in_use_seconds, cache.enabled) == (tmp_path / "c", 2 << 20, 90, True)
    monkeypatch.setenv("DECOMPILER_PDB_CACHE_MB", "0")
    assert PdbCache.from_env().enabled is False
