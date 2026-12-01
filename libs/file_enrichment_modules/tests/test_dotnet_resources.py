"""Every ResourceSet entry keeps its own hash (audit #104)."""

import hashlib
from types import SimpleNamespace

import dnfile
from file_enrichment_modules.dotnet.analyzer import process_resources


def _resource_set(entries: list[tuple[str | None, bytes | None]]) -> dnfile.resource.ResourceSet:
    rs = dnfile.resource.ResourceSet.__new__(dnfile.resource.ResourceSet)
    rs.entries = []
    for name, data in entries:
        entry = dnfile.resource.ResourceEntry()
        entry.name = name
        entry.data = data
        rs.entries.append(entry)
    return rs


def _assembly(*resources) -> SimpleNamespace:
    return SimpleNamespace(net=SimpleNamespace(resources=[SimpleNamespace(name=n, data=d) for n, d in resources]))


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_each_resource_set_entry_keyed_by_name():
    rs = _resource_set([("$this.Icon", b"icon"), ("config", b"secret=1"), ("empty", b""), ("missing", None)])
    result = process_resources(_assembly(("App.Form1.resources", rs), ("payload.bin", b"\x4d\x5a")))
    assert set(result) == {"App.Form1.resources/$this.Icon", "App.Form1.resources/config", "payload.bin"}
    assert result["App.Form1.resources/$this.Icon"]["sha256"] == sha256(b"icon")
    assert result["App.Form1.resources/config"]["sha256"] == sha256(b"secret=1")
    assert result["payload.bin"]["md5"] == hashlib.md5(b"\x4d\x5a").hexdigest()


def test_same_entry_name_in_two_sets_kept_apart():
    result = process_resources(
        _assembly(("A.resources", _resource_set([("x", b"1")])), ("B.resources", _resource_set([("x", b"2")])))
    )
    assert result["A.resources/x"]["sha256"] == sha256(b"1")
    assert result["B.resources/x"]["sha256"] == sha256(b"2")


def test_duplicate_and_unnamed_entries_are_not_dropped():
    rs = _resource_set([("dup", b"1"), ("dup", b"2"), (None, b"3")])
    result = process_resources(_assembly(("S.resources", rs)))
    assert result["S.resources/dup"]["sha256"] == sha256(b"1")
    assert result["S.resources/dup#2"]["sha256"] == sha256(b"2")
    assert result["S.resources/<entry 2>"]["sha256"] == sha256(b"3")


def test_empty_resource_set_and_unknown_data_are_skipped():
    assert process_resources(_assembly(("E.resources", _resource_set([])), ("odd", None))) == {}
