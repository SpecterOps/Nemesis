"""CodeView (RSDS) extraction: the PDB fingerprint symbol stores index a PE by."""

import lief
import pytest
from common.models import CodeViewInfo
from file_enrichment_modules.pe.analyzer import codeview_info


def _entry(filename: str, age: int = 1, signature: list[int] | None = None) -> lief.PE.CodeViewPDB:
    entry = lief.PE.CodeViewPDB(filename)
    entry.age = age
    entry.signature = signature if signature is not None else list(range(16))
    return entry


def test_rsds_record_gives_the_symbol_key():
    info = codeview_info(_entry("C:\\build\\obj\\Prog.pdb", age=0x1A))
    # GUID text form 03020100-0504-0706-0809-0a0b0c0d0e0f -> 32 uppercase hex digits; age in uppercase hex
    assert info == {
        "guid": "030201000504070608090A0B0C0D0E0F",
        "age": 26,
        "pdb_name": "Prog.pdb",
        "symbol_key": "Prog.pdb/030201000504070608090A0B0C0D0E0F1A/Prog.pdb",
    }
    assert CodeViewInfo.model_validate(info).symbol_key == info["symbol_key"]


@pytest.mark.parametrize(
    ("recorded", "name"),
    [
        ("/home/dev/obj/Release/net6.0/GadgetLib.pdb", "GadgetLib.pdb"),
        ("relative\\path/Mixed.PDB", "Mixed.PDB"),
        ("plain.pdb", "plain.pdb"),
    ],
)
def test_only_the_base_name_is_kept(recorded, name):
    assert codeview_info(_entry(recorded))["pdb_name"] == name


@pytest.mark.parametrize("recorded", ["", "C:\\build\\", "notes.txt", "C:\\x\\..pdb", "C:\\x\\a\x01b.pdb"])
def test_unusable_names_keep_the_fingerprint_without_a_key(recorded):
    info = codeview_info(_entry(recorded))
    assert info is not None and info["pdb_name"] is None and info["symbol_key"] is None
    assert len(info["guid"]) == 32


def test_other_debug_entries_are_ignored():
    assert codeview_info(lief.PE.Debug()) is None
    assert codeview_info(object()) is None


@pytest.mark.parametrize(
    "bad",
    [
        {"pdb_name": "../evil.pdb"},
        {"pdb_name": "a/b.pdb"},
        {"guid": "030201000504070608090a0b0c0d0e0f"},  # lowercase
        {"guid": "XYZ"},
        {"symbol_key": "Prog.pdb/0000/Prog.pdb"},
        {"age": -1},
    ],
)
def test_codeview_model_rejects_tampered_values(bad):
    info = codeview_info(_entry("Prog.pdb", age=2)) | bad
    with pytest.raises(ValueError):
        CodeViewInfo.model_validate(info)
