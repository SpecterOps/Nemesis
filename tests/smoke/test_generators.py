"""Offline checks that the synthetic generators produce what the smoke tests expect.

These run without a Nemesis stack. The parser-based checks need the enrichment modules' dependencies (run them with
libs/file_enrichment_modules/.venv) and are skipped when those aren't importable.
"""

import io
import zipfile

import generators as gen
import pytest


def test_zip_encrypted_members_flagged_and_decryptable():
    data = gen.build_zip_with_encrypted_members({"plain.txt": b"hello"}, {"secret.txt": b"top secret"}, password=b"pw")
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        infos = {i.filename: i for i in zf.infolist()}
        assert infos["plain.txt"].flag_bits & 0x1 == 0
        assert infos["secret.txt"].flag_bits & 0x1 == 0x1
        assert zf.read("plain.txt") == b"hello"
        assert zf.read("secret.txt", pwd=b"pw") == b"top secret"
        with pytest.raises(RuntimeError):
            zf.read("secret.txt", pwd=b"wrong")


def test_nested_zips_depth():
    data = gen.build_nested_zips(3, leaf_name="leaf.txt")
    names = []
    for _ in range(3):
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            inner = [n for n in zf.namelist() if not n.startswith("marker")]
            assert len(inner) == 1
            names.append(inner[0])
            data = zf.read(inner[0])
    assert names == ["level1.zip", "level2.zip", "leaf.txt"]


def test_ovba_compression_roundtrip():
    olevba = pytest.importorskip("oletools.olevba")
    payload = bytes(range(256)) * 30  # spans two chunks
    assert olevba.decompress_stream(bytearray(gen.ovba_compress(payload))) == payload


def test_vba_project_parsed_by_olevba():
    olevba = pytest.importorskip("oletools.olevba")
    parser = olevba.VBA_Parser("vbaProject.bin", data=gen.build_vba_project())
    try:
        assert parser.detect_vba_macros()
        macros = list(parser.extract_macros())
    finally:
        parser.close()
    assert len(macros) == 1
    _, stream_path, _vba_filename, code = macros[0]
    assert stream_path == "VBA/Module1"
    assert "Sub AutoOpen()" in code


def test_docm_parsed_by_office_module():
    parsing = pytest.importorskip("file_enrichment_modules.office_doc.parsing")
    data = gen.build_docm_without_core_xml()
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        assert "docProps/core.xml" not in zf.namelist()
        assert zf.namelist()[-1] == "[Content_Types].xml"
    result = _parse_file(parsing.parse_office_file, data)
    assert "error" not in result
    assert result["has_macros"] is True
    assert "AutoOpen" in result["macros"][0]["vba_code"]


def test_encrypted_docx_detected_by_office_module():
    parsing = pytest.importorskip("file_enrichment_modules.office_doc.parsing")
    pytest.importorskip("msoffcrypto")
    result = _parse_file(parsing.parse_office_file, gen.build_encrypted_docx())
    assert result["is_encrypted"] is True
    assert result["encryption_hash"].startswith("$office$")


def test_encrypted_pdf_opens_with_password():
    fitz = pytest.importorskip("fitz")
    doc = fitz.open(stream=gen.build_encrypted_pdf(user_password=b"smoke"), filetype="pdf")
    assert doc.needs_pass
    assert not doc.authenticate("wrong")
    assert doc.authenticate("smoke")
    assert doc.page_count == 1


def test_encrypted_pdf_hash_extracted():
    parsing = pytest.importorskip("file_enrichment_modules.pdf.parsing")
    result = _parse_file(parsing.parse_pdf_file, gen.build_encrypted_pdf())
    assert result["encryption_hash"].startswith("$pdf$1*2*40*-44*")


@pytest.mark.parametrize(
    ("builder", "fmt", "major", "hash_prefix"),
    [
        (gen.build_kdb, "KeePass 1.x (KDB)", 3, "$keepass$*1*"),
        (gen.build_kdbx3, "KeePass 2.x (KDBX)", 3, "$keepass$*2*"),
        (gen.build_kdbx4, "KeePass 2.x (KDBX)", 4, "$keepass$*4*"),
    ],
)
def test_keepass_headers_parsed(builder, fmt, major, hash_prefix):
    analyzer = pytest.importorskip("file_enrichment_modules.kdbx.analyzer")
    result = _parse_file(analyzer.parse_kdbx_file, builder())
    assert "error" not in result
    assert result["format"] == fmt
    assert result["major_version"] == major
    assert hash_prefix in result["encryption_hash"]


@pytest.mark.parametrize("dotnet", [False, True])
def test_pe_dotnet_detection(dotnet):
    analyzer = pytest.importorskip("file_enrichment_modules.pe.analyzer")
    result = _parse_file(analyzer.parse_pe_file, gen.build_pe(dotnet=dotnet))
    assert "error" not in result
    assert result["general_info"]["is_64"] is True
    assert result["general_info"]["is_dotnet"] is dotnet
    if dotnet:
        assert result["dotnet"]["metadata_version"] == "v4.0.30319"


def test_yara_rule_matches_only_its_marker():
    yara_x = pytest.importorskip("yara_x")
    marker = gen.build_yara_marker(b"NSMK" + b"12345678")
    rules = yara_x.compile(gen.condition_only_yara_rule("smoke_rule", marker))
    assert len(rules.scan(marker).matching_rules) == 1
    assert len(rules.scan(gen.build_yara_marker(b"NSMK" + b"87654321")).matching_rules) == 0
    assert len(rules.scan(marker + b"\0").matching_rules) == 0


def test_dpapi_signature_at_end():
    data = gen.build_text_ending_in_dpapi_signature(1000)
    assert data.endswith(gen.DPAPI_B64_SIGNATURE)
    assert len(data) == 1000 + len(gen.DPAPI_B64_SIGNATURE)


def _parse_file(func, data: bytes):
    import tempfile

    with tempfile.NamedTemporaryFile(suffix=".bin") as f:
        f.write(data)
        f.flush()
        return func(f.name)
