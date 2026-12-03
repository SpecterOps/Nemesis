"""Encrypted Office documents office2john cannot hash still produce a finding (audit #67).

Encrypted inputs are made here with msoffcrypto from a synthetic docx.
"""

import io
import zipfile
from types import SimpleNamespace
from unittest.mock import patch

import msoffcrypto
import pytest
from file_enrichment_modules.office_doc import parsing
from file_enrichment_modules.office_doc.analyzer import OfficeAnalyzer, create_encryption_finding

from tests.harness import FileEnrichedFactory, ModuleTestHarness


def plain_docx() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>',
        )
        zf.writestr("word/document.xml", "<w:document/>")
    return buf.getvalue()


@pytest.fixture(scope="module")
def encrypted_sha512() -> bytes:
    out = io.BytesIO()
    msoffcrypto.OfficeFile(io.BytesIO(plain_docx())).encrypt("Passw0rd!", out)
    return out.getvalue()


@pytest.fixture(scope="module")
def encrypted_sha256(encrypted_sha512) -> bytes:
    # Same length, so the EncryptionInfo stream stays valid; office2john has no SHA-256 agile support.
    data = encrypted_sha512.replace(b'hashAlgorithm="SHA512"', b'hashAlgorithm="SHA256"')
    assert data != encrypted_sha512
    return data


def write(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


def test_sha512_agile_yields_hash(tmp_path, encrypted_sha512):
    is_encrypted, enc_hash = parsing.check_encryption(write(tmp_path, "a.docx", encrypted_sha512))
    assert is_encrypted is True
    assert enc_hash.startswith("$office$*2013*")


def test_sha256_agile_is_encrypted_without_hash(tmp_path, encrypted_sha256):
    path = write(tmp_path, "b.docx", encrypted_sha256)
    assert parsing.check_encryption(path) == (True, None)
    parsed = parsing.parse_office_file(path)
    assert parsed["is_encrypted"] is True
    assert parsed["encryption_hash"] is None


def test_hash_extraction_error_still_encrypted(tmp_path, encrypted_sha512):
    path = write(tmp_path, "c.docx", encrypted_sha512)
    with patch.object(parsing, "extract_file_encryption_hash", side_effect=RuntimeError("boom")):
        assert parsing.check_encryption(path) == (True, None)
    with patch.object(parsing, "extract_file_encryption_hash", return_value="XOR obfuscation detected"):
        assert parsing.check_encryption(path) == (True, None)


def test_unencrypted_docx_not_encrypted(tmp_path):
    assert parsing.check_encryption(write(tmp_path, "d.docx", plain_docx())) == (False, None)


def test_finding_without_hash_says_unavailable():
    file_enriched = FileEnrichedFactory.create_office_file(file_name="x.docx")
    finding = create_encryption_finding(SimpleNamespace(**file_enriched), None, "office_analyzer")
    assert finding.finding_name == "encrypted_office_document"
    assert finding.raw_data == {"encryption_hash": None, "hash_available": False}
    assert "hash unavailable" in finding.data[0].metadata["summary"]


async def process(tmp_path, data: bytes):
    harness = ModuleTestHarness()
    harness.register_file(
        "office", write(tmp_path, "enc.docx", data), FileEnrichedFactory.create_office_file(file_name="enc.docx")
    )
    async with harness.create_module(OfficeAnalyzer) as module:
        return await module.process("office")


@pytest.mark.asyncio
async def test_analyzer_emits_finding_without_hash(tmp_path, encrypted_sha256):
    result = await process(tmp_path, encrypted_sha256)
    assert [f.finding_name for f in result.findings] == ["encrypted_office_document"]
    assert result.findings[0].raw_data["hash_available"] is False


@pytest.mark.asyncio
async def test_analyzer_emits_finding_with_hash(tmp_path, encrypted_sha512):
    result = await process(tmp_path, encrypted_sha512)
    [finding] = result.findings
    assert finding.raw_data["encryption_hash"].startswith("$office$*2013*")
    assert finding.raw_data["hash_available"] is True


@pytest.mark.asyncio
async def test_analyzer_no_finding_for_plain_docx(tmp_path):
    result = await process(tmp_path, plain_docx())
    assert not result.findings
