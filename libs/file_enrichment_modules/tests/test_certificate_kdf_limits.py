"""Tests for the certificate module's KDF cost checks, file size cap and off-loop processing."""

import datetime
import os
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from uuid import uuid4

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import BestAvailableEncryption, PrivateFormat, pkcs12
from cryptography.x509.oid import NameOID
from file_enrichment_modules.certificate import analyzer as analyzer_module
from file_enrichment_modules.certificate import parsing
from file_enrichment_modules.certificate.analyzer import CertificateAnalyzer
from file_enrichment_modules.certificate.kdf_limits import (
    Asn1Error,
    check_kdf_limits,
    pem_kdf_cost,
    pkcs12_kdf_cost,
)
from file_enrichment_modules.isolation import IsolatedCallError

from tests.harness import TEST_PROJECT_ID

FIXTURES_DIR = os.path.join(os.path.dirname(__file__), "fixtures", "test_files")
HUGE = 2**31 - 1
LIMIT = 1_000_000
SCRYPT_LIMIT = 2**20

# --- minimal DER encoder for hand-crafted inputs -------------------------------------------------


def tlv(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        length = bytes([n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + content


def seq(*items: bytes) -> bytes:
    return tlv(0x30, b"".join(items))


def integer(value: int) -> bytes:
    return tlv(0x02, value.to_bytes((value.bit_length() + 8) // 8, "big", signed=True))


def octets(value: bytes) -> bytes:
    return tlv(0x04, value)


def explicit0(content: bytes) -> bytes:
    return tlv(0xA0, content)


def oid(dotted: str) -> bytes:
    arcs = [int(a) for a in dotted.split(".")]
    out = bytearray([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        out += bytes(reversed(chunk))
    return tlv(0x06, bytes(out))


def pbes2_epki(iterations: int) -> bytes:
    """EncryptedPrivateKeyInfo using PBES2 / PBKDF2 / AES-256-CBC (ciphertext is junk)."""
    pbkdf2 = seq(oid("1.2.840.113549.1.5.12"), seq(octets(b"s" * 8), integer(iterations)))
    aes = seq(oid("2.16.840.1.101.3.4.1.42"), octets(b"i" * 16))
    return seq(seq(oid("1.2.840.113549.1.5.13"), seq(pbkdf2, aes)), octets(b"c" * 48))


def scrypt_epki(n: int, r: int, p: int) -> bytes:
    kdf = seq(oid("1.3.6.1.4.1.11591.4.11"), seq(octets(b"s" * 8), integer(n), integer(r), integer(p)))
    aes = seq(oid("2.16.840.1.101.3.4.1.42"), octets(b"i" * 16))
    return seq(seq(oid("1.2.840.113549.1.5.13"), seq(kdf, aes)), octets(b"c" * 48))


def to_pem(der: bytes) -> bytes:
    import base64

    body = base64.encodebytes(der)
    return b"-----BEGIN ENCRYPTED PRIVATE KEY-----\n" + body + b"-----END ENCRYPTED PRIVATE KEY-----\n"


def pfx(mac_iterations: int | None = None, key_bag_iterations: int | None = None) -> bytes:
    """Hand-crafted PFX with an optional shrouded key bag and optional MacData."""
    bags = []
    if key_bag_iterations is not None:
        bags.append(seq(oid("1.2.840.113549.1.12.10.1.2"), explicit0(pbes2_epki(key_bag_iterations))))
    safe_contents = seq(*bags)
    auth_safe = seq(seq(oid("1.2.840.113549.1.7.1"), explicit0(octets(safe_contents))))
    content_info = seq(oid("1.2.840.113549.1.7.1"), explicit0(octets(auth_safe)))
    parts = [integer(3), content_info]
    if mac_iterations is not None:
        digest_info = seq(seq(oid("1.3.14.3.2.26"), tlv(0x05, b"")), octets(b"m" * 20))
        parts.append(seq(digest_info, octets(b"salt" * 2), integer(mac_iterations)))
    return seq(*parts)


def replace_mac_iterations(pfx_der: bytes, iterations: int) -> bytes:
    """Re-encode a real PFX with a different MacData iteration count."""

    def read_tlv(data: bytes, pos: int) -> tuple[bytes, int]:
        start = pos
        pos += 1
        lb = data[pos]
        pos += 1
        if lb & 0x80:
            n = lb & 0x7F
            length = int.from_bytes(data[pos : pos + n], "big")
            pos += n
        else:
            length = lb
        return data[start : pos + length], pos

    def children(element: bytes) -> list[bytes]:
        _, pos = read_tlv(element, 0)
        out = []
        while pos < len(element):
            child, _ = read_tlv(element, pos)
            out.append(child)
            pos += len(child)
        return out

    version, auth_safe, mac_data = children(pfx_der)
    digest_info, salt, _ = children(mac_data)
    return seq(version, auth_safe, seq(digest_info, salt, integer(iterations)))


def make_key_and_cert():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "kdf-test")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return key, cert


def get_analyzer() -> CertificateAnalyzer:
    with patch("file_enrichment_modules.certificate.analyzer.StorageMinio"):
        return CertificateAnalyzer()


def write(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


# --- kdf_limits ----------------------------------------------------------------------------------


class TestKdfCostParsing:
    @pytest.mark.parametrize(
        ("fixture", "expected"),
        [
            ("cert_with_san.pfx", 2048),
            ("cert_encrypted_unknown_pass.pfx", 2048),
            ("pfx_enc_aes.pfx", 2000),
            ("pfx_enc_tripledes.pfx", 2000),
        ],
    )
    def test_real_pfx_iterations(self, fixture, expected):
        with open(os.path.join(FIXTURES_DIR, fixture), "rb") as f:
            data = f.read()
        cost = pkcs12_kdf_cost(data)
        assert cost.max_iterations == expected
        assert any(item.startswith("MAC") for item in cost.found)
        assert check_kdf_limits(data, True, LIMIT, SCRYPT_LIMIT).allowed

    def test_cryptography_built_pfx(self):
        key, cert = make_key_and_cert()
        enc = PrivateFormat.PKCS12.encryption_builder().kdf_rounds(50_000).hmac_hash(hashes.SHA256()).build(b"pw")
        data = pkcs12.serialize_key_and_certificates(b"x", key, cert, None, enc)
        assert pkcs12_kdf_cost(data).max_iterations == 50_000

    def test_huge_mac_iterations_detected(self):
        assert pkcs12_kdf_cost(pfx(mac_iterations=HUGE)).max_iterations == HUGE
        check = check_kdf_limits(pfx(mac_iterations=HUGE), True, LIMIT, SCRYPT_LIMIT)
        assert not check.allowed
        assert str(HUGE) in check.reason

    def test_huge_shrouded_key_bag_iterations_detected(self):
        data = pfx(mac_iterations=2048, key_bag_iterations=HUGE)
        cost = pkcs12_kdf_cost(data)
        assert cost.max_iterations == HUGE
        assert not check_kdf_limits(data, True, LIMIT, SCRYPT_LIMIT).allowed

    def test_missing_mac_iterations_defaults_to_one(self):
        digest_info = seq(seq(oid("1.3.14.3.2.26"), tlv(0x05, b"")), octets(b"m" * 20))
        data = seq(
            integer(3), seq(oid("1.2.840.113549.1.7.1"), explicit0(octets(seq()))), seq(digest_info, octets(b"s"))
        )
        assert pkcs12_kdf_cost(data).max_iterations == 1

    def test_indefinite_length_ber_pfx(self):
        # Same as pfx(), but the outer SEQUENCE uses BER indefinite length
        inner = pfx(mac_iterations=HUGE, key_bag_iterations=10)
        header_len = 2 + (inner[1] & 0x7F if inner[1] & 0x80 else 0)
        content = inner[header_len:]
        ber = b"\x30\x80" + content + b"\x00\x00"
        assert pkcs12_kdf_cost(ber).max_iterations == HUGE

    @pytest.mark.parametrize(
        "data",
        [b"", b"not asn1 at all", b"\x30\x84\xff\xff\xff\xff", b"\x30" * 5000, seq(integer(3)), b"\x02\x01\x03"],
    )
    def test_malformed_pfx_fails_closed(self, data):
        with pytest.raises((Asn1Error, RecursionError)):
            pkcs12_kdf_cost(data)
        check = check_kdf_limits(data, True, LIMIT, SCRYPT_LIMIT)
        assert not check.allowed
        assert "could not parse" in check.reason

    def test_deep_nesting_rejected(self):
        data = b""
        for _ in range(200):
            data = seq(data)
        assert not check_kdf_limits(data, True, LIMIT, SCRYPT_LIMIT).allowed

    def test_negative_iterations_rejected(self):
        assert not check_kdf_limits(pfx(mac_iterations=-5), True, LIMIT, SCRYPT_LIMIT).allowed

    def test_pem_normal_pkcs8(self):
        key, _ = make_key_and_cert()
        data = key.private_bytes(serialization.Encoding.PEM, PrivateFormat.PKCS8, BestAvailableEncryption(b"pw"))
        assert pem_kdf_cost(data).max_iterations > 0
        assert check_kdf_limits(data, False, LIMIT, SCRYPT_LIMIT).allowed

    def test_pem_huge_pbkdf2(self):
        check = check_kdf_limits(to_pem(pbes2_epki(HUGE)), False, LIMIT, SCRYPT_LIMIT)
        assert not check.allowed

    def test_pem_scrypt_limits(self):
        assert check_kdf_limits(to_pem(scrypt_epki(16384, 8, 1)), False, LIMIT, SCRYPT_LIMIT).allowed
        assert not check_kdf_limits(to_pem(scrypt_epki(2**20, 8, 16)), False, LIMIT, SCRYPT_LIMIT).allowed

    def test_pem_without_encrypted_key_allowed(self):
        with open(os.path.join(FIXTURES_DIR, "cert_with_san.pem"), "rb") as f:
            check = check_kdf_limits(f.read(), False, LIMIT, SCRYPT_LIMIT)
        assert check.allowed
        assert check.cost.max_iterations == 0

    def test_pem_bad_base64_fails_closed(self):
        data = b"-----BEGIN ENCRYPTED PRIVATE KEY-----\n!!!\n-----END ENCRYPTED PRIVATE KEY-----\n"
        assert not check_kdf_limits(data, False, LIMIT, SCRYPT_LIMIT).allowed

    def test_pem_many_unterminated_blocks_fast(self):
        data = b"-----BEGIN ENCRYPTED PRIVATE KEY-----\n" * 100_000
        start = time.monotonic()
        assert check_kdf_limits(data, False, LIMIT, SCRYPT_LIMIT).allowed
        assert time.monotonic() - start < 2


# --- analyzer integration ------------------------------------------------------------------------


class TestCertificateAnalyzerLimits:
    def test_normal_pfx_with_known_password_loads(self, tmp_path):
        key, cert = make_key_and_cert()
        enc = PrivateFormat.PKCS12.encryption_builder().kdf_rounds(20_000).hmac_hash(hashes.SHA256()).build(b"secret")
        path = write(tmp_path, "ok.pfx", pkcs12.serialize_key_and_certificates(b"x", key, cert, None, enc))

        result = parsing.analyze_certificate_file(path)

        assert result["encryption_info"]["decryption_successful"] is True
        assert result["encryption_info"]["password_found"] == "secret"
        assert len(result["certificates"]) == 1
        assert len(result["private_keys"]) == 1
        assert not result["errors"]

    @pytest.mark.parametrize("make", [lambda: pfx(mac_iterations=HUGE), lambda: pfx(2048, HUGE)])
    def test_huge_iteration_pfx_rejected_without_decrypting(self, tmp_path, make):
        path = write(tmp_path, "evil.pfx", make())
        with patch.object(parsing.pkcs12, "load_key_and_certificates") as load:
            start = time.monotonic()
            result = parsing.analyze_certificate_file(path)
            elapsed = time.monotonic() - start

        load.assert_not_called()
        assert elapsed < 2
        info = result["encryption_info"]
        assert info["kdf_limit_exceeded"] is True
        assert info["decryption_successful"] is False
        assert str(HUGE) in info["error_details"]
        assert any("Skipped decryption" in e for e in result["errors"])
        report = get_analyzer()._generate_report(result, "evil.pfx")
        assert "SKIPPED" in report

    def test_real_pfx_with_patched_huge_mac_iterations_rejected(self, tmp_path):
        with open(os.path.join(FIXTURES_DIR, "cert_with_san.pfx"), "rb") as f:
            data = replace_mac_iterations(f.read(), HUGE)
        assert pkcs12_kdf_cost(data).max_iterations == HUGE
        path = write(tmp_path, "evil.pfx", data)
        with patch.object(parsing.pkcs12, "load_key_and_certificates") as load:
            result = parsing.analyze_certificate_file(path)
        load.assert_not_called()
        assert result["encryption_info"]["kdf_limit_exceeded"] is True

    def test_iteration_limit_is_configurable(self, monkeypatch):
        monkeypatch.setattr(parsing, "CERTIFICATE_MAX_KDF_ITERATIONS", 1000)
        with patch.object(parsing.pkcs12, "load_key_and_certificates") as load:
            result = parsing.analyze_certificate_file(os.path.join(FIXTURES_DIR, "cert_with_san.pfx"))
        load.assert_not_called()
        assert result["encryption_info"]["kdf_limit_exceeded"] is True

    def test_malformed_pfx_not_decrypted(self, tmp_path):
        path = write(tmp_path, "junk.p12", b"\x30\x03\x02\x01")
        with patch.object(parsing.pkcs12, "load_key_and_certificates") as load:
            result = parsing.analyze_certificate_file(path)
        load.assert_not_called()
        assert result["encryption_info"]["kdf_limit_exceeded"] is True

    def test_huge_iteration_pem_key_not_decrypted_but_cert_parsed(self, tmp_path):
        with open(os.path.join(FIXTURES_DIR, "cert_with_san.pem"), "rb") as f:
            cert_pem = f.read()
        path = write(tmp_path, "bundle.pem", cert_pem + to_pem(pbes2_epki(HUGE)))
        with patch.object(parsing.serialization, "load_pem_private_key") as load:
            result = parsing.analyze_certificate_file(path)
        load.assert_not_called()
        assert result["encryption_info"]["kdf_limit_exceeded"] is True
        assert len(result["certificates"]) >= 1

    def test_normal_encrypted_pem_key_decrypted(self, tmp_path):
        key, _ = make_key_and_cert()
        data = key.private_bytes(serialization.Encoding.PEM, PrivateFormat.PKCS8, BestAvailableEncryption(b"123456"))
        result = parsing.analyze_certificate_file(write(tmp_path, "key.pem", data))
        assert result["encryption_info"]["password_found"] == "123456"
        assert len(result["private_keys"]) == 1

    @pytest.mark.asyncio
    async def test_oversized_file_skipped(self, tmp_path, monkeypatch):
        monkeypatch.setattr(parsing, "CERTIFICATE_MAX_FILE_SIZE", 1024)
        path = write(tmp_path, "big.pem", b"A" * 1025)
        assert parsing.analyze_certificate_file(path) is None
        file_enriched = SimpleNamespace(object_id=uuid4(), file_name="big.pem", project_id=TEST_PROJECT_ID)
        assert await get_analyzer()._analyze_certificate(path, file_enriched) is None

    def test_file_at_size_limit_processed(self, tmp_path, monkeypatch):
        with open(os.path.join(FIXTURES_DIR, "cert_with_san.pem"), "rb") as f:
            data = f.read()
        monkeypatch.setattr(parsing, "CERTIFICATE_MAX_FILE_SIZE", len(data))
        result = parsing.analyze_certificate_file(write(tmp_path, "c.pem", data))
        assert result is not None
        assert len(result["certificates"]) == 1

    @pytest.mark.parametrize(("size", "expected"), [(4096, True), (parsing.CERTIFICATE_MAX_FILE_SIZE + 1, False)])
    @pytest.mark.asyncio
    async def test_should_process_respects_size(self, size, expected):
        file_enriched = SimpleNamespace(file_name="a.pfx", magic_type="data", size=size)
        with patch.object(analyzer_module, "get_file_enriched_async", AsyncMock(return_value=file_enriched)):
            assert await get_analyzer().should_process(uuid4()) is expected

    @pytest.mark.asyncio
    async def test_process_parses_in_a_child_process(self, tmp_path):
        file_enriched = SimpleNamespace(
            file_name="cert_with_san.pem",
            magic_type="PEM certificate",
            size=100,
            object_id=uuid4(),
            project_id=TEST_PROJECT_ID,
        )
        analyzer = get_analyzer()
        analyzer.storage.upload_file = AsyncMock(return_value=uuid4())
        with patch.object(analyzer_module, "get_file_enriched_async", AsyncMock(return_value=file_enriched)):
            result = await analyzer.process(uuid4(), os.path.join(FIXTURES_DIR, "cert_with_san.pem"))
        assert result is not None
        assert len(result.results["certificates"]) == 1
        assert result.transforms[0].type == "displayable_parsed"
        assert [f.finding_name for f in result.findings] == ["private_key_recovered"]

    @pytest.mark.asyncio
    async def test_process_returns_none_when_upload_fails(self):
        file_enriched = SimpleNamespace(
            file_name="cert_with_san.pem",
            magic_type="PEM certificate",
            size=100,
            object_id=uuid4(),
            project_id=TEST_PROJECT_ID,
        )
        analyzer = get_analyzer()
        analyzer.storage.upload_file = AsyncMock(side_effect=OSError("storage unreachable"))
        with patch.object(analyzer_module, "get_file_enriched_async", AsyncMock(return_value=file_enriched)):
            result = await analyzer.process(uuid4(), os.path.join(FIXTURES_DIR, "cert_with_san.pem"))
        assert result is None
        analyzer.storage.upload_file.assert_awaited_once()

    def test_worker_entry_point_honours_extension_override(self, tmp_path):
        with open(os.path.join(FIXTURES_DIR, "cert_with_san.pfx"), "rb") as f:
            path = write(tmp_path, "upload.tmp", f.read())
        result = parsing.analyze_certificate_file(path, ".pfx")
        assert result["encryption_info"]["decryption_successful"] is True
        assert len(result["certificates"]) >= 1

    @pytest.mark.asyncio
    async def test_parse_timeout_returns_none(self, monkeypatch):
        monkeypatch.setattr(analyzer_module, "run_isolated", AsyncMock(side_effect=TimeoutError("timed out")))
        file_enriched = SimpleNamespace(object_id=uuid4(), file_name="cert_with_san.pem", project_id=TEST_PROJECT_ID)
        path = os.path.join(FIXTURES_DIR, "cert_with_san.pem")
        assert await get_analyzer()._analyze_certificate(path, file_enriched) is None

    @pytest.mark.asyncio
    async def test_parse_error_returns_none(self, monkeypatch):
        monkeypatch.setattr(analyzer_module, "run_isolated", AsyncMock(side_effect=IsolatedCallError("MemoryError")))
        file_enriched = SimpleNamespace(object_id=uuid4(), file_name="cert_with_san.pem", project_id=TEST_PROJECT_ID)
        path = os.path.join(FIXTURES_DIR, "cert_with_san.pem")
        assert await get_analyzer()._analyze_certificate(path, file_enriched) is None
