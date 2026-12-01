"""Certificate encryption status, private-key findings and PKCS#12 hashcat hashes (audit #50).

Keys, certificates and PFX files are generated here with `cryptography`, or hand-encoded.
"""

import datetime
import hashlib
import hmac
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    NoEncryption,
    PrivateFormat,
    pkcs12,
)
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from file_enrichment_modules.certificate import parsing
from file_enrichment_modules.certificate.analyzer import CertificateAnalyzer
from file_enrichment_modules.certificate.kdf_limits import Asn1Error
from file_enrichment_modules.certificate.pkcs12_hash import inspect_pkcs12

from tests.test_certificate_kdf_limits import explicit0, integer, octets, oid, seq, tlv

UNKNOWN = b"Not-In-The-List-7"


def make_key_and_cert(key=None):
    key = key or ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "alice")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Corp Issuing CA")]))
        .public_key(key.public_key())
        .serial_number(42)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert


@pytest.fixture(scope="module")
def key_and_cert():
    return make_key_and_cert()


def p12_encryption(password: bytes, mac=hashes.SHA256(), pbes=pkcs12.PBES.PBESv2SHA256AndAES256CBC, rounds=2048):
    return (
        PrivateFormat.PKCS12.encryption_builder()
        .kdf_rounds(rounds)
        .key_cert_algorithm(pbes)
        .hmac_hash(mac)
        .build(password)
    )


def make_pfx(key_and_cert, encryption) -> bytes:
    key, cert = key_and_cert
    return pkcs12.serialize_key_and_certificates(b"alice", key, cert, None, encryption)


def pem_key(key, encryption=None) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, PrivateFormat.PKCS8, encryption or NoEncryption())


def file_enriched(name: str):
    return SimpleNamespace(file_name=name, object_id=uuid4())


def findings_for(result: dict, name: str):
    with patch("file_enrichment_modules.certificate.analyzer.StorageMinio"):
        analyzer = CertificateAnalyzer()
    return analyzer._build_findings(result, file_enriched(name)), analyzer._generate_report(result, name)


# --- PKCS#12 KDF (RFC 7292 appendix B) to check that a hash really verifies with the password -----------


def pkcs12_kdf(hash_name: str, password: bytes, salt: bytes, id_byte: int, iterations: int, size: int) -> bytes:
    h = hashlib.new(hash_name)
    u, v = h.digest_size, h.block_size

    def stretch(data: bytes) -> bytes:
        if not data:
            return b""
        length = v * -(-len(data) // v)
        return (data * -(-length // len(data)))[:length]

    pw = password.decode().encode("utf-16-be") + b"\x00\x00"
    i_block = bytearray(stretch(salt) + stretch(pw))
    out = b""
    while len(out) < size:
        a = hashlib.new(hash_name, bytes([id_byte]) * v + bytes(i_block)).digest()
        for _ in range(iterations - 1):
            a = hashlib.new(hash_name, a).digest()
        out += a
        b = int.from_bytes((a * -(-v // u))[:v], "big")
        for j in range(0, len(i_block), v):
            block = (int.from_bytes(i_block[j : j + v], "big") + b + 1) % (1 << (8 * v))
            i_block[j : j + v] = block.to_bytes(v, "big")
    return out[:size]


def verify_hash(hash_line: str, password: bytes) -> bool:
    _, _, mac, iterations, _, salt, _, data, digest = hash_line.split("$")
    hash_name = {"1": "sha1", "256": "sha256"}[mac]
    key = pkcs12_kdf(hash_name, password, bytes.fromhex(salt), 3, int(iterations), hashlib.new(hash_name).digest_size)
    return hmac.compare_digest(hmac.new(key, bytes.fromhex(data), hash_name).digest(), bytes.fromhex(digest))


def reference_hash(pfx_der: bytes) -> str:
    """hashcat's tools/pkcs12_to_hashcat.py, inlined (MIT license, hashcat contributors)."""
    asn1_pkcs12 = pytest.importorskip("asn1crypto.pkcs12")
    pfx = asn1_pkcs12.Pfx.load(pfx_der)
    mac_data = pfx["mac_data"]
    mac_algo = {"sha1": 1, "sha256": 256}[mac_data["mac"]["digest_algorithm"]["algorithm"].native]
    salt = mac_data["mac_salt"].native
    content = pfx["auth_safe"]["content"].contents
    return "$pkcs12$%s$%s$%s$%s$%s$%s$%s" % (  # noqa: UP031 - kept as in the reference script
        mac_algo,
        mac_data["iterations"].native,
        len(salt),
        salt.hex(),
        len(content),
        content.hex(),
        mac_data["mac"]["digest"].native.hex(),
    )


# --- encryption status ---------------------------------------------------------------------------------


class TestEncryptionStatus:
    @pytest.mark.parametrize("extension", [".crt", ".cer", ".der"])
    def test_plain_der_certificate_is_not_encrypted(self, key_and_cert, extension):
        data = key_and_cert[1].public_bytes(serialization.Encoding.DER)
        result = parsing.parse_certificate_data(data, extension)
        assert result["encryption_info"]["is_encrypted"] is False
        findings, report = findings_for(result, f"c{extension}")
        assert "File is encrypted: NO" in report
        assert "FAILED" not in report
        assert findings == []

    def test_plain_pem_certificate_is_not_encrypted(self, key_and_cert):
        result = parsing.parse_certificate_data(key_and_cert[1].public_bytes(serialization.Encoding.PEM), ".pem")
        assert result["encryption_info"]["is_encrypted"] is False
        assert result["certificates"][0]["has_private_key"] is False

    def test_encrypted_pem_key_header(self, key_and_cert):
        data = pem_key(key_and_cert[0], BestAvailableEncryption(UNKNOWN))
        result = parsing.parse_certificate_data(data, ".pem")
        info = result["encryption_info"]
        assert (info["is_encrypted"], info["decryption_successful"]) == (True, False)
        assert result["pkcs12_hash"] is None
        assert findings_for(result, "k.pem")[0] == []

    def test_legacy_proc_type_header_is_encrypted(self, key_and_cert):
        data = key_and_cert[0].private_bytes(
            serialization.Encoding.PEM, PrivateFormat.TraditionalOpenSSL, BestAvailableEncryption(b"secret")
        )
        assert b"Proc-Type: 4,ENCRYPTED" in data
        result = parsing.parse_certificate_data(data, ".key")
        assert result["encryption_info"]["is_encrypted"] is True
        assert result["encryption_info"]["password_found"] == "secret"

    def test_unprotected_pfx_is_not_encrypted(self, key_and_cert):
        # cryptography still adds a MAC keyed with the empty password
        result = parsing.parse_certificate_data(make_pfx(key_and_cert, NoEncryption()), ".pfx")
        info = result["encryption_info"]
        assert (info["is_encrypted"], info["password_found"], info["decryption_successful"]) == (False, None, True)
        assert result["pkcs12_hash"] is None

    def test_garbage_pfx_encryption_unknown(self):
        result = parsing.parse_certificate_data(b"not a pfx", ".pfx")
        assert result["encryption_info"]["is_encrypted"] is None
        assert result["pkcs12_hash"] is None
        assert findings_for(result, "x.pfx")[0] == []


# --- private key recovered -----------------------------------------------------------------------------


class TestPrivateKeyFinding:
    def test_unencrypted_pem_key_and_cert(self, key_and_cert):
        key, cert = key_and_cert
        data = pem_key(key) + cert.public_bytes(serialization.Encoding.PEM)
        result = parsing.parse_certificate_data(data, ".pem")
        assert result["certificates"][0]["has_private_key"] is True
        [finding], _ = findings_for(result, "alice.pem")
        assert (finding.finding_name, finding.category, finding.severity) == ("private_key_recovered", "credential", 8)
        raw = finding.raw_data
        assert raw["password"] is None
        [cert_info] = raw["certificates"]
        assert cert_info["subject"] == "CN=alice"
        assert cert_info["issuer"] == "CN=Corp Issuing CA"
        assert cert_info["key_usage"] == ["digital_signature", "key_encipherment"]
        assert cert_info["extended_key_usage"] == ["clientAuth"]
        assert cert_info["is_valid"] is True
        summary = finding.data[0].metadata["summary"]
        assert "not encrypted" in summary and "clientAuth" in summary

    def test_weak_password_pem_key(self, key_and_cert):
        result = parsing.parse_certificate_data(pem_key(key_and_cert[0], BestAvailableEncryption(b"123456")), ".pem")
        [finding], _ = findings_for(result, "k.pem")
        assert finding.raw_data["password"] == "123456"
        assert finding.raw_data["certificates"] == []

    @pytest.mark.parametrize("mac", [hashes.SHA1(), hashes.SHA256()])
    def test_weak_password_pfx(self, key_and_cert, mac):
        result = parsing.parse_certificate_data(make_pfx(key_and_cert, p12_encryption(b"password", mac)), ".pfx")
        assert result["encryption_info"]["is_encrypted"] is True
        assert result["pkcs12_hash"] is None
        [finding], report = findings_for(result, "a.pfx")
        assert finding.finding_name == "private_key_recovered"
        assert finding.raw_data["password"] == "password"
        assert finding.raw_data["certificates"][0]["subject"] == "CN=alice"
        assert "Private key recovered: YES" in report

    def test_key_not_matching_certificate(self, key_and_cert):
        other_key = ec.generate_private_key(ec.SECP256R1())
        data = pem_key(other_key) + key_and_cert[1].public_bytes(serialization.Encoding.PEM)
        result = parsing.parse_certificate_data(data, ".pem")
        assert result["certificates"][0]["has_private_key"] is False
        [finding], _ = findings_for(result, "mixed.pem")
        assert finding.raw_data["certificates"] == []

    def test_no_finding_for_public_key_only(self, key_and_cert):
        data = (
            key_and_cert[0]
            .public_key()
            .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        )
        result = parsing.parse_certificate_data(data, ".pem")
        assert len(result["public_keys"]) == 1
        assert findings_for(result, "pub.pem")[0] == []


# --- PKCS#12 hashcat hash ------------------------------------------------------------------------------


PFX_VARIANTS = [
    ("aes-sha256", hashes.SHA256(), pkcs12.PBES.PBESv2SHA256AndAES256CBC, 2048, 24440),
    ("aes-sha256-50k", hashes.SHA256(), pkcs12.PBES.PBESv2SHA256AndAES256CBC, 50_000, 24440),
    ("3des-sha1", hashes.SHA1(), pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC, 2048, 24430),
    ("aes-sha1-10k", hashes.SHA1(), pkcs12.PBES.PBESv2SHA256AndAES256CBC, 10_000, 24430),
]


class TestPkcs12Hash:
    @pytest.mark.parametrize(("label", "mac", "pbes", "rounds", "mode"), PFX_VARIANTS)
    def test_uncracked_pfx_yields_verifiable_hash(self, key_and_cert, label, mac, pbes, rounds, mode):
        data = make_pfx(key_and_cert, p12_encryption(UNKNOWN, mac, pbes, rounds))
        result = parsing.parse_certificate_data(data, ".p12")
        assert result["encryption_info"]["is_encrypted"] is True
        assert result["encryption_info"]["decryption_successful"] is False
        pkcs12_hash = result["pkcs12_hash"]
        assert pkcs12_hash["hashcat_mode"] == mode
        assert pkcs12_hash["hash"] == reference_hash(data)
        assert verify_hash(pkcs12_hash["hash"], UNKNOWN)
        assert not verify_hash(pkcs12_hash["hash"], b"wrong")

        [finding], report = findings_for(result, f"{label}.p12")
        assert (finding.finding_name, finding.category) == ("encrypted_pkcs12", "extracted_hash")
        assert finding.raw_data["hash"] == pkcs12_hash["hash"]
        assert finding.raw_data["hashcat_mode"] == mode
        assert f"mode {mode}" in finding.data[0].metadata["summary"]
        assert pkcs12_hash["hash"] in report

    def test_hash_extracted_when_kdf_limits_skip_cracking(self, key_and_cert, monkeypatch):
        monkeypatch.setattr(parsing, "CERTIFICATE_MAX_KDF_ITERATIONS", 1000)
        data = make_pfx(key_and_cert, p12_encryption(b"password"))
        with patch.object(parsing.pkcs12, "load_key_and_certificates") as load:
            result = parsing.parse_certificate_data(data, ".pfx")
        load.assert_not_called()
        assert result["encryption_info"]["kdf_limit_exceeded"] is True
        assert verify_hash(result["pkcs12_hash"]["hash"], b"password")

    def test_unsupported_mac_reports_hash_unavailable(self, key_and_cert):
        data = make_pfx(key_and_cert, p12_encryption(UNKNOWN, hashes.SHA512()))
        result = parsing.parse_certificate_data(data, ".pfx")
        assert result["pkcs12_hash"]["hash"] is None
        assert "SHA512" in result["pkcs12_hash"]["error"]
        [finding], report = findings_for(result, "a.pfx")
        assert finding.raw_data["hash_available"] is False
        assert "unavailable" in report

    def test_rsa_key_pfx(self):
        key_and_cert = make_key_and_cert(rsa.generate_private_key(65537, 2048))
        data = make_pfx(key_and_cert, p12_encryption(UNKNOWN, hashes.SHA1()))
        assert verify_hash(parsing.parse_certificate_data(data, ".pfx")["pkcs12_hash"]["hash"], UNKNOWN)


def hand_pfx(content: bytes, mac_oid="1.3.14.3.2.26", digest=b"m" * 20, salt=b"s" * 8, iterations=2048, ber=False):
    if ber:  # BER constructed, indefinite-length OCTET STRING split in two segments
        half = len(content) // 2
        octet_string = b"\x24\x80" + octets(content[:half]) + octets(content[half:]) + b"\x00\x00"
        content_info = seq(oid("1.2.840.113549.1.7.1"), explicit0(octet_string))
    else:
        content_info = seq(oid("1.2.840.113549.1.7.1"), explicit0(octets(content)))
    digest_info = seq(seq(oid(mac_oid), tlv(0x05, b"")), octets(digest))
    return seq(integer(3), content_info, seq(digest_info, octets(salt), integer(iterations)))


AUTH_SAFE = seq(seq(oid("1.2.840.113549.1.7.1"), explicit0(octets(seq()))), octets(b"x" * 40))


class TestInspectPkcs12Limits:
    def test_hand_made_hash_fields(self):
        info = inspect_pkcs12(hand_pfx(AUTH_SAFE))
        assert info.hash == f"$pkcs12$1$2048$8${'73' * 8}${len(AUTH_SAFE)}${AUTH_SAFE.hex()}${'6d' * 20}"
        assert info.hashcat_mode == 24430

    def test_ber_octet_string_segments_are_joined(self):
        assert inspect_pkcs12(hand_pfx(AUTH_SAFE, ber=True)).hash == inspect_pkcs12(hand_pfx(AUTH_SAFE)).hash

    @pytest.mark.parametrize(
        ("kwargs", "error"),
        [
            ({"iterations": 100_000_000}, "outside hashcat's range"),
            ({"salt": b"s" * 4}, "salt is 4 bytes"),
            ({"salt": b"s" * 41}, "salt is 41 bytes"),
            ({"digest": b"m" * 19}, "digest is 19 bytes"),
            ({"mac_oid": "1.2.840.113549.1.5.14"}, "PBMAC1"),
        ],
    )
    def test_out_of_range_values_give_no_hash(self, kwargs, error):
        info = inspect_pkcs12(hand_pfx(AUTH_SAFE, **kwargs))
        assert info.hash is None
        assert error in info.hash_error

    def test_oversized_auth_safe_gives_no_hash(self):
        big = seq(octets(b"x" * 70_000))
        info = inspect_pkcs12(hand_pfx(big))
        assert info.hash is None
        assert "hashcat accepts up to 65536" in info.hash_error

    def test_no_mac_and_no_encryption_is_unprotected(self):
        data = seq(integer(3), seq(oid("1.2.840.113549.1.7.1"), explicit0(octets(AUTH_SAFE))))
        info = inspect_pkcs12(data)
        assert not info.is_protected
        assert info.hash is None

    def test_encrypted_content_without_mac_is_protected(self):
        encrypted = seq(oid("1.2.840.113549.1.7.6"), explicit0(seq(integer(0))))
        data = seq(integer(3), seq(oid("1.2.840.113549.1.7.1"), explicit0(octets(seq(encrypted)))))
        info = inspect_pkcs12(data)
        assert info.has_encrypted_content and not info.has_mac
        assert "no MAC" in info.hash_error

    def test_public_key_integrity_mode_unsupported(self):
        data = hand_pfx(AUTH_SAFE).replace(oid("1.2.840.113549.1.7.1"), oid("1.2.840.113549.1.7.2"), 1)
        info = inspect_pkcs12(data)
        assert info.hash is None
        assert "password-protected" in info.hash_error

    @pytest.mark.parametrize(
        "data",
        [
            b"",
            b"\x30\x03\x02\x01\x03",
            seq(integer(3), seq(), seq()),
            hand_pfx(AUTH_SAFE).replace(octets(b"s" * 8), integer(1), 1),
        ],
    )
    def test_malformed_raises(self, data):
        with pytest.raises(Asn1Error):
            inspect_pkcs12(data)
