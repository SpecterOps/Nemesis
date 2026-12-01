"""DER, PKCS#7 and PEM bundle certificates (audit #97). All inputs are generated here."""

import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID
from file_enrichment_modules.certificate import parsing


def make_cert(common_name: str, issuer_name: str | None = None) -> x509.Certificate:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_name or common_name)])
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )


@pytest.fixture(scope="module")
def chain() -> list[x509.Certificate]:
    return [make_cert("leaf.example", "Intermediate CA"), make_cert("Intermediate CA", "Root CA"), make_cert("Root CA")]


def subjects(result: dict) -> list[str]:
    return [c["subject"] for c in result["certificates"]]


@pytest.mark.parametrize("extension", [".cer", ".crt", ".der"])
def test_der_certificate_parses_for_windows_extensions(chain, extension):
    data = chain[0].public_bytes(serialization.Encoding.DER)
    result = parsing.parse_certificate_data(data, extension)
    assert subjects(result) == ["CN=leaf.example"]
    assert result["errors"] == []


def test_pem_bundle_yields_every_certificate(chain):
    data = b"".join(c.public_bytes(serialization.Encoding.PEM) for c in chain)
    result = parsing.parse_certificate_data(data, ".pem")
    assert subjects(result) == ["CN=leaf.example", "CN=Intermediate CA", "CN=Root CA"]


def test_pem_bundle_with_text_between_blocks(chain):
    data = b"# leaf\n" + chain[0].public_bytes(serialization.Encoding.PEM) + b"\n# root\n"
    data += chain[2].public_bytes(serialization.Encoding.PEM)
    result = parsing.parse_certificate_data(data, ".crt")
    assert subjects(result) == ["CN=leaf.example", "CN=Root CA"]


@pytest.mark.parametrize("encoding", [serialization.Encoding.DER, serialization.Encoding.PEM])
@pytest.mark.parametrize("extension", [".p7b", ".p7c"])
def test_pkcs7_certificates(chain, encoding, extension):
    data = pkcs7.serialize_certificates(chain, encoding)
    result = parsing.parse_certificate_data(data, extension)
    assert sorted(subjects(result)) == sorted(["CN=leaf.example", "CN=Intermediate CA", "CN=Root CA"])
    assert result["errors"] == []


def test_duplicate_certificates_are_reported_once(chain):
    pem = chain[0].public_bytes(serialization.Encoding.PEM)
    result = parsing.parse_certificate_data(pem + pem, ".pem")
    assert subjects(result) == ["CN=leaf.example"]


def test_certificate_and_key_in_one_pem_file(chain):
    key = ec.generate_private_key(ec.SECP256R1())
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    result = parsing.parse_certificate_data(key_pem + chain[0].public_bytes(serialization.Encoding.PEM), ".pem")
    assert subjects(result) == ["CN=leaf.example"]
    assert len(result["private_keys"]) == 1


@pytest.mark.parametrize("extension", [".cer", ".der", ".p7b"])
def test_garbage_in_certificate_extension_reports_error(extension):
    result = parsing.parse_certificate_data(b"\x30\x03\x02\x01\x01 not a certificate", extension)
    assert result["certificates"] == []
    assert result["errors"]


def test_truncated_der_certificate_reports_error(chain):
    data = chain[0].public_bytes(serialization.Encoding.DER)[:100]
    result = parsing.parse_certificate_data(data, ".cer")
    assert result["certificates"] == []
    assert any("DER" in e for e in result["errors"])


def test_corrupt_pem_block_reports_error():
    data = b"-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----\n"
    result = parsing.parse_certificate_data(data, ".crt")
    assert result["certificates"] == []
    assert result["errors"]


def test_load_certificates_empty_input():
    certs, error = parsing.load_certificates(b"")
    assert certs == []
    assert error
