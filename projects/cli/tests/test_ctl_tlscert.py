"""TLS certificate per deployment: created when missing, kept when valid, our own renewed before it expires, a user's
never replaced. Made and inspected with the cryptography library (no openssl needed, as on macOS); one check compares
the fingerprint with openssl's, which the bash script uses."""

import datetime
import ipaddress
import shutil
import ssl
import subprocess
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from nemesis_cli.ctl import tlscert


def cert_of(directory: Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate((directory / "server.crt").read_bytes())


def subject(cert: x509.Certificate, oid) -> list[str]:
    return [str(a.value) for a in cert.subject.get_attributes_for_oid(oid)]


def sans(cert: x509.Certificate) -> list[str]:
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    return [f"DNS:{n.value}" if isinstance(n, x509.DNSName) else f"IP:{n.value}" for n in names]


def write_cert(directory: Path, org: str, expires_in_days: int) -> None:
    """A certificate (made elsewhere: someone else's, or an old one of ours) that expires in `expires_in_days`."""
    directory.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(datetime.UTC)
    cert_pem, key_pem = tlscert.build_certificate("x", now=now - datetime.timedelta(days=365 - expires_in_days))
    if org != tlscert.SELF_SIGNED_ORG:
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name(
            [x509.NameAttribute(NameOID.ORGANIZATION_NAME, org), x509.NameAttribute(NameOID.COMMON_NAME, "x")]
        )
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(1)
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=expires_in_days))
            .sign(key, hashes.SHA256())
        )
        cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    (directory / "server.crt").write_bytes(cert_pem)
    (directory / "server.key").write_bytes(key_pem)


@pytest.fixture
def env(tmp_path):
    path = tmp_path / ".env"
    path.write_text('NEMESIS_URL="https://nemesis.corp.local:7443/"\n')
    return path


def run(cert_dir, env, environ=None):
    messages: list[str] = []
    tlscert.ensure_tls_certificate(cert_dir, env, environ or {}, messages.append)
    return messages


def test_creates_a_certificate_for_the_nemesis_host(tmp_path, env):
    certs = tmp_path / "infra" / "traefik" / "certs"
    messages = run(certs, env)
    assert "Created a self-signed TLS certificate for nemesis.corp.local" in messages[0]
    cert = cert_of(certs)
    assert subject(cert, NameOID.ORGANIZATION_NAME) == ["Nemesis self-signed"]
    assert subject(cert, NameOID.COMMON_NAME) == ["nemesis.corp.local"]
    assert sans(cert) == ["DNS:localhost", "IP:127.0.0.1", "DNS:nemesis.corp.local"]
    assert (certs / "server.key").stat().st_mode & 0o777 == 0o600
    assert sorted(p.name for p in certs.iterdir()) == ["server.crt", "server.key"]


def test_keeps_a_valid_certificate(tmp_path, env):
    certs = tmp_path / "certs"
    run(certs, env)
    before = (certs / "server.crt").read_bytes()
    assert run(certs, env) == []
    assert (certs / "server.crt").read_bytes() == before


def test_renews_its_own_certificate_before_it_expires(tmp_path, env):
    certs = tmp_path / "certs"
    write_cert(certs, tlscert.SELF_SIGNED_ORG, expires_in_days=5)
    before = (certs / "server.crt").read_bytes()
    messages = run(certs, env)
    assert messages[0] == "Renewing the self-signed TLS certificate (it expires within 30 days)."
    assert (certs / "server.crt").read_bytes() != before
    remaining = cert_of(certs).not_valid_after_utc - datetime.datetime.now(datetime.UTC)
    assert remaining.days >= 364


@pytest.mark.parametrize("content", [None, b"not a certificate"])
def test_never_replaces_a_users_certificate(tmp_path, env, capsys, content):
    certs = tmp_path / "certs"
    write_cert(certs, "Corp", expires_in_days=5)
    if content is not None:  # unreadable: warned about, never overwritten
        (certs / "server.crt").write_bytes(content)
    before = (certs / "server.crt").read_bytes()
    assert run(certs, env) == []
    assert (certs / "server.crt").read_bytes() == before
    assert "expires within 30 days" in capsys.readouterr().err


def test_a_users_valid_certificate_is_kept_silently(tmp_path, env, capsys):
    certs = tmp_path / "certs"
    write_cert(certs, "Corp", expires_in_days=200)
    assert run(certs, env) == [] and capsys.readouterr().err == ""


def test_a_write_failure_is_an_error(tmp_path, env):
    blocked = tmp_path / "certs"
    blocked.write_text("a file, not a directory")
    with pytest.raises(tlscert.CertError, match="could not create a TLS certificate"):
        run(blocked, env)


@pytest.mark.parametrize(
    ("url", "host"),
    [
        ("https://nemesis.corp.local:7443/", "nemesis.corp.local"),
        ("https://10.1.2.3:7443", "10.1.2.3"),
        ("https://user:pw@host.example/path", "host.example"),
        ("https://[fd00::1]:7443/", "fd00::1"),
        ("nemesis.local", "nemesis.local"),
        ("", ""),
    ],
)
def test_nemesis_url_host(tmp_path, url, host):
    env = tmp_path / ".env"
    env.write_text("")
    assert tlscert.nemesis_url_host(env, {"NEMESIS_URL": url}) == host


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://10.1.2.3:7443/", ["DNS:localhost", "IP:127.0.0.1", "IP:10.1.2.3"]),
        ("https://[fd00::1]:7443/", ["DNS:localhost", "IP:127.0.0.1", "IP:fd00::1"]),
        ("https://localhost/", ["DNS:localhost", "IP:127.0.0.1"]),
        ("", ["DNS:localhost", "IP:127.0.0.1"]),
    ],
)
def test_ip_hosts_become_ip_names(tmp_path, url, expected):
    env = tmp_path / ".env"
    env.write_text("")
    run(tmp_path / "certs", env, {"NEMESIS_URL": url})
    assert sans(cert_of(tmp_path / "certs")) == expected


def test_the_certificate_keeps_its_extensions_and_key(tmp_path, env):
    certs = tmp_path / "certs"
    run(certs, env)
    cert = cert_of(certs)
    # CA:TRUE: a client can trust the certificate itself as its CA (monitor_folder.sh --ca-file)
    basic = cert.extensions.get_extension_for_class(x509.BasicConstraints)
    assert basic.critical and basic.value.ca
    ski = cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    aki = cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
    assert aki.key_identifier == ski.digest  # self-signed: its own key
    public_key = cert.public_key()
    assert isinstance(public_key, ec.EllipticCurvePublicKey) and public_key.curve.name == "secp256r1"
    assert isinstance(cert.signature_hash_algorithm, hashes.SHA256)
    assert (cert.not_valid_after_utc - cert.not_valid_before_utc).days == 365
    key = serialization.load_pem_private_key((certs / "server.key").read_bytes(), password=None)
    assert key.public_key() == public_key


def test_python_trusts_it_as_its_own_ca(tmp_path, env):
    certs = tmp_path / "certs"
    run(certs, env)
    context = ssl.create_default_context(cafile=str(certs / "server.crt"))
    assert context.get_ca_certs()[0]["subject"][0][0] == ("organizationName", "Nemesis self-signed")


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not installed")
def test_the_fingerprint_is_formatted_like_openssls(tmp_path, env):
    """The bash script passes openssl's fingerprint; the same text keeps Traefik from being recreated needlessly."""
    certs = tmp_path / "certs"
    run(certs, env)
    out = subprocess.run(
        ["openssl", "x509", "-in", str(certs / "server.crt"), "-noout", "-fingerprint", "-sha256"],
        capture_output=True, text=True, check=True,
    ).stdout  # fmt: skip
    assert tlscert.certificate_fingerprint(certs) == out.strip().split("=", 1)[1]


def test_no_certificate_has_no_fingerprint(tmp_path):
    assert tlscert.certificate_fingerprint(tmp_path) == ""


@pytest.mark.parametrize("url", ["https://bad$host/", "https://a b/", "https://x%0a.example/"])
def test_a_host_that_is_not_a_name_is_refused(tmp_path, url):
    env = tmp_path / ".env"
    env.write_text(f'NEMESIS_URL="{url}"\n')
    with pytest.raises(tlscert.CertError, match="not a host name or IP address"):
        run(tmp_path / "certs", env)
    assert not (tmp_path / "certs").exists()


def test_subject_alternative_names():
    names = tlscert.subject_alternative_names("10.0.0.1")
    assert names[-1] == x509.IPAddress(ipaddress.ip_address("10.0.0.1"))
    assert tlscert.subject_alternative_names("nemesis.local")[-1] == x509.DNSName("nemesis.local")
