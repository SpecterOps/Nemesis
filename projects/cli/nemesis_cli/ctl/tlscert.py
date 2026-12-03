"""TLS certificate for Traefik (infra/traefik/certs/server.crt + server.key).

A port of tools/lib/tls_cert.sh (same checks, same certificate, same messages). No certificate ships with Nemesis:
one is created per deployment on start and renewed when it is a self-signed one about to expire. A certificate you
supplied is never replaced, only warned about when it is about to expire.

Made with the cryptography library, so the CLI behaves the same on Linux and macOS whatever openssl the host has
(macOS ships LibreSSL); the bash script uses the openssl command for the same certificate.
"""

import datetime
import ipaddress
import os
import re
import sys
from collections.abc import Callable, Mapping
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from nemesis_cli.ctl.envfile import current_value

SELF_SIGNED_ORG = "Nemesis self-signed"
RENEW_WITHIN_SECONDS = 30 * 24 * 3600
VALID_DAYS = 365


class CertError(Exception):
    """The certificate could not be created."""


def _load(crt: Path) -> x509.Certificate | None:
    try:
        return x509.load_pem_x509_certificate(crt.read_bytes())
    except (OSError, ValueError):
        return None


def certificate_fingerprint(cert_dir: Path) -> str:
    """NEMESIS_TLS_CERT_SHA256: Traefik reads the certificate only when it loads its configuration, so compose.yaml
    passes it this value to recreate Traefik whenever the certificate changes. Formatted as `openssl x509
    -fingerprint -sha256` prints it (as tools/lib/tls_cert.sh passes it)."""
    cert = _load(cert_dir / "server.crt")
    if cert is None:
        return ""
    return ":".join(f"{byte:02X}" for byte in cert.fingerprint(hashes.SHA256()))


def nemesis_url_host(env_file: Path, environ: Mapping[str, str]) -> str:
    """Hostname or IP from NEMESIS_URL (environment first, then .env), or ""."""
    url = current_value(env_file, "NEMESIS_URL", environ)
    if "://" in url:
        url = url.split("://", 1)[1]
    url = url.split("/", 1)[0]
    url = url.rsplit("@", 1)[-1]
    if url.startswith("["):  # [IPv6]:port
        return url[1:].split("]", 1)[0]
    return url.split(":", 1)[0]


def subject_alternative_names(host: str) -> list[x509.GeneralName]:
    """localhost and 127.0.0.1, plus the Nemesis host (as an IP address or a DNS name)."""
    names: list[x509.GeneralName] = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    if host and host not in ("localhost", "127.0.0.1"):
        try:
            names.append(x509.IPAddress(ipaddress.ip_address(host)))
        except ValueError:
            names.append(x509.DNSName(host))
    return names


def _is_self_signed_by_nemesis(cert: x509.Certificate) -> bool:
    orgs = cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    return any(attr.value == SELF_SIGNED_ORG for attr in orgs)


def build_certificate(host: str, now: datetime.datetime | None = None) -> tuple[bytes, bytes]:
    """A self-signed certificate for `host` and its key, PEM: P-256, SHA-256, a year; CA:TRUE so a client can trust
    the certificate itself as its CA (e.g. monitor_folder.sh --ca-file)."""
    now = now or datetime.datetime.now(datetime.UTC)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, SELF_SIGNED_ORG),
            x509.NameAttribute(NameOID.COMMON_NAME, host or "localhost"),
        ]
    )
    public_key = key.public_key()
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=VALID_DAYS))
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(public_key), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(subject_alternative_names(host)), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return cert.public_bytes(serialization.Encoding.PEM), key_pem


def ensure_tls_certificate(
    cert_dir: Path,
    env_file: Path,
    environ: Mapping[str, str],
    echo: Callable[[str], None] = print,
) -> None:
    """Make sure CERT_DIR holds a usable certificate (see the module docstring)."""
    crt, key = cert_dir / "server.crt", cert_dir / "server.key"
    if crt.is_file() and key.is_file():
        cert = _load(crt)
        remaining = (
            cert.not_valid_after_utc - datetime.datetime.now(datetime.UTC) if cert is not None else datetime.timedelta()
        )
        if remaining.total_seconds() > RENEW_WITHIN_SECONDS:
            return
        if cert is not None and _is_self_signed_by_nemesis(cert):
            echo("Renewing the self-signed TLS certificate (it expires within 30 days).")
        else:
            print(
                f"Warning: the TLS certificate {crt} expires within 30 days (or has expired); replace it.",
                file=sys.stderr,
            )
            return

    host = nemesis_url_host(env_file, environ)
    # Host name / IP characters only (as tools/lib/tls_cert.sh accepts)
    if host and not re.fullmatch(r"[A-Za-z0-9.:-]+", host):
        raise CertError(f"NEMESIS_URL's host {host!r} is not a host name or IP address; can't create a TLS certificate")
    new_key, new_crt = key.with_name(key.name + ".new"), crt.with_name(crt.name + ".new")
    try:
        cert_pem, key_pem = build_certificate(host)
        cert_dir.mkdir(parents=True, exist_ok=True)
        # The key is created readable by its owner only, never briefly world-readable
        fd = os.open(new_key, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key_pem)
        os.chmod(new_key, 0o600)
        new_crt.write_bytes(cert_pem)
        new_key.replace(key)
        new_crt.replace(crt)
    except (OSError, ValueError) as e:
        for partial in (new_key, new_crt):
            try:
                partial.unlink(missing_ok=True)
            except OSError:
                pass  # e.g. cert_dir is not a directory: there is nothing to clean up
        raise CertError(f"could not create a TLS certificate in {cert_dir} ({e})") from e
    echo(
        f"Created a self-signed TLS certificate for {host or 'localhost'} in {cert_dir} "
        "(put your own server.crt/server.key there to use a different one)."
    )
