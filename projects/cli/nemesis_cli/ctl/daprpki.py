"""The Dapr sidecars' identities under Docker Compose (infra/dapr/pki), so they authenticate each other with mTLS.

A port of tools/lib/dapr_pki.sh (same files, same checks, same messages). Sentry (compose.yaml) signs each sidecar's
certificate, but only for a sidecar that presents a token for that app ID: its JWKS validator checks the token's
signature against jwks.json and its subject against the app ID asked for. Each sidecar mounts only its own token, so
no container can get another app's certificate, and a caller's app ID in sidecar-to-sidecar calls (which Dapr's
workflow access policies check) is the one its certificate proves.

Everything is made together on start, per deployment: a root and an issuer certificate (Sentry's CA), a token signing
key that is used once and never written, its public key as a JWKS, and one token per app ID. It is all made again when
a file is missing, the app IDs change or the certificates expire within 30 days. DAPR_TRUST_ANCHORS (the root
certificate, which daprd reads only from its environment) changes then too, so compose recreates every sidecar.
"""

import base64
import datetime
import json
import os
import shutil
from collections.abc import Callable
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID

# The Compose sidecars' app IDs (compose.yaml's --app-id values) and the Scheduler's identity. Sentry, the Scheduler
# and daprd keep Dapr's self-hosted defaults: namespace "default", trust domain "public" for apps and "localhost" for
# the control plane.
APP_IDS = (
    "web-api",
    "file-enrichment",
    "document-conversion",
    "titus-scanner",
    "dotnet-service",
    "decompiler-service",
    "alerting",
    "housekeeping",
    "gotenberg",
    "agents",
    "archive-worker",
    "folder-watcher",
)
SCHEDULER_ID = "spiffe://localhost/ns/default/dapr-scheduler"
SENTRY_ID = "spiffe://localhost/ns/default/dapr-sentry"
ORG = "Nemesis Dapr"
VALID_DAYS = 365
RENEW_WITHIN_SECONDS = 30 * 24 * 3600


class PkiError(Exception):
    """The Dapr PKI could not be created."""


def app_spiffe_id(app_id: str) -> str:
    return f"spiffe://public/ns/default/{app_id}"


def token_names() -> dict[str, str]:
    """Token file name -> the SPIFFE ID it proves."""
    return {f"{app_id}.token": app_spiffe_id(app_id) for app_id in APP_IDS} | {"dapr-scheduler.token": SCHEDULER_ID}


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _uint(n: int) -> bytes:
    return n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")


def build_token(key: rsa.RSAPrivateKey, kid: str, subject: str) -> str:
    """A compact RS256 JWT for Sentry: audience Sentry, subject the SPIFFE ID, no expiry (it lasts as long as the
    signing key's JWKS, until the PKI is made again)."""
    header = _b64url(json.dumps({"alg": "RS256", "kid": kid, "typ": "JWT"}, separators=(",", ":")).encode())
    claims = _b64url(json.dumps({"aud": SENTRY_ID, "sub": subject}, separators=(",", ":")).encode())
    signature = key.sign(f"{header}.{claims}".encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{header}.{claims}.{_b64url(signature)}"


def build_jwks(key: rsa.RSAPrivateKey, kid: str) -> str:
    numbers = key.public_key().public_numbers()
    jwk = {
        "kty": "RSA",
        "alg": "RS256",
        "use": "sig",
        "kid": kid,
        "n": _b64url(_uint(numbers.n)),
        "e": _b64url(_uint(numbers.e)),
    }
    return json.dumps({"keys": [jwk]}, separators=(",", ":")) + "\n"


def _ca_certificate(
    subject: str, key: ec.EllipticCurvePrivateKey, issuer: x509.Certificate | None, signer, now: datetime.datetime
) -> x509.Certificate:
    """A CA certificate, like the ones Sentry makes for itself: the root names the organization, the issuer Sentry's
    SPIFFE ID (as Sentry's own issuer certificate does)."""
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, subject)])
    public_key = key.public_key()
    issuer_name = issuer.subject if issuer is not None else name
    issuer_key = issuer.public_key() if issuer is not None else public_key
    if not isinstance(issuer_key, ec.EllipticCurvePublicKey):
        raise TypeError(f"The issuer's key is {type(issuer_key).__name__}, not an EC key")
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer_name)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=15))
        .not_valid_after(now + datetime.timedelta(days=VALID_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None if issuer is None else 0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )  # fmt: skip
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key), critical=False)
        .sign(signer, hashes.SHA256())
    )


def build_pki(now: datetime.datetime | None = None) -> dict[str, bytes]:
    """Every file of the PKI, by name."""
    now = now or datetime.datetime.now(datetime.UTC)
    root_key = ec.generate_private_key(ec.SECP256R1())
    root = _ca_certificate(f"{ORG} root", root_key, None, root_key, now)
    issuer_key = ec.generate_private_key(ec.SECP256R1())
    issuer = _ca_certificate(SENTRY_ID, issuer_key, root, root_key, now)
    signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    kid = "nemesis"
    files = {
        "ca.crt": root.public_bytes(serialization.Encoding.PEM),
        "issuer.crt": issuer.public_bytes(serialization.Encoding.PEM),
        "issuer.key": issuer_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ),
        "jwks.json": build_jwks(signing_key, kid).encode(),
    }
    for name, subject in token_names().items():
        files[name] = (build_token(signing_key, kid, subject) + "\n").encode()
    return files


def _current(pki_dir: Path) -> bool:
    """True when PKI_DIR holds every file and its certificates last more than 30 days."""
    names = ("ca.crt", "issuer.crt", "issuer.key", "jwks.json", *token_names())
    if not all((pki_dir / name).is_file() for name in names):
        return False
    try:
        certs = [x509.load_pem_x509_certificate((pki_dir / n).read_bytes()) for n in ("ca.crt", "issuer.crt")]
    except (OSError, ValueError):
        return False
    remaining = min(c.not_valid_after_utc for c in certs) - datetime.datetime.now(datetime.UTC)
    return remaining.total_seconds() > RENEW_WITHIN_SECONDS


def ensure_dapr_pki(pki_dir: Path, echo: Callable[[str], None] = print) -> None:
    """Make sure PKI_DIR holds a current PKI (see the module docstring)."""
    if _current(pki_dir):
        restrict(pki_dir)
        return
    new_dir = pki_dir.with_name(pki_dir.name + ".new")
    try:
        files = build_pki()
        shutil.rmtree(new_dir, ignore_errors=True)
        new_dir.mkdir(mode=0o700, parents=True)
        for name, data in files.items():
            (new_dir / name).write_bytes(data)
            # Readable by the sidecars' non-root user through their bind mounts; the directory keeps other host
            # users out
            os.chmod(new_dir / name, 0o644)
        for keep in ("README.md",):
            if (pki_dir / keep).is_file():
                shutil.copy2(pki_dir / keep, new_dir / keep)
        old_dir = pki_dir.with_name(pki_dir.name + ".old")
        shutil.rmtree(old_dir, ignore_errors=True)
        if pki_dir.exists():
            pki_dir.rename(old_dir)
        new_dir.rename(pki_dir)
        shutil.rmtree(old_dir, ignore_errors=True)
        restrict(pki_dir)
    except (OSError, ValueError) as e:
        shutil.rmtree(new_dir, ignore_errors=True)
        raise PkiError(f"could not create the Dapr sidecar certificates in {pki_dir} ({e})") from e
    echo(f"Created the Dapr sidecars' certificate authority and tokens in {pki_dir}.")


def restrict(pki_dir: Path) -> None:
    """Only the owner may enter PKI_DIR (git checks it out world-readable)."""
    os.chmod(pki_dir, 0o700)


def trust_anchors(pki_dir: Path) -> str:
    """DAPR_TRUST_ANCHORS: the root certificate, PEM (without the final newline, as the bash port's $(cat) gives
    it)."""
    try:
        return (pki_dir / "ca.crt").read_text().rstrip("\n")
    except OSError:
        return ""
