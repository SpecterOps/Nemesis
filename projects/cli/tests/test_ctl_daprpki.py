"""The Dapr sidecars' PKI (nemesis_cli/ctl/daprpki.py; tools/lib/dapr_pki.sh is checked against it in
test_ctl_parity.py)."""

import base64
import datetime
import json

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from nemesis_cli.ctl import daprpki


def b64(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def claims(pki, name):
    key = json.loads((pki / "jwks.json").read_text())["keys"][0]
    public = rsa.RSAPublicNumbers(int.from_bytes(b64(key["e"])), int.from_bytes(b64(key["n"]))).public_key()
    header, body, signature = (pki / name).read_text().strip().split(".")
    public.verify(b64(signature), f"{header}.{body}".encode(), padding.PKCS1v15(), hashes.SHA256())
    assert json.loads(b64(header)) == {"alg": "RS256", "kid": "nemesis", "typ": "JWT"}
    return json.loads(b64(body))


def test_creates_a_ca_and_a_token_per_app(tmp_path):
    pki = tmp_path / "pki"
    messages = []
    daprpki.ensure_dapr_pki(pki, messages.append)
    assert messages == [f"Created the Dapr sidecars' certificate authority and tokens in {pki}."]
    assert pki.stat().st_mode & 0o777 == 0o700
    root = x509.load_pem_x509_certificate((pki / "ca.crt").read_bytes())
    issuer = x509.load_pem_x509_certificate((pki / "issuer.crt").read_bytes())
    issuer.verify_directly_issued_by(root)
    assert issuer.subject.rfc4514_string() == "O=spiffe://localhost/ns/default/dapr-sentry"
    assert issuer.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length == 0
    for app_id in daprpki.APP_IDS:
        assert claims(pki, f"{app_id}.token") == {
            "aud": "spiffe://localhost/ns/default/dapr-sentry",
            "sub": f"spiffe://public/ns/default/{app_id}",
        }
    assert claims(pki, "dapr-scheduler.token")["sub"] == "spiffe://localhost/ns/default/dapr-scheduler"
    # The signing key and the root key are never written
    assert sorted(p.name for p in pki.iterdir()) == sorted(
        ["ca.crt", "issuer.crt", "issuer.key", "jwks.json", *daprpki.token_names()]
    )
    assert daprpki.trust_anchors(pki) == (pki / "ca.crt").read_text().rstrip("\n")


def test_keeps_a_current_pki_and_its_readme(tmp_path):
    pki = tmp_path / "pki"
    daprpki.ensure_dapr_pki(pki, print)
    (pki / "README.md").write_text("readme")
    before = (pki / "ca.crt").read_bytes()
    pki.chmod(0o755)
    messages = []
    daprpki.ensure_dapr_pki(pki, messages.append)
    assert messages == [] and (pki / "ca.crt").read_bytes() == before
    assert pki.stat().st_mode & 0o777 == 0o700


@pytest.mark.parametrize("damage", ["missing token", "expiring"])
def test_makes_everything_again(tmp_path, monkeypatch, damage):
    pki = tmp_path / "pki"
    if damage == "expiring":
        soon = datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=daprpki.VALID_DAYS - 10)
        real = daprpki.build_pki
        monkeypatch.setattr(daprpki, "build_pki", lambda now=None: real(soon))
        daprpki.ensure_dapr_pki(pki, print)
        monkeypatch.setattr(daprpki, "build_pki", real)
    else:
        daprpki.ensure_dapr_pki(pki, print)
        (pki / "agents.token").unlink()
    (pki / "README.md").write_text("readme")
    before = (pki / "ca.crt").read_bytes()
    daprpki.ensure_dapr_pki(pki, print)
    assert (pki / "ca.crt").read_bytes() != before
    assert (pki / "agents.token").is_file() and (pki / "README.md").read_text() == "readme"
    # The tokens are signed by the new key
    claims(pki, "web-api.token")


def test_refuses_with_a_clear_error(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("")
    with pytest.raises(daprpki.PkiError, match="could not create the Dapr sidecar certificates"):
        daprpki.ensure_dapr_pki(blocker / "pki", print)
    assert daprpki.trust_anchors(tmp_path / "none") == ""
