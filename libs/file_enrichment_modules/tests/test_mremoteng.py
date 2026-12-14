"""mRemoteNG confCons.xml parsing and AES-GCM password decryption.

The fixtures are built with an independent, spec-conformant encryptor: the key comes from stdlib
``hashlib.pbkdf2_hmac`` and the byte layout (``salt | nonce | ciphertext | tag``) is assembled by
hand, so a wrong offset or KDF in the module cannot be masked by a matching bug in the test.
"""

import base64
import hashlib
import os

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from file_enrichment_modules.mremoteng.analyzer import (
    DEFAULT_PASSWORD,
    MRemoteNGParser,
    decrypt_password,
)


def _encrypt(plaintext: str, password: str = DEFAULT_PASSWORD, iterations: int = 1000) -> str:
    """Produce an mRemoteNG-format AES-GCM blob the way the file format stores it."""
    salt = os.urandom(16)
    nonce = os.urandom(16)
    key = hashlib.pbkdf2_hmac("sha1", password.encode(), salt, iterations, dklen=32)
    ct_and_tag = AESGCM(key).encrypt(nonce, plaintext.encode(), salt)  # AAD = salt
    return base64.b64encode(salt + nonce + ct_and_tag).decode()


@pytest.fixture
def parser():
    return MRemoteNGParser.__new__(MRemoteNGParser)  # pure helpers need no storage/DB


def _confcons(nodes: str, **root_attrs: str) -> str:
    attrs = {
        "Name": "Connections",
        "EncryptionEngine": "AES",
        "BlockCipherMode": "GCM",
        "KdfIterations": "1000",
        "FullFileEncryption": "false",
        "ConfVersion": "2.6",
    }
    attrs.update(root_attrs)
    attr_str = " ".join(f'{k}="{v}"' for k, v in attrs.items())
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        f'<mrng:Connections xmlns:mrng="http://mremoteng.org" {attr_str}>{nodes}</mrng:Connections>'
    )


def _node(name: str, host: str, user: str, password_b64: str, **extra: str) -> str:
    attrs = {"Name": name, "Type": "Connection", "Hostname": host, "Username": user, "Password": password_b64}
    attrs.update(extra)
    return "<Node " + " ".join(f'{k}="{v}"' for k, v in attrs.items()) + " />"


# ── decryption primitive ────────────────────────────────────────────────────
def test_decrypt_roundtrip_default_password():
    assert decrypt_password(_encrypt("P@ssw0rd!")) == "P@ssw0rd!"


def test_decrypt_respects_custom_iteration_count():
    blob = _encrypt("secret", iterations=5000)
    assert decrypt_password(blob, iterations=5000) == "secret"
    with pytest.raises(InvalidTag):
        decrypt_password(blob, iterations=1000)  # wrong KDF count -> auth fails


def test_decrypt_wrong_password_raises():
    with pytest.raises(InvalidTag):
        decrypt_password(_encrypt("secret", password="customMaster"))


# ── config parsing ──────────────────────────────────────────────────────────
def test_parse_decrypts_default_password_connections(parser):
    xml = _confcons(
        _node("prod-dc", "10.0.0.5", "administrator", _encrypt("Winter2026!"), Domain="CORP", Protocol="RDP")
    )
    parsed = parser._parse_mremoteng_xml(xml)

    assert parsed["supported"] is True
    [conn] = parsed["connections"]
    assert conn["hostname"] == "10.0.0.5"
    assert conn["username"] == "administrator"
    assert conn["domain"] == "CORP"
    assert conn["password"] == "Winter2026!"
    assert parser._has_credentials(parsed["connections"]) is True


def test_custom_master_password_is_flagged_not_crashed(parser):
    xml = _confcons(_node("jump", "jump.corp", "svc", _encrypt("hunter2", password="notDefault")))
    parsed = parser._parse_mremoteng_xml(xml)

    [conn] = parsed["connections"]
    assert conn["password"] == "<PROTECTED BY CUSTOM MASTER PASSWORD>"
    assert parser._has_credentials(parsed["connections"]) is False


def test_custom_kdf_iterations_from_root_attribute(parser):
    xml = _confcons(_node("h", "host", "u", _encrypt("tops3cret", iterations=10000)), KdfIterations="10000")
    parsed = parser._parse_mremoteng_xml(xml)

    assert parsed["kdf_iterations"] == 10000
    assert parsed["connections"][0]["password"] == "tops3cret"


def test_unsupported_cipher_mode_is_detected_not_decrypted(parser):
    xml = _confcons(_node("h", "host", "u", "Zm9vYmFy"), BlockCipherMode="CBC")
    parsed = parser._parse_mremoteng_xml(xml)

    assert parsed["supported"] is False
    assert parsed["connections"][0]["password"] == "<UNSUPPORTED CIPHER>"
    assert parser._has_credentials(parsed["connections"]) is False


def test_container_nodes_without_credentials_are_skipped(parser):
    container = '<Node Name="Folder" Type="Container">{child}</Node>'.format(child=_node("c", "h", "u", _encrypt("pw")))
    parsed = parser._parse_mremoteng_xml(_confcons(container))

    # The Container node is skipped; its Connection child is still parsed.
    assert [c["name"] for c in parsed["connections"]] == ["c"]


def test_full_file_encryption_roundtrip(parser):
    inner = _node("secret-host", "10.1.1.1", "root", _encrypt("r00tpw"))
    blob = _encrypt(inner)
    xml = _confcons(blob, FullFileEncryption="true")
    parsed = parser._parse_mremoteng_xml(xml)

    assert parsed["full_file_encryption"] is True
    assert parsed["connections"][0]["password"] == "r00tpw"


def test_malformed_xml_yields_no_connections(parser):
    assert parser._parse_mremoteng_xml("<mrng:Connections> not closed")["connections"] == []


def test_empty_password_attribute(parser):
    parsed = parser._parse_mremoteng_xml(_confcons(_node("h", "host", "", "")))
    assert parsed["connections"][0]["password"] == "<EMPTY>"
    assert parser._has_credentials(parsed["connections"]) is False
