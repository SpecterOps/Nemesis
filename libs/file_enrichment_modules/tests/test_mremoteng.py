"""mRemoteNG confCons.xml parsing and password decryption (AES-GCM, and the legacy AES-CBC scheme).

Synthetic cases derive their keys with stdlib ``hashlib`` and assemble the ciphertext
layout independently. The release matrix uses raw configs from the official mRemoteNG writers.
"""

import base64
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import pytest
from common.models import FindingCategory
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from file_enrichment_modules.mremoteng import analyzer
from file_enrichment_modules.mremoteng.analyzer import (
    DEFAULT_PASSWORD,
    MRemoteNGParser,
    WrongMasterPassword,
    decrypt_legacy_password,
    decrypt_password,
)

_RELEASE_FIXTURES = Path(__file__).with_name("fixtures") / "mremoteng"
_MODERN_RELEASES = [("1.75", "2.6"), ("1.76.20", "2.6"), ("1.77.1", "2.7"), ("1.78.2", "2.9")]
_INGEST_NAMES = [("confCons.xml", False), ("renamed-artifact.dat", True)]


def _encrypt(plaintext: str, password: str = DEFAULT_PASSWORD, iterations: int = 1000) -> str:
    """Produce an mRemoteNG-format AES-GCM blob the way the file format stores it."""
    salt = os.urandom(16)
    nonce = os.urandom(16)
    key = hashlib.pbkdf2_hmac("sha1", password.encode(), salt, iterations, dklen=32)
    ct_and_tag = AESGCM(key).encrypt(nonce, plaintext.encode(), salt)  # AAD = salt
    return base64.b64encode(salt + nonce + ct_and_tag).decode()


def _encrypt_legacy(plaintext: str, password: str = DEFAULT_PASSWORD) -> str:
    """Independent encoder for the pre-2.6 scheme: base64(IV || AES-128-CBC), key MD5(password), PKCS7."""
    data = plaintext.encode()
    pad = 16 - len(data) % 16
    iv = os.urandom(16)
    encryptor = Cipher(algorithms.AES(hashlib.md5(password.encode()).digest()), modes.CBC(iv)).encryptor()
    return base64.b64encode(iv + encryptor.update(data + bytes([pad]) * pad) + encryptor.finalize()).decode()


def _legacy_confcons(nodes: str, master_password: str = DEFAULT_PASSWORD, version: str = "2.5") -> str:
    marker = "ThisIsNotProtected" if master_password == DEFAULT_PASSWORD else "ThisIsProtected"
    protected = _encrypt_legacy(marker, master_password)
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        f'<Connections Name="Connections" Export="False" Protected="{protected}" ConfVersion="{version}">'
        f"{nodes}</Connections>"
    )


@pytest.fixture
def parser():
    return MRemoteNGParser.__new__(MRemoteNGParser)  # pure helpers need no storage/DB


def _confcons(nodes: str, *, namespace_prefix: str = "mrng", **root_attrs: str) -> str:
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
    root = f"{namespace_prefix}:Connections" if namespace_prefix else "Connections"
    namespace = f' xmlns:{namespace_prefix}="http://mremoteng.org"' if namespace_prefix else ""
    return f'<?xml version="1.0" encoding="utf-8"?>\n<{root}{namespace} {attr_str}>{nodes}</{root}>'


def _node(name: str, host: str, user: str, password_b64: str, **extra: str) -> str:
    attrs = {"Name": name, "Type": "Connection", "Hostname": host, "Username": user, "Password": password_b64}
    attrs.update(extra)
    return "<Node " + " ".join(f'{k}="{v}"' for k, v in attrs.items()) + " />"


# ── decryption primitive ────────────────────────────────────────────────────
def test_decrypt_upstream_protection_marker():
    # Protected attribute from mRemoteNGTests/Resources/confCons_v2_6_5k-iterations.xml.
    # https://github.com/mRemoteNG/mRemoteNG/blob/c4953d44e2aa388cbf12b1d8edf8ee39b8e9fc81/mRemoteNGTests/Resources/confCons_v2_6_5k-iterations.xml
    marker = "Z1IOT8h7neJ5V7es5Iv63A2WsDG6QWl10F/Rb9ljKxvCseEITty1BfMNgiaVPfm7w61uabQKqu2waDCXUpLo1OZW"
    assert decrypt_password(marker, iterations=5_000) == "ThisIsNotProtected"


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
    assert conn["password_status"] == "authentication_failed"
    assert parser._has_credentials(parsed["connections"]) is False


def test_custom_kdf_iterations_from_root_attribute(parser):
    xml = _confcons(_node("h", "host", "u", _encrypt("tops3cret", iterations=10000)), KdfIterations="10000")
    parsed = parser._parse_mremoteng_xml(xml)

    assert parsed["kdf_iterations"] == 10000
    assert parsed["connections"][0]["password"] == "tops3cret"


def test_unsupported_cipher_mode_is_detected_not_decrypted(parser):
    xml = _confcons(_node("h", "host", "u", "Zm9vYmFy"), BlockCipherMode="EAX")
    parsed = parser._parse_mremoteng_xml(xml)

    assert parsed["supported"] is False
    assert parsed["connections"][0]["password_status"] == "unsupported_protection"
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


PROJECT_ID = uuid4()


@pytest.fixture
def ingest(tmp_path, monkeypatch):
    path = tmp_path / "collected.xml"
    object_id = uuid4()

    async def download_bytes(requested_id, *, length, project_id):
        assert (requested_id, project_id) == (object_id, PROJECT_ID)
        return path.read_bytes()[:length]

    uploads = []

    async def upload_file(file_path, *, project_id):
        assert project_id == PROJECT_ID
        uploads.append(Path(file_path).read_text(encoding="utf-8"))
        return uuid4()

    storage = SimpleNamespace(download_bytes=download_bytes, upload_file=upload_file)
    monkeypatch.setattr(analyzer, "StorageMinio", lambda: storage)
    module = MRemoteNGParser()

    async def run(xml: str | bytes, *, file_name="renamed.xml", via_storage=False, expected_detection=None):
        nonlocal path
        path = tmp_path / file_name
        path.write_bytes(xml.encode("utf-8") if isinstance(xml, str) else xml)
        uploads.clear()
        metadata = SimpleNamespace(
            object_id=object_id,
            project_id=PROJECT_ID,
            file_name=file_name,
            is_plaintext=True,
            size=path.stat().st_size,
        )
        monkeypatch.setattr(analyzer, "get_file_enriched_async", AsyncMock(return_value=metadata))
        file_path = None if via_storage else str(path)
        detected = await module.should_process(object_id, file_path)
        if expected_detection is not None:
            assert detected is expected_detection
        if not detected:
            return None, None
        result = await module.process(object_id, file_path)
        assert result is not None
        if not result.findings:
            return None, None
        [finding] = result.findings
        [transform] = result.transforms
        [report] = uploads  # the report is a stored object, like every other module's transform
        assert transform.type == "displayable_parsed"
        assert transform.metadata == {
            "file_name": f"{file_name}_analysis.txt",
            "display_type_in_dashboard": "monaco",
            "default_display": True,
        }
        assert finding.data[0].metadata is not None
        summary = finding.data[0].metadata["summary"]
        assert summary.startswith("```") and summary.endswith("```\n")
        return finding, report

    return run


@pytest.mark.asyncio
@pytest.mark.parametrize("prefix", ["", "connections"])
async def test_detects_renamed_configuration(ingest, prefix):
    xml = _confcons(_node("server", "host", "user", _encrypt("pw")), namespace_prefix=prefix)
    finding, _ = await ingest(xml, via_storage=bool(prefix))

    assert finding.category == FindingCategory.CREDENTIAL
    assert finding.raw_data["connections"][0]["password"] == "pw"


@pytest.mark.asyncio
async def test_ignores_unrelated_xml_even_with_matching_filename(ingest):
    xml = '<Connections><Node Type="Connection" /></Connections>'
    assert await ingest(xml, file_name="confCons.xml") == (None, None)


@pytest.mark.asyncio
async def test_full_file_has_multiple_sibling_nodes_and_can_exceed_detection_prefix(ingest):
    nodes = (
        "   "
        + _node("first", "first.example", "a", _encrypt("one"))
        + "\n"
        + _node("second", "second.example", "b", _encrypt("two"))
        + "<!--"
        + "x" * 70_000
        + "-->"
    )
    finding, display = await ingest(_confcons(_encrypt(nodes), FullFileEncryption="true"))

    assert finding.category == FindingCategory.CREDENTIAL
    assert finding.raw_data["encryption"]["decryption_status"] == "decrypted"
    assert [node["password"] for node in finding.raw_data["connections"]] == ["one", "two"]
    assert "second.example" in display


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("options", "protection", "status"),
    [
        ({}, "master_password", "authentication_failed"),
        ({"BlockCipherMode": "CCM"}, "master_password", "unsupported_protection"),
        ({"KeyProtection": "Dpapi", "KdfIterations": "0"}, "dpapi", "unsupported_protection"),
    ],
)
async def test_unreadable_full_file_generates_config_finding(ingest, options, protection, status):
    xml = _confcons(_encrypt("<Node />", password="another-master"), FullFileEncryption="true", **options)
    finding, _ = await ingest(xml)

    assert finding.category == FindingCategory.MISC
    assert finding.raw_data["connections"] == []
    assert finding.raw_data["encryption"]["key_protection"] == protection
    assert finding.raw_data["encryption"]["decryption_status"] == status


@pytest.mark.asyncio
async def test_malformed_decrypted_body_generates_config_finding(ingest):
    finding, _ = await ingest(_confcons(_encrypt("<Node>"), FullFileEncryption="true"))

    assert finding.category == FindingCategory.MISC
    assert finding.raw_data["encryption"]["decryption_status"] == "invalid_encrypted_xml"


def test_legacy_decrypt_roundtrip_and_wrong_password():
    blob = _encrypt_legacy("P@ssw0rd-☃")
    assert decrypt_legacy_password(blob) == "P@ssw0rd-☃"
    with pytest.raises(WrongMasterPassword):
        decrypt_legacy_password(_encrypt_legacy("P@ssw0rd-☃" * 4, password="another-master"))
    with pytest.raises(ValueError, match="not a legacy"):
        decrypt_legacy_password(base64.b64encode(b"x" * 33).decode())


@pytest.mark.asyncio
@pytest.mark.parametrize("version", ["2.5", "2,5"])
async def test_legacy_config_is_decrypted_without_attempting_gcm(ingest, monkeypatch, version):
    gcm = Mock(side_effect=AssertionError("legacy data must bypass GCM"))
    monkeypatch.setattr(analyzer, "decrypt_password", gcm)
    xml = _legacy_confcons(_node("old", "example", "u", _encrypt_legacy("legacy-pw")), version=version)
    finding, display = await ingest(xml)

    assert finding.category == FindingCategory.CREDENTIAL
    assert finding.raw_data["encryption"]["key_protection"] == "legacy"
    assert finding.raw_data["encryption"]["kdf_iterations"] is None
    assert finding.raw_data["connections"][0]["password"] == "legacy-pw"
    assert "Legacy AES-CBC" in display
    gcm.assert_not_called()


@pytest.mark.asyncio
async def test_legacy_custom_master_password_is_flagged(ingest):
    blob = _encrypt_legacy("hidden", password="another-master")
    finding, display = await ingest(_legacy_confcons(_node("old", "example", "u", blob), "another-master"))

    assert finding.category == FindingCategory.MISC
    assert finding.raw_data["encryption"]["decryption_status"] == "custom_master_password"
    assert finding.raw_data["connections"][0]["password_status"] == "custom_master_password"
    assert "<PROTECTED BY CUSTOM MASTER PASSWORD>" in display


@pytest.mark.asyncio
async def test_legacy_malformed_blobs_are_not_credentials(ingest):
    xml = f'<Connections ConfVersion="2.5" Protected="legacy">{_node("old", "example", "u", "legacy")}</Connections>'
    finding, _ = await ingest(xml)

    assert finding.category == FindingCategory.MISC
    assert finding.raw_data["connections"][0]["password_status"] == "decrypt_error"


@pytest.mark.asyncio
@pytest.mark.parametrize("via_storage", [False, True])
async def test_legacy_fully_encrypted_file_is_detected_and_decrypted(ingest, via_storage):
    inner = _legacy_confcons(_node("old", "example", "u", _encrypt_legacy("legacy-pw")))
    finding, display = await ingest(_encrypt_legacy(inner), via_storage=via_storage, expected_detection=True)

    assert finding.category == FindingCategory.CREDENTIAL
    assert finding.raw_data["encryption"]["full_file_encryption"] is True
    assert finding.raw_data["encryption"]["decryption_status"] == "decrypted"
    assert finding.raw_data["connections"][0]["password"] == "legacy-pw"
    assert "Legacy AES-CBC" in display


@pytest.mark.asyncio
async def test_opaque_base64_that_is_not_a_legacy_config_is_ignored(ingest):
    assert await ingest(_encrypt_legacy("<html>not a config</html>"), expected_detection=False) == (None, None)
    random_text = base64.b64encode(os.urandom(4096)).decode()
    assert await ingest(random_text, expected_detection=False) == (None, None)


@pytest.mark.asyncio
async def test_protected_marker_identifies_custom_master_password_with_one_derivation(ingest, monkeypatch):
    decrypt = Mock(wraps=decrypt_password)
    monkeypatch.setattr(analyzer, "decrypt_password", decrypt)
    nodes = "".join(_node(f"n{i}", "host", "u", _encrypt("pw", password="custom")) for i in range(5))
    xml = _confcons(nodes, Protected=_encrypt("ThisIsProtected", password="custom"))
    finding, display = await ingest(xml)

    assert finding.category == FindingCategory.MISC
    assert finding.raw_data["encryption"]["decryption_status"] == "custom_master_password"
    assert {node["password_status"] for node in finding.raw_data["connections"]} == {"custom_master_password"}
    assert "A custom master password protects this file" in display
    assert "<PROTECTED BY CUSTOM MASTER PASSWORD>" in display
    decrypt.assert_called_once()


def test_protected_marker_for_default_password_allows_decryption(parser):
    xml = _confcons(_node("h", "host", "u", _encrypt("pw")), Protected=_encrypt("ThisIsNotProtected"))
    parsed = parser._parse_mremoteng_xml(xml)

    assert parsed["decryption_status"] == "available"
    assert parsed["connections"][0]["password"] == "pw"


def test_malformed_protected_marker_falls_back_to_each_password(parser):
    xml = _confcons(_node("h", "host", "u", _encrypt("pw")), Protected="AAAA")
    assert parser._parse_mremoteng_xml(xml)["connections"][0]["password"] == "pw"


@pytest.mark.asyncio
async def test_folder_credentials_follow_inheritance_and_reuse_derivation(ingest, monkeypatch):
    decrypt = Mock(wraps=decrypt_password)
    monkeypatch.setattr(analyzer, "decrypt_password", decrypt)
    first = _node("first", "host1", "", "", InheritUsername="true", InheritPassword="true")
    second = _node("second", "host2", "", "", InheritUsername="true", InheritPassword="true")
    subfolder = f'<Node Type="Container" InheritUsername="true" InheritPassword="true">{second}</Node>'
    folder = f'<Node Type="Container" Username="parent" Password="{_encrypt("inherited")}">{first}{subfolder}</Node>'
    finding, _ = await ingest(_confcons(folder))

    assert finding.category == FindingCategory.CREDENTIAL
    connections = finding.raw_data["connections"]
    assert [node["name"] for node in connections] == ["first", "second"]
    assert [(node["username"], node["password"]) for node in connections] == [("parent", "inherited")] * 2
    decrypt.assert_called_once()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("credential_key", "label", "prefix", "host_field"),
    [("rd_gateway", "RD Gateway", "RDGateway", "Hostname"), ("vnc_proxy", "VNC proxy", "VNCProxy", "IP")],
)
async def test_auxiliary_credentials_can_trigger_credential_finding(ingest, credential_key, label, prefix, host_field):
    node = _node(
        "server",
        "host",
        "",
        "",
        **{
            f"{prefix}{host_field}": "proxy.example",
            f"{prefix}Username": "proxy",
            f"{prefix}Password": _encrypt("aux"),
        },
    )
    finding, display = await ingest(_confcons(node))

    assert finding.category == FindingCategory.CREDENTIAL
    [connection] = finding.raw_data["connections"]
    assert connection["password_status"] == "empty"
    assert connection[credential_key]["password"] == "aux"
    assert connection[credential_key]["hostname"] == "proxy.example"
    assert label in display


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("iterations", "status"),
    [
        (str(analyzer.MAX_KDF_ITERATIONS + 1), "kdf_limit_exceeded"),
        ("0", "invalid_kdf"),
        ("bad", "invalid_kdf"),
    ],
)
async def test_invalid_or_excessive_kdf_bypasses_decrypt(ingest, monkeypatch, iterations, status):
    decrypt = Mock(side_effect=AssertionError("invalid KDF reached the crypto backend"))
    monkeypatch.setattr(analyzer, "decrypt_password", decrypt)
    xml = _confcons(_node("server", "host", "user", "encrypted"), KdfIterations=iterations)
    finding, _ = await ingest(xml)

    assert finding.category == FindingCategory.MISC
    assert finding.raw_data["encryption"]["decryption_status"] == status
    assert finding.raw_data["connections"][0]["password_status"] == status
    decrypt.assert_not_called()


@pytest.mark.asyncio
async def test_outer_file_and_passwords_share_the_kdf_budget(ingest, monkeypatch):
    monkeypatch.setattr(analyzer, "MAX_FILE_KDF_ITERATIONS", 2_000)
    decrypt = Mock(wraps=decrypt_password)
    monkeypatch.setattr(analyzer, "decrypt_password", decrypt)
    # A real password that resembles a status marker must still count as a credential.
    nodes = _node("first", "host", "a", _encrypt("<EMPTY>")) + _node("second", "host", "b", _encrypt("two"))
    finding, _ = await ingest(_confcons(_encrypt(nodes), FullFileEncryption="true"))

    assert finding.category == FindingCategory.CREDENTIAL
    assert finding.raw_data["encryption"]["decryption_status"] == "kdf_limit_exceeded"
    first, second = finding.raw_data["connections"]
    assert first["password"] == "<EMPTY>"
    assert first["password_status"] == "decrypted"
    assert second["password_status"] == "kdf_limit_exceeded"
    assert decrypt.call_count == 2


@pytest.mark.asyncio
async def test_rejects_doctype_at_detection_and_parse(ingest, parser):
    xml = (
        '<!DOCTYPE Connections [<!ENTITY field "expanded">]>'
        '<Connections ConfVersion="2.6" Protected="marker"><Node Username="&field;" /></Connections>'
    )
    assert await ingest(xml) == (None, None)
    assert parser._parse_mremoteng_xml(xml)["recognized"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize("via_storage", [False, True])
async def test_oversized_config_is_reported_without_reading_it_all(ingest, monkeypatch, via_storage):
    monkeypatch.setattr(analyzer, "MAX_CONFIG_BYTES", 2_048)
    monkeypatch.setattr(analyzer, "_ROOT_SCAN_BYTES", 1_024)
    decrypt = Mock(side_effect=AssertionError("an oversized config must not be decrypted"))
    monkeypatch.setattr(analyzer, "decrypt_password", decrypt)
    parse = Mock(side_effect=AssertionError("an oversized config must not be parsed in full"))
    monkeypatch.setattr(analyzer, "_parse_xml", parse)
    xml = _confcons(_node("server", "host", "user", _encrypt("pw")) * 20, Protected=_encrypt("ThisIsNotProtected"))
    finding, display = await ingest(xml, via_storage=via_storage)

    assert finding.category == FindingCategory.MISC
    assert finding.raw_data["encryption"]["decryption_status"] == "file_limit_exceeded"
    assert finding.raw_data["connections"] == []
    assert "exceeds the size limit" in display


def test_oversized_unrelated_content_is_not_recognized(parser, monkeypatch):
    monkeypatch.setattr(analyzer, "MAX_CONFIG_BYTES", 512)
    assert parser._parse_mremoteng_xml("<html>" + " " * 600 + "</html>")["recognized"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize("full_file", [False, True])
async def test_xml_element_limit_is_reported_for_outer_and_decrypted_body(ingest, monkeypatch, full_file):
    monkeypatch.setattr(analyzer, "MAX_XML_ELEMENTS", 3)
    body = _node("server", "host", "user", _encrypt("pw")) * 3
    xml = _confcons(_encrypt(body), FullFileEncryption="true") if full_file else _confcons(body)
    finding, display = await ingest(xml)

    assert finding.category == FindingCategory.MISC
    assert finding.raw_data["encryption"]["decryption_status"] == "xml_limit_exceeded"
    assert finding.raw_data["connections"] == []
    assert "exceeds the XML element limit" in display


@pytest.mark.asyncio
async def test_limits_are_logged(ingest, monkeypatch):
    warning = Mock()
    monkeypatch.setattr(analyzer.logger, "warning", warning)
    await ingest(_confcons(_node("a", "host", "u", "") * 2))
    warning.assert_not_called()

    monkeypatch.setattr(analyzer, "MAX_CONNECTIONS", 1)
    await ingest(_confcons(_node("a", "host", "u", "") * 2))
    warning.assert_called_once()
    assert warning.call_args.kwargs["connections_reported"] == 1


def test_default_limits_fit_a_ten_thousand_connection_config(parser):
    # Real nodes carry about 3 KB of attributes; the extracted record is what the data budget counts.
    blob = _encrypt("pw")
    filler = " ".join(f'Inherit{i}="False"' for i in range(150))
    node = _node("server", "host.example.invalid", "user", blob)[:-2] + filler + " />"
    xml = _confcons(node * 10_000)
    assert 25 * 1024 * 1024 < len(xml) < analyzer.MAX_CONFIG_BYTES
    parsed = parser._parse_mremoteng_xml(xml)

    assert parsed["connections_truncated"] is False
    assert len(parsed["connections"]) == 10_000
    assert parsed["connections"][-1]["password"] == "pw"


@pytest.mark.asyncio
async def test_inherited_results_respect_record_and_report_budgets(ingest, monkeypatch):
    monkeypatch.setattr(analyzer, "MAX_CONNECTION_DATA_BYTES", 256 * 1024)
    monkeypatch.setattr(analyzer, "MAX_REPORT_BYTES", 128 * 1024)
    monkeypatch.setattr(analyzer, "MAX_SUMMARY_BYTES", 16 * 1024)
    field = "x" * (2 * analyzer.MAX_FIELD_CHARS)
    children = '<Node InheritUsername="true" />' * 160
    xml = _confcons(f'<Node Type="Container" Username="{field}">{children}</Node>')
    finding, report = await ingest(xml)

    connections = finding.raw_data["connections"]
    assert finding.raw_data["connections_truncated"] is True
    assert 0 < len(connections) < 160
    assert len(connections[0]["username"]) == analyzer.MAX_FIELD_CHARS
    assert sum(len(json.dumps(conn)) for conn in connections) <= analyzer.MAX_CONNECTION_DATA_BYTES
    assert len(report.encode()) <= analyzer.MAX_REPORT_BYTES
    assert "Some connections were omitted" in report
    summary = finding.data[0].metadata["summary"]
    assert len(summary.encode()) <= analyzer.MAX_SUMMARY_BYTES + 16
    assert "analysis transform has the complete report" in summary


def test_connection_limit_stops_before_deriving_extra_passwords(parser, monkeypatch):
    monkeypatch.setattr(analyzer, "MAX_CONNECTIONS", 1)
    decrypt = Mock(wraps=decrypt_password)
    monkeypatch.setattr(analyzer, "decrypt_password", decrypt)
    first = _node("first", "host", "u", _encrypt("one"))
    second = _node("second", "host", "u", _encrypt("two"))
    parsed = parser._parse_mremoteng_xml(_confcons(first + second))

    assert [conn["name"] for conn in parsed["connections"]] == ["first"]
    assert parsed["connections_truncated"] is True
    decrypt.assert_called_once()


def test_oversized_passwords_are_not_reported_as_credentials(parser, monkeypatch):
    decrypt = Mock(wraps=decrypt_password)
    monkeypatch.setattr(analyzer, "decrypt_password", decrypt)
    ciphertext = "x" * (analyzer.MAX_PASSWORD_BLOB_CHARS + 1)
    large_plaintext = _encrypt("y" * (analyzer.MAX_FIELD_CHARS + 1))
    nodes = _node("first", "host", "u", ciphertext) + _node("second", "host", "u", large_plaintext)
    parsed = parser._parse_mremoteng_xml(_confcons(nodes))

    assert [conn["password_status"] for conn in parsed["connections"]] == ["field_limit_exceeded"] * 2
    assert not parser._has_credentials(parsed["connections"])
    decrypt.assert_called_once()


@pytest.mark.asyncio
async def test_summary_fences_values_from_the_file(ingest):
    label = "![preview](https://example.invalid/image.png) ```` # heading"
    finding, report = await ingest(_confcons(_node(label, "host", "user", _encrypt("pw"))))

    assert finding.category == FindingCategory.CREDENTIAL
    assert label in report
    assert report.startswith("mRemoteNG Configuration Analysis")
    summary = finding.data[0].metadata["summary"]
    # The fence is longer than any backtick run in the report, so the label cannot close it.
    assert summary.removeprefix("`````text\n").removesuffix("\n`````\n") == report.rstrip()


@pytest.mark.asyncio
@pytest.mark.parametrize(("file_name", "via_storage"), _INGEST_NAMES)
@pytest.mark.parametrize(("release", "version"), _MODERN_RELEASES)
@pytest.mark.parametrize(("fixture_name", "full_file"), [("default.xml", False), ("full.xml", True)])
async def test_release_generated_gcm_config(ingest, file_name, via_storage, release, version, fixture_name, full_file):
    data = (_RELEASE_FIXTURES / release / fixture_name).read_bytes()
    finding, _ = await ingest(data, file_name=file_name, via_storage=via_storage, expected_detection=True)

    assert finding.category == FindingCategory.CREDENTIAL
    encryption = finding.raw_data["encryption"]
    assert encryption["conf_version"] == version
    assert encryption["block_cipher_mode"] == "GCM"
    assert encryption["full_file_encryption"] is full_file
    assert encryption["kdf_iterations"] == (5000 if full_file else 1000)
    assert encryption["decryption_status"] == ("decrypted" if full_file else "available")
    connections = {connection["name"]: connection for connection in finding.raw_data["connections"]}
    assert set(connections) == {"direct", "inherited", "gateway", "proxy"}
    assert connections["direct"]["password"] == "direct-☃-test"
    assert connections["inherited"]["username"] == "folder-user"
    assert connections["inherited"]["password"] == "folder-test"
    assert connections["gateway"]["rd_gateway"]["hostname"] == "rdg.example.invalid"
    assert connections["gateway"]["rd_gateway"]["password"] == "gateway-test"
    assert connections["proxy"]["vnc_proxy"]["hostname"] == "vnc-proxy.example.invalid"
    assert connections["proxy"]["vnc_proxy"]["password"] == "proxy-test"


@pytest.mark.asyncio
@pytest.mark.parametrize(("file_name", "via_storage"), _INGEST_NAMES)
@pytest.mark.parametrize(
    ("fixture_path", "status"),
    [
        *((f"{release}/custom-full.xml", "custom_master_password") for release, _ in _MODERN_RELEASES),
        *(
            (f"{release}/eax-full.xml", "unsupported_protection")
            for release, _ in _MODERN_RELEASES
            if release != "1.75"
        ),
    ],
)
async def test_release_generated_unavailable_config(ingest, file_name, via_storage, fixture_path, status):
    data = (_RELEASE_FIXTURES / fixture_path).read_bytes()
    finding, _ = await ingest(data, file_name=file_name, via_storage=via_storage, expected_detection=True)

    assert finding.category == FindingCategory.MISC
    encryption = finding.raw_data["encryption"]
    assert encryption["decryption_status"] == status
    assert encryption["full_file_encryption"] is True
    assert encryption["block_cipher_mode"] == ("EAX" if fixture_path.endswith("/eax-full.xml") else "GCM")
    assert finding.raw_data["connections"] == []


@pytest.mark.asyncio
@pytest.mark.parametrize(("file_name", "via_storage"), _INGEST_NAMES)
@pytest.mark.parametrize(("fixture_name", "full_file"), [("legacy.xml", False), ("legacy-full.bin", True)])
async def test_release_generated_legacy_config(ingest, file_name, via_storage, fixture_name, full_file):
    data = (_RELEASE_FIXTURES / "1.74" / fixture_name).read_bytes()
    finding, display = await ingest(data, file_name=file_name, via_storage=via_storage, expected_detection=True)

    assert finding.category == FindingCategory.CREDENTIAL
    encryption = finding.raw_data["encryption"]
    assert encryption["conf_version"] == "2.5"
    assert encryption["key_protection"] == "legacy"
    assert encryption["full_file_encryption"] is full_file
    assert encryption["decryption_status"] == ("decrypted" if full_file else "available")
    [connection] = finding.raw_data["connections"]
    assert (connection["username"], connection["password"]) == ("fixture-user", "legacy-test")
    assert "Legacy AES-CBC" in display
