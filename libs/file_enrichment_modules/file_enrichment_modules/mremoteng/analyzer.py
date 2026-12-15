# enrichment_modules/mremoteng/analyzer.py
import base64
import hashlib
import json
import re
import tempfile
import xml.etree.ElementTree as ET
from typing import ClassVar
from uuid import UUID

from common.logger import get_logger
from common.models import EnrichmentResult, FileObject, Finding, FindingCategory, FindingOrigin, Transform
from common.state_helpers import get_file_enriched_async
from common.storage import StorageMinio
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA1
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.padding import PKCS7
from defusedxml import DefusedXmlException
from defusedxml.ElementTree import DefusedXMLParser
from file_enrichment_modules.module_loader import EnrichmentModule

logger = get_logger(__name__)

DEFAULT_PASSWORD = "mR3m"
DEFAULT_KDF_ITERATIONS = 1_000
# mRemoteNG's security settings allow up to 50,000 iterations per derivation.
# Bound the total as well because each distinct password blob has its own salt.
MAX_KDF_ITERATIONS = 50_000
MAX_FILE_KDF_ITERATIONS = 25_000_000
# A saved connection is roughly 3 KB of XML and 200-250 bytes of extracted data, so these limits leave room for
# about 10,000 connections. A config beyond a limit still produces a finding that says which limit was reached.
MAX_CONFIG_BYTES = 32 * 1024 * 1024
MAX_XML_ELEMENTS = 100_000
MAX_CONNECTIONS = 10_000
MAX_FIELD_CHARS = 4_096
MAX_PASSWORD_BLOB_CHARS = 24 * 1024
MAX_CONNECTION_DATA_BYTES = 3 * 1024 * 1024
MAX_REPORT_BYTES = 3 * 1024 * 1024
# The finding summary is stored with the finding; the complete report is the file's transform.
MAX_SUMMARY_BYTES = 256 * 1024
_ROOT_SCAN_BYTES = 64 * 1024
_SALT_LEN = 16
_NONCE_LEN = 16
_TAG_LEN = 16
_BLOCK_LEN = 16
# The root's Protected attribute encrypts one of these: the first with the default master password, the second
# with a custom one.
_PROTECTION_MARKERS = {"ThisIsNotProtected", "ThisIsProtected"}

_MRNG_NS = "{http://mremoteng.org}"
_NODE_TAGS = {"Node", f"{_MRNG_NS}Node"}
_CIPHER_ATTRIBUTES = {"EncryptionEngine", "BlockCipherMode", "KdfIterations"}
_CONNECTION_FIELDS = {
    "Hostname": "<UNKNOWN>",
    "Protocol": "",
    "Port": "",
    "Username": "",
    "Domain": "",
    "Password": "",
    "RDGatewayHostname": "",
    "RDGatewayUsername": "",
    "RDGatewayDomain": "",
    "RDGatewayPassword": "",
    "VNCProxyIP": "",
    "VNCProxyPort": "",
    "VNCProxyUsername": "",
    "VNCProxyPassword": "",
}
_AUXILIARY_CREDENTIALS = {
    "rd_gateway": ("RD Gateway", "RDGateway", {"hostname": "Hostname", "username": "Username", "domain": "Domain"}),
    "vnc_proxy": ("VNC proxy", "VNCProxy", {"hostname": "IP", "port": "Port", "username": "Username"}),
}
_PASSWORD_MARKERS = {
    "empty": "<EMPTY>",
    "unsupported_protection": "<UNSUPPORTED PROTECTION>",
    "invalid_kdf": "<INVALID KDF ITERATIONS>",
    "kdf_limit_exceeded": "<KDF LIMIT EXCEEDED>",
    "custom_master_password": "<PROTECTED BY CUSTOM MASTER PASSWORD>",
    "authentication_failed": "<AUTHENTICATION FAILED>",
    "decrypt_error": "<DECRYPT ERROR>",
    "field_limit_exceeded": "<FIELD LIMIT EXCEEDED>",
}
_STATUS_MESSAGES = {
    "unsupported_protection": "This protection scheme is unsupported.",
    "invalid_kdf": "The file declares an invalid KDF iteration count.",
    "kdf_limit_exceeded": "The KDF work limit was reached. Some or all passwords remain encrypted.",
    "custom_master_password": "A custom master password protects this file. Its passwords remain encrypted.",
    "authentication_failed": "Authentication with the default master password failed.",
    "file_limit_exceeded": "The file exceeds the size limit for analysis. Its connections were not parsed.",
    "xml_limit_exceeded": "The file exceeds the XML element limit for analysis. Its connections were not parsed.",
    "decrypt_error": "The encrypted file body is missing or malformed.",
    "invalid_encrypted_xml": "The decrypted file body is invalid XML.",
}


class _XMLLimitExceeded(ValueError):
    pass


class WrongMasterPassword(Exception):
    """A legacy (unauthenticated) blob did not decrypt to valid text under the given master password."""


class _RootFound(Exception):
    def __init__(self, root: ET.Element):
        self.root = root


class _ConfigTreeBuilder(ET.TreeBuilder):
    def __init__(self, *, root_only: bool = False):
        super().__init__()
        self.root_only = root_only
        self.elements = 0

    def start(self, tag: str, attrs: dict[str, str]) -> ET.Element:
        self.elements += 1
        if self.elements > MAX_XML_ELEMENTS:
            raise _XMLLimitExceeded("XML element limit exceeded")
        element = super().start(tag, attrs)
        if self.root_only:
            raise _RootFound(element)
        return element


def _bounded_text(value: str) -> str:
    if len(value) <= MAX_FIELD_CHARS:
        return value
    return value[: MAX_FIELD_CHARS - 1] + "…"


def _xml_parser(*, root_only: bool = False) -> DefusedXMLParser:
    """A parser that refuses a DOCTYPE (connection files have none) and caps the element count."""
    return DefusedXMLParser(target=_ConfigTreeBuilder(root_only=root_only), forbid_dtd=True)


def _parse_xml(content: str | bytes) -> ET.Element:
    parser = _xml_parser()
    parser.feed(content)
    return parser.close()


def _parse_root(prefix: str | bytes) -> ET.Element | None:
    """The root element (tag and attributes only) of a document, given its first bytes."""
    try:
        _xml_parser(root_only=True).feed(prefix)
    except _RootFound as found:
        return found.root
    except (ET.ParseError, LookupError, ValueError):
        return None
    return None


def _load_xml(content: bytes) -> tuple[ET.Element | None, str | None]:
    """The parsed document and no limit status, or only its root and the limit that stopped the parse."""
    try:
        return _parse_xml(content), None
    except _XMLLimitExceeded:
        return _parse_root(content[:_ROOT_SCAN_BYTES]), "xml_limit_exceeded"
    except (ET.ParseError, LookupError, ValueError):
        return None, None


def _is_connection_root(root: ET.Element) -> bool:
    if root.tag == f"{_MRNG_NS}Connections":
        return True
    return (
        root.tag == "Connections"
        and bool(root.get("ConfVersion"))
        and ("Protected" in root.attrib or _CIPHER_ATTRIBUTES.issubset(root.attrib))
    )


def decrypt_password(b64_value: str, password: str = DEFAULT_PASSWORD, iterations: int = DEFAULT_KDF_ITERATIONS) -> str:
    """Decrypt one mRemoteNG AES-GCM password blob (the default scheme since v1.75).

    Base64-decoded layout: [16-byte salt][16-byte nonce][ciphertext][16-byte GCM tag]. The key is
    PBKDF2-HMAC-SHA1(password, salt, iterations) at 32 bytes (AES-256), and the salt is the GCM
    associated data. Raises ``InvalidTag`` if GCM authentication fails."""
    raw = base64.b64decode("".join(b64_value.split()), validate=True)
    if len(raw) < _SALT_LEN + _NONCE_LEN + _TAG_LEN:
        raise ValueError("ciphertext too short to be an AES-GCM mRemoteNG blob")
    salt = raw[:_SALT_LEN]
    nonce = raw[_SALT_LEN : _SALT_LEN + _NONCE_LEN]
    ciphertext_and_tag = raw[_SALT_LEN + _NONCE_LEN :]
    key = PBKDF2HMAC(algorithm=SHA1(), length=32, salt=salt, iterations=iterations).derive(password.encode())
    plaintext = AESGCM(key).decrypt(nonce, ciphertext_and_tag, salt)
    return plaintext.decode("utf-8", errors="replace")


def _legacy_cbc_decrypt(raw: bytes, password: str) -> bytes:
    """AES-128-CBC with key MD5(password) and the IV in the first block; the padding is left in place."""
    key = hashlib.md5(password.encode(), usedforsecurity=False).digest()
    decryptor = Cipher(algorithms.AES(key), modes.CBC(raw[:_BLOCK_LEN])).decryptor()
    return decryptor.update(raw[_BLOCK_LEN:]) + decryptor.finalize()


def _legacy_decrypt_bytes(b64_value: str | bytes, password: str = DEFAULT_PASSWORD) -> bytes:
    if isinstance(b64_value, str):
        b64_value = b64_value.encode("ascii", errors="replace")
    raw = base64.b64decode(b"".join(b64_value.split()), validate=True)
    if len(raw) < 2 * _BLOCK_LEN or len(raw) % _BLOCK_LEN:
        raise ValueError("ciphertext is not a legacy mRemoteNG AES-CBC blob")
    unpadder = PKCS7(_BLOCK_LEN * 8).unpadder()
    try:
        return unpadder.update(_legacy_cbc_decrypt(raw, password)) + unpadder.finalize()
    except ValueError as e:
        raise WrongMasterPassword("invalid padding") from e


def decrypt_legacy_password(b64_value: str, password: str = DEFAULT_PASSWORD) -> str:
    """Decrypt one legacy mRemoteNG blob (config versions before 2.6, written by releases before v1.75).

    Base64-decoded layout: [16-byte IV][AES-128-CBC ciphertext, PKCS7 padded], with key MD5(password). The
    scheme is unauthenticated: raises ``WrongMasterPassword`` when the result is not validly padded UTF-8."""
    try:
        return _legacy_decrypt_bytes(b64_value, password).decode("utf-8")
    except UnicodeDecodeError as e:
        raise WrongMasterPassword("plaintext is not UTF-8") from e


def _decrypt_legacy_prefix(prefix: bytes) -> bytes:
    """The start of the XML inside a legacy fully encrypted file (one opaque base64 blob), or b"" if it is not one."""
    encoded = prefix.removeprefix(b"\xef\xbb\xbf").lstrip()
    encoded = encoded[: len(encoded) // 4 * 4]
    try:
        raw = base64.b64decode(encoded, validate=True)
    except ValueError:
        return b""
    raw = raw[: len(raw) // _BLOCK_LEN * _BLOCK_LEN]
    if len(raw) < 2 * _BLOCK_LEN:
        return b""
    inner = _legacy_cbc_decrypt(raw, DEFAULT_PASSWORD)
    return inner if inner.removeprefix(b"\xef\xbb\xbf").startswith((b"<?xml", b"<Connections")) else b""


def _decrypt_legacy_file(content: bytes) -> bytes | None:
    if not _decrypt_legacy_prefix(content[:1024]):
        return None
    try:
        return _legacy_decrypt_bytes(content)
    except (ValueError, WrongMasterPassword):
        return None


class MRemoteNGParser(EnrichmentModule):
    name: str = "mremoteng_parser"
    dependencies: ClassVar[list[str]] = []

    def __init__(self):
        self.storage = StorageMinio()
        self.asyncpg_pool = None
        self.workflows = ["default"]

    async def should_process(self, object_id: UUID, file_path: str | None = None) -> bool:
        """Identify the config root, including files whose XML body or whole content is encrypted.

        A config over the size limit is accepted too, so that it gets a finding instead of being dropped."""
        file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)
        if not file_enriched.is_plaintext or file_enriched.size <= 0:
            return False

        num_bytes = min(file_enriched.size, _ROOT_SCAN_BYTES)
        if file_path:
            with open(file_path, "rb") as f:
                prefix = f.read(num_bytes)
        else:
            prefix = await self.storage.download_bytes(
                file_enriched.object_id, length=num_bytes, project_id=file_enriched.project_id
            )

        root = _parse_root(prefix)
        if root is None and (inner := _decrypt_legacy_prefix(prefix)):
            root = _parse_root(inner)
        return root is not None and _is_connection_root(root)

    def _parse_mremoteng_xml(self, xml_content: str | bytes, *, oversized: bool = False) -> dict:
        """Parse a config and decrypt its credentials with the default master password.

        ``oversized`` says the content is only the start of a file that is over the size limit."""
        unrecognized = {"recognized": False, "connections": []}
        if isinstance(xml_content, str):
            xml_content = xml_content.encode("utf-8")

        # A legacy fully encrypted file is one base64 blob that holds the whole XML document.
        legacy_file = False
        if oversized or len(xml_content) > MAX_CONFIG_BYTES:
            limit_status = "file_limit_exceeded"
            prefix = xml_content[:_ROOT_SCAN_BYTES]
            root = _parse_root(prefix)
            if root is None and (inner_prefix := _decrypt_legacy_prefix(prefix)):
                legacy_file = True
                root = _parse_root(inner_prefix)
        else:
            root, limit_status = _load_xml(xml_content)
            if root is None and (inner := _decrypt_legacy_file(xml_content)) is not None:
                legacy_file = True
                root, limit_status = _load_xml(inner)
        if root is None or not _is_connection_root(root):
            return unrecognized

        version = (root.get("ConfVersion") or "").strip()
        version_match = re.fullmatch(r"([0-9]{1,4})[.,]([0-9]{1,4})", version)
        legacy = legacy_file or (version_match is not None and tuple(map(int, version_match.groups())) < (2, 6))
        engine = (root.get("EncryptionEngine") or "").strip()
        mode = (root.get("BlockCipherMode") or "").strip()
        key_protection = (root.get("KeyProtection") or "").strip().lower()
        dpapi = key_protection == "dpapi"
        if legacy and not key_protection:
            engine, mode = "AES", "CBC"

        gcm = not legacy and engine.upper() == "AES" and mode.upper() == "GCM"
        iterations = None
        if not (legacy or dpapi):
            raw_iterations = root.get("KdfIterations")
            try:
                iterations = DEFAULT_KDF_ITERATIONS if raw_iterations is None else int(raw_iterations)
            except ValueError:
                pass

        protection = key_protection or ("legacy" if legacy else "master_password")
        full_file = legacy_file or (root.get("FullFileEncryption") or "").strip().lower() == "true"
        status = "available"
        if limit_status:
            status = limit_status
        elif key_protection or not (legacy or gcm):
            status = "unsupported_protection"
        elif legacy:
            pass  # no key derivation to validate
        elif iterations is None or iterations < 1:
            status = "invalid_kdf"
        elif iterations > MAX_KDF_ITERATIONS:
            status = "kdf_limit_exceeded"

        remaining_iterations = MAX_FILE_KDF_ITERATIONS
        kdf_limit_reached = False

        def decrypt(blob: str) -> tuple[str, str]:
            nonlocal remaining_iterations, kdf_limit_reached
            if not blob:
                return "", "empty"
            if status != "available":
                return "", status
            try:
                if legacy:
                    value = decrypt_legacy_password(blob)
                else:
                    assert iterations is not None
                    if iterations > remaining_iterations:
                        kdf_limit_reached = True
                        return "", "kdf_limit_exceeded"
                    remaining_iterations -= iterations
                    value = decrypt_password(blob, iterations=iterations)
            except (InvalidTag, WrongMasterPassword):
                return "", "authentication_failed"
            except ValueError:
                return "", "decrypt_error"
            return (value, "decrypted") if value else ("", "empty")

        # One decryption of the root's marker tells whether the default master password opens this file.
        if status == "available" and not legacy_file and (marker := (root.get("Protected") or "").strip()):
            marker_value, marker_status = decrypt(marker)
            if marker_status == "authentication_failed" or (
                legacy and marker_status == "decrypted" and marker_value not in _PROTECTION_MARKERS
            ):
                status = "custom_master_password"

        result = {
            "recognized": True,
            "conf_version": _bounded_text(version),
            "key_protection": _bounded_text(protection),
            "encryption_engine": "" if dpapi else _bounded_text(engine),
            "block_cipher_mode": "" if dpapi else _bounded_text(mode),
            "kdf_iterations": iterations,
            "full_file_encryption": full_file,
            "supported": status == "available",
            "decryption_status": status,
            "connections_truncated": False,
            "connections": [],
        }

        decrypted_passwords: dict[str, tuple[str, str]] = {}

        if limit_status:
            return result
        if legacy_file:
            result["decryption_status"] = "decrypted"
        elif full_file:
            if status != "available":
                return result
            inner, body_status = decrypt((root.text or "").strip())
            if body_status != "decrypted":
                result["decryption_status"] = "decrypt_error" if body_status == "empty" else body_status
                return result
            try:
                root = _parse_xml(f"<Connections>{inner}</Connections>")
            except _XMLLimitExceeded:
                result["decryption_status"] = "xml_limit_exceeded"
                return result
            except (ET.ParseError, DefusedXmlException):
                result["decryption_status"] = "invalid_encrypted_xml"
                return result
            result["decryption_status"] = "decrypted"

        def password_field(blob: str) -> dict[str, str]:
            if len(blob) > MAX_PASSWORD_BLOB_CHARS:
                return {
                    "password": _PASSWORD_MARKERS["field_limit_exceeded"],
                    "password_status": "field_limit_exceeded",
                }
            if blob not in decrypted_passwords:
                value, field_status = decrypt(blob)
                decrypted_passwords[blob] = (
                    ("", "field_limit_exceeded")
                    if len(value) > MAX_FIELD_CHARS
                    else (
                        value,
                        field_status,
                    )
                )
            value, field_status = decrypted_passwords[blob]
            return {"password": _PASSWORD_MARKERS.get(field_status, value), "password_status": field_status}

        remaining_connection_bytes = MAX_CONNECTION_DATA_BYTES
        stack = [(child, _CONNECTION_FIELDS) for child in reversed(root)]
        while stack:
            node, parent = stack.pop()
            if node.tag not in _NODE_TAGS:
                continue
            values = {
                key: parent[key] if node.get(f"Inherit{key}", "").strip().lower() == "true" else node.get(key, default)
                for key, default in _CONNECTION_FIELDS.items()
            }
            node_type = (node.get("Type") or "Connection").strip().lower()
            if node_type == "container":
                stack.extend((child, values) for child in reversed(node))
            elif node_type == "connection":
                if len(result["connections"]) >= MAX_CONNECTIONS:
                    result["connections_truncated"] = True
                    break
                connection = {"name": _bounded_text(node.get("Name", "<UNNAMED>"))}
                for field in ("Hostname", "Protocol", "Port", "Username", "Domain"):
                    connection[field.lower()] = _bounded_text(values[field])
                connection.update(password_field(values["Password"]))
                for name, (_, prefix, fields) in _AUXILIARY_CREDENTIALS.items():
                    blob = values[f"{prefix}Password"]
                    if blob:
                        credential = {key: _bounded_text(values[f"{prefix}{field}"]) for key, field in fields.items()}
                        credential.update(password_field(blob))
                        connection[name] = credential
                # With ASCII escaping the encoded JSON length also bounds the UTF-8 data this record contributes.
                remaining_connection_bytes -= len(json.dumps(connection, ensure_ascii=True))
                if remaining_connection_bytes < 0:
                    result["connections_truncated"] = True
                    break
                result["connections"].append(connection)
        if kdf_limit_reached:
            result["decryption_status"] = "kdf_limit_exceeded"
        return result

    def _has_credentials(self, connections: list[dict]) -> bool:
        return any(
            credential.get("password_status") == "decrypted"
            for connection in connections
            for credential in (connection, *(connection.get(key, {}) for key in _AUXILIARY_CREDENTIALS))
        )

    def _describe_encryption(self, parsed: dict) -> str:
        protection = parsed["key_protection"]
        if protection == "dpapi":
            return "Windows DPAPI"
        cipher = "-".join(filter(None, (parsed["encryption_engine"], parsed["block_cipher_mode"])))
        if protection == "legacy":
            return f"Legacy {cipher}"
        return cipher or protection

    def _describe_auxiliary_credential(self, credential: dict) -> str:
        host = credential["hostname"]
        if port := credential.get("port"):
            host += f":{port}"
        username = credential["username"]
        if domain := credential.get("domain"):
            username = f"{domain}\\{username}"
        return f"{host or '<UNKNOWN>'} | {username or '<NONE>'} | {credential['password']}"

    def _create_finding_summary(self, parsed: dict, file_name: str) -> str:
        """The report as one fenced block, so that no value from the file is rendered as markdown."""
        note = "Some connections were omitted here. The file's analysis transform has the complete report.\n"
        text = self._create_display_text(parsed, file_name, MAX_SUMMARY_BYTES, note).rstrip()
        fence = "`" * max(3, 1 + max(map(len, re.findall(r"`+", text)), default=0))
        return f"{fence}text\n{text}\n{fence}\n"

    def _create_display_text(
        self,
        parsed: dict,
        file_name: str,
        max_bytes: int | None = None,
        truncated: str = "Some connections were omitted because a report limit was reached.\n",
    ) -> str:
        connections = parsed["connections"]
        header = f"mRemoteNG Configuration Analysis - {file_name}"
        display = header + "\n" + "=" * len(header) + "\n\n"
        display += f"Encryption:     {self._describe_encryption(parsed)}\n"
        if parsed["kdf_iterations"] is not None:
            display += f"KDF Iterations: {parsed['kdf_iterations']}\n"
        display += f"Full-File Enc:  {parsed['full_file_encryption']}\n"
        if message := _STATUS_MESSAGES.get(parsed["decryption_status"]):
            display += f"Status:         {message}\n"
        display += f"Total:          {len(connections)} connection(s) shown\n\n"

        sections = [display]
        remaining_bytes = (max_bytes or MAX_REPORT_BYTES) - len(display.encode("utf-8")) - len(truncated)
        for i, conn in enumerate(connections, 1):
            host = conn["hostname"] + (f":{conn['port']}" if conn.get("port") else "")
            section = f"Connection {i}: {conn['name']}\n  Host:      {host}\n"
            if conn.get("protocol"):
                section += f"  Protocol:  {conn['protocol']}\n"
            if conn.get("domain"):
                section += f"  Domain:    {conn['domain']}\n"
            section += f"  Username:  {conn['username'] or '<NONE>'}\n"
            section += f"  Password:  {conn['password']}\n"
            for name, (label, _, _) in _AUXILIARY_CREDENTIALS.items():
                if credential := conn.get(name):
                    section += f"  {label}: {self._describe_auxiliary_credential(credential)}\n"
            section += "\n" + "-" * 50 + "\n\n"
            remaining_bytes -= len(section.encode("utf-8"))
            if remaining_bytes < 0:
                sections.append(truncated)
                break
            sections.append(section)
        else:
            if parsed["connections_truncated"]:
                sections.append(truncated)
        return "".join(sections)

    async def _analyze(self, content: bytes, file_enriched, oversized: bool) -> EnrichmentResult | None:
        enrichment_result = EnrichmentResult(module_name=self.name, dependencies=self.dependencies)
        try:
            parsed = self._parse_mremoteng_xml(content, oversized=oversized)
            if not parsed["recognized"]:
                return enrichment_result

            status = parsed["decryption_status"]
            if status in ("file_limit_exceeded", "xml_limit_exceeded") or parsed["connections_truncated"]:
                logger.warning(
                    "mRemoteNG configuration exceeds an analysis limit",
                    object_id=str(file_enriched.object_id),
                    size=file_enriched.size,
                    decryption_status=status,
                    connections_reported=len(parsed["connections"]),
                )

            has_creds = self._has_credentials(parsed["connections"])
            file_name = _bounded_text(file_enriched.file_name)
            summary = self._create_finding_summary(parsed, file_name)
            display_data = FileObject(type="finding_summary", metadata={"summary": summary})

            finding = Finding(
                category=FindingCategory.CREDENTIAL if has_creds else FindingCategory.MISC,
                finding_name="mremoteng_credentials_detected" if has_creds else "mremoteng_config_detected",
                origin_type=FindingOrigin.ENRICHMENT_MODULE,
                origin_name=self.name,
                object_id=file_enriched.object_id,
                severity=8 if has_creds else 1,
                raw_data={
                    "connections": parsed["connections"],
                    "connections_truncated": parsed["connections_truncated"],
                    "encryption": {
                        "conf_version": parsed["conf_version"],
                        "key_protection": parsed["key_protection"],
                        "decryption_status": status,
                        "engine": parsed["encryption_engine"],
                        "block_cipher_mode": parsed["block_cipher_mode"],
                        "kdf_iterations": parsed["kdf_iterations"],
                        "full_file_encryption": parsed["full_file_encryption"],
                    },
                },
                data=[display_data],
            )
            enrichment_result.findings = [finding]
            enrichment_result.results = {
                "connections": parsed["connections"],
                "connection_count": len(parsed["connections"]),
                "connections_truncated": parsed["connections_truncated"],
            }

            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8") as tmp_display_file:
                tmp_display_file.write(self._create_display_text(parsed, file_name))
                tmp_display_file.flush()
                display_object_id = await self.storage.upload_file(
                    tmp_display_file.name, project_id=file_enriched.project_id
                )

            enrichment_result.transforms = [
                Transform(
                    type="displayable_parsed",
                    object_id=display_object_id,
                    metadata={
                        "file_name": f"{file_enriched.file_name}_analysis.txt",
                        "display_type_in_dashboard": "monaco",
                        "default_display": True,
                    },
                )
            ]
            return enrichment_result
        except Exception:
            logger.exception(message=f"Error analyzing mRemoteNG config for {file_enriched.file_name}")
            return None

    async def process(self, object_id: UUID, file_path: str | None = None) -> EnrichmentResult | None:
        try:
            file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)
            if file_enriched.size <= 0:
                return None
            # An oversized config is only identified, from its first bytes.
            oversized = file_enriched.size > MAX_CONFIG_BYTES
            num_bytes = _ROOT_SCAN_BYTES if oversized else MAX_CONFIG_BYTES + 1
            if file_path:
                with open(file_path, "rb") as source:
                    content = source.read(num_bytes)
            else:
                content = await self.storage.download_bytes(
                    file_enriched.object_id, length=num_bytes, project_id=file_enriched.project_id
                )
            return await self._analyze(content, file_enriched, oversized)
        except Exception:
            logger.exception(message="Error processing mRemoteNG configuration file")
            return None


def create_enrichment_module() -> EnrichmentModule:
    return MRemoteNGParser()
