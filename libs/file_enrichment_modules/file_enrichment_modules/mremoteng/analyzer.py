# enrichment_modules/mremoteng/analyzer.py
import base64
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from uuid import UUID

import yara_x
from common.logger import get_logger
from common.models import EnrichmentResult, FileObject, Finding, FindingCategory, FindingOrigin, Transform
from common.state_helpers import get_file_enriched_async
from common.storage import StorageMinio
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA1
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from file_enrichment_modules.module_loader import EnrichmentModule

logger = get_logger(__name__)

# mRemoteNG encrypts connection passwords with a key derived from a master password that defaults to
# this public constant; most deployments never change it, so the common case decrypts without input.
DEFAULT_PASSWORD = "mR3m"

# AES-GCM is the default BlockCipherMode since mRemoteNG v1.75. Pre-1.75 files and the other cipher
# modes (CBC/CTR/CFB, legacy HMAC auth) are detected but not decrypted here; they are flagged instead.
SUPPORTED_ENGINE = "AES"
SUPPORTED_CIPHER_MODE = "GCM"
DEFAULT_KDF_ITERATIONS = 1000
_SALT_LEN = 16
_NONCE_LEN = 16
_TAG_LEN = 16

_MRNG_NS = "{http://mremoteng.org}"


def decrypt_password(b64_value: str, password: str = DEFAULT_PASSWORD, iterations: int = DEFAULT_KDF_ITERATIONS) -> str:
    """Decrypt one mRemoteNG AES-GCM password blob (the default scheme since v1.75).

    Base64-decoded layout: [16-byte salt][16-byte nonce][ciphertext][16-byte GCM tag]. The key is
    PBKDF2-HMAC-SHA1(password, salt, iterations) at 32 bytes (AES-256), and the salt is the GCM
    associated data. Raises ``InvalidTag`` when the password is wrong (i.e. a non-default master
    password) or the blob is not GCM; callers treat that as "protected"."""
    raw = base64.b64decode(b64_value)
    if len(raw) < _SALT_LEN + _NONCE_LEN + _TAG_LEN:
        raise InvalidTag("ciphertext too short to be an AES-GCM mRemoteNG blob")
    salt = raw[:_SALT_LEN]
    nonce = raw[_SALT_LEN : _SALT_LEN + _NONCE_LEN]
    ciphertext_and_tag = raw[_SALT_LEN + _NONCE_LEN :]
    key = PBKDF2HMAC(algorithm=SHA1(), length=32, salt=salt, iterations=iterations).derive(password.encode())
    plaintext = AESGCM(key).decrypt(nonce, ciphertext_and_tag, salt)
    return plaintext.decode("utf-8", errors="replace")


class MRemoteNGParser(EnrichmentModule):
    name: str = "mremoteng_parser"
    dependencies: list[str] = []

    def __init__(self):
        self.storage = StorageMinio()
        self.asyncpg_pool = None
        self.workflows = ["default"]
        self.size_limit = 50000000  # only scan the first 50 MB when detecting

        # Detect mRemoteNG confCons.xml connection files.
        self.yara_rule = yara_x.compile("""
rule Detect_mRemoteNG_Config {
    meta:
        description = "Detects mRemoteNG confCons.xml connection files that may contain encrypted credentials"
        author = "harirmo0"
        severity = "Medium"

    strings:
        $xml_header = "<?xml" nocase
        $ns = "mremoteng.org" nocase
        $connections = "<mrng:Connections" nocase
        $node = "Type=\\"Connection\\"" nocase

    condition:
        $xml_header and $ns and $connections and $node
}
        """)

    async def should_process(self, object_id: UUID, file_path: str | None = None) -> bool:
        """Run for plaintext XML whose name or content looks like an mRemoteNG config."""
        file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)

        if not file_enriched.is_plaintext:
            return False

        filename_lower = file_enriched.file_name.lower()
        name_hint = filename_lower.startswith("confcons") or "mremoteng" in filename_lower
        # Keep scanning even without a name hint: files are often collected under arbitrary names.

        if file_path:
            with open(file_path, "rb") as f:
                file_bytes = f.read(min(file_enriched.size, self.size_limit))
        else:
            num_bytes = file_enriched.size if file_enriched.size < self.size_limit else self.size_limit
            file_bytes = await self.storage.download_bytes(file_enriched.object_id, length=num_bytes)

        matched = len(self.yara_rule.scan(file_bytes).matching_rules) > 0
        return matched or (name_hint and b"mremoteng.org" in file_bytes.lower())

    def _kdf_iterations(self, root: ET.Element) -> int:
        """KdfIterations from the root element, falling back to the mRemoteNG default."""
        raw = (root.get("KdfIterations") or "").strip()
        try:
            value = int(raw)
            return value if value > 0 else DEFAULT_KDF_ITERATIONS
        except ValueError:
            return DEFAULT_KDF_ITERATIONS

    def _decrypt_value(self, b64_value: str | None, password: str, iterations: int) -> str:
        """Decrypt one password/field value, mapping the expected failure modes to readable markers."""
        if not b64_value:
            return "<EMPTY>"
        try:
            return decrypt_password(b64_value, password=password, iterations=iterations)
        except InvalidTag:
            return "<PROTECTED BY CUSTOM MASTER PASSWORD>"
        except Exception as e:
            logger.exception(f"Error decrypting mRemoteNG value: {str(e)}")
            return "<DECRYPT ERROR>"

    def _parse_mremoteng_xml(self, xml_content: str) -> dict:
        """Parse confCons.xml and decrypt per-connection credentials with the default master password.

        Returns a dict with the detected cipher parameters, whether the file is supported, and the list
        of connection entries. Never raises: malformed input yields an empty connection list."""
        result = {
            "encryption_engine": "AES",
            "block_cipher_mode": "GCM",
            "kdf_iterations": DEFAULT_KDF_ITERATIONS,
            "full_file_encryption": False,
            "supported": True,
            "connections": [],
        }
        try:
            root = ET.fromstring(xml_content)
        except ET.ParseError as e:
            logger.exception(f"Error parsing mRemoteNG XML: {str(e)}")
            return result

        result["encryption_engine"] = (root.get("EncryptionEngine") or "AES").strip()
        result["block_cipher_mode"] = (root.get("BlockCipherMode") or "GCM").strip()
        result["kdf_iterations"] = self._kdf_iterations(root)
        result["full_file_encryption"] = (root.get("FullFileEncryption") or "").strip().lower() == "true"
        iterations = result["kdf_iterations"]

        # Only the default AES-256-GCM scheme is decrypted; other engines/modes are reported unparsed.
        result["supported"] = (
            result["encryption_engine"].upper() == SUPPORTED_ENGINE
            and result["block_cipher_mode"].upper() == SUPPORTED_CIPHER_MODE
        )

        if result["full_file_encryption"]:
            # The whole document body is one encrypted blob; decrypt it, then parse the recovered XML.
            blob = (root.text or "").strip()
            if result["supported"] and blob:
                inner = self._decrypt_value(blob, DEFAULT_PASSWORD, iterations)
                if not inner.startswith("<"):
                    return result  # protected / failed: no cleartext nodes to extract
                try:
                    root = ET.fromstring(inner)
                except ET.ParseError:
                    return result
            else:
                return result

        for node in root.iter():
            if node.tag.replace(_MRNG_NS, "") != "Node":
                continue
            if (node.get("Type") or "").strip().lower() != "connection":
                continue
            conn = {
                "name": node.get("Name", "<UNNAMED>"),
                "hostname": node.get("Hostname", "<UNKNOWN>"),
                "protocol": node.get("Protocol", ""),
                "port": node.get("Port", ""),
                "username": node.get("Username", ""),
                "domain": node.get("Domain", ""),
                "password": self._decrypt_value(node.get("Password"), DEFAULT_PASSWORD, iterations)
                if result["supported"]
                else "<UNSUPPORTED CIPHER>",
            }
            result["connections"].append(conn)

        return result

    def _has_credentials(self, connections: list[dict]) -> bool:
        """True when any connection yielded a recovered password (the secret worth a CREDENTIAL finding).

        A bare username with a protected or unsupported password is not a credential: nothing secret was
        recovered, so those files are reported as config (MISC) instead."""
        placeholders = {
            "",
            "<EMPTY>",
            "<PROTECTED BY CUSTOM MASTER PASSWORD>",
            "<DECRYPT ERROR>",
            "<UNSUPPORTED CIPHER>",
        }
        return any(conn.get("password", "") not in placeholders for conn in connections)

    def _create_finding_summary(self, parsed: dict, file_name: str) -> str:
        connections = parsed["connections"]
        summary = f"# mRemoteNG Configuration Analysis - {file_name}\n\n"
        summary += f"* **Encryption**: {parsed['encryption_engine']}-{parsed['block_cipher_mode']}"
        summary += f" (KDF iterations: {parsed['kdf_iterations']})\n"
        if parsed["full_file_encryption"]:
            summary += "* **Full-file encryption**: enabled\n"
        if not parsed["supported"]:
            summary += "* **Note**: cipher not supported for decryption; passwords left encrypted\n"
        summary += f"\nFound **{len(connections)}** connection(s)\n\n"

        for i, conn in enumerate(connections, 1):
            summary += f"## Connection {i}: {conn['name']}\n"
            host = conn["hostname"]
            if conn.get("port"):
                host += f":{conn['port']}"
            summary += f"* **Host**: `{host}`\n"
            if conn.get("protocol"):
                summary += f"* **Protocol**: {conn['protocol']}\n"
            if conn.get("domain"):
                summary += f"* **Domain**: `{conn['domain']}`\n"
            summary += f"* **Username**: `{conn['username'] or '<NONE>'}`\n"
            summary += f"* **Password**: `{conn['password']}`\n\n"

        return summary

    def _create_display_text(self, parsed: dict, file_name: str) -> str:
        connections = parsed["connections"]
        header = f"mRemoteNG Configuration Analysis - {file_name}"
        display = header + "\n" + "=" * len(header) + "\n\n"
        display += f"Encryption:     {parsed['encryption_engine']}-{parsed['block_cipher_mode']}\n"
        display += f"KDF Iterations: {parsed['kdf_iterations']}\n"
        display += f"Full-File Enc:  {parsed['full_file_encryption']}\n"
        display += f"Total:          {len(connections)} connection(s)\n\n"

        for i, conn in enumerate(connections, 1):
            display += f"Connection {i}: {conn['name']}\n"
            host = conn["hostname"] + (f":{conn['port']}" if conn.get("port") else "")
            display += f"  Host:      {host}\n"
            if conn.get("protocol"):
                display += f"  Protocol:  {conn['protocol']}\n"
            if conn.get("domain"):
                display += f"  Domain:    {conn['domain']}\n"
            display += f"  Username:  {conn['username'] or '<NONE>'}\n"
            display += f"  Password:  {conn['password']}\n"
            display += "\n" + "-" * 50 + "\n\n"

        return display

    async def _analyze(self, file_path: str, file_enriched) -> EnrichmentResult | None:
        enrichment_result = EnrichmentResult(module_name=self.name, dependencies=self.dependencies)
        try:
            content = Path(file_path).read_text(encoding="utf-8")
            parsed = self._parse_mremoteng_xml(content)

            if not parsed["connections"]:
                return enrichment_result

            has_creds = self._has_credentials(parsed["connections"])
            summary_markdown = self._create_finding_summary(parsed, file_enriched.file_name)
            display_data = FileObject(type="finding_summary", metadata={"summary": summary_markdown})

            finding = Finding(
                category=FindingCategory.CREDENTIAL if has_creds else FindingCategory.MISC,
                finding_name="mremoteng_credentials_detected" if has_creds else "mremoteng_config_detected",
                origin_type=FindingOrigin.ENRICHMENT_MODULE,
                origin_name=self.name,
                object_id=file_enriched.object_id,
                severity=8 if has_creds else 1,
                raw_data={
                    "connections": parsed["connections"],
                    "encryption": {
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
            }

            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8") as tmp_display_file:
                tmp_display_file.write(self._create_display_text(parsed, file_enriched.file_name))
                tmp_display_file.flush()
                display_object_id = await self.storage.upload_file(tmp_display_file.name)

                enrichment_result.transforms = [
                    Transform(
                        type="displayable_parsed",
                        object_id=str(display_object_id),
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
            if file_path:
                return await self._analyze(file_path, file_enriched)
            async with self.storage.download(file_enriched.object_id) as temp_file:
                return await self._analyze(temp_file.name, file_enriched)
        except Exception:
            logger.exception(message="Error processing mRemoteNG configuration file")
            return None


def create_enrichment_module() -> EnrichmentModule:
    return MRemoteNGParser()
