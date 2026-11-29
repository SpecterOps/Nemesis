# enrichment_modules/certificate/analyzer.py
import asyncio
import os
import tempfile
from pathlib import Path
from uuid import UUID

from common.logger import get_logger
from common.models import EnrichmentResult, Transform
from common.state_helpers import get_file_enriched_async
from common.storage import StorageMinio
from file_enrichment_modules.certificate import parsing
from file_enrichment_modules.isolation import IsolatedCallError, run_isolated
from file_enrichment_modules.module_loader import EnrichmentModule

logger = get_logger(__name__)

# Parsing and password attempts run in an isolated worker process that is killed after this long. The KDF limits are checked
# before any attempt, but a key bag inside an encrypted part of a PFX can only be checked after that part is
# decrypted, so its iteration count is bounded by this timeout instead.
CERTIFICATE_PARSE_TIMEOUT_SECONDS = float(os.getenv("CERTIFICATE_PARSE_TIMEOUT_SECONDS", "60"))


class CertificateAnalyzer(EnrichmentModule):
    name: str = "certificate_analyzer"
    dependencies: list[str] = []

    # Valid certificate file extensions
    valid_extensions = frozenset({".pem", ".crt", ".cer", ".der", ".p7b", ".p7c", ".pfx", ".p12"})

    def __init__(self):
        self.storage = StorageMinio()
        self.workflows = ["default"]

        self.asyncpg_pool = None  # type: ignore

    async def should_process(self, object_id: UUID, file_path: str | None = None) -> bool:
        """Determine if this module should run."""
        file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)

        # Check if it's a certificate-related file by extension or magic type
        file_extension = Path(file_enriched.file_name).suffix.lower()
        magic_type = file_enriched.magic_type.lower()

        if file_enriched.size > parsing.CERTIFICATE_MAX_FILE_SIZE:
            logger.debug(
                "Skipping certificate analysis of oversized file",
                object_id=object_id,
                size=file_enriched.size,
                max_size=parsing.CERTIFICATE_MAX_FILE_SIZE,
            )
            return False

        return (
            file_extension in self.valid_extensions
            or "certificate" in magic_type
            or "pkcs" in magic_type
            or "x.509" in magic_type
            or "pem" in magic_type
        )

    def _generate_report(self, analysis_result: dict, file_name: str) -> str:
        """Generate a human-readable report."""
        report_lines = [f"Certificate Analysis Report for: {file_name}", "=" * 50, ""]

        # Encryption info
        encryption_info = analysis_result["encryption_info"]
        if encryption_info.get("is_encrypted") is not None:
            report_lines.append("ENCRYPTION STATUS:")
            if encryption_info["is_encrypted"]:
                report_lines.append("  - File is encrypted: YES")
                if encryption_info["decryption_successful"]:
                    password = encryption_info["password_found"]
                    report_lines.append(f"  - Password found: '{password}'")
                else:
                    if encryption_info.get("kdf_limit_exceeded"):
                        report_lines.append(
                            "  - Password cracking: SKIPPED (key derivation too expensive or unparseable)"
                        )
                        report_lines.append(f"  - Details: {encryption_info.get('error_details')}")
                    elif encryption_info.get("unsupported_algorithm"):
                        report_lines.append("  - Password cracking: FAILED")
                        report_lines.append("  - Reason: File uses legacy/unsupported encryption algorithm")
                        if encryption_info.get("error_details"):
                            report_lines.append(f"  - Details: {encryption_info['error_details']}")
                        report_lines.append(
                            "  - Note: This file may have been encrypted with an older version of OpenSSL"
                        )
                        report_lines.append(
                            "         or uses algorithms like RC2, RC4, or 3DES that are no longer supported"
                        )
                        report_lines.append(
                            "         by modern cryptography libraries. Consider re-exporting the certificate"
                        )
                        report_lines.append("         with a modern encryption algorithm (AES).")
                    else:
                        report_lines.append("  - Password cracking: FAILED (none of the common passwords worked)")
                        if encryption_info.get("error_details"):
                            report_lines.append(f"  - Details: {encryption_info['error_details']}")
            else:
                report_lines.append("  - File is encrypted: NO")
                if encryption_info["decryption_successful"]:
                    report_lines.append("  - File loaded successfully without password")
            report_lines.append("")

        # Certificates
        if analysis_result["certificates"]:
            report_lines.append("CERTIFICATES:")
            for i, cert in enumerate(analysis_result["certificates"], 1):
                report_lines.append(f"  Certificate #{i}:")
                report_lines.append(f"    - Version: {cert['version']}")
                report_lines.append(f"    - Serial Number: {cert['serial_number']}")
                report_lines.append(f"    - Subject: {cert['subject']}")
                report_lines.append(f"    - Issuer: {cert['issuer']}")
                report_lines.append(f"    - Valid From: {cert['not_valid_before']}")
                report_lines.append(f"    - Valid Until: {cert['not_valid_after']}")
                report_lines.append(f"    - Currently Valid: {'YES' if cert['is_valid'] else 'NO'}")
                report_lines.append(f"    - Signature Algorithm: {cert['signature_algorithm']}")
                report_lines.append(f"    - Public Key Type: {cert['public_key_info']['key_type']}")
                if cert["public_key_info"].get("key_size_bits"):
                    report_lines.append(f"    - Key Size: {cert['public_key_info']['key_size_bits']} bits")
                if cert["public_key_info"].get("curve"):
                    report_lines.append(f"    - Curve: {cert['public_key_info']['curve']}")

                if cert["extensions"]:
                    report_lines.append("    - Extensions:")
                    for ext in cert["extensions"]:
                        critical_text = " (CRITICAL)" if ext["critical"] else ""
                        report_lines.append(f"      * {ext['name']}{critical_text}")

                        # Display Extended Key Usage details
                        if ext.get("extended_key_usages"):
                            for eku in ext["extended_key_usages"]:
                                report_lines.append(f"        - {eku['name']} (OID: {eku['oid']})")

                        # Display Subject Alternative Names details
                        if ext.get("subject_alternative_names"):
                            for san in ext["subject_alternative_names"]:
                                san_type = san.get("type", "Unknown")
                                san_value = san.get("value", "N/A")
                                if san.get("type_id"):
                                    report_lines.append(f"        - {san_type} (OID: {san['type_id']}): {san_value}")
                                else:
                                    report_lines.append(f"        - {san_type}: {san_value}")

                report_lines.append("")

        # Private keys
        if analysis_result["private_keys"]:
            report_lines.append("PRIVATE KEYS:")
            for i, key in enumerate(analysis_result["private_keys"], 1):
                report_lines.append(f"  Private Key #{i}:")
                report_lines.append(f"    - Key Type: {key['key_type']}")
                if key.get("key_size_bits"):
                    report_lines.append(f"    - Key Size: {key['key_size_bits']} bits")
                if key.get("curve"):
                    report_lines.append(f"    - Curve: {key['curve']}")
                report_lines.append("")

        # Public keys
        if analysis_result["public_keys"]:
            report_lines.append("PUBLIC KEYS:")
            for i, key in enumerate(analysis_result["public_keys"], 1):
                report_lines.append(f"  Public Key #{i}:")
                report_lines.append(f"    - Key Type: {key['key_type']}")
                if key.get("key_size_bits"):
                    report_lines.append(f"    - Key Size: {key['key_size_bits']} bits")
                if key.get("curve"):
                    report_lines.append(f"    - Curve: {key['curve']}")
                report_lines.append("")

        # Errors
        if analysis_result["errors"]:
            report_lines.append("ERRORS:")
            for error in analysis_result["errors"]:
                report_lines.append(f"  - {error}")
            report_lines.append("")

        return "\n".join(report_lines)

    async def _analyze_certificate(self, file_path: str, file_enriched) -> EnrichmentResult | None:
        """Analyze certificate file and generate enrichment result."""
        if os.path.getsize(file_path) > parsing.CERTIFICATE_MAX_FILE_SIZE:
            logger.warning("Skipping certificate analysis of oversized file", file_name=file_enriched.file_name)
            return None

        # Get file extension from the original filename, not the temp file path
        # This is important because temp files from storage don't preserve extensions
        file_extension = Path(file_enriched.file_name).suffix.lower()
        try:
            analysis_result = await run_isolated(
                parsing.__name__,
                parsing.analyze_certificate_file.__name__,
                file_path,
                file_extension,
                timeout=CERTIFICATE_PARSE_TIMEOUT_SECONDS,
            )
        except (TimeoutError, IsolatedCallError) as e:
            logger.warning(
                "Certificate parsing failed or timed out", file_name=file_enriched.file_name, error=str(e)[:300]
            )
            return None
        if analysis_result is None:
            return None

        return await asyncio.to_thread(self._build_result, analysis_result, file_enriched)

    def _build_result(self, analysis_result: dict, file_enriched) -> EnrichmentResult | None:
        enrichment_result = EnrichmentResult(module_name=self.name, dependencies=self.dependencies)
        try:
            enrichment_result.results = analysis_result

            # Generate human-readable report
            report = self._generate_report(analysis_result, file_enriched.file_name)

            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", delete=False) as tmp_file:
                tmp_file.write(report)
                tmp_file.flush()

                object_id = self.storage.upload_file(tmp_file.name)

                displayable_parsed = Transform(
                    type="displayable_parsed",
                    object_id=object_id,
                    metadata={
                        "file_name": f"{file_enriched.file_name}_analysis.txt",
                        "display_type_in_dashboard": "monaco",
                        "default_display": True,
                    },
                )

            enrichment_result.transforms = [displayable_parsed]
            return enrichment_result

        except Exception:
            logger.exception(message=f"Error analyzing certificate file for {file_enriched.file_name}")
            return None

    async def process(self, object_id: UUID, file_path: str | None = None) -> EnrichmentResult | None:
        """Process certificate file."""
        try:
            file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)

            if file_path:
                return await self._analyze_certificate(file_path, file_enriched)
            else:
                with self.storage.download(file_enriched.object_id) as temp_file:
                    return await self._analyze_certificate(temp_file.name, file_enriched)

        except Exception:
            logger.exception(message="Error processing certificate file", file_object_id=object_id)
            return None


def create_enrichment_module() -> EnrichmentModule:
    return CertificateAnalyzer()
