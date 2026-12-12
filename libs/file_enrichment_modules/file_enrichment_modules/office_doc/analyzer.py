# enrichment_modules/office_doc/analyzer.py
import re
import tempfile
from typing import ClassVar
from uuid import UUID

from common.logger import get_logger
from common.models import EnrichmentResult, FileObject, Finding, FindingCategory, FindingOrigin, Transform
from common.settings import cached_settings
from common.state_helpers import get_file_enriched_async
from common.storage import StorageMinio
from file_enrichment_modules.isolation import run_isolated
from file_enrichment_modules.module_loader import EnrichmentModule
from file_enrichment_modules.settings import OfficeSettings

logger = get_logger(__name__)

# olefile/oletools/msoffcrypto can hang or exhaust memory on crafted files, so parsing runs in a child process.
_settings = cached_settings(OfficeSettings)
PARSE_TIMEOUT_SECONDS = _settings.office_parse_timeout_seconds
PARSE_MEMORY_LIMIT_BYTES = _settings.office_parse_memory_limit_bytes

OFFICE_EXTENSIONS = (".doc", ".docx", ".docm", ".dotm", ".ppt", ".pptx", ".pptm", ".xls", ".xlsx", ".xlsm")
# libmagic names: "Microsoft Word 2007+", "Microsoft OOXML", "CDFV2 Encrypted" (encrypted OOXML), and for
# OLE documents "Composite Document File V2 Document, ..., Name of Creating Application: Microsoft Office Word".
OFFICE_MAGIC_RE = re.compile(
    r"\bmicrosoft (?:office )?(?:word|excel|powerpoint)\b|\bmicrosoft ooxml\b|\bcdfv2 encrypted\b"
)


def create_encryption_finding(file_enriched, encryption_hash: str | None, module_name: str) -> Finding:
    """Create a standardized finding for encrypted Office documents.

    `encryption_hash` is None when the document is encrypted with a scheme office2john cannot extract a hash
    for (SHA-256/SHA-384 agile encryption, XOR obfuscation).
    """
    if encryption_hash:
        summary_markdown = f"""
# Encrypted Document
The document is encrypted. Attempt to crack it using the following hash:
```
{encryption_hash}
```
"""
    else:
        summary_markdown = """
# Encrypted Document
The document is encrypted, but no crackable hash could be extracted (hash unavailable). The encryption scheme
is not supported by office2john, e.g. agile encryption with SHA-256/SHA-384 or XOR obfuscation.
"""
    display_data = FileObject(type="finding_summary", metadata={"summary": summary_markdown})

    return Finding(
        category=FindingCategory.EXTRACTED_HASH,
        finding_name="encrypted_office_document",
        origin_type=FindingOrigin.ENRICHMENT_MODULE,
        origin_name=module_name,
        object_id=file_enriched.object_id,
        severity=5,
        raw_data={"encryption_hash": encryption_hash, "hash_available": bool(encryption_hash)},
        data=[display_data],
    )


def create_macro_finding(file_enriched, macro_count: int, module_name: str) -> Finding:
    """Create a standardized finding for documents containing macros."""
    summary_markdown = f"""
# Macro Detected
The document contains {macro_count} macro(s). Macros can potentially contain malicious code.

Review the extracted macro code in the document transforms for analysis.
"""
    display_data = FileObject(type="finding_summary", metadata={"summary": summary_markdown})

    return Finding(
        category=FindingCategory.MISC,
        finding_name="macro_detected",
        origin_type=FindingOrigin.ENRICHMENT_MODULE,
        origin_name=module_name,
        object_id=file_enriched.object_id,
        severity=3,
        raw_data={"macro_count": macro_count},
        data=[display_data],
    )


def create_rms_protection_finding(file_enriched, module_name: str) -> Finding:
    """Create a standardized finding for RMS protected Office documents."""
    summary_markdown = """
# RMS Protected Document
The document is likely protected by a Rights Management System.

Analyze any file in [0]DataSpaces/TransformInfo/DRMEncryptedTransform/* for more information.
"""
    display_data = FileObject(type="finding_summary", metadata={"summary": summary_markdown})

    return Finding(
        category=FindingCategory.MISC,
        finding_name="rms_protected",
        origin_type=FindingOrigin.ENRICHMENT_MODULE,
        origin_name=module_name,
        object_id=file_enriched.object_id,
        severity=4,
        raw_data={},
        data=[display_data],
    )


class OfficeAnalyzer(EnrichmentModule):
    name: str = "office_analyzer"
    dependencies: ClassVar[list[str]] = []

    def __init__(self):
        self.storage = StorageMinio()

        self.asyncpg_pool = None
        # the workflows this module should automatically run in
        self.workflows = ["default"]

    async def should_process(self, object_id: UUID, file_path: str | None = None) -> bool:
        """Determine if this module should run based on file extension and type."""
        file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)

        # Check file extension
        path = file_enriched.path.lower() if file_enriched.path else ""
        has_valid_extension = path.endswith(OFFICE_EXTENSIONS)

        # Check magic type (if available). Match whole format names: a bare "word" substring matched
        # "Keepass password database", and "composite document" matched every OLE file (MSI, MSG, ...).
        magic_type = file_enriched.magic_type.lower() if file_enriched.magic_type else ""
        is_office_type = OFFICE_MAGIC_RE.search(magic_type) is not None

        should_run = has_valid_extension or is_office_type
        return should_run

    async def _analyze_office_document(self, file_path: str, file_enriched) -> EnrichmentResult | None:
        """Analyze Office document and generate enrichment result.

        Args:
            file_path: Path to the Office document to analyze
            file_enriched: File enrichment data

        Returns:
            EnrichmentResult or None if analysis fails
        """
        enrichment_result = EnrichmentResult(module_name=self.name)

        try:
            try:
                analysis = await run_isolated(
                    "file_enrichment_modules.office_doc.parsing",
                    "parse_office_file",
                    file_path,
                    timeout=PARSE_TIMEOUT_SECONDS,
                    memory_limit=PARSE_MEMORY_LIMIT_BYTES,
                )
            except (TimeoutError, RuntimeError) as e:
                logger.warning(
                    "Office document parsing failed", error=type(e).__name__, object_id=file_enriched.object_id
                )
                return None

            enrichment_result.results = analysis

            findings = []
            # transforms = []

            # Create finding if document is encrypted
            if analysis.get("is_encrypted"):
                finding = create_encryption_finding(file_enriched, analysis.get("encryption_hash"), self.name)
                findings.append(finding)

            if analysis.get("is_rms_protected"):
                finding = create_rms_protection_finding(file_enriched, self.name)
                findings.append(finding)

            # Create transforms and finding for macros
            if analysis.get("has_macros") and analysis.get("macros"):
                macros = analysis["macros"]

                macro_text = ""

                for _i, macro in enumerate(macros):
                    stream_path = macro["stream_path"]
                    macro_text += f"'Macro: {stream_path}\n"
                    macro_text += macro["vba_code"] + "\n\n"

                with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8") as tmp_display_file:
                    tmp_display_file.write(macro_text)
                    tmp_display_file.flush()
                    object_id = await self.storage.upload_file(
                        tmp_display_file.name, project_id=file_enriched.project_id
                    )

                    displayable_parsed = Transform(
                        type="extracted_macros",
                        object_id=object_id,
                        metadata={"file_name": "macros.vb", "display_type_in_dashboard": "monaco"},
                    )
                    enrichment_result.transforms = [displayable_parsed]

                # Create finding for macro detection
                macro_finding = create_macro_finding(file_enriched, len(macros), self.name)
                findings.append(macro_finding)

            enrichment_result.findings = findings

            return enrichment_result

        except Exception:
            logger.exception("Error analyzing Office document", object_id=file_enriched.object_id)
            return None

    async def process(self, object_id: UUID, file_path: str | None = None) -> EnrichmentResult | None:
        """Process Office file using the storage system.

        Args:
            object_id: The object ID of the file
            file_path: Optional path to already downloaded file

        Returns:
            EnrichmentResult or None if processing fails
        """
        try:
            file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)

            # Use provided file_path if available, otherwise download
            if file_path:
                return await self._analyze_office_document(file_path, file_enriched)
            else:
                async with self.storage.download(file_enriched.object_id, project_id=file_enriched.project_id) as file:
                    return await self._analyze_office_document(file.name, file_enriched)

        except Exception:
            logger.exception(message="Error processing Office file")
            return None


def create_enrichment_module() -> EnrichmentModule:
    return OfficeAnalyzer()
