# enrichment_modules/pdf/analyzer.py
from typing import ClassVar
from uuid import UUID

from common.logger import get_logger
from common.models import EnrichmentResult, FileObject, Finding, FindingCategory, FindingOrigin
from common.settings import cached_settings
from common.state_helpers import get_file_enriched_async
from common.storage import StorageMinio
from file_enrichment_modules.isolation import IsolatedCallError, run_isolated
from file_enrichment_modules.module_loader import EnrichmentModule
from file_enrichment_modules.pdf import parsing
from file_enrichment_modules.settings import PdfSettings

logger = get_logger(__name__)

# PyMuPDF and pdf2john run in a child process that is killed after this many seconds
_settings = cached_settings(PdfSettings)
PDF_PARSE_TIMEOUT_SECONDS = _settings.pdf_parse_timeout_seconds
# Address-space limit of that child process
PDF_PARSE_MEMORY_LIMIT_BYTES = _settings.pdf_parse_memory_limit_bytes


class PDFAnalyzer(EnrichmentModule):
    name: str = "pdf_analyzer"
    dependencies: ClassVar[list[str]] = []

    def __init__(self):
        self.storage = StorageMinio()

        self.asyncpg_pool = None
        # the workflows this module should automatically run in
        self.workflows = ["default"]

    async def should_process(self, object_id: UUID, file_path: str | None = None) -> bool:
        # Get the current file_enriched from the database backend
        file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)
        return "pdf document" in file_enriched.magic_type.lower()

    async def _analyze_pdf(self, file_path: str, file_enriched) -> EnrichmentResult | None:
        """Analyze PDF file and generate enrichment result.

        Args:
            file_path: Path to the PDF file to analyze
            file_enriched: File enrichment data

        Returns:
            EnrichmentResult or None if analysis fails
        """
        try:
            analysis = await run_isolated(
                parsing.__name__,
                parsing.parse_pdf_file.__name__,
                file_path,
                timeout=PDF_PARSE_TIMEOUT_SECONDS,
                memory_limit=PDF_PARSE_MEMORY_LIMIT_BYTES,
            )
        except (TimeoutError, IsolatedCallError) as e:
            logger.warning("PDF parsing failed or timed out", object_id=file_enriched.object_id, error=type(e).__name__)
            return None

        try:
            enrichment_result = EnrichmentResult(module_name=self.name)
            enrichment_result.results = analysis

            # An owner-password-only PDF still reports its hash in the results, but opens without a password, so there
            # is nothing worth cracking to read it.
            if enrichment_result.results.get("encryption_hash") and enrichment_result.results.get(
                "user_password_required", True
            ):
                encryption_hash = enrichment_result.results["encryption_hash"]
                summary_markdown = f"""
# Encrypted PDF
The document is encrypted. Attempt to crack it using the following hash:
```
{encryption_hash}
```
"""
                display_data = FileObject(type="finding_summary", metadata={"summary": summary_markdown})

                finding = Finding(
                    category=FindingCategory.EXTRACTED_HASH,
                    finding_name="encrypted_pdf",
                    origin_type=FindingOrigin.ENRICHMENT_MODULE,
                    origin_name=self.name,
                    object_id=file_enriched.object_id,
                    severity=5,
                    raw_data={"encryption_hash": encryption_hash},
                    data=[display_data],
                )

                if not enrichment_result.findings:
                    enrichment_result.findings = []

                enrichment_result.findings.append(finding)

            return enrichment_result

        except Exception:
            logger.exception("Error analyzing PDF file", object_id=file_enriched.object_id)
            return None

    async def process(self, object_id: UUID, file_path: str | None = None) -> EnrichmentResult | None:
        """Process PDF file.

        Args:
            object_id: The object ID of the file
            file_path: Optional path to already downloaded file

        Returns:
            EnrichmentResult or None if processing fails
        """
        try:
            # get the current `file_enriched` from the database backend
            file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)

            # Use provided file_path if available, otherwise download
            if file_path:
                return await self._analyze_pdf(file_path, file_enriched)
            else:
                async with self.storage.download(file_enriched.object_id, project_id=file_enriched.project_id) as file:
                    return await self._analyze_pdf(file.name, file_enriched)

        except Exception:
            logger.exception(message="Error processing PDF file")
            return None


def create_enrichment_module() -> EnrichmentModule:
    return PDFAnalyzer()
