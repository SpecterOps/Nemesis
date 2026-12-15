"""Handler for file_enriched subscription events."""

import asyncio
import re
from functools import cache

import fitz  # PyMuPDF
from common.helpers import can_convert_to_pdf
from common.logger import get_logger
from common.models import CloudEvent, FileEnriched
from common.object_keys import NoObjectKeyError
from common.office_limits import MAX_ENCRYPTION_INFO_BYTES
from common.project_gate import is_closed_project_error
from common.storage import StorageS3
from minio.error import S3Error

from ..activities.extract_text import can_extract_plaintext

logger = get_logger(__name__)

# Only these can be password- or RMS-protected in a way the checks below detect (PDF, OLE/CDFV2 Office files, and
# zip-based OOXML, which `file` may report as a plain zip); everything else (binaries, archives, images, ...) would
# be downloaded just to fail the PDF and Office parsers
_MAYBE_PROTECTED = re.compile(r"pdf document|composite document file|cdfv2|microsoft|(?<!7-)zip archive")


@cache
def _storage() -> StorageS3:
    """One S3 client per process (each StorageS3 opens a Dapr client to read the S3 secrets)."""
    return StorageS3()


def _may_be_protected(magic_type: str) -> bool:
    magic = (magic_type or "").lower()
    return not magic or _MAYBE_PROTECTED.search(magic) is not None


def has_conversion_work(file_data: FileEnriched) -> bool:
    """Whether any workflow step applies, by the steps' own checks: strings (anything but a container), text
    extraction (a Tika type) or PDF conversion (a convertible extension). An archive matches none of them; its
    extracted files arrive as files of their own."""
    return (
        not file_data.is_container
        or can_extract_plaintext(file_data.mime_type)
        or can_convert_to_pdf(file_data.file_name)
    )


def is_pdf_encrypted(pdf_path):
    try:
        with fitz.open(pdf_path) as doc:
            return doc.is_encrypted

    except Exception:
        logger.exception("Error checking PDF")
        return None


def check_office_encryption(file_path: str) -> bool | None:
    """Check if an Office file is encrypted.

    Only an OLE container can be: an encrypted OpenXML document is an OLE wrapper around the encrypted package. A zip
    is never handed to msoffcrypto, which would decompress its [Content_Types].xml whole to tell what it is.
    An oversized EncryptionInfo descriptor leaves the protection status indeterminate.
    """
    import defusedxml.minidom
    import msoffcrypto
    import msoffcrypto.format.ooxml
    import olefile

    # msoffcrypto parses XML from the file with the standard library's minidom: give it defusedxml's, which refuses
    # entities and external references
    msoffcrypto.format.ooxml.parseString = defusedxml.minidom.parseString  # ty: ignore[invalid-assignment]

    try:
        if not olefile.isOleFile(file_path):
            return False
        with olefile.OleFileIO(file_path) as ole:
            if ole.exists("EncryptionInfo") and ole.get_size("EncryptionInfo") > MAX_ENCRYPTION_INFO_BYTES:
                logger.warning("Office encryption check is indeterminate: oversized EncryptionInfo")
                return None
        with open(file_path, "rb") as f:
            return msoffcrypto.OfficeFile(f).is_encrypted()
    except Exception:
        return False


def check_rms_protected(file_path: str) -> bool:
    """Whether the file is RMS (IRM) protected: an OLE container whose DataSpaces declare the DRM transform.

    A protected OOXML document is such an OLE container too, not a zip; a zip member that merely has
    "DRMEncryptedTransform" in its name proves nothing, and treating it as protection let any document skip text
    extraction, strings and Titus (audit #82).
    """
    import olefile

    try:
        if not olefile.isOleFile(file_path):
            return False
        with olefile.OleFileIO(file_path) as ole:
            return bool(ole.exists("\x06DataSpaces/TransformInfo/DRMEncryptedTransform"))
    except Exception:
        return False


async def is_encrypted_file(file_data: FileEnriched) -> bool | None:
    """Whether the file is encrypted or RMS protected: from the magic type, else by opening PDFs and Office files.

    None indicates an oversized Office descriptor. Raises S3Error (NoSuchKey) if the object is gone.
    """
    # The magic type is only a hint: "Security: 1" comes from the document's editable summary properties, so a
    # plain document can claim it (audit #82). Protection is decided by opening the file.
    if not _may_be_protected(file_data.magic_type):
        return False

    # The first call constructs the client, which reads the S3 secrets from Dapr (blocking)
    storage = await asyncio.to_thread(_storage)
    async with storage.download(file_data.object_id, project_id=file_data.project_id) as temp_file:
        return await asyncio.to_thread(_is_protected, temp_file.name, file_data.magic_type)


def _is_protected(path: str, magic_type: str) -> bool | None:
    """Open the downloaded PDF or Office file and check for encryption or RMS protection. Blocking."""
    if "pdf document" in magic_type.lower():
        return bool(is_pdf_encrypted(path))
    encrypted = check_office_encryption(path)
    return True if encrypted is True or check_rms_protected(path) else encrypted


async def conversion_input_subscription_handler(event: CloudEvent[FileEnriched]):
    """Handler for document_conversion_input events (enriched files to convert), with concurrency control."""
    from ..workflow_manager import start_workflow_with_concurrency_control

    file_enriched = event.data

    try:
        logger.debug("Received file_enriched event", object_id=file_enriched.object_id)

        if not has_conversion_work(file_enriched):
            logger.debug(
                "Skipping document_conversion_workflow - no step applies to this file type",
                object_id=file_enriched.object_id,
                mime_type=file_enriched.mime_type,
            )
            return

        # An encrypted or protected document has no text to extract or PDF to render, but its raw bytes still get
        # strings (and so Titus): nothing a document claims about itself turns every step off (audit #82)
        protected = await is_encrypted_file(file_enriched)
        if protected is True:
            if file_enriched.is_container:
                logger.warning(
                    "Skipping document_conversion_workflow - protected container",
                    object_id=file_enriched.object_id,
                )
                return
            logger.info(
                "File is encrypted or protected: only extracting strings",
                object_id=file_enriched.object_id,
            )
        elif protected is None:
            logger.warning(
                "Office protection could not be determined: only extracting strings",
                object_id=file_enriched.object_id,
            )

        # Start workflow with semaphore control for backpressure
        await start_workflow_with_concurrency_control(file_enriched, strings_only=protected is not False)

    except S3Error as e:
        # Handle MinIO-specific errors
        if e.code in ["NoSuchKey", "NoSuchBucket"]:
            # Non-retryable error: file doesn't exist in MinIO
            logger.exception(
                "File not found in MinIO - dropping message to prevent retry loop",
                object_id=file_enriched.object_id,
                error_code=e.code,
                error_message=type(e).__name__,
            )
            # Return success to Dapr to acknowledge and drop the message
            # This prevents infinite retries for missing files
            return
        else:
            # Retryable MinIO error (network issues, auth failures, etc.)
            logger.exception(
                message="Retryable MinIO error - message will be requeued",
                object_id=file_enriched.object_id,
                error_code=e.code,
            )
            raise

    except NoObjectKeyError:
        # The project's object key is gone (its data was expunged) or it never stored an object: nothing to convert
        logger.info("The file's project has no object key; not converting it", object_id=file_enriched.object_id)
        return

    except Exception as e:
        if is_closed_project_error(e):
            # The project's data is being deleted (the database or the key service refused). Acknowledge the message.
            logger.info("Project is closed; not converting its file", object_id=file_enriched.object_id)
            return
        # Catch-all for unexpected errors - these should be retried
        logger.exception(
            message="Unexpected error handling file_enriched event - message will be requeued",
            object_id=file_enriched.object_id,
        )
        raise
