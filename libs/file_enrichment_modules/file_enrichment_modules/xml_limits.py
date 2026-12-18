"""The size limit for an XML config file that a module reads and parses whole (see .agents/xml-parsing.md)."""

from common.logger import get_logger

logger = get_logger(__name__)

# Real files of these kinds are kilobytes: anything larger is not one, and would be parsed into memory
MAX_XML_FILE_BYTES = 10 * 1024 * 1024


def xml_file_too_large(file_enriched, module_name: str) -> bool:
    """True, with a warning logged, when FILE_ENRICHED's file is over the limit: the module skips it."""
    if file_enriched.size <= MAX_XML_FILE_BYTES:
        return False
    logger.warning(
        "XML file is over the size limit; skipping",
        module_name=module_name,
        object_id=file_enriched.object_id,
        size=file_enriched.size,
        limit=MAX_XML_FILE_BYTES,
    )
    return True
