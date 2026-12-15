"""Parsing of untrusted PDF files with PyMuPDF and pdf2john.

Everything here runs in a resource-limited child process (see PDFAnalyzer._analyze_pdf), so this module must stay
importable without the storage/database stack and must return JSON-serializable data.
"""

import re
import xml.etree.ElementTree as ET
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from typing import Any

import defusedxml.ElementTree as SafeET
import fitz  # PyMuPDF
from common.logger import get_logger
from defusedxml import DefusedXmlException
from file_enrichment_modules.pdf.pdf2john import PdfParser
from file_enrichment_modules.xml_limits import MAX_XML_FILE_BYTES

logger = get_logger(__name__)


def parse_xmp_to_structured_data(xmp_xml: str | None) -> dict[str, Any]:
    """
    Extract structured metadata from XMP XML.

    This function reduces XMP storage size from 1MB+ to ~700 bytes (99.9% reduction)
    while preserving critical metadata fields for forensic analysis.

    Args:
        xmp_xml: Full XMP metadata XML string (or None)

    Returns:
        Dictionary with extracted fields and statistics
    """
    result = {
        # Core identification
        "document_id": None,
        "instance_id": None,
        "original_document_id": None,
        # Creator/tool information
        "creator_tool": None,
        "producer": None,
        "format": None,
        # Dates (ISO 8601 format)
        "create_date": None,
        "modify_date": None,
        "metadata_date": None,
        # Document properties
        "trapped": None,
        "rendition_class": None,
        # Statistics (counts instead of full data)
        "history_event_count": 0,
        "manifest_item_count": 0,
        "font_count": 0,
        "color_swatch_count": 0,
        "embedded_image_count": 0,
        # XMP metadata about itself
        "xmp_size_bytes": 0,
        "namespace_count": 0,
    }

    if not xmp_xml:
        return result

    result["xmp_size_bytes"] = len(xmp_xml)

    try:
        root = SafeET.fromstring(xmp_xml)

        # Count unique namespaces
        unique_namespaces = set()
        for elem in root.iter():
            if "}" in elem.tag:
                namespace = elem.tag.split("}")[0][1:]
                unique_namespaces.add(namespace)
        result["namespace_count"] = len(unique_namespaces)

        # Extract text content from key elements
        field_map = {
            "DocumentID": "document_id",
            "InstanceID": "instance_id",
            "OriginalDocumentID": "original_document_id",
            "CreatorTool": "creator_tool",
            "Producer": "producer",
            "CreateDate": "create_date",
            "ModifyDate": "modify_date",
            "MetadataDate": "metadata_date",
            "Trapped": "trapped",
            "RenditionClass": "rendition_class",
        }

        for elem in root.iter():
            tag_name = elem.tag.split("}")[-1] if "}" in elem.tag else elem.tag

            # Extract text values
            if tag_name in field_map and elem.text and elem.text.strip():
                result_key = field_map[tag_name]
                if not result[result_key]:
                    result[result_key] = elem.text.strip()

            # Extract format (might be in dc:format element)
            if tag_name == "format" and elem.text and elem.text.strip():
                if elem.text.strip() == "application/pdf":
                    result["format"] = elem.text.strip()

        # Count history events
        history_events = [e for e in root.iter() if e.tag.endswith("action")]
        result["history_event_count"] = len(history_events)

        # Count manifest items
        manifest_items = [e for e in root.iter() if e.tag.endswith("documentID") and e.text]
        result["manifest_item_count"] = len([m for m in manifest_items if m.text and m.text.startswith("xmp.")])

        # Count fonts
        font_names = [e for e in root.iter() if e.tag.endswith("fontName")]
        result["font_count"] = len(font_names)

        # Count color swatches
        swatches = [e for e in root.iter() if e.tag.endswith("swatchName")]
        result["color_swatch_count"] = len(swatches)

        # Count embedded images
        images = [e for e in root.iter() if e.tag.endswith("image") and e.text]
        result["embedded_image_count"] = len([img for img in images if img.text and len(img.text) > 100])

    except (ET.ParseError, DefusedXmlException):
        result["parse_error"] = "XML parsing failed"
    except Exception as e:
        result["parse_error"] = str(e)

    return result


def _get_pdf_version(doc: fitz.Document, file_path: str) -> str | None:
    """Extract PDF version from document metadata or file header.

    Args:
        doc: PyMuPDF document object
        file_path: Path to the PDF file

    Returns:
        PDF version string (e.g., "1.7") or None if not found
    """
    try:
        # Try to get version from metadata
        if doc.metadata and doc.metadata.get("format"):
            format_str = doc.metadata["format"]
            if format_str.startswith("PDF "):
                return format_str.split(" ")[1]

        # For encrypted PDFs, metadata may be None, so read version from file header
        with open(file_path, "rb") as f:
            header = f.read(20)
            if header.startswith(b"%PDF-"):
                return header[5:8].decode("ascii")
    except Exception as e:
        logger.debug(f"Could not extract PDF version: {type(e).__name__}")

    return None


_PDF_DATE_RE = re.compile(
    r"^(?:D:)?(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?"
    r"(?:\s*(Z|[+-])\s*(?:(\d{2})'?\s*(?:(\d{2})'?)?)?)?"
)


def _parse_pdf_date(value: str | None) -> str | None:
    """Convert a PDF date string (D:YYYYMMDDHHmmSSOHH'mm') to ISO 8601, keeping its UTC offset.

    Dates without an offset stay naive (the spec says the offset is unknown, not UTC). Unparseable values are
    returned unchanged so nothing is lost.
    """
    if not value:
        return None
    m = _PDF_DATE_RE.match(value.strip())
    if not m:
        return value
    year, month, day, hour, minute, second, sign, tz_hour, tz_minute = m.groups()
    try:
        # No offset means "unknown", so the result stays naive rather than being assumed UTC
        tz: tzinfo | None = None
        if sign == "Z":
            tz = UTC
        elif sign in ("+", "-"):
            offset = timedelta(hours=int(tz_hour or 0), minutes=int(tz_minute or 0))
            tz = timezone(offset if sign == "+" else -offset)
        dt = datetime(
            int(year),
            int(month or 1),
            int(day or 1),
            int(hour or 0),
            int(minute or 0),
            int(second or 0),
            tzinfo=tz,
        )
    except ValueError:
        return value
    return dt.isoformat()


def _extract_basic_metadata(doc: fitz.Document) -> dict[str, Any]:
    """Extract basic metadata from unencrypted PDF.

    Args:
        doc: PyMuPDF document object

    Returns:
        Dictionary with title, author, subject, creator, producer, keywords, trapped
    """
    metadata: dict[str, str | None] = {
        "title": None,
        "author": None,
        "subject": None,
        "creator": None,
        "producer": None,
        "created": None,
        "modified": None,
        "keywords": None,
        "trapped": None,
        "encryption_method": None,
    }

    try:
        meta = doc.metadata
        if not meta:
            return metadata

        metadata["title"] = meta.get("title", None) or None
        metadata["author"] = meta.get("author", None) or None
        metadata["subject"] = meta.get("subject", None) or None
        metadata["creator"] = meta.get("creator", None) or None
        metadata["producer"] = meta.get("producer", None) or None
        metadata["keywords"] = meta.get("keywords", None) or None
        metadata["trapped"] = meta.get("trapped", None) or None
        metadata["encryption_method"] = meta.get("encryption", None)

        metadata["created"] = _parse_pdf_date(meta.get("creationDate"))
        metadata["modified"] = _parse_pdf_date(meta.get("modDate"))

    except Exception as e:
        logger.debug(f"Error extracting basic metadata: {type(e).__name__}")

    return metadata


def _extract_page_info(doc: fitz.Document) -> dict[str, Any]:
    """Extract page size and rotation from first page.

    Args:
        doc: PyMuPDF document object

    Returns:
        Dictionary with page_size and page_rotation, or empty dict if extraction fails
    """
    page_info = {}

    try:
        if doc.page_count > 0:
            first_page = doc[0]
            rect = first_page.rect
            page_info["page_size"] = {"width": round(rect.width, 2), "height": round(rect.height, 2), "unit": "points"}
            page_info["page_rotation"] = first_page.rotation
    except Exception as e:
        logger.debug(f"Error extracting page info: {type(e).__name__}")

    return page_info


PDFA_ID_NAMESPACE = "{http://www.aiim.org/pdfa/ns/id/}"


def _xmp_declares_pdf_a(xmp: str) -> bool:
    """True if the XMP packet carries a pdfaid:part identification (attribute or element form)."""
    part_tag = PDFA_ID_NAMESPACE + "part"
    try:
        root = SafeET.fromstring(xmp.strip().encode("utf-8"))
    except DefusedXmlException:
        return False
    except ET.ParseError:
        # Malformed XMP: fall back to a textual check for the usual prefix
        return re.search(r"pdfaid:part\s*(?:=\s*[\"']\s*\d|>\s*\d)", xmp) is not None
    for elem in root.iter():
        value = elem.attrib.get(part_tag)
        if value is None and elem.tag == part_tag:
            value = elem.text
        if value and value.strip().isdigit():
            return True
    return False


def _read_xmp(doc: fitz.Document) -> str | None:
    """Read at most the XMP byte limit plus one from the catalog's decoded metadata stream."""
    try:
        xref = doc.xref_xml_metadata()
        if not xref:
            return None

        # Only allow the unfiltered stream and the ordinary streaming Flate decoder.
        # Other filters can decode a whole image or allocate a predictor row before returning any bytes.
        if (
            doc.xref_get_key(xref, "Filter")
            not in {
                ("null", "null"),
                ("name", "/FlateDecode"),
                ("array", "[/FlateDecode]"),
            }
            or doc.xref_get_key(xref, "DecodeParms")[0] != "null"
        ):
            logger.debug("Skipping XMP with unsupported PDF stream filters")
            return None

        native_pdf = fitz.mupdf.pdf_document_from_fz_document(doc.this)
        stream = fitz.mupdf.pdf_open_stream_number(native_pdf, xref)
        content = bytearray()
        buffer = bytearray(min(64 * 1024, MAX_XML_FILE_BYTES + 1))
        data = fitz.mupdf.python_mutable_buffer_data(buffer)
        while len(content) <= MAX_XML_FILE_BYTES:
            size = min(len(buffer), MAX_XML_FILE_BYTES + 1 - len(content))
            count = stream.fz_read(data, size)
            content.extend(memoryview(buffer)[:count])
            if count < size:
                return content.decode(errors="replace").split("\0", 1)[0] or None
        logger.warning("XMP metadata is over the size limit; not parsed", limit=MAX_XML_FILE_BYTES)
        return None
    except Exception as e:
        logger.debug(f"Error reading XMP metadata: {type(e).__name__}")
        return None


def _detect_pdf_a(xmp: str | None) -> bool:
    """Whether the XMP packet declares PDF/A conformance.

    Conformance is declared by pdfaid:part in the XMP stream that the document catalog's /Metadata points to (as an
    attribute or as an element), not at any fixed object number.
    """
    try:
        return bool(xmp) and _xmp_declares_pdf_a(xmp)
    except Exception as e:
        logger.debug(f"Error detecting PDF/A: {type(e).__name__}")
        return False


def _detect_table_of_contents(doc: fitz.Document) -> bool:
    """Detect if PDF has a table of contents.

    Args:
        doc: PyMuPDF document object

    Returns:
        True if TOC exists, False otherwise
    """
    try:
        toc = doc.get_toc()
        return bool(toc)
    except Exception as e:
        # get_toc() raises ValueError on encrypted PDFs
        logger.debug(f"Error detecting TOC: {type(e).__name__}")

    return False


def _extract_xmp_metadata(xmp: str | None) -> dict[str, Any] | None:
    """The XMP packet parsed to a structured summary, or None when there is none or it cannot be parsed."""
    try:
        return parse_xmp_to_structured_data(xmp) if xmp else None
    except Exception as e:
        logger.debug(f"Error extracting XMP metadata: {type(e).__name__}")
        return None


def _count_images(doc: fitz.Document) -> int:
    """Count total images across all pages.

    Args:
        doc: PyMuPDF document object

    Returns:
        Total number of images, or 0 if counting fails
    """
    try:
        total_images = 0
        for page_num in range(doc.page_count):
            images = doc.get_page_images(page_num)
            total_images += len(images)
        return total_images
    except Exception as e:
        # get_page_images() raises ValueError on encrypted PDFs
        logger.debug(f"Error counting images: {type(e).__name__}")

    return 0


def _extract_embedded_files(doc: fitz.Document) -> list[dict[str, Any]]:
    """Extract information about embedded files.

    Args:
        doc: PyMuPDF document object

    Returns:
        List of embedded file dictionaries
    """
    embedded_files = []

    try:
        embfile_names = doc.embfile_names()
        if embfile_names:
            for i, name in enumerate(embfile_names):
                try:
                    info = doc.embfile_info(i)
                    embedded_files.append(
                        {
                            "name": name,
                            "filename": info.get("filename"),
                            "ufilename": info.get("ufilename"),
                            "description": info.get("description"),
                            "size": info.get("size"),
                            "creation_date": info.get("creationDate"),
                            "modification_date": info.get("modDate"),
                        }
                    )
                except Exception:
                    # If we can't get info, at least record the name
                    embedded_files.append({"name": name})
    except Exception as e:
        logger.debug(f"Error extracting embedded files: {type(e).__name__}")

    return embedded_files


def _detect_signatures(doc: fitz.Document) -> bool:
    """Detect if PDF has digital signatures.

    Args:
        doc: PyMuPDF document object

    Returns:
        True if signatures are detected, False otherwise
    """
    try:
        # -1: no AcroForm, 0: AcroForm without SigFlags. Bit 1 (SignaturesExist) is what marks a signed document;
        # bit 2 (AppendOnly) alone does not.
        sigflags = doc.get_sigflags()
        return sigflags > 0 and bool(sigflags & 1)
    except Exception as e:
        logger.debug(f"Error detecting signatures: {type(e).__name__}")

    return False


def _get_encrypt_dict(doc: fitz.Document) -> str | None:
    """Return the trailer's /Encrypt dictionary as PDF source text, or None if the trailer has none.

    PyMuPDF only reports ``is_encrypted`` when a password is needed, so a PDF with an empty user password (owner/
    permissions password only) looks unencrypted. The trailer's /Encrypt entry is present either way, inline or as an
    indirect reference, and PyMuPDF can read it even from a locked document.
    """
    try:
        kind, value = doc.xref_get_key(-1, "Encrypt")
        if kind == "dict":
            return value
        if kind == "xref":
            return doc.xref_object(int(value.split()[0]), compressed=True)
    except Exception as e:
        logger.debug(f"Error reading /Encrypt from the trailer: {type(e).__name__}")
    return None


_PDF_ESCAPES = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f"}


def _decode_literal_string(raw: bytes) -> bytes:
    """Decode the body of a PDF literal string (without the outer parentheses)."""
    out = bytearray()
    i = 0
    while i < len(raw):
        c = raw[i : i + 1]
        if c != b"\\":
            out += c
            i += 1
            continue
        nxt = raw[i + 1 : i + 2]
        if nxt in _PDF_ESCAPES:
            out += _PDF_ESCAPES[nxt]
            i += 2
        elif nxt.isdigit():
            j = i + 1
            while j < len(raw) and j < i + 4 and raw[j : j + 1] in b"01234567":
                j += 1
            out.append(int(raw[i + 1 : j], 8) & 0xFF)
            i = j
        elif nxt in (b"\r", b"\n"):  # line continuation
            i += 2
            if nxt == b"\r" and raw[i : i + 1] == b"\n":
                i += 1
        else:
            out += nxt
            i += 2
    return bytes(out)


def _top_level(dict_source: str) -> str:
    """The text of a dictionary with its nested dictionaries blanked out, so a key lookup can't match e.g. the
    /Length of /CF << /StdCF << /Length 16 >> >> instead of the top-level /Length. String contents are kept."""
    out = []
    depth = 0
    paren = 0
    i = 0
    n = len(dict_source)
    while i < n:
        c = dict_source[i]
        if paren:
            if c == "\\":
                if depth <= 1:
                    out.append(dict_source[i : i + 2])
                i += 2
                continue
            paren += c == "("
            paren -= c == ")"
        elif c == "(":
            paren = 1
        elif dict_source.startswith("<<", i):
            depth += 1
            out.append("<<" if depth == 1 else "")
            i += 2
            continue
        elif dict_source.startswith(">>", i):
            out.append(">>" if depth == 1 else "")
            depth -= 1
            i += 2
            continue
        if depth <= 1:
            out.append(c)
        i += 1
    return "".join(out)


def _get_string_value(encrypt_dict: str, key: str) -> bytes | None:
    """Return the bytes of a hex (<...>) or literal ((...)) string value of ``key`` in a dictionary's source text."""
    m = re.search(rf"/{key}\s*<([0-9A-Fa-f\s]*)>", encrypt_dict)
    if m:
        hex_digits = re.sub(r"\s", "", m.group(1))
        if len(hex_digits) % 2:
            hex_digits += "0"
        return bytes.fromhex(hex_digits)
    m = re.search(rf"/{key}\s*\(", encrypt_dict)
    if not m:
        return None
    # Find the matching close parenthesis (balanced, honouring escapes)
    raw = encrypt_dict.encode("latin-1", errors="replace")
    start = m.end()
    depth = 1
    i = start
    while i < len(raw):
        c = raw[i]
        if c == 0x5C:  # backslash
            i += 2
            continue
        if c == 0x28:
            depth += 1
        elif c == 0x29:
            depth -= 1
            if depth == 0:
                return _decode_literal_string(raw[start:i])
        i += 1
    return None


def _get_int_value(encrypt_dict: str, key: str) -> int | None:
    m = re.search(rf"/{key}\s+(-?\d+)", encrypt_dict)
    return int(m.group(1)) if m else None


def _describe_encryption(encrypt_dict: str) -> str | None:
    """Describe the encryption like PyMuPDF's metadata does, e.g. "Standard V4 R4 128-bit AES"."""
    encrypt_dict_all = encrypt_dict
    encrypt_dict = _top_level(encrypt_dict)
    filter_match = re.search(r"/Filter\s*/(\w+)", encrypt_dict)
    v = _get_int_value(encrypt_dict, "V")
    r = _get_int_value(encrypt_dict, "R")
    if not filter_match and v is None:
        return None
    if v is not None and v >= 5:
        length = 256
    else:
        length = _get_int_value(encrypt_dict, "Length") or 40
        length = max(length, 40)
    # The crypt filter (AESV2/AESV3) is named inside the nested /CF dictionary
    if "/AESV3" in encrypt_dict_all or (v is not None and v >= 5):
        cipher = "AES"
    elif "/AESV2" in encrypt_dict_all:
        cipher = "AES"
    else:
        cipher = "RC4"
    parts = [filter_match.group(1) if filter_match else "Unknown"]
    if v is not None:
        parts.append(f"V{v}")
    if r is not None:
        parts.append(f"R{r}")
    parts.append(f"{length}-bit {cipher}")
    return " ".join(parts)


def _hash_from_encrypt_dict(doc: fitz.Document, encrypt_dict: str) -> str | None:
    """Build a John the Ripper ``$pdf$`` hash from the /Encrypt dictionary and the trailer /ID.

    Fallback for files pdf2john's byte scanning cannot handle (an inline /Encrypt dictionary, cross-reference streams).
    The layout matches pdf2john: V*R*Length*P*EncryptMetadata*len*ID*len*U*len*O[*len*UE*len*OE].
    """
    encrypt_dict = _top_level(encrypt_dict)
    if not re.search(r"/Filter\s*/Standard\b", encrypt_dict):
        return None
    v = _get_int_value(encrypt_dict, "V")
    r = _get_int_value(encrypt_dict, "R")
    p = _get_int_value(encrypt_dict, "P")
    u = _get_string_value(encrypt_dict, "U")
    o = _get_string_value(encrypt_dict, "O")
    if v is None or r is None or p is None or u is None or o is None:
        return None
    length = _get_int_value(encrypt_dict, "Length") or 40
    meta = "0" if re.search(r"/EncryptMetadata\s*false", encrypt_dict) else "1"

    try:
        kind, value = doc.xref_get_key(-1, "ID")
    except Exception:
        kind, value = "null", ""
    first_id = b""
    if kind == "array":
        id_match = re.match(r"\[\s*<([0-9A-Fa-f]*)>", value)
        if id_match:
            first_id = bytes.fromhex(id_match.group(1))

    fields = [str(v), str(r), str(length), str(p), meta, str(len(first_id)), first_id.hex()]
    for value_bytes in (u, o):
        fields += [str(len(value_bytes)), value_bytes.hex()]
    if r >= 5:
        ue = _get_string_value(encrypt_dict, "UE")
        oe = _get_string_value(encrypt_dict, "OE")
        if ue is not None and oe is not None:
            fields += [str(len(ue)), ue.hex(), str(len(oe)), oe.hex()]
    return "$pdf$" + "*".join(fields)


def _extract_encryption_info(doc: fitz.Document, file_path: str, encrypt_dict: str | None = None) -> dict[str, Any]:
    """Extract encryption hash for encrypted PDFs.

    Args:
        doc: PyMuPDF document object
        file_path: Path to the PDF file
        encrypt_dict: The trailer's /Encrypt dictionary source text, if known

    Returns:
        Dictionary with encryption_hash and encryption_method
    """
    encryption_info = {
        "encryption_hash": None,
        "encryption_method": None,
    }

    try:
        if encrypt_dict is None:
            encrypt_dict = _get_encrypt_dict(doc)

        # The hash comes from the /Encrypt dictionary and /ID that PyMuPDF resolved from the document's real (last)
        # trailer. pdf2john scans the raw bytes for the first "trailer ... /ID" and "N 0 obj", so a decoy trailer or
        # object earlier in the file (an old revision, text inside a stream) gives an uncrackable hash (audit #64); it
        # is only the fallback for dictionaries this can't read.
        if encrypt_dict:
            try:
                encryption_info["encryption_hash"] = _hash_from_encrypt_dict(doc, encrypt_dict)
            except Exception as e:
                logger.debug(f"Failed to build encryption hash from the /Encrypt dictionary: {type(e).__name__}")

        if not encryption_info["encryption_hash"]:
            parser = PdfParser(file_path)
            try:
                hash_value = parser.parse()
                if hash_value:
                    encryption_info["encryption_hash"] = hash_value.strip()
            except Exception as e:
                logger.debug(f"Failed to extract encryption hash: {type(e).__name__}")

        # Extract encryption method from metadata if available, else describe the /Encrypt dictionary
        if doc.metadata and doc.metadata.get("encryption"):
            encryption_info["encryption_method"] = doc.metadata["encryption"]
        elif encrypt_dict:
            encryption_info["encryption_method"] = _describe_encryption(encrypt_dict)

    except Exception as e:
        logger.debug(f"Error extracting encryption info: {type(e).__name__}")

    return encryption_info


def parse_pdf_file(file_path: str) -> dict[str, Any]:
    """
    Parse a PDF file and return its metadata and encryption information.

    This function is now more robust with smaller helper functions that won't
    break all parsing if one component fails.

    Args:
        file_path (str): Path to the PDF file

    Returns:
        Dict[str, Any]: Dictionary containing parsed PDF data
    """

    # Initialize return dictionary with default values so we always have these keys present
    parsed_data = {
        "is_encrypted": False,
        # False for owner-password-only PDFs: encrypted, but they open with an empty user password
        "user_password_required": False,
        "encryption_hash": None,
        "num_pages": None,
        "pdf_version": None,
        "page_size": None,
        "page_layout": None,
        "page_mode": None,
        "language": None,
        "is_pdf_a": False,
        "is_linearized": False,
        "is_repaired": False,
        "has_embedded_files": False,
        "has_forms": False,
        "has_signatures": False,
        "has_table_of_contents": False,
        "permissions": None,
        "page_rotation": None,
        "xmp_summary": None,  # Structured XMP data instead of full XML
        "embedded_files": [],
        "total_images": 0,
        "metadata": {
            "title": None,
            "author": None,
            "subject": None,
            "creator": None,
            "producer": None,
            "created": None,
            "modified": None,
            "keywords": None,
            "trapped": None,
            "encryption_method": None,
        },
    }

    try:
        # Attempt to open the PDF file
        try:
            doc = fitz.open(file_path)
        except fitz.FileDataError as e:
            # Handle corrupted, truncated, or invalid PDF files
            logger.warning("Unable to open PDF file (corrupted/truncated/invalid)", error=type(e).__name__)
            parsed_data["error"] = f"Corrupted or invalid PDF file: {str(e)}"
            parsed_data["parse_status"] = "failed_to_open"
            return parsed_data
        except Exception as e:
            # Handle other file opening errors
            logger.error("Unexpected error opening PDF file", exc_info=True)
            parsed_data["error"] = f"Failed to open PDF: {str(e)}"
            parsed_data["parse_status"] = "failed_to_open"
            return parsed_data

        # Extract basic information (works for both encrypted and unencrypted)
        try:
            parsed_data["is_encrypted"] = doc.is_encrypted
            parsed_data["user_password_required"] = bool(doc.needs_pass)
            parsed_data["num_pages"] = doc.page_count
            parsed_data["pdf_version"] = _get_pdf_version(doc, file_path)
            parsed_data["is_linearized"] = bool(doc.is_fast_webaccess)
            parsed_data["has_embedded_files"] = doc.embfile_count() > 0
            parsed_data["is_repaired"] = doc.is_repaired
        except Exception as e:
            logger.debug(f"Error extracting basic PDF properties: {type(e).__name__}")

        # Extract document-level properties (works for both encrypted and unencrypted)
        try:
            parsed_data["page_layout"] = doc.pagelayout if doc.pagelayout else None
            parsed_data["page_mode"] = doc.pagemode if doc.pagemode else None
            parsed_data["language"] = doc.language if doc.language else None
        except Exception as e:
            logger.debug(f"Error extracting document properties: {type(e).__name__}")

        # Extract signatures (works for both encrypted and unencrypted)
        parsed_data["has_signatures"] = _detect_signatures(doc)

        # Extract embedded files (works for both encrypted and unencrypted)
        parsed_data["embedded_files"] = _extract_embedded_files(doc)

        # PyMuPDF's is_encrypted only covers documents that still need a password. An owner-password-only PDF
        # (empty user password) is opened transparently, so check the trailer for /Encrypt as well.
        encrypt_dict = _get_encrypt_dict(doc)
        if encrypt_dict:
            parsed_data["is_encrypted"] = True

        encryption_info: dict = {}
        if parsed_data["is_encrypted"]:
            encryption_info = _extract_encryption_info(doc, file_path, encrypt_dict)
            parsed_data["encryption_hash"] = encryption_info["encryption_hash"]

        if parsed_data["is_encrypted"] and parsed_data["user_password_required"]:
            # Locked document: only the encryption details are readable
            parsed_data["metadata"]["encryption_method"] = encryption_info["encryption_method"]
        else:
            # Unencrypted, or encrypted with an empty user password - extract detailed metadata
            parsed_data["metadata"] = _extract_basic_metadata(doc)
            if parsed_data["is_encrypted"] and not parsed_data["metadata"].get("encryption_method"):
                parsed_data["metadata"]["encryption_method"] = encryption_info["encryption_method"]

            # Extract page information
            page_info = _extract_page_info(doc)
            parsed_data["page_size"] = page_info.get("page_size")
            parsed_data["page_rotation"] = page_info.get("page_rotation")

            # Detect various PDF features (only for unencrypted PDFs)
            parsed_data["has_forms"] = doc.is_form_pdf > 0
            xmp = _read_xmp(doc)
            parsed_data["is_pdf_a"] = _detect_pdf_a(xmp)
            parsed_data["has_table_of_contents"] = _detect_table_of_contents(doc)

            # Extract XMP metadata (only for unencrypted PDFs)
            parsed_data["xmp_summary"] = _extract_xmp_metadata(xmp)

            # Count images (only for unencrypted PDFs)
            parsed_data["total_images"] = _count_images(doc)

        doc.close()
        parsed_data["parse_status"] = "success"

    except Exception as e:
        logger.exception("Unexpected error parsing PDF")
        parsed_data["error"] = f"Error parsing PDF file: {str(e)}"
        parsed_data["parse_status"] = "failed"

    return parsed_data
