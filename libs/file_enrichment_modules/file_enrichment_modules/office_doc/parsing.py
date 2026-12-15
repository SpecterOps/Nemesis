"""Parsing of untrusted Office documents.

Everything here runs in a resource-limited child process (see OfficeAnalyzer.process), so this module
must stay importable without the storage/database stack.
"""

import codecs
import datetime
import io
import re
import xml.dom.minidom
import zipfile
import zlib
from collections.abc import Iterator
from contextvars import ContextVar
from types import SimpleNamespace
from typing import Any

import defusedxml.ElementTree
import defusedxml.minidom
import msoffcrypto
import msoffcrypto.format.ooxml
import olefile
import oletools.ftguess
import oletools.olevba
import oletools.ooxml
from common.logger import get_logger
from common.office_limits import MAX_ENCRYPTION_INFO_BYTES
from file_enrichment_modules.office_doc.office2john import extract_file_encryption_hash
from file_enrichment_modules.office_doc.ole_guard import (
    MAX_OLE_MEMBER_SIZE,
    MAX_XML_MEMBER_SIZE,
    OLE_MAGIC,
    is_ole_file,
    ole_file_problem,
    ole_header_problem,
    ole_member_problem,
)
from oletools import ppt_parser

logger = get_logger(__name__)

# msoffcrypto parses XML from the file (the agile encryption descriptor, [Content_Types].xml) with the standard
# library's minidom: give it defusedxml's, which refuses entities and external references
msoffcrypto.format.ooxml.parseString = defusedxml.minidom.parseString  # ty: ignore[invalid-assignment]

# oletools parses XML it finds inside a document (a Word 2003 XML, Flat OPC or OpenXML part stored in a legacy
# PowerPoint file, for one) with the standard library: give its modules defusedxml's ElementTree as well
for _oletools_module in (oletools.ftguess, oletools.olevba, oletools.ooxml):
    _oletools_module.ET = defusedxml.ElementTree

# Stored with is_encrypted None: the descriptor is too large to parse, so the document may or may not be encrypted
ENCRYPTION_INDETERMINATE_REASON = f"EncryptionInfo stream is over {MAX_ENCRYPTION_INFO_BYTES} bytes: not parsed"

MAX_EMBEDDED_OFFICE_BYTES = 128 * 1024 * 1024
MAX_EMBEDDED_OFFICE_DEPTH = 8


class EmbeddedOfficeBudget:
    def __init__(self) -> None:
        self.remaining = MAX_EMBEDDED_OFFICE_BYTES


_metadata_budget: ContextVar[EmbeddedOfficeBudget | None] = ContextVar("office_metadata_budget", default=None)


def _decompress_activemime(data: bytes) -> bytes:
    """Bound oletools' ActiveMime inflation in Word 2003 XML and MHTML."""
    budget = _metadata_budget.get()
    if budget is not None:
        # Charge input too: oletools retries candidate offsets when a zlib header is invalid.
        budget.remaining -= len(data)
    limit = min(MAX_OLE_MEMBER_SIZE, budget.remaining) if budget is not None else MAX_OLE_MEMBER_SIZE
    if limit <= 0:
        raise oletools.olevba.OlevbaBaseException("Embedded Office budget exhausted")
    decoder = zlib.decompressobj()
    content = decoder.decompress(data, limit + 1)
    if budget is not None:
        budget.remaining -= len(content)
    if len(content) > limit:
        raise oletools.olevba.OlevbaBaseException("ActiveMime storage exceeds the size limit")
    if not decoder.eof:
        raise zlib.error("Incomplete ActiveMime stream")
    return content


class OfficeMetadataZip(zipfile.ZipFile):
    """Keep oletools' file type detection from inflating a whole XML ZIP member."""

    def read(self, name: str | zipfile.ZipInfo, pwd: bytes | None = None) -> bytes:
        info = self.getinfo(name) if isinstance(name, str) else name
        budget = _metadata_budget.get()
        limit = min(MAX_XML_MEMBER_SIZE, budget.remaining) if budget else MAX_XML_MEMBER_SIZE
        if info.file_size <= limit:
            with self.open(info, pwd=pwd) as member:
                data = member.read(limit + 1)
            if budget:
                budget.remaining -= len(data)
            if len(data) <= limit:
                return data
        logger.warning("Skipping oversized Office ZIP metadata")
        # ftguess treats RuntimeError from reading metadata as an unrecognized ZIP format.
        raise RuntimeError("Office ZIP metadata exceeds the size limit")


# Patch the dependency's module reference, leaving zipfile and other callers untouched.
oletools.ftguess.zipfile = SimpleNamespace(  # ty: ignore[invalid-assignment]
    ZipFile=OfficeMetadataZip, is_zipfile=zipfile.is_zipfile, BadZipfile=zipfile.BadZipFile
)
oletools.olevba.zlib = SimpleNamespace(decompress=_decompress_activemime, error=zlib.error)  # ty: ignore[invalid-assignment]

# One office2john hash: $oldoffice$<type>*<hex>*... or $office$*<version>*<numbers/hex>*...
OFFICE_HASH_RE = re.compile(r"\$(?:oldoffice\$[0-9]|office\$\*[0-9]{4})(?:\*[0-9A-Fa-f]+)+")


def check_encryption(file_path: str) -> tuple[bool | None, str | None]:
    """Check if an Office file is encrypted and return its hash if one can be extracted.

    An oversized descriptor makes the encryption status indeterminate (None). office2john cannot produce a hash
    for some schemes (SHA-256/SHA-384 agile encryption, XOR obfuscation).
    """

    is_encrypted = False

    # Only OLE containers can be encrypted (an encrypted OOXML file is an OLE wrapper); skip zips so
    # msoffcrypto does not read their members, and skip OLE files with a malformed header.
    if not is_ole_file(file_path) or ole_file_problem(file_path):
        return False, None

    try:
        with olefile.OleFileIO(file_path) as ole:
            if ole.exists("EncryptionInfo") and ole.get_size("EncryptionInfo") > MAX_ENCRYPTION_INFO_BYTES:
                logger.warning("Office encryption check is indeterminate: oversized EncryptionInfo")
                return None, None
    except Exception:
        logger.debug("olefile could not read the file", exc_info=True)

    with open(file_path, "rb") as f:
        try:
            office_file = msoffcrypto.OfficeFile(f)
            is_encrypted = bool(office_file.is_encrypted())
        except Exception:
            logger.debug("msoffcrypto could not read the file", exc_info=True)

    if not is_encrypted:
        return False, None

    try:
        enc_hash = extract_file_encryption_hash(file_path)
    except Exception as e:
        logger.warning("Could not extract an Office encryption hash", error=type(e).__name__)
        enc_hash = None
    if not (isinstance(enc_hash, str) and OFFICE_HASH_RE.fullmatch(enc_hash)):
        enc_hash = None
    return True, enc_hash


def check_rms_protected(file_path):
    """Check if a file is RMS protected by looking for the DRMEncryptedTransform folder"""
    try:
        with zipfile.ZipFile(file_path, "r") as zip_ref:
            file_list = zip_ref.namelist()

            # Check for the specific folder path that indicates RMS protection
            for file in file_list:
                if "DRMEncryptedTransform" in file:
                    return True

    except Exception:
        logger.debug("Could not check the ZIP container for DRM", exc_info=True)

    # Try OLE approach if ZIP check failed or returned False
    try:
        if olefile.isOleFile(file_path) and not ole_file_problem(file_path):
            with olefile.OleFileIO(file_path) as ole:
                if ole.exists("\x06DataSpaces/TransformInfo/DRMEncryptedTransform"):
                    return True
    except Exception:
        logger.debug("Could not check the OLE file for DRM", exc_info=True)

    return False


def _ole_zip_members(zf: zipfile.ZipFile, budget: EmbeddedOfficeBudget) -> Iterator[tuple[str, bytes]]:
    for info in zf.infolist():
        if info.is_dir():
            continue
        try:
            with zf.open(info) as member:
                if member.read(len(OLE_MAGIC)) != OLE_MAGIC:
                    continue
                if info.file_size > budget.remaining:
                    logger.warning("Skipping embedded Office file over the document budget")
                    continue
                if problem := ole_member_problem(info):
                    logger.warning("Skipping zip member", reason=problem)
                    continue
                limit = min(MAX_OLE_MEMBER_SIZE, budget.remaining)
                data = OLE_MAGIC + member.read(limit + 1 - len(OLE_MAGIC))
            budget.remaining -= len(data)
            if len(data) > info.file_size or budget.remaining < 0:
                continue
            if problem := ole_header_problem(io.BytesIO(data)):
                logger.warning("Skipping zip member", reason=problem)
                continue
            yield info.filename, data
        except Exception as e:
            logger.warning("Error reading an embedded Office ZIP member", error=type(e).__name__)


class VBA_Parser(oletools.olevba.VBA_Parser):
    """Use oletools' VBA analysis with bounded readers for recursively embedded documents."""

    def __init__(
        self,
        filename,
        data=None,
        container=None,
        *,
        budget: EmbeddedOfficeBudget | None = None,
        depth: int = 0,
        **kwargs,
    ) -> None:
        self.budget = budget if budget is not None else EmbeddedOfficeBudget()
        self.depth = depth
        token = _metadata_budget.set(self.budget)
        try:
            super().__init__(filename, data=data, container=container, **kwargs)
        finally:
            _metadata_budget.reset(token)

    def append_subfile(self, filename, data, container=None) -> None:
        if self.depth >= MAX_EMBEDDED_OFFICE_DEPTH:
            logger.warning("Skipping embedded Office file over the depth limit")
            return
        if data.startswith(OLE_MAGIC):
            if ole_header_problem(io.BytesIO(data)):
                return
        elif len(data) > MAX_XML_MEMBER_SIZE and not zipfile.is_zipfile(io.BytesIO(data)):
            logger.warning("Skipping oversized embedded Office XML")
            return
        try:
            self.ole_subfiles.append(
                VBA_Parser(
                    filename,
                    data=data,
                    container=container,
                    budget=self.budget,
                    depth=self.depth + 1,
                    relaxed=self.relaxed,
                    encoding=self.encoding,
                    disable_pcode=self.disable_pcode,
                )
            )
        except Exception as e:
            logger.warning("Skipping unreadable embedded Office file", error=type(e).__name__)

    def open_openxml(self, _file) -> None:
        if self.depth < MAX_EMBEDDED_OFFICE_DEPTH:
            with zipfile.ZipFile(_file) as zf:
                for name, data in _ole_zip_members(zf, self.budget):
                    self.append_subfile(name, data)
        self.type = oletools.olevba.TYPE_OpenXML

    def open_ppt(self) -> None:
        ole = self.ole_file
        if ole is None:
            return
        try:
            ppt = ppt_parser.PptParser(ole, fast_fail=True)
            with ole.openstream(ppt_parser.MAIN_STREAM_NAME) as stream:
                for storage in ppt.search_vba_storage():
                    limit = min(MAX_OLE_MEMBER_SIZE, self.budget.remaining)
                    if self.depth >= MAX_EMBEDDED_OFFICE_DEPTH or limit <= 0:
                        break
                    if not 0 < storage.data_size <= limit or (
                        storage.is_compressed and storage.uncompressed_size > limit
                    ):
                        logger.warning("Skipping oversized PowerPoint storage")
                        continue
                    stream.seek(storage.data_offset)
                    data = stream.read(storage.data_size)
                    if storage.is_compressed:
                        try:
                            decompressor = zlib.decompressobj()
                            data = decompressor.decompress(data, limit + 1)
                        except zlib.error:
                            self.budget.remaining -= len(data)
                            continue
                        # No end-of-stream check: PowerPoint writes storages whose zlib stream is not finished
                        if len(data) > limit:
                            self.budget.remaining -= len(data)
                            logger.warning("Skipping oversized compressed PowerPoint storage")
                            continue
                    self.budget.remaining -= len(data)
                    self.append_subfile(None, data, container="PptParser")
            ole.close()
            self.ole_file = None
            self.type = oletools.olevba.TYPE_PPT
        except (ppt_parser.PptUnexpectedData, ValueError):
            # Ordinary OLE documents have no PowerPoint storage.
            return


def _collect_macros(vba_parser: VBA_Parser) -> list[dict[str, Any]]:
    macros = []
    try:
        if vba_parser.detect_vba_macros():
            for filename, stream_path, vba_filename, vba_code in vba_parser.extract_macros():
                if vba_code:
                    macros.append(
                        {
                            "filename": filename,
                            "stream_path": stream_path,
                            "vba_filename": vba_filename,
                            "vba_code": vba_code,
                        }
                    )
    finally:
        vba_parser.close()
    return macros


def _extract_zip_macros(file_path: str) -> list[dict[str, Any]]:
    """Extract macros from the OLE members (e.g. vbaProject.bin) of a zip-based Office file.

    Does what VBA_Parser does for OpenXML files, but skips members that are too large, compress
    suspiciously well, or have a malformed OLE header instead of reading them whole.
    """
    macros = []
    budget = EmbeddedOfficeBudget()
    with zipfile.ZipFile(file_path) as zf:
        for name, data in _ole_zip_members(zf, budget):
            try:
                macros.extend(_collect_macros(VBA_Parser(name, data=data, container=file_path, budget=budget)))
            except Exception as e:
                logger.warning("Error extracting a zip member's macros", error=type(e).__name__)
    return macros


def extract_macros(file_path: str) -> list[dict[str, Any]]:
    """Extract macro code from Office documents."""
    try:
        # OLE first: an OLE file that embeds a zip (a .ppt with drawing parts) also passes for a zip archive
        if is_ole_file(file_path):
            if problem := ole_file_problem(file_path):
                logger.warning("Skipping macro extraction", reason=problem)
                return []
        elif zipfile.is_zipfile(file_path):
            return _extract_zip_macros(file_path)
        return _collect_macros(VBA_Parser(file_path))
    except Exception as e:
        logger.warning("Error extracting macros", error=type(e).__name__)
        return []


# Codepage numbers that do not map to a "cp<N>" Python codec
_CODEPAGE_CODECS = {
    1200: "utf-16-le",
    1201: "utf-16-be",
    65001: "utf-8",
    10000: "mac_roman",
    20127: "ascii",
    28591: "latin-1",
}


def _codec_for_codepage(codepage: int | None) -> str | None:
    if not isinstance(codepage, int) or isinstance(codepage, bool) or not codepage & 0xFFFF:
        return None
    # Property sets store the codepage as a signed 16-bit value: 65001 (UTF-8) reads back as -535
    codec = _CODEPAGE_CODECS.get(codepage & 0xFFFF, f"cp{codepage & 0xFFFF}")
    try:
        codecs.lookup(codec)
    except LookupError:
        return None
    return codec


def decode_ole_string(value: Any, codepage: int | None) -> str | None:
    """Decode an OLE property string using the property set's codepage, falling back to cp1252 then latin-1."""
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if not isinstance(value, (bytes, bytearray)):
        return str(value)
    value = bytes(value)
    for codec in (_codec_for_codepage(codepage), "cp1252"):
        if codec is None:
            continue
        try:
            return value.decode(codec).rstrip("\x00")
        except UnicodeDecodeError:
            continue
    return value.decode("latin-1").rstrip("\x00")


def parse_office_ole_file(file_path: str) -> dict[str, Any]:
    """
    Parse an OLE Office file (doc, xls, ppt) and return its metadata.
    """
    parsed_data = {
        "is_encrypted": False,
        "encryption_status_reason": None,
        "encryption_hash": None,
        "is_rms_protected": False,
        "title": None,
        "creator": None,
        "created": None,
        "modified": None,
        "keywords": None,
        "comments": None,
        "last_modified_by": None,
        "subject": None,
        "creating_application": None,
        "total_edit_time": None,
        "num_pages": None,
        "num_slides": None,
        "num_chars": None,
        "has_macros": False,
        "macros": [],
    }

    try:
        if is_ole_file(file_path) and (problem := ole_file_problem(file_path)):
            parsed_data["error"] = f"Malformed OLE file: {problem}"
            return parsed_data

        # Check encryption first
        is_encrypted, enc_hash = check_encryption(file_path)
        parsed_data["is_encrypted"] = is_encrypted
        if is_encrypted is None:
            parsed_data["encryption_status_reason"] = ENCRYPTION_INDETERMINATE_REASON

        if is_encrypted:
            parsed_data["encryption_hash"] = enc_hash
            return parsed_data

        if check_rms_protected(file_path):
            parsed_data["is_rms_protected"] = True
            # return parsed_data

        if not olefile.isOleFile(file_path):
            parsed_data["error"] = "Not a valid OLE format file"
            return parsed_data

        with olefile.OleFileIO(file_path) as ole:
            meta = ole.get_metadata()

            # Map metadata fields with proper decoding
            metadata_fields = {
                "title": ("title", str),
                "creator": ("author", str),
                "keywords": ("keywords", str),
                "comments": ("comments", str),
                "last_modified_by": ("last_saved_by", str),
                "subject": ("subject", str),
                "creating_application": ("creating_application", str),
            }

            # SummaryInformation strings are 8-bit strings in the property set's codepage (PID 1), not UTF-8
            codepage = getattr(meta, "codepage", None)
            for field, (meta_attr, type_converter) in metadata_fields.items():
                value = decode_ole_string(getattr(meta, meta_attr, None), codepage)
                parsed_data[field] = type_converter(value) if value else None

            # Handle numeric fields
            numeric_fields = ["total_edit_time", "num_pages", "num_slides", "num_chars"]
            for field in numeric_fields:
                try:
                    parsed_data[field] = getattr(meta, field)
                except AttributeError:
                    continue

            # Handle dates
            try:
                parsed_data["created"] = meta.create_time.isoformat() if meta.create_time else None
                parsed_data["modified"] = meta.last_saved_time.isoformat() if meta.last_saved_time else None
            except AttributeError:
                pass

            # Extract macros if not encrypted
            if not parsed_data["is_encrypted"]:
                macros = extract_macros(file_path)
                parsed_data["has_macros"] = len(macros) > 0
                parsed_data["macros"] = macros

    except Exception as e:
        logger.exception(message="Error parsing Office OLE file")
        parsed_data["error"] = f"Error parsing Office OLE file: {str(e)}"

    return parsed_data


def _parse_core_properties(file_path: str, parsed_data: dict[str, Any]) -> None:
    """Fill ``parsed_data`` from docProps/core.xml. A missing core.xml leaves the fields empty; an
    oversized or malformed one is recorded in ``parsed_data["error"]``."""
    try:
        with zipfile.ZipFile(file_path, "r") as zf:
            try:
                info = zf.getinfo("docProps/core.xml")
            except KeyError:
                logger.info("OpenXML file has no docProps/core.xml")
                return
            if info.file_size > MAX_XML_MEMBER_SIZE:
                raise ValueError("docProps/core.xml is too large")
            doc = defusedxml.minidom.parseString(zf.read(info))
    except Exception as e:
        logger.warning("Could not read OpenXML core properties", error=type(e).__name__)
        parsed_data["error"] = f"Error parsing Office file metadata: {str(e)}"
        return

    metadata_fields = {
        "title": ("dc:title", str),
        "subject": ("dc:subject", str),
        "creator": ("dc:creator", str),
        "keywords": ("cp:keywords", str),
        "description": ("dc:description", str),
        "last_modified_by": ("cp:lastModifiedBy", str),
        "revision": ("cp:revision", int),
    }

    def first_text(tag: str) -> str:
        node = doc.getElementsByTagName(tag)[0].childNodes[0]
        if not isinstance(node, xml.dom.minidom.CharacterData):
            raise AttributeError(f"{tag} has no text")
        return node.data

    for field, (tag, type_converter) in metadata_fields.items():
        try:
            value = first_text(tag)
            parsed_data[field] = type_converter(value) if value else None
        except (IndexError, AttributeError, ValueError):
            continue

    for date_field, tag in [("created", "dcterms:created"), ("modified", "dcterms:modified")]:
        try:
            date_string = first_text(tag)
            # W3CDTF, e.g. 2024-01-02T03:04:05Z; %z accepts the "Z" (UTC) and explicit offsets alike
            dt = datetime.datetime.strptime(date_string, "%Y-%m-%dT%H:%M:%S%z")
            parsed_data[date_field] = dt.isoformat()
        except (IndexError, AttributeError, ValueError):
            continue


def parse_office_new_file(file_path: str) -> dict[str, Any]:
    """
    Parse a new Office file (docx, xlsx, pptx) and return its metadata.
    """
    parsed_data = {
        "is_encrypted": False,
        "encryption_status_reason": None,
        "encryption_hash": None,
        "is_rms_protected": False,
        "title": None,
        "subject": None,
        "creator": None,
        "keywords": None,
        "description": None,
        "last_modified_by": None,
        "revision": None,
        "created": None,
        "modified": None,
        "has_macros": False,
        "macros": [],
    }

    try:
        # Check encryption first
        is_encrypted, enc_hash = check_encryption(file_path)
        parsed_data["is_encrypted"] = is_encrypted
        if is_encrypted is None:
            parsed_data["encryption_status_reason"] = ENCRYPTION_INDETERMINATE_REASON
        if is_encrypted:
            parsed_data["encryption_hash"] = enc_hash
            return parsed_data

        if check_rms_protected(file_path):
            parsed_data["is_rms_protected"] = True

        # Metadata and macros are independent: docProps/core.xml is optional under OPC, so a missing or
        # unreadable core.xml must not stop macro extraction.
        _parse_core_properties(file_path, parsed_data)

        macros = extract_macros(file_path)
        parsed_data["has_macros"] = len(macros) > 0
        parsed_data["macros"] = macros

    except Exception as e:
        logger.exception(message="Error parsing new Office file")
        parsed_data["error"] = f"Error parsing Office file: {str(e)}"

    return parsed_data


def parse_office_file(file_path: str) -> dict[str, Any]:
    """Entry point for the isolated child process.

    Routes on the file's content, not its reported MIME type: libmagic calls OOXML files whose first zip
    member isn't [Content_Types].xml plain "application/zip". OLE files (including encrypted OOXML, which
    is an OLE wrapper) take the OLE path, zips the OpenXML path, anything else the OLE path, which reports
    it as not a valid OLE file.
    """
    if not is_ole_file(file_path) and zipfile.is_zipfile(file_path):
        return parse_office_new_file(file_path)
    return parse_office_ole_file(file_path)
