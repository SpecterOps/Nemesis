import json
import os
import time
from unittest.mock import AsyncMock, patch

import pytest
from file_enrichment_modules import isolation
from file_enrichment_modules.isolation import IsolatedCallError
from file_enrichment_modules.pdf import analyzer as pdf_analyzer
from file_enrichment_modules.pdf import parsing
from file_enrichment_modules.pdf.analyzer import PDFAnalyzer
from file_enrichment_modules.pdf.parsing import parse_pdf_file
from file_enrichment_modules.pdf.pdf2john import PdfParser

from tests.harness import FileEnrichedFactory, ModuleTestHarness

# Get the path to the fixtures directory
FIXTURES_DIR = os.path.join(os.path.dirname(__file__), "fixtures", "test_files")


class TestParsePdfFile:
    """Tests for PDF file parsing and metadata extraction."""

    def test_parse_pdf_file_unencrypted(self):
        """Test parsing an unencrypted PDF file with metadata."""
        # Arrange
        test_file = os.path.join(FIXTURES_DIR, "pdf_test.pdf")

        # Verify the test file exists
        assert os.path.exists(test_file), f"Test file not found: {test_file}"

        # Act
        result = parse_pdf_file(test_file)

        # Assert
        assert result is not None, "Result should not be None"
        assert isinstance(result, dict), "Result should be a dictionary"

        # Check basic properties
        assert result["is_encrypted"] is False, "PDF should not be encrypted"
        assert result["num_pages"] == 1, "PDF should have 1 page"
        assert result["pdf_version"] == "1.3", f"Expected PDF version 1.3, got {result['pdf_version']}"
        assert result["is_linearized"] is False, "PDF should not be linearized"
        assert result["encryption_hash"] is None, "Non-encrypted PDF should have no encryption hash"

        # Check metadata fields (nested in metadata dict)
        metadata = result["metadata"]
        assert metadata["title"] == "Microsoft Word - Document4", (
            f"Expected title 'Microsoft Word - Document4', got {metadata['title']}"
        )
        assert metadata["producer"] == "macOS Version 12.6 (Build 21G115) Quartz PDFContext", (
            f"Expected specific producer, got {metadata['producer']}"
        )
        assert metadata["creator"] == "Word", f"Expected creator 'Word', got {metadata['creator']}"

        # Check dates are properly parsed
        assert metadata["created"] is not None, "Created date should not be None"
        assert metadata["modified"] is not None, "Modified date should not be None"
        assert metadata["created"].startswith("2023-03-24"), (
            f"Expected creation date to start with 2023-03-24, got {metadata['created']}"
        )
        assert metadata["modified"].startswith("2023-03-24"), (
            f"Expected modification date to start with 2023-03-24, got {metadata['modified']}"
        )

        # Check page size
        assert result["page_size"] is not None, "Page size should not be None"
        assert "width" in result["page_size"], "Page size should have width"
        assert "height" in result["page_size"], "Page size should have height"
        assert result["page_size"]["unit"] == "points", "Page size unit should be points"
        # Standard US Letter size is 612x792 points
        assert result["page_size"]["width"] == 612.0, f"Expected width 612.0, got {result['page_size']['width']}"
        assert result["page_size"]["height"] == 792.0, f"Expected height 792.0, got {result['page_size']['height']}"

        # Check new extended metadata fields
        assert result["page_layout"] == "SinglePage", f"Expected page_layout 'SinglePage', got {result['page_layout']}"
        assert result["page_mode"] == "UseNone", f"Expected page_mode 'UseNone', got {result['page_mode']}"
        assert result["page_rotation"] == 0, f"Expected page_rotation 0, got {result['page_rotation']}"
        assert result["is_repaired"] is False, "PDF should not be repaired"

        # Check no error occurred
        assert "error" not in result, f"Unexpected error in result: {result.get('error')}"

    def test_parse_pdf_file_encrypted_v1_6(self):
        """Test parsing an encrypted PDF file (version 1.6)."""
        # Arrange
        test_file = os.path.join(FIXTURES_DIR, "enc_pdf_test.pdf")

        # Verify the test file exists
        assert os.path.exists(test_file), f"Test file not found: {test_file}"

        # Act
        result = parse_pdf_file(test_file)

        # Assert
        assert result is not None, "Result should not be None"
        assert isinstance(result, dict), "Result should be a dictionary"

        # Check encryption properties
        assert result["is_encrypted"] is True, "PDF should be encrypted"
        assert result["pdf_version"] == "1.6", f"Expected PDF version 1.6, got {result['pdf_version']}"
        assert result["is_linearized"] is False, "PDF should not be linearized"
        assert result["num_pages"] == 1, "PDF should have 1 page"

        # Check encryption hash is extracted
        assert result["encryption_hash"] is not None, "Encrypted PDF should have an encryption hash"
        assert isinstance(result["encryption_hash"], str), "Encryption hash should be a string"
        assert len(result["encryption_hash"]) > 0, "Encryption hash should not be empty"
        # PDF hashes typically start with "$pdf$" for hashcat format
        assert result["encryption_hash"].startswith("$pdf$"), (
            f"Expected hash to start with '$pdf$', got: {result['encryption_hash'][:20]}"
        )

        # Encrypted PDFs typically don't expose metadata without decryption
        # So these fields should be None or default values in the metadata dict
        metadata = result["metadata"]
        assert metadata["title"] is None, "Encrypted PDF should not expose title without decryption"
        assert metadata["author"] is None, "Encrypted PDF should not expose author without decryption"

    def test_parse_pdf_file_encrypted_v1_7(self):
        """Test parsing an encrypted PDF file (version 1.7)."""
        # Arrange
        test_file = os.path.join(FIXTURES_DIR, "enc_pdf_uncrackable.pdf")

        # Verify the test file exists
        assert os.path.exists(test_file), f"Test file not found: {test_file}"

        # Act
        result = parse_pdf_file(test_file)

        # Assert
        assert result is not None, "Result should not be None"
        assert isinstance(result, dict), "Result should be a dictionary"

        # Check encryption properties
        assert result["is_encrypted"] is True, "PDF should be encrypted"
        assert result["pdf_version"] == "1.7", f"Expected PDF version 1.7, got {result['pdf_version']}"
        assert result["is_linearized"] is False, "PDF should not be linearized"

        # Check encryption hash is extracted
        assert result["encryption_hash"] is not None, "Encrypted PDF should have an encryption hash"
        assert isinstance(result["encryption_hash"], str), "Encryption hash should be a string"
        assert len(result["encryption_hash"]) > 0, "Encryption hash should not be empty"

    def test_parse_pdf_file_all_required_fields_present(self):
        """Test that all expected fields are present in the result, regardless of encryption status."""
        # Test with an unencrypted PDF
        test_file = os.path.join(FIXTURES_DIR, "pdf_test.pdf")
        assert os.path.exists(test_file), f"Test file not found: {test_file}"

        result = parse_pdf_file(test_file)

        # All these fields should always be present in the result dictionary
        required_top_level_fields = [
            "is_encrypted",
            "encryption_hash",
            "num_pages",
            "pdf_version",
            "page_size",
            "page_layout",
            "page_mode",
            "language",
            "is_pdf_a",
            "is_linearized",
            "is_repaired",
            "has_embedded_files",
            "has_forms",
            "permissions",
            "page_rotation",
            "metadata",
        ]

        for field in required_top_level_fields:
            assert field in result, f"Required field '{field}' is missing from result"

        # Check metadata sub-fields
        required_metadata_fields = [
            "title",
            "author",
            "subject",
            "creator",
            "producer",
            "created",
            "modified",
            "keywords",
            "trapped",
            "encryption_method",
        ]

        for field in required_metadata_fields:
            assert field in result["metadata"], f"Required metadata field '{field}' is missing from result"

    def test_parse_pdf_file_nonexistent_file(self):
        """Test that the function handles non-existent files gracefully."""
        # Arrange
        nonexistent_file = os.path.join(FIXTURES_DIR, "nonexistent_file.pdf")

        # Act
        result = parse_pdf_file(nonexistent_file)

        # Assert
        assert result is not None, "Result should not be None even for non-existent file"
        assert isinstance(result, dict), "Result should be a dictionary"
        assert "error" in result, "Result should contain an error message"
        assert len(result["error"]) > 0, "Error message should not be empty"

    def test_parse_pdf_file_page_count(self):
        """Test that page count is correctly extracted."""
        # Test with unencrypted PDF (1 page)
        test_file = os.path.join(FIXTURES_DIR, "pdf_test.pdf")
        result = parse_pdf_file(test_file)
        assert result["num_pages"] == 1, f"Expected 1 page, got {result['num_pages']}"

        # Test with encrypted PDF v1.6 (1 page)
        test_file = os.path.join(FIXTURES_DIR, "enc_pdf_test.pdf")
        result = parse_pdf_file(test_file)
        assert result["num_pages"] == 1, f"Expected 1 page, got {result['num_pages']}"

    def test_parse_pdf_file_embedded_files_detection(self):
        """Test that embedded files detection works."""
        # Test with standard PDFs (should have no embedded files)
        test_file = os.path.join(FIXTURES_DIR, "pdf_test.pdf")
        result = parse_pdf_file(test_file)
        assert result["has_embedded_files"] is False, "Test PDF should not have embedded files"

    def test_parse_pdf_file_forms_detection(self):
        """Test that form detection works."""
        # Test with standard PDFs (should have no forms)
        test_file = os.path.join(FIXTURES_DIR, "pdf_test.pdf")
        result = parse_pdf_file(test_file)
        assert result["has_forms"] is False, "Test PDF should not have forms"

    def test_parse_pdf_file_page_layout_and_mode(self):
        """Test that page layout and mode are extracted correctly."""
        test_file = os.path.join(FIXTURES_DIR, "pdf_test.pdf")
        result = parse_pdf_file(test_file)

        # Check page layout
        assert result["page_layout"] is not None, "Page layout should not be None"
        assert result["page_layout"] == "SinglePage", f"Expected 'SinglePage', got {result['page_layout']}"

        # Check page mode
        assert result["page_mode"] is not None, "Page mode should not be None"
        assert result["page_mode"] == "UseNone", f"Expected 'UseNone', got {result['page_mode']}"

    def test_parse_pdf_file_page_rotation(self):
        """Test that page rotation is extracted correctly."""
        test_file = os.path.join(FIXTURES_DIR, "pdf_test.pdf")
        result = parse_pdf_file(test_file)

        assert result["page_rotation"] is not None, "Page rotation should not be None"
        assert result["page_rotation"] == 0, f"Expected rotation 0, got {result['page_rotation']}"

    def test_parse_pdf_file_date_parsing(self):
        """Test that PDF dates are correctly parsed to ISO format."""
        test_file = os.path.join(FIXTURES_DIR, "pdf_test.pdf")
        result = parse_pdf_file(test_file)
        metadata = result["metadata"]

        # Check created date
        assert metadata["created"] is not None, "Created date should not be None"
        # ISO format: YYYY-MM-DDTHH:MM:SS
        assert "T" in metadata["created"], "Created date should be in ISO format with 'T' separator"
        assert metadata["created"].startswith("2023-03-24"), "Created date should start with 2023-03-24"

        # Check modified date
        assert metadata["modified"] is not None, "Modified date should not be None"
        assert "T" in metadata["modified"], "Modified date should be in ISO format with 'T' separator"
        assert metadata["modified"].startswith("2023-03-24"), "Modified date should start with 2023-03-24"

    def test_parse_pdf_file_metadata_empty_strings_converted_to_none(self):
        """Test that empty string metadata values are converted to None."""
        # The pdf_test.pdf has empty author, subject, keywords fields
        test_file = os.path.join(FIXTURES_DIR, "pdf_test.pdf")
        result = parse_pdf_file(test_file)
        metadata = result["metadata"]

        # These fields are empty strings in the PDF metadata, should be None in result
        assert metadata["author"] is None, f"Empty author should be None, got {metadata['author']!r}"
        assert metadata["subject"] is None, f"Empty subject should be None, got {metadata['subject']!r}"
        assert metadata["keywords"] is None, f"Empty keywords should be None, got {metadata['keywords']!r}"
        assert metadata["trapped"] is None, f"Empty trapped should be None, got {metadata['trapped']!r}"


class TestEncryptionHashDefault:
    """#63: an encrypted PDF whose hash cannot be extracted must report None, not a type object."""

    def test_pdf2john_failure_gives_none(self):
        with (
            patch.object(parsing.PdfParser, "parse", side_effect=KeyError("octal escape")),
            patch.object(parsing, "_hash_from_encrypt_dict", side_effect=ValueError("bad")),
        ):
            result = parse_pdf_file(os.path.join(FIXTURES_DIR, "enc_pdf_test.pdf"))
        assert result["is_encrypted"] is True
        assert result["encryption_hash"] is None
        json.dumps(result)

    def test_pdf2john_no_hash_gives_none(self):
        with (
            patch.object(parsing.PdfParser, "parse", return_value=None),
            patch.object(parsing, "_hash_from_encrypt_dict", return_value=None),
        ):
            result = parse_pdf_file(os.path.join(FIXTURES_DIR, "enc_pdf_test.pdf"))
        assert result["encryption_hash"] is None


class TestPdf2JohnDataBetween:
    """#31: get_data_between must not concatenate bytes line by line."""

    def _parser(self, tmp_path, data: bytes) -> PdfParser:
        path = tmp_path / "x.pdf"
        path.write_bytes(b"%PDF-1.4\n" + data)
        return PdfParser(str(path))

    def test_finds_trailer_with_tag(self, tmp_path):
        parser = self._parser(tmp_path, b"trailer\n<< /Size 3 >>\ntrailer\n<< /Encrypt 9 0 R\n/ID [<ab>] >>\n")
        assert parser.get_data_between(b"trailer", b">>", b"/ID") == b"trailer<< /Encrypt 9 0 R/ID [<ab>] >>"

    def test_unterminated_section_returned(self, tmp_path):
        parser = self._parser(tmp_path, b"trailer\n<< /Encrypt 9 0 R\n")
        assert parser.get_data_between(b"trailer", b">>", b"") == b"trailer<< /Encrypt 9 0 R"

    def test_not_found(self, tmp_path):
        assert self._parser(tmp_path, b"nothing here\n").get_data_between(b"trailer", b">>", b"") == b""

    def test_many_lines_are_linear(self, tmp_path):
        parser = self._parser(tmp_path, b"%trailer\n" + b"%\n" * 1_000_000 + b">> /ID\n")
        start = time.monotonic()
        output = parser.get_data_between(b"trailer", b">>", b"/ID")
        assert time.monotonic() - start < 5
        assert output.endswith(b">> /ID")


def make_harness(file_name: str) -> ModuleTestHarness:
    path = os.path.join(FIXTURES_DIR, file_name)
    harness = ModuleTestHarness()
    harness.register_file(
        "pdf", path, FileEnrichedFactory.create_pdf_file(file_name=file_name, size=os.path.getsize(path))
    )
    return harness


async def process(harness: ModuleTestHarness):
    async with harness.create_module(PDFAnalyzer) as module:
        return await module.process("pdf")


class TestPdfAnalyzerIsolated:
    """PDF parsing runs in a killable, memory-limited child process (#31)."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("file_name", ["pdf_test.pdf", "enc_pdf_test.pdf", "enc_pdf_uncrackable.pdf"])
    async def test_child_result_matches_in_process_parse(self, file_name):
        result = await process(make_harness(file_name))
        assert result is not None
        assert result.results == json.loads(json.dumps(parse_pdf_file(os.path.join(FIXTURES_DIR, file_name))))

    @pytest.mark.asyncio
    async def test_encrypted_pdf_finding(self):
        result = await process(make_harness("enc_pdf_test.pdf"))
        assert [f.finding_name for f in result.findings] == ["encrypted_pdf"]
        assert result.findings[0].raw_data["encryption_hash"].startswith("$pdf$")

    @pytest.mark.asyncio
    async def test_unencrypted_pdf_has_no_finding(self):
        result = await process(make_harness("pdf_test.pdf"))
        assert not result.findings

    @pytest.mark.asyncio
    async def test_invalid_pdf_reports_open_failure(self, tmp_path):
        path = tmp_path / "bad.pdf"
        path.write_bytes(b"not a pdf at all")
        harness = ModuleTestHarness()
        harness.register_file("pdf", str(path), FileEnrichedFactory.create_pdf_file(file_name="bad.pdf"))
        result = await process(harness)
        assert result is not None
        assert result.results["parse_status"] == "failed_to_open"

    @pytest.mark.asyncio
    async def test_timeout_kills_the_child_and_returns_none(self):
        isolation.shutdown()  # a fresh worker cannot even start within the timeout
        with patch.object(pdf_analyzer, "PDF_PARSE_TIMEOUT_SECONDS", 0.001):
            assert await process(make_harness("enc_pdf_test.pdf")) is None

    @pytest.mark.asyncio
    @pytest.mark.parametrize("error", [TimeoutError(), IsolatedCallError("MemoryError")])
    async def test_child_failure_returns_none(self, error):
        with patch.object(pdf_analyzer, "run_isolated", AsyncMock(side_effect=error)):
            assert await process(make_harness("pdf_test.pdf")) is None

    def test_parse_needs_no_storage(self):
        with patch("common.storage.StorageMinio", side_effect=AssertionError("storage constructed")):
            assert parse_pdf_file(os.path.join(FIXTURES_DIR, "pdf_test.pdf"))["parse_status"] == "success"


def _form_pdf(sigflags: str | None = None) -> bytes:
    """Build a one-page PDF with a text field and an optional /AcroForm /SigFlags value."""
    import fitz

    doc = fitz.open()
    page = doc.new_page()
    widget = fitz.Widget()
    widget.field_type = fitz.PDF_WIDGET_TYPE_TEXT
    widget.field_name = "name"
    widget.rect = fitz.Rect(10, 10, 100, 30)
    page.add_widget(widget)
    if sigflags is not None:
        doc.xref_set_key(doc.pdf_catalog(), "AcroForm/SigFlags", sigflags)
    return doc.tobytes()


class TestSignatureDetection:
    """#69: only SigFlags bit 1 (SignaturesExist) means the PDF is signed."""

    @pytest.mark.parametrize(
        ("sigflags", "expected"),
        [(None, False), ("0", False), ("2", False), ("1", True), ("3", True)],
    )
    def test_sigflags(self, tmp_path, sigflags, expected):
        path = tmp_path / "form.pdf"
        path.write_bytes(_form_pdf(sigflags))
        result = parse_pdf_file(str(path))
        assert result["has_forms"] is True
        assert result["has_signatures"] is expected

    def test_plain_pdf_is_not_signed(self):
        assert parse_pdf_file(os.path.join(FIXTURES_DIR, "pdf_test.pdf"))["has_signatures"] is False


def _owner_only_pdf(path, encryption: int) -> str:
    """Encrypted with an owner password and an empty user password: opens without prompting."""
    import fitz

    doc = fitz.open()
    doc.new_page()
    doc.set_metadata({"title": "Owner only"})
    doc.save(str(path), encryption=encryption, owner_pw="owner-secret", user_pw="")
    doc.close()
    return str(path)


class TestOwnerPasswordOnlyPdf:
    """#141: a PDF with only an owner password is still encrypted."""

    @pytest.mark.parametrize(
        ("encryption", "method", "prefix"),
        [
            ("PDF_ENCRYPT_RC4_40", "Standard V1 R2 40-bit RC4", "$pdf$1*2*40*-4*1*16*"),
            ("PDF_ENCRYPT_RC4_128", "Standard V2 R3 128-bit RC4", "$pdf$2*3*128*-4*1*16*"),
            ("PDF_ENCRYPT_AES_128", "Standard V4 R4 128-bit AES", "$pdf$4*4*128*-4*1*16*"),
            ("PDF_ENCRYPT_AES_256", "Standard V5 R6 256-bit AES", "$pdf$5*6*256*-4*1*16*"),
        ],
    )
    def test_reported_encrypted_with_method_and_hash(self, tmp_path, encryption, method, prefix):
        import fitz

        result = parse_pdf_file(_owner_only_pdf(tmp_path / "owner.pdf", getattr(fitz, encryption)))
        assert result["is_encrypted"] is True
        assert result["user_password_required"] is False
        assert result["metadata"]["encryption_method"] == method
        # Readable without a password, so the regular metadata is still extracted
        assert result["metadata"]["title"] == "Owner only"
        assert result["encryption_hash"].startswith(prefix)
        if "AES_256" in encryption:
            # R6 hashes carry the 48-byte U/O plus 32-byte UE/OE values
            assert result["encryption_hash"].count("*") == 14

    def test_rc4_40_hash_verifies_empty_user_password(self, tmp_path):
        """The generated hash fields are the real ones: the empty user password reproduces /U (Algorithm 4)."""
        import hashlib
        import struct

        import fitz
        from Crypto.Cipher import ARC4

        result = parse_pdf_file(_owner_only_pdf(tmp_path / "owner.pdf", fitz.PDF_ENCRYPT_RC4_40))
        fields = result["encryption_hash"][len("$pdf$") :].split("*")
        file_id, u, o = bytes.fromhex(fields[6]), bytes.fromhex(fields[8]), bytes.fromhex(fields[10])
        pad = bytes.fromhex("28BF4E5E4E758A4164004E56FFFA01082E2E00B6D0683E802F0CA9FE6453697A")
        key = hashlib.md5(pad + o + struct.pack("<i", int(fields[3])) + file_id).digest()[:5]
        assert ARC4.new(key).encrypt(pad) == u

    def test_unencrypted_pdf_stays_unencrypted(self):
        result = parse_pdf_file(os.path.join(FIXTURES_DIR, "pdf_test.pdf"))
        assert result["is_encrypted"] is False
        assert result["encryption_hash"] is None
        assert result["metadata"]["encryption_method"] is None

    def test_locked_pdf_requires_user_password(self):
        result = parse_pdf_file(os.path.join(FIXTURES_DIR, "enc_pdf_test.pdf"))
        assert result["is_encrypted"] is True
        assert result["user_password_required"] is True

    def test_fallback_hash_matches_pdf2john(self):
        """When pdf2john cannot parse the file, the /Encrypt-dictionary hash is the same string it would produce."""
        path = os.path.join(FIXTURES_DIR, "enc_pdf_test.pdf")
        expected = PdfParser(path).parse()
        with patch.object(parsing.PdfParser, "parse", side_effect=RuntimeError("Could not find object id")):
            assert parse_pdf_file(path)["encryption_hash"] == expected

    def test_non_standard_security_handler_has_no_hash(self):
        assert parsing._hash_from_encrypt_dict(None, "<</Filter/Adobe.PubSec/V 4/R 4/P -4>>") is None

    def test_incomplete_encrypt_dict_has_no_hash(self):
        assert parsing._hash_from_encrypt_dict(None, "<</Filter/Standard/V 2/R 3/P -4>>") is None

    def test_literal_strings_are_decoded(self):
        encrypt_dict = r"<</Filter/Standard/V 1/R 2/P -4/U(a\)b\\c\101(x))/O<0A0B>>>"
        assert parsing._get_string_value(encrypt_dict, "U") == b"a)b\\cA(x)"
        assert parsing._get_string_value(encrypt_dict, "O") == b"\n\x0b"
        assert parsing._get_string_value(encrypt_dict, "UE") is None

    @pytest.mark.asyncio
    async def test_owner_only_pdf_has_no_crack_finding(self, tmp_path):
        import fitz

        path = _owner_only_pdf(tmp_path / "owner.pdf", fitz.PDF_ENCRYPT_AES_128)
        harness = ModuleTestHarness()
        harness.register_file("pdf", path, FileEnrichedFactory.create_pdf_file(file_name="owner.pdf"))
        result = await process(harness)
        assert result.results["is_encrypted"] is True
        assert result.results["encryption_hash"].startswith("$pdf$")
        assert not result.findings


PDFA_XMP_ATTRIBUTE = """<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
<rdf:Description rdf:about="" xmlns:pdfaid="http://www.aiim.org/pdfa/ns/id/" pdfaid:part="2" pdfaid:conformance="B"/>
</rdf:RDF></x:xmpmeta><?xpacket end="w"?>"""

PDFA_XMP_ELEMENT_OTHER_PREFIX = """<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
<rdf:Description rdf:about="" xmlns:id="http://www.aiim.org/pdfa/ns/id/"><id:part>1</id:part></rdf:Description>
</rdf:RDF></x:xmpmeta>"""

NON_PDFA_XMP = """<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
<rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:format>PDF/A mention</dc:format>
</rdf:Description></rdf:RDF></x:xmpmeta>"""


def _pdf_with_xmp(path, xmp: str | None, padding_objects: int = 0) -> str:
    import fitz

    doc = fitz.open()
    doc.new_page()
    for _ in range(padding_objects):  # push the metadata stream away from object 1
        doc.update_object(doc.get_new_xref(), "<<>>")
    if xmp is not None:
        doc.set_xml_metadata(xmp)
    doc.save(str(path))
    doc.close()
    return str(path)


class TestPdfMetadataFixes:
    """#140: embedded file description, PDF/A detection, and date offsets."""

    @pytest.mark.parametrize(
        ("xmp", "expected"),
        [(PDFA_XMP_ATTRIBUTE, True), (PDFA_XMP_ELEMENT_OTHER_PREFIX, True), (NON_PDFA_XMP, False), (None, False)],
        ids=["attribute", "element-other-prefix", "not-pdfa", "no-xmp"],
    )
    def test_pdf_a_detected_from_catalog_metadata(self, tmp_path, xmp, expected):
        result = parse_pdf_file(_pdf_with_xmp(tmp_path / "a.pdf", xmp, padding_objects=5))
        assert result["is_pdf_a"] is expected

    def test_malformed_xmp_falls_back_to_text_match(self):
        assert parsing._xmp_declares_pdf_a('<broken pdfaid:part="3"') is True
        assert parsing._xmp_declares_pdf_a("<broken PDF/A") is False

    def test_xmp_entities_are_not_expanded(self):
        """XMP that declares entities is refused (defusedxml), so an entity can't supply the PDF/A part number."""
        xmp = (
            '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY p "3">]>'
            '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
            '<rdf:Description xmlns:pdfaid="http://www.aiim.org/pdfa/ns/id/" pdfaid:part="&p;"/>'
            "</rdf:RDF></x:xmpmeta>"
        )
        assert parsing._xmp_declares_pdf_a(xmp) is False
        assert parsing._xmp_declares_pdf_a(xmp.replace("&p;", "3")) is False
        assert parsing.parse_xmp_to_structured_data(xmp)["namespace_count"] == 0

    def test_embedded_file_description(self, tmp_path):
        import fitz

        doc = fitz.open()
        doc.new_page()
        doc.embfile_add("notes", b"hello", filename="notes.txt", desc="meeting notes")
        path = tmp_path / "emb.pdf"
        doc.save(str(path))
        doc.close()

        result = parse_pdf_file(str(path))
        assert result["has_embedded_files"] is True
        assert result["embedded_files"][0]["description"] == "meeting notes"

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("D:20230324203902+02'00'", "2023-03-24T20:39:02+02:00"),
            ("D:20230324203902-05'30'", "2023-03-24T20:39:02-05:30"),
            ("D:20230324203902-0800", "2023-03-24T20:39:02-08:00"),
            ("D:20230324203902Z00'00'", "2023-03-24T20:39:02+00:00"),
            ("D:20230324203902Z", "2023-03-24T20:39:02+00:00"),
            ("D:20230324203902", "2023-03-24T20:39:02"),
            ("20230324203902+01'00'", "2023-03-24T20:39:02+01:00"),
            ("D:2023", "2023-01-01T00:00:00"),
            ("D:20231399000000", "D:20231399000000"),  # invalid month kept verbatim
            ("garbage", "garbage"),
            ("", None),
            (None, None),
        ],
    )
    def test_pdf_date_keeps_offset(self, raw, expected):
        assert parsing._parse_pdf_date(raw) == expected

    def test_document_dates_keep_offset(self, tmp_path):
        import fitz

        doc = fitz.open()
        doc.new_page()
        doc.set_metadata({"creationDate": "D:20240102030405+02'00'", "modDate": "D:20240102040506-07'00'"})
        path = tmp_path / "dates.pdf"
        doc.save(str(path))
        doc.close()

        metadata = parse_pdf_file(str(path))["metadata"]
        assert metadata["created"] == "2024-01-02T03:04:05+02:00"
        assert metadata["modified"] == "2024-01-02T04:05:06-07:00"


def _xmp_object(body: str) -> bytes:
    return (
        b"9 0 obj<</Type/Metadata/Subtype/XML>>stream\n"
        + (
            '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"'
            ' xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:xmp="http://ns.adobe.com/xap/1.0/">'
            f'<rdf:Description rdf:about="">{body}</rdf:Description></rdf:RDF></x:xmpmeta>'
        ).encode()
        + b"\nendstream\nendobj"
    )


class TestPdf2JohnXmpValues:
    """#71: empty XMP elements must not crash pdf2john's metadata reader."""

    @pytest.fixture
    def parser(self):
        return PdfParser(os.path.join(FIXTURES_DIR, "enc_pdf_test.pdf"))

    def test_values_extracted(self, parser):
        body = (
            "<dc:title><rdf:Alt><rdf:li>Report</rdf:li></rdf:Alt></dc:title>"
            "<xmp:CreateDate>2021-05-06T07:08:09Z</xmp:CreateDate>"
        )
        assert parser.get_xmp_values(_xmp_object(body)) == "Report    2021"

    @pytest.mark.parametrize(
        "body",
        [
            "<xmp:CreateDate/>",
            "<xmp:CreateDate><rdf:Seq/></xmp:CreateDate>",
            "<dc:title/>",
            "<dc:title><rdf:Alt><rdf:li/></rdf:Alt></dc:title>",
        ],
    )
    def test_empty_elements_do_not_raise(self, parser, body):
        assert parser.get_xmp_values(_xmp_object(body)).strip() == ""

    def test_unparseable_xmp(self, parser):
        assert parser.get_xmp_values(b"9 0 obj stream\n<not xml\nendstream endobj") == ""

    def test_oversized_raw_xmp_does_not_reach_the_parser(self, parser, monkeypatch):
        from file_enrichment_modules.pdf import pdf2john

        monkeypatch.setattr(pdf2john, "MAX_XML_FILE_BYTES", 64)
        with patch.object(pdf2john.minidom, "parseString") as parse:
            assert parser.get_xmp_values(b"stream" + b" " * 65 + b"endstream") == ""
        parse.assert_not_called()


class TestXmpSizeLimit:
    @pytest.mark.parametrize("excess", [0, 1, 1024 * 1024])
    def test_xmp_stream_read_is_bounded(self, monkeypatch, tmp_path, excess):
        limit = 128 * 1024
        xmp = "<x>" + "a" * (limit + excess - 7) + "</x>"
        path = tmp_path / "metadata.pdf"
        with parsing.fitz.open() as doc:
            doc.new_page()
            doc.set_xml_metadata(xmp)
            doc.update_stream(doc.xref_xml_metadata(), xmp.encode(), compress=True)
            doc.save(path)
        assert path.stat().st_size < limit
        monkeypatch.setattr(parsing, "MAX_XML_FILE_BYTES", limit)

        reads = []
        read = parsing.fitz.mupdf.FzStream.fz_read

        def track_read(stream, buffer, size):
            count = read(stream, buffer, size)
            reads.append(count)
            return count

        monkeypatch.setattr(parsing.fitz.mupdf.FzStream, "fz_read", track_read)
        result = parsing.parse_pdf_file(str(path))
        assert sum(reads) == min(len(xmp), limit + 1)
        if excess:
            assert result["xmp_summary"] is None
            assert result["is_pdf_a"] is False
        else:
            assert result["xmp_summary"]["xmp_size_bytes"] == limit
