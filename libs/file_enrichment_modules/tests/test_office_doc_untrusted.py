"""Office parsing on crafted files: OLE DIFAT loops, zip bombs in OpenXML members, bogus property counts."""

import io
import os
import struct
import time
import zipfile
from unittest.mock import patch

import defusedxml.minidom
import olefile
import pytest
from defusedxml import DefusedXmlException
from file_enrichment_modules.office_doc import parsing
from file_enrichment_modules.office_doc.analyzer import OfficeAnalyzer
from file_enrichment_modules.office_doc.ole_guard import MAX_OLE_MEMBER_SIZE, OLE_MAGIC, ole_header_problem

from tests.harness import FileEnrichedFactory, ModuleTestHarness

FIXTURES_DIR = os.path.join(os.path.dirname(__file__), "fixtures", "test_files")

SECTOR = 512
ENDOFCHAIN = 0xFFFFFFFE
FREESECT = 0xFFFFFFFF
FATSECT = 0xFFFFFFFD
NOSTREAM = 0xFFFFFFFF


def _header(csect_fat: int, sect_dir_start: int, sect_dif_start: int, csect_dif: int, header_fat: list[int]) -> bytes:
    header = OLE_MAGIC + b"\0" * 16
    header += struct.pack(
        "<HHHHHHLLLLLLLLLL",
        0x3E,  # minor version
        3,  # major version
        0xFFFE,  # byte order
        9,  # sector shift (512)
        6,  # mini sector shift
        0,
        0,
        0,  # directory sectors (0 for version 3)
        csect_fat,
        sect_dir_start,
        0,  # transaction signature
        0x1000,  # mini stream cutoff
        ENDOFCHAIN,  # mini FAT start
        0,  # mini FAT sectors
        sect_dif_start,
        csect_dif,
    )
    header += struct.pack("<109I", *(header_fat + [FREESECT] * (109 - len(header_fat))))
    assert len(header) == SECTOR
    return header


def _dir_entry(name: str, entry_type: int, child: int = NOSTREAM, start: int = ENDOFCHAIN, size: int = 0) -> bytes:
    encoded = name.encode("utf-16le") + b"\0\0"
    return struct.pack(
        "<64sHBBIII16sIQQIII",
        encoded.ljust(64, b"\0"),
        len(encoded),
        entry_type,
        1,  # black
        NOSTREAM,
        NOSTREAM,
        child,
        b"\0" * 16,
        0,
        0,
        0,
        start,
        size,
        0,
    )


def build_ole(stream_name: str | None = None, stream_data: bytes = b"") -> bytes:
    """A valid compound file: sector 0 FAT, sector 1 directory, then at most one stream (>= 4096 bytes)."""
    fat = [FATSECT, ENDOFCHAIN]
    entries = [_dir_entry("Root Entry", 5, child=1 if stream_name else NOSTREAM)]
    stream_sectors = b""
    if stream_name:
        assert len(stream_data) >= 0x1000 and len(stream_data) % SECTOR == 0
        n = len(stream_data) // SECTOR
        fat += list(range(3, 3 + n - 1)) + [ENDOFCHAIN]
        entries.append(_dir_entry(stream_name, 2, start=2, size=len(stream_data)))
        stream_sectors = stream_data
    while len(entries) < 4:
        entries.append(_dir_entry("", 0))
    fat_sector = struct.pack("<128I", *(fat + [FREESECT] * (128 - len(fat))))
    return _header(1, 1, ENDOFCHAIN, 0, [0]) + fat_sector + b"".join(entries) + stream_sectors


def build_difat_loop(csect_dif: int, padding_sectors: int = 0) -> bytes:
    """The audit PoC: a DIFAT sector whose next pointer is itself, with csectFat sized to match."""
    csect_fat = 109 + 127 * csect_dif
    difat_sector = struct.pack("<128I", *([0] * 128))
    directory = _dir_entry("Root Entry", 5) * 4
    data = _header(csect_fat, 1, 0, csect_dif, [0] * 109) + difat_sector + directory + b"\0" * SECTOR
    return data + b"\0" * SECTOR * padding_sectors


def build_docx(extra_members: dict[str, bytes] | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>',
        )
        zf.writestr(
            "docProps/core.xml",
            '<?xml version="1.0"?><cp:coreProperties '
            'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>Quarterly Plan</dc:title>'
            "<dc:creator>alice</dc:creator></cp:coreProperties>",
        )
        for name, data in (extra_members or {}).items():
            zf.writestr(name, data)
    return buf.getvalue()


def write(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


class TestOleHeaderGuard:
    def test_valid_minimal_file_passes(self):
        data = build_ole()
        assert ole_header_problem(io.BytesIO(data)) is None
        with olefile.OleFileIO(data) as ole:  # the builder produces something olefile accepts
            assert ole.listdir() == []

    @pytest.mark.parametrize("name", ["office_doc_ole_enc.doc", "office_doc_new_enc.docx"])
    def test_real_documents_pass(self, name):
        with open(os.path.join(FIXTURES_DIR, name), "rb") as f:
            assert ole_header_problem(f) is None

    def test_poc_difat_loop_rejected_quickly(self):
        start = time.monotonic()
        problem = ole_header_problem(io.BytesIO(build_difat_loop(200000)))
        assert problem is not None and "FAT sector count" in problem
        assert time.monotonic() - start < 0.5

    def test_difat_self_loop_rejected_even_when_counts_fit(self):
        # Pad so the declared FAT size fits the file; the loop itself must still be caught.
        data = build_difat_loop(2, padding_sectors=40000)
        assert "revisits" in ole_header_problem(io.BytesIO(data))

    def test_difat_start_outside_file_rejected(self):
        data = bytearray(build_difat_loop(1, padding_sectors=20000))
        struct.pack_into("<I", data, 68, 0x7FFFFFFF)
        assert "outside the file" in ole_header_problem(io.BytesIO(bytes(data)))

    def test_dif_count_inconsistent_with_fat_count_rejected(self):
        data = bytearray(build_ole())
        struct.pack_into("<I", data, 72, 5)  # csectDif with only one FAT sector
        assert "DIFAT sector count" in ole_header_problem(io.BytesIO(bytes(data)))

    def test_bad_sector_shift_rejected(self):
        data = bytearray(build_ole())
        struct.pack_into("<H", data, 30, 30)
        assert "sector size" in ole_header_problem(io.BytesIO(bytes(data)))

    @pytest.mark.parametrize("data", [b"", b"PK\x03\x04" + b"\0" * 600, OLE_MAGIC + b"\0" * 10])
    def test_non_ole_or_truncated_rejected(self, data):
        assert ole_header_problem(io.BytesIO(data)) == "not an OLE file"


class TestOlefile:
    """olefile itself still loops on DIFAT chains, which is why ole_guard runs before any parser."""

    def test_valid_file_still_opens(self, tmp_path):
        path = write(tmp_path, "ok.doc", build_ole())
        with olefile.OleFileIO(path) as ole:
            assert ole.listdir() == []

    def test_getproperties_clamps_huge_property_count(self, tmp_path):
        # Property set stream: header, one section at offset 48 claiming 0xFFFFFFFF properties.
        stream = bytearray(0x1000)
        struct.pack_into("<HHI16sI", stream, 0, 0xFFFE, 0, 0, b"\0" * 16, 1)
        struct.pack_into("<16sI", stream, 28, b"\x01" * 16, 48)
        struct.pack_into("<II", stream, 48, len(stream) - 48, 0xFFFFFFFF)
        # every (id, offset) pair points past the section, so each parsed property records an issue
        stream[56:] = b"\xff" * (len(stream) - 56)
        path = write(tmp_path, "props.doc", build_ole("\x05SummaryInformation", bytes(stream)))

        with olefile.OleFileIO(path) as ole:
            start = time.monotonic()
            props = ole.getproperties("\x05SummaryInformation")
            elapsed = time.monotonic() - start
        assert props == {}
        assert elapsed < 2

    def test_office2john_uses_olefile_package(self):
        from file_enrichment_modules.office_doc import office2john

        assert office2john.OleFileIO is olefile.OleFileIO


class TestParsing:
    def test_valid_ole_file_parses(self, tmp_path):
        result = parsing.parse_office_ole_file(write(tmp_path, "ok.doc", build_ole()))
        assert "error" not in result
        assert result["is_encrypted"] is False
        assert result["has_macros"] is False

    def test_encrypted_ole_fixture_still_yields_hash(self):
        result = parsing.parse_office_ole_file(os.path.join(FIXTURES_DIR, "office_doc_ole_enc.doc"))
        assert result["is_encrypted"] is True
        assert result["encryption_hash"].startswith("$oldoffice$")

    def test_poc_ole_file_rejected_without_parsing(self, tmp_path):
        path = write(tmp_path, "poc.doc", build_difat_loop(200000))
        with (
            patch.object(parsing.msoffcrypto, "OfficeFile") as office_file,
            patch.object(parsing, "VBA_Parser") as vba_parser,
        ):
            start = time.monotonic()
            result = parsing.parse_office_ole_file(path)
            assert time.monotonic() - start < 1
        assert result["error"].startswith("Malformed OLE file")
        office_file.assert_not_called()
        vba_parser.assert_not_called()

    def test_ole_file_that_embeds_a_zip_takes_the_ole_macro_path(self, tmp_path):
        """A .ppt with zipped drawing parts passes zipfile.is_zipfile: its macros are still in the OLE file."""
        embedded = io.BytesIO()
        with zipfile.ZipFile(embedded, "w") as zf:
            zf.writestr("[Content_Types].xml", "<Types/>")
        path = write(tmp_path, "deck.ppt", build_ole() + embedded.getvalue())
        assert zipfile.is_zipfile(path)
        with (
            patch.object(parsing, "VBA_Parser") as vba_parser,
            patch.object(parsing, "_extract_zip_macros") as zip_macros,
        ):
            vba_parser.return_value.detect_vba_macros.return_value = True
            vba_parser.return_value.extract_macros.return_value = [(path, "VBA/Module1", "Module1.bas", "Sub a()")]
            macros = parsing.extract_macros(path)
        vba_parser.assert_called_once_with(path)
        zip_macros.assert_not_called()
        assert [m["vba_code"] for m in macros] == ["Sub a()"]

    def test_msoffcrypto_parses_xml_with_defusedxml(self):
        """The agile encryption descriptor is XML from the file: an entity in it is refused, not expanded."""
        hostile = b'<!DOCTYPE e [<!ENTITY a "AAAA">]><encryption><keyData saltValue="&a;"/></encryption>'
        assert parsing.msoffcrypto.format.ooxml.parseString is defusedxml.minidom.parseString
        with pytest.raises(DefusedXmlException):
            parsing.msoffcrypto.format.ooxml._parse_agile_xml(hostile)

    def test_poc_ole_file_skipped_by_macro_and_encryption_checks(self, tmp_path):
        path = write(tmp_path, "poc.doc", build_difat_loop(200000))
        assert parsing.extract_macros(path) == []
        assert parsing.check_encryption(path) == (False, None)
        assert parsing.check_rms_protected(path) is False

    def test_docx_metadata_parsed(self, tmp_path):
        result = parsing.parse_office_new_file(write(tmp_path, "ok.docx", build_docx()))
        assert "error" not in result
        assert result["title"] == "Quarterly Plan"
        assert result["creator"] == "alice"
        assert result["has_macros"] is False

    def test_docx_ole_member_passed_to_vba_parser_as_data(self, tmp_path):
        ole = build_ole()
        path = write(tmp_path, "m.docm", build_docx({"word/vbaProject.bin": ole}))
        with patch.object(parsing, "VBA_Parser", wraps=parsing.VBA_Parser) as vba_parser:
            assert parsing.extract_macros(path) == []
        vba_parser.assert_called_once()
        assert vba_parser.call_args.args == ("word/vbaProject.bin",)
        assert vba_parser.call_args.kwargs["data"] == ole

    def test_docx_oversized_ole_member_skipped(self, tmp_path):
        bomb = OLE_MAGIC + b"\0" * (MAX_OLE_MEMBER_SIZE + 1)
        path = write(tmp_path, "bomb.docx", build_docx({"word/vbaProject.bin": bomb}))
        del bomb
        assert os.path.getsize(path) < MAX_OLE_MEMBER_SIZE // 100
        with patch.object(parsing, "VBA_Parser") as vba_parser:
            result = parsing.parse_office_new_file(path)
        vba_parser.assert_not_called()
        assert result["title"] == "Quarterly Plan"
        assert result["macros"] == []

    def test_docx_highly_compressed_ole_member_skipped(self, tmp_path):
        path = write(tmp_path, "ratio.docx", build_docx({"x.bin": OLE_MAGIC + b"\0" * (4 * 1024 * 1024)}))
        with patch.object(parsing, "VBA_Parser") as vba_parser:
            assert parsing.extract_macros(path) == []
        vba_parser.assert_not_called()

    def test_docx_malformed_ole_member_skipped(self, tmp_path):
        path = write(tmp_path, "poc.docm", build_docx({"word/vbaProject.bin": build_difat_loop(200000)}))
        with patch.object(parsing, "VBA_Parser") as vba_parser:
            assert parsing.extract_macros(path) == []
        vba_parser.assert_not_called()

    def test_docx_huge_core_xml_rejected(self, tmp_path):
        core = b"<a>" + b" " * (20 * 1024 * 1024) + b"</a>"
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("docProps/core.xml", core)
        result = parsing.parse_office_new_file(write(tmp_path, "big.docx", buf.getvalue()))
        assert "too large" in result["error"]

    def test_zip_never_handed_to_msoffcrypto(self, tmp_path):
        path = write(tmp_path, "ok.docx", build_docx())
        with patch.object(parsing.msoffcrypto, "OfficeFile") as office_file:
            assert parsing.check_encryption(path) == (False, None)
        office_file.assert_not_called()


async def _process(tmp_path, file_name: str, data: bytes):
    harness = ModuleTestHarness()
    harness.register_file(
        "office", write(tmp_path, file_name, data), FileEnrichedFactory.create_office_file(file_name=file_name)
    )
    async with harness.create_module(OfficeAnalyzer) as module:
        return await module.process("office")


class TestOfficeAnalyzer:
    @pytest.mark.asyncio
    async def test_docx_processed(self, tmp_path):
        result = await _process(tmp_path, "ok.docx", build_docx())
        assert result is not None
        assert result.results["title"] == "Quarterly Plan"
        assert not result.findings

    @pytest.mark.asyncio
    async def test_doc_processed(self, tmp_path):
        result = await _process(tmp_path, "ok.doc", build_ole())
        assert result is not None
        assert "error" not in result.results

    @pytest.mark.asyncio
    async def test_encrypted_doc_finding(self, tmp_path):
        with open(os.path.join(FIXTURES_DIR, "office_doc_ole_enc.doc"), "rb") as f:
            result = await _process(tmp_path, "enc.doc", f.read())
        assert result is not None
        assert [f.finding_name for f in result.findings] == ["encrypted_office_document"]

    @pytest.mark.asyncio
    async def test_poc_doc_rejected_quickly(self, tmp_path):
        start = time.monotonic()
        result = await _process(tmp_path, "poc.doc", build_difat_loop(200000))
        assert time.monotonic() - start < 10
        assert result is not None
        assert result.results["error"].startswith("Malformed OLE file")

    @pytest.mark.asyncio
    async def test_parser_hang_returns_none(self, tmp_path):
        async def hang(*args, **kwargs):
            raise TimeoutError

        with patch("file_enrichment_modules.office_doc.analyzer.run_isolated", hang):
            assert await _process(tmp_path, "ok.doc", build_ole()) is None


def build_zip_ordered_docx(core_xml: bool = True, extra_members: dict[str, bytes] | None = None) -> bytes:
    """An OOXML file whose first member isn't [Content_Types].xml (as openpyxl writes them); libmagic
    reports these as plain application/zip."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        if core_xml:
            zf.writestr(
                "docProps/core.xml",
                '<?xml version="1.0"?><cp:coreProperties '
                'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
                'xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>Zip Ordered</dc:title>'
                "<dc:creator>bob</dc:creator></cp:coreProperties>",
            )
        for name, data in (extra_members or {}).items():
            zf.writestr(name, data)
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>',
        )
    return buf.getvalue()


FAKE_MACRO = {
    "filename": "word/vbaProject.bin",
    "stream_path": "VBA/Module1",
    "vba_filename": "Module1.bas",
    "vba_code": "Sub AutoOpen()\nEnd Sub",
}


class TestContentRouting:
    def test_zip_routed_to_openxml_parser(self, tmp_path):
        result = parsing.parse_office_file(write(tmp_path, "x.bin", build_zip_ordered_docx()))
        assert "error" not in result
        assert result["title"] == "Zip Ordered"
        assert result["creator"] == "bob"

    def test_ole_routed_to_ole_parser(self, tmp_path):
        path = write(tmp_path, "x.bin", build_ole())
        with patch.object(parsing, "parse_office_new_file") as new_parser:
            result = parsing.parse_office_file(path)
        new_parser.assert_not_called()
        assert "error" not in result
        assert "num_pages" in result  # OLE result shape

    def test_encrypted_ooxml_ole_wrapper_routed_to_ole_parser(self):
        result = parsing.parse_office_file(os.path.join(FIXTURES_DIR, "office_doc_new_enc.docx"))
        assert result["is_encrypted"] is True
        assert result["encryption_hash"].startswith("$office$")

    def test_unknown_content_reports_error(self, tmp_path):
        result = parsing.parse_office_file(write(tmp_path, "x.docx", b"not an office file at all"))
        assert result["error"] == "Not a valid OLE format file"


class TestMacrosWithoutCoreXml:
    def test_macros_extracted_without_core_xml(self, tmp_path):
        data = build_zip_ordered_docx(core_xml=False, extra_members={"word/vbaProject.bin": build_ole()})
        path = write(tmp_path, "m.docm", data)
        with patch.object(parsing, "_collect_macros", return_value=[FAKE_MACRO]) as collect:
            result = parsing.parse_office_file(path)
        collect.assert_called_once()
        assert "error" not in result
        assert result["title"] is None
        assert result["has_macros"] is True
        assert result["macros"] == [FAKE_MACRO]

    def test_macros_extracted_when_core_xml_oversized(self, tmp_path):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("docProps/core.xml", b"<a>" + b" " * (20 * 1024 * 1024) + b"</a>")
            zf.writestr("word/vbaProject.bin", build_ole())
        path = write(tmp_path, "big.docm", buf.getvalue())
        with patch.object(parsing, "_collect_macros", return_value=[FAKE_MACRO]):
            result = parsing.parse_office_new_file(path)
        assert "too large" in result["error"]
        assert result["has_macros"] is True

    def test_malformed_core_xml_keeps_macros(self, tmp_path):
        data = build_zip_ordered_docx(
            core_xml=False, extra_members={"docProps/core.xml": b"<not xml", "word/vbaProject.bin": build_ole()}
        )
        with patch.object(parsing, "_collect_macros", return_value=[FAKE_MACRO]):
            result = parsing.parse_office_new_file(write(tmp_path, "bad.docm", data))
        assert "metadata" in result["error"]
        assert result["macros"] == [FAKE_MACRO]

    def test_no_core_xml_no_macros(self, tmp_path):
        result = parsing.parse_office_new_file(write(tmp_path, "plain.docx", build_zip_ordered_docx(core_xml=False)))
        assert "error" not in result
        assert result["has_macros"] is False
        assert result["macros"] == []


class TestAnalyzerRouting:
    @pytest.mark.asyncio
    async def test_docx_reported_as_application_zip_takes_openxml_path(self, tmp_path):
        harness = ModuleTestHarness()
        enriched = FileEnrichedFactory.create(
            file_name="report.xlsx",
            magic_type="Zip archive data, at least v2.0 to extract",
            mime_type="application/zip",
        )
        harness.register_file("office", write(tmp_path, "report.xlsx", build_zip_ordered_docx()), enriched)
        async with harness.create_module(OfficeAnalyzer) as module:
            assert await module.should_process("office") is True
            result = await module.process("office")
        assert result is not None
        assert "error" not in result.results
        assert result.results["title"] == "Zip Ordered"

    @pytest.mark.asyncio
    async def test_ole_doc_with_openxml_mime_still_takes_ole_path(self, tmp_path):
        harness = ModuleTestHarness()
        enriched = FileEnrichedFactory.create(
            file_name="ok.doc",
            magic_type="Composite Document File V2 Document",
            mime_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        )
        harness.register_file("office", write(tmp_path, "ok.doc", build_ole()), enriched)
        async with harness.create_module(OfficeAnalyzer) as module:
            result = await module.process("office")
        assert result is not None
        assert "error" not in result.results
        assert "num_pages" in result.results


class TestShouldProcess:
    @staticmethod
    async def _should_process(tmp_path, file_name: str, magic_type: str) -> bool:
        harness = ModuleTestHarness()
        enriched = FileEnrichedFactory.create(file_name=file_name, magic_type=magic_type)
        harness.register_file("f", write(tmp_path, "f.bin", b"x"), enriched)
        async with harness.create_module(OfficeAnalyzer) as module:
            return await module.should_process("f")

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "magic_type",
        [
            "Microsoft Word 2007+",
            "Microsoft Excel 2007+",
            "Microsoft PowerPoint 2007+",
            "Microsoft OOXML",
            "CDFV2 Encrypted",
            (
                "Composite Document File V2 Document, Little Endian, Os: Windows, Version 10.0, Code page: 1252, "
                "Name of Creating Application: Microsoft Office Word, Number of Pages: 1"
            ),
            "Composite Document File V2 Document, Little Endian, Name of Creating Application: Microsoft Excel",
        ],
    )
    async def test_office_magic_types_accepted(self, tmp_path, magic_type):
        assert await self._should_process(tmp_path, "noext", magic_type) is True

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "magic_type",
        [
            "Keepass password database 2.x KDBX",
            "Keepass password database 1.x KDB, 3 groups, 5 entries",
            (
                "Composite Document File V2 Document, Little Endian, Os: Windows, Security: 0, "
                "Code page: 1252, Title: Installation Database, MSI Installer"
            ),
            "CDFV2 Microsoft Outlook Message",
            "Zip archive data, at least v2.0 to extract",
            "PDF document, version 1.7, wordlist inside",
        ],
    )
    async def test_non_office_magic_types_rejected(self, tmp_path, magic_type):
        assert await self._should_process(tmp_path, "noext", magic_type) is False

    @pytest.mark.asyncio
    @pytest.mark.parametrize("name", ["a.docx", "a.DOCM", "a.xlsm", "a.ppt"])
    async def test_office_extensions_accepted(self, tmp_path, name):
        assert await self._should_process(tmp_path, name, "data") is True
