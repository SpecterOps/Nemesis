"""file_enriched handler: the encryption check only downloads files that could be protected PDFs or Office documents,
shares one S3 client, and runs off the event loop; a missing object is dropped."""

import io
import sys
import threading
import types
import zipfile
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest
from common.object_keys import KeyServiceError, NoObjectKeyError, ProjectClosedError
from minio.error import S3Error

# document_conversion.workflow imports activities that reach Dapr/SeaweedFS at import time
_fake_workflow = types.ModuleType("document_conversion.workflow")
_fake_workflow.document_conversion_workflow = MagicMock(name="document_conversion_workflow")
sys.modules.setdefault("document_conversion.workflow", _fake_workflow)

with patch("common.storage.StorageS3", MagicMock()):  # extract_text creates one at import
    import document_conversion.subscriptions.conversion_input as handler
import document_conversion.workflow_manager as wm  # noqa: E402

PROJECT_ID = uuid4()


def _file(
    magic_type: str, mime_type: str = "application/octet-stream", file_name: str = "file.bin", is_container=False
):
    return SimpleNamespace(
        object_id=uuid4(),
        project_id=PROJECT_ID,
        magic_type=magic_type,
        path="/x/file",
        mime_type=mime_type,
        file_name=file_name,
        is_container=is_container,
    )


class _Storage:
    """Records downloads; `missing` makes them fail like Minio does for an absent object."""

    def __init__(self, missing: bool = False, error: Exception | None = None):
        self.missing = missing
        self.error = error
        self.downloads = []

    @asynccontextmanager
    async def download(self, object_id, *, project_id):
        assert project_id, "storage calls name the project"
        self.downloads.append(object_id)
        if self.error is not None:
            raise self.error
        if self.missing:
            raise S3Error(code="NoSuchKey", message="gone", resource="r", request_id="", host_id="", response=None)  # pyright: ignore[reportArgumentType]
        yield SimpleNamespace(name="/tmp/downloaded")


@pytest.fixture
def storage(monkeypatch):
    s = _Storage()
    monkeypatch.setattr(handler, "_storage", lambda: s)
    return s


@pytest.mark.asyncio
@pytest.mark.parametrize("magic", ["Composite Document File V2 Document, Security: 1", "CDFV2 Encrypted"])
async def test_encrypted_magic_is_only_a_hint(storage, monkeypatch, magic):
    # "Security: 1" is an editable summary property: the file is opened to decide (audit #82)
    monkeypatch.setattr(handler, "check_office_encryption", lambda path: False)
    monkeypatch.setattr(handler, "check_rms_protected", lambda path: False)
    assert await handler.is_encrypted_file(_file(magic)) is False
    assert len(storage.downloads) == 1
    monkeypatch.setattr(handler, "check_office_encryption", lambda path: True)
    assert await handler.is_encrypted_file(_file(magic)) is True


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "magic",
    [
        "ELF 64-bit LSB pie executable, x86-64",
        "data",
        "MS Windows registry file, NT/2000 or above",
        "7-zip archive data",
    ],
)
async def test_files_that_cannot_be_protected_are_not_downloaded(storage, magic):
    assert await handler.is_encrypted_file(_file(magic)) is False
    assert storage.downloads == []


@pytest.mark.asyncio
async def test_pdf_is_downloaded_and_checked(storage, monkeypatch):
    monkeypatch.setattr(handler, "is_pdf_encrypted", lambda path: True)
    f = _file("PDF document, version 1.7")
    assert await handler.is_encrypted_file(f) is True
    assert storage.downloads == [f.object_id]


@pytest.mark.asyncio
@pytest.mark.parametrize("magic", ["Microsoft Word 2007+", "Zip archive data, at least v2.0 to extract", ""])
async def test_office_zip_and_unknown_types_are_checked(storage, monkeypatch, magic):
    checked = []
    monkeypatch.setattr(handler, "check_office_encryption", lambda path: checked.append("office") or False)
    monkeypatch.setattr(handler, "check_rms_protected", lambda path: checked.append("rms") or True)
    assert await handler.is_encrypted_file(_file(magic)) is True
    assert checked == ["office", "rms"]
    assert len(storage.downloads) == 1


@pytest.mark.asyncio
async def test_missing_object_raises_no_such_key(monkeypatch):
    monkeypatch.setattr(handler, "_storage", lambda: _Storage(missing=True))
    with pytest.raises(S3Error) as e:
        await handler.is_encrypted_file(_file("PDF document"))
    assert e.value.code == "NoSuchKey"


def test_one_s3_client_per_process():
    handler._storage.cache_clear()
    try:
        with patch.object(handler, "StorageS3") as storage_cls:
            assert handler._storage() is handler._storage()
        storage_cls.assert_called_once_with()
    finally:
        handler._storage.cache_clear()


# --- the handler ---


@pytest.fixture
def start(monkeypatch):
    mock = AsyncMock()
    monkeypatch.setattr(wm, "start_workflow_with_concurrency_control", mock)
    return mock


@pytest.mark.asyncio
async def test_handler_checks_off_the_event_loop_and_starts_the_workflow(monkeypatch, start):
    seen = []
    monkeypatch.setattr(handler, "_storage", lambda: _Storage())
    monkeypatch.setattr(handler, "is_pdf_encrypted", lambda path: seen.append(threading.current_thread()) or False)
    f = _file("PDF document, version 1.7")
    await handler.conversion_input_subscription_handler(SimpleNamespace(data=f))  # pyright: ignore[reportArgumentType]
    assert seen and seen[0] is not threading.main_thread()
    start.assert_awaited_once_with(f, strings_only=False)


@pytest.mark.asyncio
async def test_encrypted_files_still_get_strings(monkeypatch, start):
    monkeypatch.setattr(handler, "is_encrypted_file", AsyncMock(return_value=True))
    f = _file("CDFV2 Encrypted")
    await handler.conversion_input_subscription_handler(SimpleNamespace(data=f))  # pyright: ignore[reportArgumentType]
    start.assert_awaited_once_with(f, strings_only=True)


@pytest.mark.asyncio
async def test_indeterminate_protection_is_not_reported_as_a_protected_container(monkeypatch, start):
    monkeypatch.setattr(handler, "is_encrypted_file", AsyncMock(return_value=None))
    f = _file("Composite Document File", file_name="office.doc", is_container=True)
    await handler.conversion_input_subscription_handler(SimpleNamespace(data=f))
    start.assert_awaited_once_with(f, strings_only=True)


@pytest.mark.asyncio
async def test_protected_containers_are_skipped(monkeypatch, start):
    monkeypatch.setattr(handler, "is_encrypted_file", AsyncMock(return_value=True))
    monkeypatch.setattr(handler, "has_conversion_work", lambda f: True)
    f = _file("Zip archive data")
    f.is_container = True
    await handler.conversion_input_subscription_handler(SimpleNamespace(data=f))  # pyright: ignore[reportArgumentType]
    start.assert_not_awaited()


def _zip_with_member(path, name):
    import zipfile

    with zipfile.ZipFile(path, "w") as z:
        z.writestr(name, b"x")
    return str(path)


def test_zip_member_named_like_drm_is_not_protection(tmp_path):
    # Only an OLE container's DataSpaces can declare RMS; a zip entry's name proves nothing (audit #82)
    path = _zip_with_member(tmp_path / "doc.docx", "word/DRMEncryptedTransform.xml")
    assert handler.check_rms_protected(path) is False


def test_ole_dataspaces_drm_transform_is_protection(tmp_path, monkeypatch):
    import olefile

    class Ole:
        def __init__(self, path):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def exists(self, name):
            return name == "\x06DataSpaces/TransformInfo/DRMEncryptedTransform"

    monkeypatch.setattr(olefile, "isOleFile", lambda path: True)
    monkeypatch.setattr(olefile, "OleFileIO", Ole)
    assert handler.check_rms_protected(str(tmp_path / "x")) is True
    monkeypatch.setattr(olefile, "isOleFile", lambda path: False)
    assert handler.check_rms_protected(str(tmp_path / "x")) is False


@pytest.mark.asyncio
async def test_handler_drops_missing_objects(monkeypatch, start):
    monkeypatch.setattr(handler, "_storage", lambda: _Storage(missing=True))
    # returns normally (ack) instead of raising, so the message isn't redelivered forever
    await handler.conversion_input_subscription_handler(SimpleNamespace(data=_file("PDF document")))  # pyright: ignore[reportArgumentType]
    start.assert_not_awaited()


# --- skipping files no workflow step applies to ---


@pytest.mark.parametrize(
    ("mime", "name"),
    [("application/zip", "bundle.zip"), ("application/x-7z-compressed", "a.7z"), ("application/x-tar", "a.tar")],
)
def test_archives_have_no_conversion_work(mime, name):
    assert handler.has_conversion_work(_file("archive", mime, name, is_container=True)) is False


@pytest.mark.parametrize(
    ("mime", "name", "container"),
    [
        ("application/x-pie-executable", "ls", False),  # strings
        ("application/octet-stream", "blob.bin", False),  # strings
        ("application/zip", "report.docx", True),  # an OOXML file typed as zip: PDF conversion by extension
    ],
)
def test_other_files_have_conversion_work(mime, name, container):
    assert handler.has_conversion_work(_file("x", mime, name, is_container=container)) is True


def test_a_container_tika_can_read_has_conversion_work(monkeypatch):
    monkeypatch.setattr(handler, "can_extract_plaintext", lambda mime: mime == "application/vnd.ms-cab")
    assert handler.has_conversion_work(_file("x", "application/vnd.ms-cab", "a.cab", is_container=True)) is True


@pytest.mark.asyncio
async def test_handler_skips_archives_without_checking_or_starting(monkeypatch, start):
    monkeypatch.setattr(
        handler, "is_encrypted_file", AsyncMock(side_effect=AssertionError("no encryption check expected"))
    )
    f = _file("Zip archive data", "application/zip", "bundle.zip", is_container=True)
    await handler.conversion_input_subscription_handler(SimpleNamespace(data=f))  # pyright: ignore[reportArgumentType]
    start.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_file_of_a_closed_project_is_acknowledged(monkeypatch, start):
    """The database refuses to register a workflow for a project whose data is being deleted: nothing to retry."""

    class ClosedProject(Exception):
        sqlstate = "NM001"

    monkeypatch.setattr(handler, "_storage", lambda: _Storage())
    monkeypatch.setattr(handler, "is_pdf_encrypted", lambda path: False)
    start.side_effect = ClosedProject()
    f = _file("PDF document, version 1.7")
    await handler.conversion_input_subscription_handler(SimpleNamespace(data=f))  # pyright: ignore[reportArgumentType]
    start.side_effect = RuntimeError("dapr down")
    with pytest.raises(RuntimeError):  # anything else is still retried
        await handler.conversion_input_subscription_handler(SimpleNamespace(data=f))  # pyright: ignore[reportArgumentType]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "error", [NoObjectKeyError("expunged"), ProjectClosedError("closed")], ids=["key gone", "project closed"]
)
async def test_a_file_whose_project_key_is_gone_or_closed_is_acknowledged(monkeypatch, start, error):
    monkeypatch.setattr(handler, "_storage", lambda: _Storage(error=error))
    await handler.conversion_input_subscription_handler(SimpleNamespace(data=_file("PDF document")))  # pyright: ignore[reportArgumentType]
    start.assert_not_awaited()


@pytest.mark.asyncio
async def test_an_unreachable_key_service_is_retried(monkeypatch, start):
    monkeypatch.setattr(handler, "_storage", lambda: _Storage(error=KeyServiceError("web-api down")))
    with pytest.raises(KeyServiceError):
        await handler.conversion_input_subscription_handler(SimpleNamespace(data=_file("PDF document")))  # pyright: ignore[reportArgumentType]


def _docx() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>',
        )
        zf.writestr("word/document.xml", "<document/>")
    return out.getvalue()


def test_office_encryption_check_tells_encrypted_from_plain(tmp_path):
    import msoffcrypto

    plain, encrypted = tmp_path / "plain.docx", tmp_path / "encrypted.docx"
    plain.write_bytes(_docx())
    with encrypted.open("wb") as out:
        msoffcrypto.OfficeFile(io.BytesIO(_docx())).encrypt("Passw0rd!", out)

    assert handler.check_office_encryption(str(encrypted)) is True
    assert handler.check_office_encryption(str(plain)) is False


def test_office_encryption_check_parses_xml_with_defusedxml(tmp_path):
    """msoffcrypto reads XML from the collected file: an entity in it is refused, not expanded."""
    import defusedxml.minidom
    import msoffcrypto.format.ooxml
    from defusedxml import DefusedXmlException

    plain = tmp_path / "plain.docx"
    plain.write_bytes(_docx())
    handler.check_office_encryption(str(plain))

    assert msoffcrypto.format.ooxml.parseString is defusedxml.minidom.parseString
    hostile = b'<!DOCTYPE e [<!ENTITY a "AAAA">]><encryption><keyData saltValue="&a;"/></encryption>'
    with pytest.raises(DefusedXmlException):
        msoffcrypto.format.ooxml._parse_agile_xml(hostile)


def test_office_encryption_check_never_hands_a_zip_to_msoffcrypto(tmp_path):
    """msoffcrypto would decompress [Content_Types].xml whole to tell what a zip is; only OLE files can be encrypted."""
    import msoffcrypto

    big = tmp_path / "big.docx"
    with zipfile.ZipFile(big, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "<Types>" + "<Default/>" * 200_000 + "</Types>")
    with patch.object(msoffcrypto, "OfficeFile") as office_file:
        assert handler.check_office_encryption(str(big)) is False
    office_file.assert_not_called()


def test_office_encryption_check_does_not_read_an_oversized_descriptor(tmp_path, monkeypatch):
    import msoffcrypto

    encrypted = tmp_path / "encrypted.docx"
    with encrypted.open("wb") as out:
        msoffcrypto.OfficeFile(io.BytesIO(_docx())).encrypt("Passw0rd!", out)
    monkeypatch.setattr(handler, "MAX_ENCRYPTION_INFO_BYTES", 16)
    with patch.object(msoffcrypto, "OfficeFile") as office_file:
        assert handler._is_protected(str(encrypted), "CDFV2 Encrypted") is None
    office_file.assert_not_called()
