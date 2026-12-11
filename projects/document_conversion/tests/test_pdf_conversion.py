"""convert_to_pdf: what Gotenberg receives, what is stored, and that the downloaded temp file is cleaned up."""

import asyncio
import tempfile
from contextlib import asynccontextmanager
from email.parser import BytesParser
from email.policy import HTTP
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import common.workflows.setup as wf_setup
import httpx
import pytest

PROJECT_ID = uuid4()

with patch("common.storage.StorageS3", MagicMock()):
    import document_conversion.activities.pdf_conversion as pc


class _Storage:
    """download() yields the source in a real NamedTemporaryFile, deleted after (as StorageS3 does); upload() records the bytes."""

    def __init__(self, source: bytes, temp_dir: str):
        self.source = source
        self.temp_dir = temp_dir
        self.uploaded: list[bytes] = []

    @asynccontextmanager
    async def download(self, object_id, *, project_id):
        assert project_id, "storage calls name the project"
        with tempfile.NamedTemporaryFile(dir=self.temp_dir) as tmp:
            tmp.write(self.source)
            tmp.flush()
            yield tmp

    async def upload(self, data: bytes, *, project_id):
        assert project_id, "storage calls name the project"
        self.uploaded.append(data)
        return uuid4()


def _parse_form(request: httpx.Request, body: bytes) -> dict:
    message = BytesParser(policy=HTTP).parsebytes(
        b"Content-Type: " + request.headers["Content-Type"].encode() + b"\r\n\r\n" + body
    )
    return {
        part.get_param("name", header="content-disposition"): (part.get_filename(), part.get_payload(decode=True))
        for part in message.iter_parts()
    }


@pytest.fixture
def run(monkeypatch, tmp_path):
    temp_dir = tmp_path / "tmp"
    temp_dir.mkdir()
    tracking = SimpleNamespace(update_enrichment_results=AsyncMock())
    monkeypatch.setattr(pc.global_vars, "tracking_service", tracking)
    monkeypatch.setattr(pc.global_vars, "gotenberg_url", "http://gotenberg/forms/libreoffice/convert")
    received = []

    async def go(source: bytes, extension: str, status: int = 200):
        async def gotenberg(request: httpx.Request) -> httpx.Response:
            body = await request.aread()
            received.append((request, body, _parse_form(request, body)))
            return httpx.Response(status, content=b"%PDF-converted" if status == 200 else b"boom")

        real_client = httpx.AsyncClient
        monkeypatch.setattr(
            pc.httpx,
            "AsyncClient",
            lambda *a, **kw: real_client(*a, transport=httpx.MockTransport(gotenberg), **kw),
        )
        file_enriched = SimpleNamespace(
            object_id=uuid4(),
            project_id=PROJECT_ID,
            is_container=False,
            file_name=f"report{extension}",
            extension=extension,
        )
        monkeypatch.setattr(pc, "get_file_enriched_async", AsyncMock(return_value=file_enriched))
        monkeypatch.setattr(pc, "can_convert_to_pdf", lambda *_: True)
        storage = _Storage(source, str(temp_dir))
        monkeypatch.setattr(pc, "storage", storage)
        monkeypatch.setattr(wf_setup, "workflow_loop", asyncio.get_running_loop())
        result = await pc.convert_to_pdf()(SimpleNamespace(workflow_id="wf"), {"object_id": str(uuid4())})
        return result, storage, tracking, sorted(p.name for p in temp_dir.iterdir())

    return go, received


@pytest.mark.asyncio
async def test_gotenberg_gets_the_file_under_its_extension_and_the_pdf_is_stored(run):
    go, received = run
    source = bytes(range(256)) * 5000  # > 1 MB, so it is read in more than one chunk
    result, storage, tracking, leftovers = await go(source, ".docx")

    ((request, body, form),) = received
    filename, content = form["file"]
    assert filename.endswith(".docx") and ".." not in filename
    assert content == source
    assert "landscape" not in form
    assert request.headers["Content-Length"] == str(len(body))
    assert "Transfer-Encoding" not in request.headers
    assert storage.uploaded == [b"%PDF-converted"]
    assert result is not None and result["type"] == "converted_pdf"
    assert result["metadata"]["file_name"] == "report.docx.pdf"
    tracking.update_enrichment_results.assert_awaited_once_with(instance_id="wf", success_list=["convert_to_pdf"])
    assert leftovers == []


@pytest.mark.asyncio
async def test_spreadsheets_are_converted_in_landscape(run):
    go, received = run
    await go(b"sheet", ".xlsx")
    ((_, _, form),) = received
    assert form["landscape"] == (None, b"true")


@pytest.mark.asyncio
async def test_gotenberg_error_records_failure_and_cleans_up(run):
    go, _received = run
    result, storage, tracking, leftovers = await go(b"doc", ".doc", status=500)
    assert result is None
    assert storage.uploaded == []
    tracking.update_enrichment_results.assert_awaited_once_with(
        instance_id="wf", failure_list=["convert_to_pdf:Gotenberg returned status code 500"]
    )
    assert leftovers == []
