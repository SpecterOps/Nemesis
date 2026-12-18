"""extract_text: Tika reads the downloaded file, the text is stored as UTF-8, and the temp file is cleaned up."""

import asyncio
import tempfile
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import common.workflows.setup as wf_setup
import pytest

PROJECT_ID = uuid4()

with patch("common.storage.StorageS3", MagicMock()):
    import document_conversion.activities.extract_text as et


class _Storage:
    def __init__(self, source: bytes, temp_dir: str):
        self.source = source
        self.temp_dir = temp_dir
        self.uploaded: list[bytes] = []
        self.fail_upload = False

    @asynccontextmanager
    async def download(self, object_id, *, project_id):
        assert project_id, "storage calls name the project"
        with tempfile.NamedTemporaryFile(dir=self.temp_dir) as tmp:
            tmp.write(self.source)
            tmp.flush()
            yield tmp

    async def upload(self, data: bytes, *, project_id):
        assert project_id, "storage calls name the project"
        if self.fail_upload:
            raise ConnectionError("s3 down")
        self.uploaded.append(data)
        return uuid4()


class _Tika:
    """Stands in for the JVM Tika: "parses" by reading the file it is given."""

    def __init__(self, fail: bool = False):
        self.fail = fail
        self.paths: list[str] = []

    def parse(self, path):
        self.paths.append(path)
        if self.fail:
            return SimpleNamespace(isSuccess=lambda: False, getStatus=lambda: SimpleNamespace(name=lambda: "TIMEOUT"))
        with open(path, encoding="utf-8") as f:
            content = f.read()
        return SimpleNamespace(isSuccess=lambda: True, getContent=lambda: content)


@pytest.fixture
def run(monkeypatch, tmp_path):
    temp_dir = tmp_path / "tmp"
    temp_dir.mkdir()
    tracking = SimpleNamespace(update_enrichment_results=AsyncMock())
    monkeypatch.setattr(et.global_vars, "tracking_service", tracking)
    monkeypatch.setattr(et.java, "Paths", SimpleNamespace(get=lambda path: path), raising=False)

    async def go(source: bytes, tika: _Tika, fail_upload: bool = False):
        monkeypatch.setattr(et, "tika_instance", tika)
        file_enriched = SimpleNamespace(object_id=uuid4(), project_id=PROJECT_ID, mime_type="text/html")
        monkeypatch.setattr(et, "get_file_enriched_async", AsyncMock(return_value=file_enriched))
        storage = _Storage(source, str(temp_dir))
        storage.fail_upload = fail_upload
        monkeypatch.setattr(et, "storage", storage)
        monkeypatch.setattr(wf_setup, "workflow_loop", asyncio.get_running_loop())
        result = await et.extract_text()(SimpleNamespace(workflow_id="wf"), {"object_id": str(uuid4())})
        return result, storage, tracking, sorted(p.name for p in temp_dir.iterdir())

    return go


@pytest.mark.asyncio
async def test_extracted_text_is_stored_and_the_download_cleaned_up(run):
    text = "<html>héllo wörld</html>"
    tika = _Tika()
    result, storage, tracking, leftovers = await run(text.encode("utf-8"), tika)
    assert storage.uploaded == [text.encode("utf-8")]
    assert result is not None and result["type"] == "extracted_text"
    assert len(tika.paths) == 1
    tracking.update_enrichment_results.assert_awaited_once_with(instance_id="wf", success_list=["extract_tika_text"])
    assert leftovers == []


@pytest.mark.asyncio
async def test_extracted_text_is_trimmed(run):
    _, storage, _, _ = await run(b"\n\n\n  h\xc3\xa9llo\n w\xc3\xb6rld \n\n", _Tika())
    assert storage.uploaded == ["héllo\n wörld".encode()]


@pytest.mark.asyncio
async def test_whitespace_only_text_is_not_stored(run):
    result, storage, _, leftovers = await run(b"\n\n \t\n", _Tika())
    assert result is None
    assert storage.uploaded == []
    assert leftovers == []


@pytest.mark.asyncio
async def test_tika_failure_records_it_stores_nothing_and_cleans_up(run):
    result, storage, tracking, leftovers = await run(b"<html/>", _Tika(fail=True))
    assert result is None
    assert storage.uploaded == []
    tracking.update_enrichment_results.assert_awaited_once_with(
        instance_id="wf", failure_list=["extract_tika_text:TIMEOUT"]
    )
    assert leftovers == []


@pytest.mark.asyncio
async def test_upload_failure_raises_records_it_and_cleans_up(run, tmp_path):
    with pytest.raises(ConnectionError):
        await run(b"<html>text</html>", _Tika(), fail_upload=True)
    tracking = et.global_vars.tracking_service
    tracking.update_enrichment_results.assert_awaited_once_with(
        instance_id="wf", failure_list=["extract_tika_text:s3 down"]
    )
    assert list((tmp_path / "tmp").iterdir()) == []
