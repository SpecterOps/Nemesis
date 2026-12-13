"""task_io: reading a file's text (a storage failure is not "no text") and storing an agent's markdown transforms."""

import asyncio
import uuid
from unittest.mock import AsyncMock, MagicMock

import pytest
from agents import limits, task_io
from agents.errors import TransientError


class _FakeConnection:
    def __init__(self, row=None, error: Exception | None = None):
        self.row = row
        self.error = error
        self.executed: list[tuple] = []

    async def execute(self, query, params=None):
        if self.error is not None:
            raise self.error
        self.executed.append((query, params))
        cur = MagicMock()
        cur.fetchone = AsyncMock(return_value=self.row)
        return cur

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


@pytest.fixture
def fake_db(monkeypatch):
    conn = _FakeConnection()
    monkeypatch.setattr(task_io.psycopg.AsyncConnection, "connect", AsyncMock(return_value=conn))
    monkeypatch.setenv("AGENT_MAX_TEXT_BYTES", "1234")
    return conn


PROJECT_ID = uuid.uuid4()  # the file's project: its objects are stored under it


def _storage(download=b"some text", upload_id=None):
    storage = MagicMock()
    storage.download_bytes = AsyncMock(return_value=download)
    storage.upload = AsyncMock(return_value=upload_id or uuid.uuid4())
    return storage


def read(storage, object_id=None):
    return asyncio.run(task_io.read_text_content(storage, "dsn", object_id or uuid.uuid4()))


def test_a_plaintext_file_is_read_itself_with_a_ranged_read(fake_db):
    object_id = uuid.uuid4()
    fake_db.row = (PROJECT_ID, True, None)
    storage = _storage(b"plain h\xc3\xa9llo")
    assert read(storage, object_id) == "plain héllo"
    storage.download_bytes.assert_awaited_once_with(object_id, length=1234, project_id=PROJECT_ID)


def test_a_file_that_is_not_plaintext_is_read_from_its_extracted_text(fake_db):
    transform_id = uuid.uuid4()
    fake_db.row = (PROJECT_ID, False, transform_id)
    storage = _storage(b"extracted")
    assert read(storage) == "extracted"
    assert storage.download_bytes.await_args.args == (transform_id,)
    assert storage.download_bytes.await_args.kwargs["project_id"] == PROJECT_ID  # the file's project, not another


def test_a_plaintext_file_that_cannot_be_read_falls_back_to_its_extracted_text(fake_db):
    object_id, transform_id = uuid.uuid4(), uuid.uuid4()
    fake_db.row = (PROJECT_ID, True, transform_id)
    storage = _storage()
    storage.download_bytes.side_effect = [RuntimeError("gone"), b"extracted"]
    assert read(storage, object_id) == "extracted"


@pytest.mark.parametrize("row", [None, (PROJECT_ID, False, None)])
def test_no_file_or_no_text_is_empty_and_reads_nothing(fake_db, row):
    """The run is skipped (hooks.file_text: NothingToDo)."""
    fake_db.row = row
    storage = _storage()
    assert read(storage) == ""
    storage.download_bytes.assert_not_awaited()


def test_an_empty_file_is_empty(fake_db):
    fake_db.row = (PROJECT_ID, True, None)
    assert read(_storage(b"")) == ""


def test_a_storage_failure_raises_and_is_transient(fake_db):
    """Not "no text": the run is retried (limits.classify), not skipped."""
    fake_db.row = (PROJECT_ID, True, uuid.uuid4())
    storage = _storage()
    storage.download_bytes.side_effect = ConnectionError("s3 down")
    with pytest.raises(task_io.TextUnavailable, match="s3 down") as caught:
        read(storage)
    assert isinstance(caught.value, TransientError)
    assert limits.classify(caught.value).kind == limits.TRANSIENT


def test_a_database_failure_raises_and_is_transient(monkeypatch):
    monkeypatch.setattr(
        task_io.psycopg.AsyncConnection, "connect", AsyncMock(side_effect=OSError("connection refused"))
    )
    with pytest.raises(task_io.TextUnavailable) as caught:
        read(_storage())
    assert limits.classify(caught.value).kind == limits.TRANSIENT


def test_store_markdown_transform_without_a_module_name_adds_a_transform(fake_db):
    object_id, transform_id = uuid.uuid4(), uuid.uuid4()
    fake_db.row = (PROJECT_ID,)  # the file's project
    storage = _storage(upload_id=transform_id)

    result = asyncio.run(
        task_io.store_markdown_transform(storage, "dsn", object_id, "text_summary", "# héllo", {"a": 1})
    )

    assert result == transform_id
    storage.upload.assert_awaited_once_with("# héllo".encode(), project_id=PROJECT_ID)
    (query, params) = fake_db.executed[-1]
    assert "INSERT INTO transforms" in query
    assert params[:3] == (object_id, "text_summary", transform_id)


def test_store_markdown_transform_with_a_module_name_replaces_the_earlier_one(monkeypatch):
    object_id, transform_id, old = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    replaced = MagicMock(return_value=[old])
    deleted = AsyncMock()
    monkeypatch.setattr(task_io, "_replace", replaced)
    monkeypatch.setattr(task_io, "file_project_id", AsyncMock(return_value=PROJECT_ID))
    monkeypatch.setattr(task_io, "delete_unused_transform_files_psycopg", deleted)
    storage = _storage(upload_id=transform_id)

    asyncio.run(
        task_io.store_markdown_transform(storage, "dsn", object_id, "t", "x", {"m": 1}, module_name="agents:a:t")
    )

    (conninfo, oid, module_name, transform), _ = replaced.call_args
    assert (conninfo, oid, module_name) == ("dsn", object_id, "agents:a:t")
    assert (transform.type, transform.object_id, transform.metadata) == ("t", transform_id, {"m": 1})
    assert deleted.await_args.args[1:] == (storage, [old], PROJECT_ID)
    storage.upload.assert_awaited_once_with(b"x", project_id=PROJECT_ID)


def test_store_markdown_transform_for_a_file_that_is_gone_stores_nothing(fake_db):
    fake_db.row = None  # no such enriched file: no project to store under
    storage = _storage()
    with pytest.raises(LookupError):
        asyncio.run(task_io.store_markdown_transform(storage, "dsn", uuid.uuid4(), "t", "x", {}))
    storage.upload.assert_not_awaited()


def test_store_markdown_transform_propagates_upload_failure(fake_db):
    fake_db.row = (PROJECT_ID,)
    storage = _storage()
    storage.upload.side_effect = RuntimeError("s3 down")
    with pytest.raises(RuntimeError, match="s3 down"):
        asyncio.run(task_io.store_markdown_transform(storage, "dsn", uuid.uuid4(), "t", "x", {}))
    assert not any("INSERT INTO transforms" in query for query, _ in fake_db.executed)


@pytest.mark.parametrize(
    ("args", "name"),
    [(("text-summarizer", "text_summary"), "agents:text-summarizer:text_summary"), (("t", "x", "de"), "agents:t:x:de")],
)
def test_transform_module_name(args, name):
    assert task_io.transform_module_name(*args) == name
