"""StorageS3: every operation is a coroutine that runs the blocking S3 client on the storage thread pool."""

import contextvars
import os
import threading
from datetime import UTC, datetime, timedelta
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import UUID

import common.storage as storage_module
import pytest
from common.object_keys import NoObjectKeyError, ObjectKey, ObjectKeyring, ProjectClosedError, StaticKeyring
from common.project_gate import is_closed_project_error
from common.storage import StorageS3
from minio.deleteobjects import DeleteError
from minio.error import S3Error
from minio.sse import SseCustomerKey


def s3_error(code: str) -> S3Error:
    return S3Error(MagicMock(), code, "message", "resource", "request-id", "host-id")


P = UUID("a0000000-0000-4000-8000-000000000001")
P2 = UUID("b0000000-0000-4000-8000-000000000002")


@pytest.fixture
def keyring():
    return StaticKeyring()


@pytest.fixture
def storage(tmp_path, monkeypatch, keyring):
    monkeypatch.setenv("S3_BUCKET", "files")
    return StorageS3(data_download_dir=str(tmp_path), minio_client=MagicMock(), keyring=keyring)


async def key(storage, object_id) -> str:
    return f"{P}/{object_id}"


def ssec_of(call) -> bytes:
    """The SSE-C key a minio call was made with."""
    sse = call.kwargs.get("ssec") or call.kwargs.get("sse")
    assert isinstance(sse, SseCustomerKey)
    return sse.headers()["X-Amz-Server-Side-Encryption-Customer-Key"].encode()


async def expected_ssec(storage) -> bytes:
    import base64

    return base64.b64encode((await storage.keyring.get(P)).key)


A = UUID("00000000-0000-0000-0000-00000000000a")
OK = UUID("00000000-0000-0000-0000-000000000001")
BAD = UUID("00000000-0000-0000-0000-000000000002")
GONE = UUID("00000000-0000-0000-0000-000000000003")


# --- deletes ---


@pytest.mark.asyncio
async def test_delete_object_success(storage):
    assert await storage.delete_object(A, project_id=P) is True
    storage.minio_client.remove_object.assert_called_once_with("files", await key(storage, A))


@pytest.mark.asyncio
async def test_delete_object_rejects_str_ids(storage):
    with pytest.raises(TypeError, match=r"uuid\.UUID"):
        await storage.delete_object("00000000-0000-0000-0000-00000000000a", project_id=P)  # ty: ignore[invalid-argument-type]
    storage.minio_client.remove_object.assert_not_called()


@pytest.mark.asyncio
async def test_delete_object_already_absent_counts_as_deleted(storage):
    storage.minio_client.remove_object.side_effect = s3_error("NoSuchKey")
    assert await storage.delete_object(A, project_id=P) is True


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [s3_error("AccessDenied"), s3_error("NoSuchBucket"), ConnectionError("down")])
async def test_delete_object_failure(storage, error):
    storage.minio_client.remove_object.side_effect = error
    assert await storage.delete_object(A, project_id=P) is False


def _remove_objects_failing(failures: dict[str, str]):
    """A remove_objects stand-in: records each request's keys, reports a DeleteError for keys in `failures`."""
    requests: list[list[str]] = []

    def remove_objects(_bucket, delete_objects):
        keys = [d.name for d in delete_objects]
        requests.append(keys)
        return iter([DeleteError(failures[k], "message", k, None) for k in keys if k in failures])

    return remove_objects, requests


@pytest.mark.asyncio
async def test_delete_objects_with_status_reports_each_object(storage):
    ok, bad, gone = [await key(storage, i) for i in (OK, BAD, GONE)]
    remove_objects, requests = _remove_objects_failing({bad: "AccessDenied", gone: "NoSuchKey"})
    storage.minio_client.remove_objects.side_effect = remove_objects
    assert await storage.delete_objects_with_status([OK, BAD, GONE, OK], project_id=P) == {OK, GONE}
    assert requests == [[ok, bad, gone]]  # one request, duplicates once
    assert await storage.delete_objects([OK, BAD, GONE], project_id=P) == 2
    storage.minio_client.remove_object.assert_not_called()


@pytest.mark.asyncio
async def test_delete_objects_with_status_batches_requests(storage):
    ids = [UUID(int=i) for i in range(2500)]
    remove_objects, requests = _remove_objects_failing({})
    storage.minio_client.remove_objects.side_effect = remove_objects
    assert await storage.delete_objects_with_status(ids, project_id=P) == set(ids)
    assert [len(r) for r in requests] == [1000, 1000, 500]


@pytest.mark.asyncio
async def test_a_failed_delete_request_deletes_nothing(storage):
    storage.minio_client.remove_objects.side_effect = ConnectionError("down")
    assert await storage.delete_objects_with_status([OK, BAD], project_id=P) == set()


@pytest.mark.asyncio
async def test_delete_objects_modified_before_skips_new_objects(storage):
    cutoff = datetime(2026, 11, 24, 12, tzinfo=UTC)
    storage.minio_client.list_objects.return_value = iter(
        [
            SimpleNamespace(object_name="old", is_dir=False, last_modified=cutoff - timedelta(days=1)),
            SimpleNamespace(object_name="new", is_dir=False, last_modified=cutoff + timedelta(seconds=1)),
            SimpleNamespace(object_name="at-cutoff", is_dir=False, last_modified=cutoff),
            SimpleNamespace(object_name="dir/", is_dir=True, last_modified=None),
            SimpleNamespace(object_name="failing", is_dir=False, last_modified=cutoff - timedelta(hours=1)),
        ]
    )
    remove_objects, requests = _remove_objects_failing({"failing": "InternalError"})
    storage.minio_client.remove_objects.side_effect = remove_objects
    assert await storage.delete_objects_modified_before(cutoff) == (1, 1)
    assert requests == [["old", "failing"]]
    storage.minio_client.list_objects.assert_called_once_with("files", prefix=None, recursive=True)


@pytest.mark.asyncio
async def test_delete_objects_modified_before_deletes_in_batches(storage):
    cutoff = datetime(2026, 11, 24, 12, tzinfo=UTC)
    old = cutoff - timedelta(days=1)
    storage.minio_client.list_objects.return_value = iter(
        SimpleNamespace(object_name=f"k{i}", is_dir=False, last_modified=old) for i in range(2001)
    )
    remove_objects, requests = _remove_objects_failing({})
    storage.minio_client.remove_objects.side_effect = remove_objects
    assert await storage.delete_objects_modified_before(cutoff) == (2001, 0)
    assert [len(r) for r in requests] == [1000, 1000, 1]


# --- the storage thread pool ---


@pytest.mark.asyncio
async def test_calls_run_on_the_storage_pool_with_the_callers_context(storage):
    var = contextvars.ContextVar("request_id")
    var.set("req-1")
    seen = {}

    def remove(_bucket, _key):
        seen["thread"] = threading.current_thread().name
        seen["var"] = var.get(None)

    storage.minio_client.remove_object.side_effect = remove
    await storage.delete_object(A, project_id=P)
    assert seen["thread"].startswith("storage")
    assert seen["var"] == "req-1"


# --- downloads ---


def _object(*chunks: bytes) -> MagicMock:
    """A get_object response whose body streams `chunks`."""
    response = MagicMock()
    response.stream.return_value = iter(chunks)
    return response


@pytest.mark.asyncio
async def test_download_yields_the_file_and_deletes_it_after(storage, tmp_path):
    response = _object(b"pay", b"load")
    storage.minio_client.get_object.return_value = response
    async with storage.download(A, project_id=P) as temp_file:
        assert Path(temp_file.name).read_bytes() == b"payload"
        path = temp_file.name
    assert not os.path.exists(path)
    call = storage.minio_client.get_object.call_args
    assert call.args == ("files", await key(storage, A))
    assert ssec_of(call) == await expected_ssec(storage)
    response.release_conn.assert_called_once()


@pytest.mark.asyncio
async def test_the_yielded_handle_reads_the_object_from_the_start(storage):
    """The handle itself is usable (fget_object used to replace the file behind it, so it read as empty)."""
    storage.minio_client.get_object.return_value = _object(b"pay", b"load")
    async with storage.download(A, project_id=P) as temp_file:
        assert temp_file.read() == b"payload"


@pytest.mark.asyncio
async def test_download_deletes_the_file_when_the_block_raises(storage):
    storage.minio_client.get_object.return_value = _object(b"payload")
    with pytest.raises(RuntimeError):
        async with storage.download(A, project_id=P) as temp_file:
            path = temp_file.name
            raise RuntimeError("caller failed")
    assert not os.path.exists(path)


@pytest.mark.asyncio
async def test_failed_download_raises_and_leaves_no_temp_file(storage, tmp_path):
    storage.minio_client.get_object.side_effect = s3_error("NoSuchKey")
    with pytest.raises(S3Error):
        async with storage.download(A, project_id=P):
            pass
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
async def test_a_download_cut_off_mid_body_raises_frees_the_connection_and_leaves_no_file(storage, tmp_path):
    def broken_stream(amt):
        yield b"partial"
        raise ConnectionError("reset")

    response = MagicMock()
    response.stream.side_effect = broken_stream
    storage.minio_client.get_object.return_value = response
    with pytest.raises(ConnectionError):
        async with storage.download(A, project_id=P):
            pass
    response.release_conn.assert_called_once()
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
async def test_download_tempfile_is_owned_by_the_caller(storage):
    storage.minio_client.get_object.return_value = _object(b"keep")
    temp_file = await storage.download_tempfile(A, delete=False, project_id=P)
    temp_file.close()
    try:
        assert Path(temp_file.name).read_bytes() == b"keep"
    finally:
        os.unlink(temp_file.name)


@pytest.mark.asyncio
@pytest.mark.parametrize("delete", [True, False])
async def test_a_cancelled_download_leaves_no_file_behind(storage, tmp_path, delete):
    """A module timeout cancels the await while the transfer is still running on its thread: the file it then
    produces has no owner and must not stay on disk."""
    import asyncio

    started, release = threading.Event(), threading.Event()

    def slow_stream(amt):
        started.set()
        release.wait(5)
        yield b"late"

    response = MagicMock()
    response.stream.side_effect = slow_stream
    storage.minio_client.get_object.return_value = response
    task = asyncio.create_task(storage.download_tempfile(A, delete=delete, project_id=P))
    await asyncio.to_thread(started.wait, 5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    release.set()
    for _ in range(100):
        if not list(tmp_path.iterdir()):
            break
        await asyncio.sleep(0.01)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
async def test_download_bytes_reads_a_range_and_frees_the_connection(storage):
    response = MagicMock()
    response.read.return_value = b"head"
    storage.minio_client.get_object.return_value = response
    assert await storage.download_bytes(A, length=4, project_id=P) == b"head"
    call = storage.minio_client.get_object.call_args
    assert call.args == ("files", await key(storage, A), 0, 4)
    assert ssec_of(call) == await expected_ssec(storage)
    response.release_conn.assert_called_once()


@pytest.mark.asyncio
async def test_download_stream_yields_all_chunks(storage):
    response = MagicMock()
    response.read.side_effect = [b"a" * 4, b"b" * 4, b"c" * 2, b""]
    storage.minio_client.get_object.return_value = response
    assert [chunk async for chunk in storage.download_stream(A, chunk_size=4, project_id=P)] == [
        b"aaaa",
        b"bbbb",
        b"cc",
    ]
    response.close.assert_called_once()
    response.release_conn.assert_called_once()


@pytest.mark.asyncio
async def test_download_stream_frees_the_connection_when_stopped_early(storage):
    """A large file is streamed in chunks (never read whole), and a consumer that stops early (a client that
    disconnects) still frees the pooled connection."""
    response = MagicMock()
    response.read.side_effect = [b"a" * 4, b"b" * 4, b"c" * 4, b""]
    storage.minio_client.get_object.return_value = response
    stream = storage.download_stream(A, chunk_size=4, project_id=P)
    assert await anext(stream) == b"aaaa"
    await stream.aclose()  # the consumer stops
    response.read.assert_called_once_with(4)
    response.close.assert_called_once()
    response.release_conn.assert_called_once()


@pytest.mark.asyncio
async def test_check_file_exists(storage):
    assert await storage.check_file_exists(A, project_id=P) is True
    storage.minio_client.stat_object.side_effect = s3_error("NoSuchKey")
    assert await storage.check_file_exists(A, project_id=P) is False
    storage.minio_client.stat_object.side_effect = s3_error("AccessDenied")
    with pytest.raises(S3Error):
        await storage.check_file_exists(A, project_id=P)


@pytest.mark.asyncio
async def test_object_stats_of_a_missing_object_raise_without_logging(storage, monkeypatch):
    logged = []
    monkeypatch.setattr(storage_module.logger, "exception", lambda *a, **k: logged.append(a))
    storage.minio_client.stat_object.side_effect = s3_error("NoSuchKey")
    with pytest.raises(S3Error):
        await storage.get_object_stats(A, project_id=P)
    assert logged == []
    storage.minio_client.stat_object.side_effect = s3_error("AccessDenied")
    with pytest.raises(S3Error):
        await storage.get_object_stats(A, project_id=P)
    assert len(logged) == 1


# --- uploads ---


@pytest.mark.asyncio
async def test_upload_bytes_and_files_get_new_ids(storage, tmp_path):
    first = await storage.upload(b"abc", project_id=P)
    put = storage.minio_client.put_object.call_args.kwargs
    assert put["object_name"] == await key(storage, first) and put["length"] == 3 and put["data"].read() == b"abc"
    assert ssec_of(storage.minio_client.put_object.call_args) == await expected_ssec(storage)

    path = tmp_path / "f.bin"
    path.write_bytes(b"x")
    second = await storage.upload_file(str(path), project_id=P)
    assert second != first
    fput = dict(storage.minio_client.fput_object.call_args.kwargs)
    assert ssec_of(storage.minio_client.fput_object.call_args) == await expected_ssec(storage)
    del fput["sse"]
    assert fput == {
        "bucket_name": "files",
        "object_name": await key(storage, second),
        "file_path": str(path),
        "num_parallel_uploads": 3,
    }
    assert put["num_parallel_uploads"] == 3


@pytest.mark.asyncio
async def test_upload_to_a_given_id_writes_that_key_every_time(storage, tmp_path):
    """A worker stages at IDs the coordinator derives: a retry writes the same key again (S3 replaces it whole)."""
    slot = UUID("c0000000-0000-4000-8000-00000000000c")
    path = tmp_path / "member.bin"
    path.write_bytes(b"member")
    for _ in range(2):
        assert await storage.upload_file(str(path), project_id=P, object_id=slot) == slot
    names = [c.kwargs["object_name"] for c in storage.minio_client.fput_object.call_args_list]
    assert names == [await key(storage, slot)] * 2
    assert ssec_of(storage.minio_client.fput_object.call_args) == await expected_ssec(storage)

    assert await storage.upload(b"abc", project_id=P, object_id=slot) == slot
    assert storage.minio_client.put_object.call_args.kwargs["object_name"] == await key(storage, slot)


@pytest.mark.asyncio
async def test_upload_to_a_given_id_refuses_a_str_id_and_a_closed_project(storage, keyring, tmp_path):
    path = tmp_path / "f.bin"
    path.write_bytes(b"x")
    with pytest.raises(TypeError, match=r"uuid\.UUID"):
        await storage.upload_file(str(path), project_id=P, object_id="c0000000-0000-4000-8000-00000000000c")  # ty: ignore[invalid-argument-type]
    keyring.closed.add(P)
    with pytest.raises(ProjectClosedError):
        await storage.upload(b"x", project_id=P, object_id=A)
    storage.minio_client.fput_object.assert_not_called()
    storage.minio_client.put_object.assert_not_called()


@pytest.mark.asyncio
async def test_a_failed_overwrite_raises_and_sends_nothing_else(storage, tmp_path):
    """An upload that fails part way raises: the caller retries the same ID, and nothing else is written."""
    path = tmp_path / "f.bin"
    path.write_bytes(b"x")
    storage.minio_client.fput_object.side_effect = [ConnectionError("reset"), None]
    with pytest.raises(ConnectionError):
        await storage.upload_file(str(path), project_id=P, object_id=A)
    assert await storage.upload_file(str(path), project_id=P, object_id=A) == A
    names = {c.kwargs["object_name"] for c in storage.minio_client.fput_object.call_args_list}
    assert names == {await key(storage, A)}


@pytest.mark.asyncio
async def test_upload_uploadfile_sends_the_whole_spooled_file(storage):
    spooled = BytesIO(b"posted body")
    spooled.seek(4)  # wherever the request handler left it
    object_id = await storage.upload_uploadfile(SimpleNamespace(filename="a.txt", file=spooled), project_id=P)  # ty: ignore[invalid-argument-type]
    bucket, name, data = storage.minio_client.put_object.call_args.args
    assert (bucket, name) == ("files", await key(storage, object_id))
    kwargs = dict(storage.minio_client.put_object.call_args.kwargs)
    assert ssec_of(storage.minio_client.put_object.call_args) == await expected_ssec(storage)
    del kwargs["sse"]
    assert kwargs == {"length": 11, "num_parallel_uploads": 3}
    assert data.read() == b"posted body"


def test_the_http_client_retries_post_and_put_too():
    """A reset connection on the POST that starts a multipart upload (or a PUT of a part) is retried, not just GETs."""
    from common.settings import StorageSettings
    from common.storage import s3_http_client

    retries = s3_http_client(StorageSettings.model_construct(s3_proxy_url=None)).connection_pool_kw["retries"]
    assert retries.total == 3
    assert retries.allowed_methods is None
    assert retries.is_retry("POST", 500) is False  # status codes are minio's business; only connection errors
    assert retries._is_method_retryable("POST") and retries._is_method_retryable("PUT")


# --- projects: prefix, key, closed projects ---


@pytest.mark.asyncio
async def test_each_project_has_its_own_prefix_and_key(storage):
    storage.minio_client.get_object.return_value = _object(b"x")
    async with storage.download(A, project_id=P):
        pass
    async with storage.download(A, project_id=P2):
        pass
    first, second = storage.minio_client.get_object.call_args_list
    assert first.args[1] != second.args[1] and first.args[1].endswith(str(A)) and second.args[1].endswith(str(A))
    assert ssec_of(first) != ssec_of(second)


@pytest.mark.asyncio
async def test_downloads_land_in_the_projects_scratch_directory(tmp_path, monkeypatch, keyring):
    monkeypatch.setenv("S3_BUCKET", "files")
    monkeypatch.setattr(storage_module, "project_scratch_dir", lambda project_id: _mkdir(tmp_path / str(project_id)))
    store = StorageS3(minio_client=MagicMock(), keyring=keyring)
    store.minio_client.get_object.return_value = _object(b"x")
    async with store.download(A, project_id=P) as temp_file:
        assert Path(temp_file.name).parent == tmp_path / str(P)


def _mkdir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


@pytest.mark.asyncio
async def test_an_upload_to_a_closed_project_is_refused_before_anything_is_sent(storage, keyring):
    keyring.closed.add(P)
    with pytest.raises(ProjectClosedError) as refused:
        await storage.upload(b"abc", project_id=P)
    assert is_closed_project_error(refused.value)  # handlers drop the work like a fenced database write
    storage.minio_client.put_object.assert_not_called()


@pytest.mark.asyncio
async def test_a_closed_project_can_still_be_read(storage, keyring):
    keyring.closed.add(P)
    storage.minio_client.get_object.return_value = _object(b"x")
    async with storage.download(A, project_id=P) as temp_file:
        assert temp_file.read() == b"x"


class _NoKeys(ObjectKeyring):
    async def _fetch(self, project_id: UUID, write: bool) -> ObjectKey:
        raise NoObjectKeyError("gone")


@pytest.mark.asyncio
async def test_a_project_without_a_key_has_no_objects_to_read_and_deletes_need_no_key(tmp_path, monkeypatch):
    monkeypatch.setenv("S3_BUCKET", "files")
    store = StorageS3(data_download_dir=str(tmp_path), minio_client=MagicMock(), keyring=_NoKeys())
    assert await store.check_file_exists(A, project_id=P) is False
    assert await store.delete_object(A, project_id=P) is True
    assert await store.delete_objects_with_status([A], project_id=P) == {A}
    with pytest.raises(NoObjectKeyError):
        await store.download_bytes(A, project_id=P)
    store.minio_client.stat_object.assert_not_called()
    store.minio_client.remove_object.assert_called_once_with("files", f"{P}/{A}")


@pytest.mark.asyncio
async def test_delete_project_objects_lists_the_prefix_and_deletes_orphans_too(storage):
    project_id = UUID("11111111-1111-1111-1111-111111111111")
    storage.minio_client.list_objects.return_value = iter(
        [
            SimpleNamespace(object_name=f"{project_id}/{OK}", is_dir=False, last_modified=None),
            SimpleNamespace(object_name=f"{project_id}/not-a-uuid", is_dir=False, last_modified=None),
        ]
    )
    remove_objects, requests = _remove_objects_failing({})
    storage.minio_client.remove_objects.side_effect = remove_objects
    assert await storage.delete_project_objects(project_id) == (2, 0)
    storage.minio_client.list_objects.assert_called_once_with("files", prefix=f"{project_id}/", recursive=True)
    assert requests == [[f"{project_id}/{OK}", f"{project_id}/not-a-uuid"]]


@pytest.mark.asyncio
async def test_project_has_objects(storage):
    project_id = UUID("11111111-1111-1111-1111-111111111111")
    storage.minio_client.list_objects.return_value = iter([])
    assert await storage.project_has_objects(project_id) is False
    storage.minio_client.list_objects.return_value = iter(
        [SimpleNamespace(object_name=f"{project_id}/{OK}", is_dir=False, last_modified=None)]
    )
    assert await storage.project_has_objects(project_id) is True
