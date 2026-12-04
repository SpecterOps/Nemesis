import asyncio
import contextvars
import functools
import os
import tempfile
import uuid
from collections.abc import AsyncGenerator, AsyncIterator, Callable
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import asynccontextmanager, suppress
from datetime import datetime
from io import BytesIO
from typing import Any
from urllib.parse import unquote, urlsplit
from uuid import UUID

import certifi
from common.settings import StorageSettings, load_settings
from dapr.clients import DaprClient
from fastapi import UploadFile
from minio import Minio
from minio.deleteobjects import DeleteObject
from minio.error import S3Error
from urllib3 import PoolManager, ProxyManager, Retry, Timeout, make_headers

from .helpers import require_uuid
from .logger import get_logger

logger = get_logger(__name__)


def _key(object_id: UUID) -> str:
    """Object key in the bucket for a file/transform ID.

    Every caller passes a ``UUID``; a ``str`` here means an ID escaped validation somewhere upstream, so it is
    rejected rather than silently used as a key.
    """
    return str(require_uuid(object_id))


# Parts of one multipart upload (files over 5 MiB) sent at once. Measured against SeaweedFS: 3 (minio's default)
# uploads a lone 200 MiB file in 1.0 s vs 2.7 s one part at a time, and is no slower when many uploads run at once.
# The cost is a small thread pool per upload (about 120 threads at peak under heavy load), which is cheap.
NUM_PARALLEL_UPLOADS = 3

# Read size when writing a download to its temporary file
DOWNLOAD_CHUNK_SIZE = 1024 * 1024

# Keys per S3 DeleteObjects request (the S3 maximum)
DELETE_BATCH_SIZE = 1000

# Connections the S3 client keeps open, and threads that run storage calls (one connection each at most)
S3_POOL_SIZE = 30


def s3_http_client(settings: StorageSettings) -> PoolManager:
    """The HTTP client for the S3 client: TLS verified (SSL_CERT_FILE or certifi's CAs, like minio's own client), and
    through S3_PROXY_URL when set (an external store, reached through the egress proxy's storage listener: plain
    requests for http://, a CONNECT tunnel for https://). The process-wide HTTPS_PROXY is never used for storage."""
    options: dict[str, Any] = {
        "timeout": Timeout(connect=30, read=300),
        "maxsize": S3_POOL_SIZE,
        # allowed_methods=None: also retry POST/PUT when a connection is reset (urllib3 retries only idempotent
        # methods by default), so one network blip doesn't fail the request that starts or completes a multipart
        # upload. A retried start can leave an unused upload ID behind; it holds no data and the server expires it.
        "retries": Retry(total=3, backoff_factor=0.2, allowed_methods=None),
        "cert_reqs": "CERT_REQUIRED",
        "ca_certs": os.environ.get("SSL_CERT_FILE") or certifi.where(),
    }
    if not settings.s3_proxy_url:
        return PoolManager(**options)
    proxy = urlsplit(settings.s3_proxy_url)
    headers = None
    if proxy.username is not None:
        headers = make_headers(proxy_basic_auth=f"{unquote(proxy.username)}:{unquote(proxy.password or '')}")
    return ProxyManager(f"http://{proxy.hostname}:{proxy.port or 80}", proxy_headers=headers, **options)


# Blocking S3 calls run here, not on the default executor: long transfers would otherwise take the threads that
# asyncio.to_thread callers everywhere else in the process rely on. Sized to the S3 client's connection pool.
_STORAGE_EXECUTOR = ThreadPoolExecutor(max_workers=S3_POOL_SIZE, thread_name_prefix="storage")


async def _run[T](fn: Callable[..., T], /, *args: Any) -> T:
    """fn(*args) on the storage thread pool, with the caller's context variables (as asyncio.to_thread does)."""
    ctx = contextvars.copy_context()
    return await asyncio.get_running_loop().run_in_executor(_STORAGE_EXECUTOR, functools.partial(ctx.run, fn, *args))


class StorageS3:
    """Object storage. Every operation is a coroutine: the blocking S3 client runs on a dedicated thread pool, so a
    transfer never stalls the event loop. The client is thread safe, so one instance serves any number of loops."""

    def __init__(
        self,
        bucket_name: str | None = None,
        data_download_dir: str = "/tmp/",
        *,
        minio_client: Minio | None = None,
    ) -> None:
        """Reads the S3 credentials from the Dapr secret store (blocking; construct at startup), unless a ready
        `minio_client` is given."""
        settings = load_settings(StorageSettings)

        if minio_client is None:
            with DaprClient() as client:
                secret = client.get_secret(store_name="nemesis-secret-store", key="S3_ACCESS_KEY")
                access_key = secret.secret["S3_ACCESS_KEY"]

                secret = client.get_secret(store_name="nemesis-secret-store", key="S3_SECRET_KEY")
                secret_key = secret.secret["S3_SECRET_KEY"]

            minio_client = Minio(
                settings.s3_host,
                access_key=access_key,
                secret_key=secret_key,
                secure=settings.s3_secure,
                region=settings.s3_region,
                http_client=s3_http_client(settings),
            )
        self.minio_client = minio_client
        self.data_download_dir = data_download_dir
        # the bucket name must be lowercase
        self.bucket_name = (bucket_name or settings.s3_bucket).lower()

    # --- downloads ---

    @asynccontextmanager
    async def download(self, file_uuid: UUID) -> AsyncGenerator[tempfile._TemporaryFileWrapper]:
        """The object in a temporary file, for the duration of the `async with` block: read it through the yielded
        handle (positioned at the start) or reopen `.name`. The file is deleted after (off the event loop: removing a
        large file takes a while)."""
        temp_file = await self.download_tempfile(file_uuid)
        try:
            yield temp_file
        finally:
            await _run(temp_file.close)

    async def download_tempfile(self, file_uuid: UUID, delete: bool = True) -> tempfile._TemporaryFileWrapper:
        """The object in a temporary file the caller owns: close it (off the loop) when done; with delete=False it
        stays on disk after closing. Prefer `async with download(...)`."""
        future = _STORAGE_EXECUTOR.submit(contextvars.copy_context().run, self._download, file_uuid, delete)
        try:
            return await asyncio.wrap_future(future)
        except asyncio.CancelledError:
            # The transfer keeps running on its thread (a module timeout, a shutdown): nobody will own the file it
            # produces, so remove it as soon as it is done
            future.add_done_callback(_discard_downloaded_file)
            raise

    def _download(self, file_uuid: UUID, delete: bool) -> tempfile._TemporaryFileWrapper:
        try:
            temp_file = tempfile.NamedTemporaryFile(dir=self.data_download_dir, delete=delete)  # noqa: SIM115 - returned to the caller, who owns closing it

            logger.debug(
                "Downloading from storage",
                file_uuid=file_uuid,
                dest_path=temp_file.name,
            )

            try:
                # Written through the temporary file's own handle (not fget_object, which saves to a side file and
                # renames it over the path: the handle then reads an empty, replaced file, and it costs a HEAD too)
                response = self.minio_client.get_object(self.bucket_name, _key(file_uuid))
                try:
                    for chunk in response.stream(amt=DOWNLOAD_CHUNK_SIZE):
                        temp_file.write(chunk)
                finally:
                    _close_response(response)
                temp_file.flush()
                temp_file.seek(0)
            except BaseException:
                temp_file.close()
                logger.exception(message="Failed to download file")
                raise
            finally:
                logger.debug("Downloaded file", file_uuid=file_uuid)

            return temp_file
        except Exception:
            logger.exception(file_uuid=file_uuid, bucket_name=self.bucket_name)
            raise

    async def download_bytes(self, file_uuid: UUID, offset: int = 0, length: int = 0) -> bytes:
        """The object's bytes (from OFFSET, LENGTH of them; 0 means to the end) in memory: pass a LENGTH unless the
        object is known to be small. Use download() (a temporary file) or download_stream() for whole files."""
        return await _run(self._download_bytes, file_uuid, offset, length)

    def _download_bytes(self, file_uuid: UUID, offset: int, length: int) -> bytes:
        try:
            logger.debug("Starting file download from storage", file_uuid=file_uuid)

            try:
                response = self.minio_client.get_object(self.bucket_name, _key(file_uuid), offset, length)
                try:
                    file_data = response.read()
                finally:
                    response.close()
                    response.release_conn()

                logger.debug("Successfully downloaded file", file_uuid=file_uuid)
                return file_data

            except BaseException:
                logger.exception(message="Failed to download file")
                raise

        except Exception:
            logger.exception(file_uuid=file_uuid, bucket_name=self.bucket_name)
            raise

    async def download_stream(self, file_uuid: UUID, chunk_size: int = 1024 * 1024) -> AsyncIterator[bytes]:
        """The object in chunks of up to `chunk_size` bytes, never held in memory whatever its size."""
        logger.debug("Starting file streaming from storage", file_uuid=file_uuid)
        try:
            response = await _run(self.minio_client.get_object, self.bucket_name, _key(file_uuid))
        except Exception:
            logger.exception(message="Failed to stream file", file_uuid=file_uuid, bucket_name=self.bucket_name)
            raise
        try:
            while chunk := await _run(response.read, chunk_size):
                yield chunk
            logger.debug("Successfully streamed file", file_uuid=file_uuid)
        except Exception:
            logger.exception(message="Failed to stream file", file_uuid=file_uuid, bucket_name=self.bucket_name)
            raise
        finally:
            # Also when the consumer stops early (a client that disconnects): free the pooled connection
            await _run(_close_response, response)

    async def get_object_stats(self, object_name: UUID):
        """Get stats about the object."""
        try:
            return await _run(self.minio_client.stat_object, self.bucket_name, _key(object_name))
        except Exception:
            logger.exception("Error pulling object stats", object_name=object_name)
            raise

    async def check_file_exists(self, object_name: UUID) -> bool:
        """Check if a file exists."""
        try:
            # Try to get the object stats - this will raise an exception if the object doesn't exist
            await _run(self.minio_client.stat_object, self.bucket_name, _key(object_name))
            return True
        except S3Error as err:
            # If the error code is 'NoSuchKey' or 'NoSuchBucket', the file doesn't exist
            if err.code in ["NoSuchKey", "NoSuchBucket"]:
                return False
            # For other errors, raise the exception
            raise

    async def bucket_exists(self) -> bool:
        return await _run(self.minio_client.bucket_exists, self.bucket_name)

    # --- uploads ---

    async def upload_uploadfile(self, file: UploadFile) -> UUID:
        """Store an UploadFile posted to FastAPI (its spooled file is read on the storage thread pool)."""
        return await _run(self._upload_uploadfile, file)

    def _upload_uploadfile(self, file: UploadFile) -> UUID:
        try:
            logger.debug(f"Uploading UploadFile {file.filename} to storage")

            file_content = file.file  # A SpooledTemporaryFile
            file_content.seek(0, 2)
            file_size = file_content.tell()
            file_content.seek(0)

            logger.debug(f"file_size: {file_size}")

            file_uuid = uuid.uuid4()
            self.minio_client.put_object(
                self.bucket_name,
                _key(file_uuid),
                file_content,
                length=file_size,
                num_parallel_uploads=NUM_PARALLEL_UPLOADS,
            )
            logger.debug("Object upload completed", file_name=file.filename)

            return file_uuid

        except Exception:
            logger.exception(bucket_name=self.bucket_name)
            raise

    async def upload_file(self, file_path: str) -> UUID:
        """Store the file at `file_path` under a new ID."""
        return await _run(self._upload_file, file_path)

    def _upload_file(self, file_path: str) -> UUID:
        try:
            logger.debug("Uploading file to storage", file_path=file_path)
            file_uuid = uuid.uuid4()
            self.minio_client.fput_object(
                bucket_name=self.bucket_name,
                object_name=_key(file_uuid),
                file_path=file_path,
                num_parallel_uploads=NUM_PARALLEL_UPLOADS,
            )
            return file_uuid
        except Exception:
            logger.exception(file_path=file_path, bucket_name=self.bucket_name)
            raise

    async def upload(self, data: bytes) -> UUID:
        """Store `data` under a new ID."""
        return await _run(self._upload, data)

    def _upload(self, data: bytes) -> UUID:
        try:
            logger.debug(f"Uploading {len(data)} bytes to storage")
            file_uuid = uuid.uuid4()
            self.minio_client.put_object(
                bucket_name=self.bucket_name,
                object_name=_key(file_uuid),
                data=BytesIO(data),
                length=len(data),
                num_parallel_uploads=NUM_PARALLEL_UPLOADS,
            )
            return file_uuid
        except Exception:
            logger.exception(bucket_name=self.bucket_name)
            raise

    # --- deletes ---

    async def delete_object(self, object_id: UUID) -> bool:
        """Delete a single object from S3 storage.

        An object that is already gone (``NoSuchKey``) counts as deleted, so a cleanup interrupted after its storage
        deletes can be retried safely.

        Returns:
            bool: True if the object no longer exists, False if the delete failed
        """
        return await _run(self._delete_key, _key(object_id))

    def _delete_key(self, key: str) -> bool:
        """Delete one bucket key; an already-absent key (``NoSuchKey``) counts as deleted."""
        try:
            self.minio_client.remove_object(self.bucket_name, key)
            logger.debug("Deleted object from storage", object_id=key, bucket=self.bucket_name)
            return True
        except S3Error as err:
            if err.code == "NoSuchKey":
                logger.debug("Object already absent from storage", object_id=key, bucket=self.bucket_name)
                return True
            logger.exception(message="Failed to delete object from storage", object_id=key)
            return False
        except Exception:
            logger.exception(message="Failed to delete object from storage", object_id=key)
            return False

    async def delete_objects_with_status(self, object_ids: list[UUID]) -> set[UUID]:
        """Delete multiple objects and return the IDs that no longer exist (deleted or already absent).

        Callers should only drop their own references (e.g. database rows) to the returned IDs; the rest failed and
        should be kept so a later run can retry them.
        """
        return await _run(self._delete_objects_with_status, object_ids)

    def _delete_objects_with_status(self, object_ids: list[UUID]) -> set[UUID]:
        keys = {_key(object_id): object_id for object_id in object_ids}
        deleted: set[str] = set()
        for start in range(0, len(keys), DELETE_BATCH_SIZE):
            deleted |= self._delete_keys(list(keys)[start : start + DELETE_BATCH_SIZE])
        return {keys[key] for key in deleted}

    def _delete_keys(self, keys: list[str]) -> set[str]:
        """Delete up to DELETE_BATCH_SIZE keys in one DeleteObjects request; returns the keys that no longer exist
        (S3 reports an absent key as deleted). A request that fails as a whole deletes none."""
        try:
            errors = {
                error.name: error
                for error in self.minio_client.remove_objects(self.bucket_name, [DeleteObject(key) for key in keys])
                if error.code != "NoSuchKey"
            }
        except Exception:
            logger.exception(message="Failed to delete objects from storage", count=len(keys), bucket=self.bucket_name)
            return set()
        for name, error in errors.items():
            logger.error("Failed to delete object from storage", object_id=name, code=error.code, error=error.message)
        logger.debug("Deleted objects from storage", count=len(keys) - len(errors), bucket=self.bucket_name)
        return {key for key in keys if key not in errors}

    async def delete_objects(self, object_ids: list[UUID]) -> int:
        """Delete multiple objects; returns the count that no longer exist (deleted or already absent)."""
        return len(await self.delete_objects_with_status(object_ids))

    async def delete_objects_modified_before(self, cutoff: datetime) -> tuple[int, int]:
        """Delete every object in the bucket last modified before ``cutoff`` (an aware datetime).

        Objects are listed lazily and deleted DELETE_BATCH_SIZE at a time, so memory stays bounded however large the
        bucket is. Objects written after ``cutoff`` (e.g. uploads that arrive while a cleanup runs) are left alone.

        Returns:
            (deleted, failed) counts.
        """
        return await _run(self._delete_objects_modified_before, cutoff)

    def _delete_objects_modified_before(self, cutoff: datetime) -> tuple[int, int]:
        deleted = failed = 0
        batch: list[str] = []

        def flush() -> None:
            nonlocal deleted, failed
            removed = len(self._delete_keys(batch))
            deleted += removed
            failed += len(batch) - removed
            batch.clear()

        for obj in self.minio_client.list_objects(self.bucket_name, recursive=True):
            if obj.object_name is None or obj.is_dir:
                continue
            if obj.last_modified is not None and obj.last_modified >= cutoff:
                continue
            # Raw bucket keys: an orphan may not even be named like a UUID
            batch.append(obj.object_name)
            if len(batch) == DELETE_BATCH_SIZE:
                flush()
        if batch:
            flush()
        return deleted, failed

    async def delete_all_files(self) -> bool:
        """Delete all of the files in the bucket and remove the bucket itself."""
        return await _run(self._delete_all_files)

    def _delete_all_files(self) -> bool:
        logger.debug("Deleting all files from bucket", bucket_name=self.bucket_name)

        try:
            files = self.minio_client.list_objects(self.bucket_name, recursive=True)
            for file in files:
                if file.object_name is not None:
                    self.minio_client.remove_object(self.bucket_name, file.object_name)
            self.minio_client.remove_bucket(self.bucket_name)
            return True
        except Exception:
            logger.exception(
                "Failed to delete files from bucket",
                bucket_name=self.bucket_name,
            )
            raise


def _discard_downloaded_file(future: Future[tempfile._TemporaryFileWrapper]) -> None:
    if future.cancelled() or future.exception() is not None:
        return
    temp_file = future.result()
    temp_file.close()
    with suppress(FileNotFoundError):
        os.unlink(temp_file.name)  # already gone unless it was downloaded with delete=False


def _close_response(response: Any) -> None:
    response.close()
    response.release_conn()


# Backward-compatibility alias
StorageMinio = StorageS3
