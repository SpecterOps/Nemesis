"""File and object storage I/O for activities, kept off the shared event loop (StorageS3 is synchronous)."""

import asyncio
import mimetypes
import os
import re
from collections.abc import AsyncGenerator, AsyncIterator, Mapping
from contextlib import asynccontextmanager
from typing import Any, BinaryIO
from uuid import UUID

UPLOAD_CHUNK_SIZE = 1 << 20


@asynccontextmanager
async def downloaded(storage: Any, object_id: UUID) -> AsyncGenerator[Any]:
    """`storage.download(object_id)` as an async context manager: the download, and deleting the temp file after
    (tens of milliseconds for a file of a few hundred MB), run on a thread."""
    download = await asyncio.to_thread(storage.download, object_id)
    temp_file = download.__enter__()
    try:
        yield temp_file
    finally:
        await asyncio.to_thread(download.__exit__, None, None, None)


def _open_binary(path: str) -> BinaryIO:
    return open(path, "rb")  # noqa: SIM115 - the caller closes it


# The escaping httpx (and browsers, per HTML5) apply to multipart parameters: no quote, backslash or control
# character can end the parameter or the header line
_FORM_PARAM_ESCAPES = {'"': "%22", "\\": "\\\\"} | {chr(c): f"%{c:02X}" for c in range(0x20) if c != 0x1B}
_FORM_PARAM_RE = re.compile("|".join(re.escape(c) for c in _FORM_PARAM_ESCAPES))


def _form_param(name: str, value: str) -> bytes:
    return f'{name}="{_FORM_PARAM_RE.sub(lambda m: _FORM_PARAM_ESCAPES[m.group(0)], value)}"'.encode()


async def multipart_file_upload(
    path: str, filename: str, data: Mapping[str, str], field: str = "file", boundary: bytes | None = None
) -> tuple[dict[str, str], AsyncIterator[bytes]]:
    """Headers and body for a multipart/form-data POST of `data` and the file at `path`, as httpx's
    `data=`/`files=` would send them, but reading the file in UPLOAD_CHUNK_SIZE pieces on a thread. (httpx reads a
    `files=` file synchronously on the event loop.) Content-Length is exact, so the body is not sent chunked."""
    boundary = boundary or os.urandom(16).hex().encode("ascii")
    head = b"".join(
        b"--%s\r\nContent-Disposition: form-data; %s\r\n\r\n%s\r\n" % (boundary, _form_param("name", k), v.encode())
        for k, v in data.items()
    )
    content_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
    head += b"--%s\r\nContent-Disposition: form-data; %s; %s\r\nContent-Type: %s\r\n\r\n" % (
        boundary,
        _form_param("name", field),
        _form_param("filename", filename),
        content_type.encode(),
    )
    tail = b"\r\n--%s--\r\n" % boundary
    size = await asyncio.to_thread(os.path.getsize, path)
    headers = {
        "Content-Type": f"multipart/form-data; boundary={boundary.decode('ascii')}",
        "Content-Length": str(len(head) + size + len(tail)),
    }

    async def body() -> AsyncIterator[bytes]:
        yield head
        f = await asyncio.to_thread(_open_binary, path)
        try:
            sent = 0
            while chunk := await asyncio.to_thread(f.read, UPLOAD_CHUNK_SIZE):
                sent += len(chunk)
                yield chunk
        finally:
            await asyncio.to_thread(f.close)
        if sent != size:
            raise RuntimeError(f"{path} changed size during upload ({size} -> {sent} bytes)")
        yield tail

    return headers, body()
