"""multipart_file_upload streams the same bytes httpx's data=/files= would send, reading the file on a thread."""

import httpx
import pytest
from document_conversion.activities import storage_io
from document_conversion.activities.storage_io import multipart_file_upload

BOUNDARY = b"0123456789abcdef0123456789abcdef"


async def _collect(body) -> bytes:
    return b"".join([chunk async for chunk in body])


def _httpx_request(path, filename, data) -> httpx.Request:
    with open(path, "rb") as f:
        request = httpx.Request("POST", "http://gotenberg/convert", data=data, files={"file": (filename, f.read())})
    return request


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [0, 1, 1000, (1 << 20) - 1, 1 << 20, (1 << 20) + 1, 3 * (1 << 20) + 17])
@pytest.mark.parametrize("data", [{}, {"landscape": "true"}, {"a": "1", "b": "two words"}])
async def test_body_and_headers_match_httpx(tmp_path, size, data):
    path = tmp_path / "upload.bin"
    path.write_bytes(bytes(i % 251 for i in range(size)))
    filename = "tmpab12cd.docx"

    headers, body = await multipart_file_upload(str(path), filename, data, boundary=BOUNDARY)
    sent = await _collect(body)

    reference = _httpx_request(path, filename, data)
    expected = httpx._multipart.MultipartStream(
        data=data, files={"file": (filename, path.read_bytes())}, boundary=BOUNDARY
    )
    assert sent == b"".join(expected.iter_chunks())
    assert headers["Content-Length"] == str(len(sent))
    assert headers["Content-Type"] == f"multipart/form-data; boundary={BOUNDARY.decode()}"
    assert reference.headers["Content-Type"].startswith("multipart/form-data; boundary=")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "filename",
    ['quo"te.xlsx', "back\\slash.pdf", "new\r\nline.doc", "Content-Type: x.txt", "ünïcødé.odt", "no_extension"],
)
async def test_untrusted_filenames_are_escaped_like_httpx(tmp_path, filename):
    """The extension comes from the submitted file's name: it must not be able to break out of the header."""
    path = tmp_path / "upload.bin"
    path.write_bytes(b"data")
    _, body = await multipart_file_upload(str(path), filename, {}, boundary=BOUNDARY)
    expected = httpx._multipart.MultipartStream(data={}, files={"file": (filename, b"data")}, boundary=BOUNDARY)
    sent = await _collect(body)
    assert sent == b"".join(expected.iter_chunks())
    assert sent.count(b"\r\n") == b"".join(expected.iter_chunks()).count(b"\r\n") == 6


@pytest.mark.asyncio
async def test_reads_happen_on_a_thread_in_chunks(tmp_path, monkeypatch):
    path = tmp_path / "upload.bin"
    path.write_bytes(b"x" * 10)
    monkeypatch.setattr(storage_io, "UPLOAD_CHUNK_SIZE", 3)
    _, body = await multipart_file_upload(str(path), "f.txt", {}, boundary=BOUNDARY)
    chunks = [chunk async for chunk in body]
    assert chunks[1:-1] == [b"xxx", b"xxx", b"xxx", b"x"]


@pytest.mark.asyncio
async def test_a_file_that_changes_size_fails_instead_of_sending_a_wrong_length(tmp_path):
    path = tmp_path / "upload.bin"
    path.write_bytes(b"x" * 10)
    _, body = await multipart_file_upload(str(path), "f.txt", {}, boundary=BOUNDARY)
    path.write_bytes(b"x" * 5)
    with pytest.raises(RuntimeError, match="changed size"):
        await _collect(body)


@pytest.mark.asyncio
async def test_default_boundary_is_random(tmp_path):
    path = tmp_path / "upload.bin"
    path.write_bytes(b"x")
    first, _ = await multipart_file_upload(str(path), "f.txt", {})
    second, _ = await multipart_file_upload(str(path), "f.txt", {})
    assert first["Content-Type"] != second["Content-Type"]
