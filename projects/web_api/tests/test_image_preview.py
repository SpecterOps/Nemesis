"""Image previews: raster by magic bytes, SVG only to an <img>, plain text to a tab (#173)."""

from uuid import UUID

import pytest
from conftest import TEST_PROJECT, async_chunks
from web_api import image_preview
from web_api.image_preview import SVG_TYPE, TEXT_TYPE, preview_content_type, raster_type

OID = "00000000-0000-0000-0000-0000000000ab"
URL = f"/files/{OID}/image"

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 40
JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 40
SVG = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
HTML = b"<html><script>alert(1)</script></html>"


@pytest.mark.parametrize(
    ("head", "expected"),
    [
        (PNG, "image/png"),
        (JPEG, "image/jpeg"),
        (b"GIF87a" + b"\x00" * 10, "image/gif"),
        (b"GIF89a" + b"\x00" * 10, "image/gif"),
        (b"BM" + b"\x00" * 40, "image/bmp"),
        (b"RIFF\x00\x00\x00\x00WEBPVP8 ", "image/webp"),
        (b"\x00\x00\x00\x1cftypavif\x00\x00", "image/avif"),
        (b"\x00\x00\x00\x1cftypavis\x00\x00", "image/avif"),
    ],
)
def test_raster_formats_by_magic_bytes(head, expected):
    assert raster_type(head) == expected
    # Raster images get their type however they're loaded
    for dest in ("image", "document", None, "iframe"):
        assert preview_content_type(head, dest) == expected


@pytest.mark.parametrize("head", [SVG, HTML, b"", b"BM", b"\x89PN", b"RIFF\x00\x00\x00\x00WAVE", b"plain text"])
def test_non_raster_is_svg_only_for_img_and_text_otherwise(head):
    assert raster_type(head) is None
    assert preview_content_type(head, "image") == SVG_TYPE
    assert preview_content_type(head, " Image ") == SVG_TYPE
    for dest in ("document", "iframe", "embed", "object", "empty", "", None):
        assert preview_content_type(head, dest) == TEXT_TYPE


def _stored(mock_storage, content: bytes):
    mock_storage.get_object_stats.return_value.size = len(content)
    mock_storage.download_bytes.side_effect = lambda _oid, off, n, *, project_id: content[off : off + n]
    mock_storage.download_stream.side_effect = lambda *_args, project_id: async_chunks(content)


def test_svg_is_an_image_for_img_requests(client, mock_storage):
    _stored(mock_storage, SVG)
    response = client.get(URL, headers={"Sec-Fetch-Dest": "image"})
    assert response.status_code == 200
    assert response.headers["content-type"] == SVG_TYPE
    assert response.content == SVG
    mock_storage.download_bytes.assert_called_once_with(
        UUID(OID), 0, image_preview.SNIFF_BYTES, project_id=TEST_PROJECT
    )


@pytest.mark.parametrize("headers", [{"Sec-Fetch-Dest": "document"}, {"Sec-Fetch-Dest": "iframe"}, {}])
def test_svg_is_plain_text_when_opened_as_a_page(client, mock_storage, headers):
    _stored(mock_storage, SVG)
    response = client.get(URL, headers=headers)
    assert response.status_code == 200
    assert response.headers["content-type"] == TEXT_TYPE
    assert response.content == SVG


def test_security_headers_on_every_preview(client, mock_storage):
    for content, dest in ((SVG, "image"), (SVG, "document"), (PNG, "document"), (HTML, "image")):
        _stored(mock_storage, content)
        headers = client.get(URL, headers={"Sec-Fetch-Dest": dest}).headers
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["content-security-policy"].startswith("sandbox")
        assert "Sec-Fetch-Dest" in headers["vary"]
        assert headers["cache-control"] == "no-store"
        assert headers["content-disposition"] == "inline"


def test_stored_type_and_name_are_not_used(client, mock_storage):
    # HTML is never served as anything a browser would run, whatever the request
    _stored(mock_storage, HTML)
    assert client.get(URL, headers={"Sec-Fetch-Dest": "document"}).headers["content-type"] == TEXT_TYPE
    assert client.get(URL, headers={"Sec-Fetch-Dest": "image"}).headers["content-type"] == SVG_TYPE


def test_small_file_sniffs_only_what_exists(client, mock_storage):
    _stored(mock_storage, b"GIF89a")
    response = client.get(URL, headers={"Sec-Fetch-Dest": "document"})
    assert response.headers["content-type"] == "image/gif"
    mock_storage.download_bytes.assert_called_once_with(UUID(OID), 0, 6, project_id=TEST_PROJECT)


def test_missing_file_is_404(client, mock_storage):
    mock_storage.check_file_exists.return_value = False
    assert client.get(URL).status_code == 404


def test_empty_file_is_404(client, mock_storage):
    mock_storage.get_object_stats.return_value.size = 0
    assert client.get(URL).status_code == 404


def test_oversized_file_is_rejected(client, mock_storage):
    mock_storage.get_object_stats.return_value.size = 501 * 1024 * 1024
    assert client.get(URL).status_code == 400
    mock_storage.download_stream.assert_not_called()


def test_storage_error_is_500(client, mock_storage):
    mock_storage.get_object_stats.side_effect = RuntimeError("seaweedfs down")
    assert client.get(URL).status_code == 500


def test_bad_object_id_is_422(client):
    assert client.get("/files/not-a-uuid/image").status_code == 422
