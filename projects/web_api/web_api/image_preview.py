"""Content type for showing a stored file as an image preview.

A preview URL is loaded by the frontend's <img>, but an analyst can also open it in its own tab ("Open image in new
tab"). An SVG opened that way is a full document: its scripts would run in the Nemesis origin with the analyst's login.
So the type depends on how the browser is loading the URL, from the Sec-Fetch-Dest request header (set by the browser;
page scripts can't set or change it):

- Raster images (by magic bytes) are always served as their image type: they can't run code however they're opened.
- Anything else is served as image/svg+xml only to an <img> (Sec-Fetch-Dest: image), where scripts never run and a
  non-SVG simply fails to render; to every other request (a tab, a frame, an old browser without the header) it's
  text/plain, which shows the source.

The stored mime type and the file name are never used: both come from the submitted file.
"""

# Bytes read from the start of the file to recognize a raster format
SNIFF_BYTES = 64

_RASTER_SIGNATURES: list[tuple[int, bytes, str]] = [
    (0, b"\x89PNG\r\n\x1a\n", "image/png"),
    (0, b"\xff\xd8\xff", "image/jpeg"),
    (0, b"GIF87a", "image/gif"),
    (0, b"GIF89a", "image/gif"),
    (0, b"BM", "image/bmp"),
]

TEXT_TYPE = "text/plain; charset=utf-8"
SVG_TYPE = "image/svg+xml"

# Sent with every preview response, whatever its type
PREVIEW_HEADERS = {
    # The browser must use the type given here, never guess one from the content
    "X-Content-Type-Options": "nosniff",
    # Defense in depth: if any browser did render the response as a document, it gets a unique origin and no scripts
    "Content-Security-Policy": "sandbox; default-src 'none'; style-src 'unsafe-inline'",
    # The <img> response and a tab's response differ, so neither may be served from cache for the other
    "Vary": "Sec-Fetch-Dest",
    "Cache-Control": "no-store",
    "Content-Disposition": "inline",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def raster_type(head: bytes) -> str | None:
    """The image type of a PNG, JPEG, GIF, BMP, WebP or AVIF file from its first bytes, or None."""
    for offset, signature, content_type in _RASTER_SIGNATURES:
        if head[offset : offset + len(signature)] == signature:
            # "BM" alone is common in text; a BMP header is at least 26 bytes
            if content_type == "image/bmp" and len(head) < 26:
                continue
            return content_type
    if head[0:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    if head[4:8] == b"ftyp" and head[8:12] in (b"avif", b"avis"):
        return "image/avif"
    return None


def preview_content_type(head: bytes, fetch_dest: str | None) -> str:
    """Content-Type for a preview of the file starting with `head`, requested with Sec-Fetch-Dest `fetch_dest`."""
    content_type = raster_type(head)
    if content_type:
        return content_type
    if (fetch_dest or "").strip().lower() == "image":
        return SVG_TYPE
    return TEXT_TYPE
