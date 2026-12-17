"""A stand-in for the archive worker's interactive ZIP reads (POST /internal/zip/list and /internal/zip/read, through
web-api's sidecar), for read_file's tests: it answers by the contract (common.worker_contracts.archive) from the bytes
a test stored, using the standard library's zipfile (test code only: web-api itself parses no archive).

It can also play a worker that is not running yet (Dapr's own error for the first DOWN calls), refuse with a code,
or answer something the contract refuses."""

import base64
import io
import json
import unicodedata
import zipfile
from collections.abc import Callable
from uuid import UUID

import httpx
from common.worker_contracts.identity import ZIP_LIST_METHOD, ZIP_READ_METHOD

METHODS = {
    zipfile.ZIP_STORED: "stored",
    zipfile.ZIP_DEFLATED: "deflate",
    zipfile.ZIP_BZIP2: "bzip2",
    zipfile.ZIP_LZMA: "lzma",
}
SCAN_BYTES = 64 * 1024 * 1024


def shown(name: str) -> str:
    """NAME with control characters escaped, as the worker lists it."""
    return "".join(
        {"\n": "\\n", "\r": "\\r", "\t": "\\t"}.get(c, f"\\x{ord(c):02x}") if unicodedata.category(c) == "Cc" else c
        for c in name
    )


def _kind(info: zipfile.ZipInfo) -> str:
    if info.is_dir():
        return "directory"
    if info.flag_bits & 0x1:
        return "encrypted"
    return METHODS.get(info.compress_type, f"method_{info.compress_type}")


class FakeArchiveWorker:
    def __init__(self, objects: Callable[[UUID], bytes | None]) -> None:
        self.objects = objects
        self.calls: list[tuple[str, dict]] = []
        self.down = 0  # calls Dapr can't deliver yet (no worker running)
        self.refuse: str | dict | None = None  # every call refused: a code, or the whole refusal body
        self.tamper: Callable[[dict], dict] | None = None  # rewrites a successful answer

    async def post(self, method: str, body: dict) -> httpx.Response:
        self.calls.append((method, body))
        if self.down > 0:
            self.down -= 1
            return self._json(500, {"errorCode": "ERR_DIRECT_INVOKE", "message": "no healthy app instances"})
        if self.refuse:
            return self._refusal(self.refuse)
        data = self.objects(UUID(body["object_id"]))
        if data is None:
            return self._refusal("not_found")
        try:
            archive = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile:
            return self._refusal("not_a_zip")
        with archive:
            answer = self._list(archive, body) if method == ZIP_LIST_METHOD else self._read(archive, body)
        if isinstance(answer, httpx.Response):
            return answer
        return self._json(200, self.tamper(answer) if self.tamper else answer)

    def _list(self, archive: zipfile.ZipFile, body: dict) -> dict | httpx.Response:
        infos = archive.infolist()
        offset, limit = body["offset"], body["limit"]
        if offset > len(infos):
            return self._refusal("out_of_range")
        page = infos[offset : offset + limit]
        end = offset + len(page)
        return {
            "object_id": body["object_id"],
            "total_members": len(infos),
            "offset": offset,
            "entries": [
                {"index": offset + i, "path": shown(info.filename), "size": info.file_size, "kind": _kind(info)}
                for i, info in enumerate(page)
            ],
            "next_offset": end if end < len(infos) else None,
        }

    def _read(self, archive: zipfile.ZipFile, body: dict) -> dict | httpx.Response:
        found = [info for info in archive.infolist() if info.filename == body["member"]]
        found = found or [info for info in archive.infolist() if shown(info.filename) == body["member"]]
        if not found:
            return self._refusal("not_found")
        info = found[-1]
        kind = _kind(info)
        if kind == "encrypted":
            return self._refusal("encrypted")
        if kind == "directory":
            return self._refusal({"code": "unsupported", "reason": "directory_member"})
        if info.compress_type not in METHODS:
            return self._refusal({"code": "unsupported", "reason": "compression_method", "method": info.compress_type})
        readable = info.file_size if info.compress_type == zipfile.ZIP_STORED else min(info.file_size, SCAN_BYTES)
        offset = body["offset"]
        if offset > readable:
            return self._refusal("out_of_range")
        content = archive.read(info)[offset : min(offset + body["length"], readable)]
        return {
            "object_id": body["object_id"],
            "member_size": readable,
            "declared_size": info.file_size,
            "offset": offset,
            "data": base64.b64encode(content).decode("ascii"),
            "same_name_count": len(found),
        }

    def _refusal(self, refusal: str | dict) -> httpx.Response:
        body = {"code": refusal} if isinstance(refusal, str) else refusal
        return self._json(404 if body["code"] == "not_found" else 422, body)

    @staticmethod
    def _json(status: int, body: dict) -> httpx.Response:
        return httpx.Response(status, content=json.dumps(body).encode(), headers={"content-type": "application/json"})

    def reads(self) -> list[dict]:
        return [body for method, body in self.calls if method == ZIP_READ_METHOD]


def install(monkeypatch, objects: Callable[[UUID], bytes | None]) -> tuple[FakeArchiveWorker, list]:
    """Route web_api.mcp.archive_reads to a fake worker; returns it and the demand log (("add" | "remove", request
    ID, project ID))."""
    from web_api.mcp import archive_reads

    worker = FakeArchiveWorker(objects)
    demand: list[tuple] = []
    monkeypatch.setattr(archive_reads, "_post", worker.post)
    monkeypatch.setattr(archive_reads, "_add_demand", lambda rid, pid: demand.append(("add", rid, pid)))
    monkeypatch.setattr(archive_reads, "_remove_demand", lambda rid: demand.append(("remove", rid, None)))
    monkeypatch.setattr(archive_reads, "RETRY_SECONDS", 0)
    return worker, demand
