import asyncio
import hashlib
import logging
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, BinaryIO, Protocol
from uuid import UUID, uuid5

import httpx
from nemesis_cli.config import NemesisConfig
from nemesis_cli.http_errors import (
    CONNECTOR_TLS_FIX,
    connection_error_message,
    describe_status,
    is_tls_error,
    response_reason,
)
from nemesis_cli.projects import parse_project_id
from nemesis_cli.shared.api import (
    UNKNOWN_SOURCE,
    APIInfo,
    ErrorResponse,
    FileMetadata,
    FileWithMetadataResponse,
    HealthResponse,
)
from nemesis_cli.tls_trust import httpx_verify

logger = logging.getLogger(__name__)


class PreviewUploadResult:
    """Local dry-run result; deliberately contains no generated Nemesis object ID."""

    def __init__(self, size_bytes: int, sha256: str) -> None:
        self.size_bytes = size_bytes
        self.sha256 = sha256


class UploadClient(Protocol):
    """Upload interface shared by the real Nemesis client and the dry-run preview backend."""

    async def post_file(
        self, file: BinaryIO | str | Path, metadata: FileMetadata
    ) -> FileWithMetadataResponse | ErrorResponse | PreviewUploadResult: ...


# Namespace of the stand-in ids a dry run gives projects named by name (it never asks Nemesis for the real id)
PREVIEW_PROJECT_NAMESPACE = UUID("6f1c3a52-6a43-4f4e-9d3b-2f1a7f0c9e11")


class PreviewNemesisClient:
    """Upload-compatible local preview backend used by connector dry runs."""

    def __init__(self) -> None:
        # Stand-in project ids -> the name they stand for, for the preview lines
        self._project_names: dict[UUID, str] = {}

    def preview_project_id(self, typed: str) -> UUID:
        """The id a dry run uses for a project typed as a name or id: the id itself, or a stand-in for a name."""
        project_id = parse_project_id(typed)
        if project_id is not None:
            return project_id
        project_id = uuid5(PREVIEW_PROJECT_NAMESPACE, typed.strip().casefold())
        self._project_names[project_id] = typed.strip()
        return project_id

    async def __aenter__(self) -> "PreviewNemesisClient":
        return self

    async def __aexit__(self, *_: object) -> None:
        return None

    async def aclose(self) -> None:
        return None

    async def post_file(self, file: BinaryIO | str | Path, metadata: FileMetadata) -> PreviewUploadResult:
        path = Path(file) if isinstance(file, (str, Path)) else None
        if path is None:
            raise TypeError("Preview uploads require a file path")
        hash_task = asyncio.create_task(asyncio.to_thread(_hash_file, path))
        try:
            size, digest = await asyncio.shield(hash_task)
        except asyncio.CancelledError:
            await hash_task
            raise
        # The dry run's output, for the person running it (not a log line)
        print(
            f"WOULD UPLOAD path={metadata.path} project={self._project_names.get(metadata.project_id, metadata.project_id)} "
            f"source={metadata.source} "
            f"size={size} sha256={digest}"
        )
        return PreviewUploadResult(size, digest)


def _hash_file(path: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            digest.update(chunk)
    return size, digest.hexdigest()


def _status_reason(response: httpx.Response) -> str:
    """The status code, followed by the reason Nemesis gave if it gave one."""
    reason = response_reason(response)
    return f"{response.status_code}: {reason}" if reason else str(response.status_code)


class NemesisClient:
    """Async HTTP client for Nemesis API operations."""

    def __init__(
        self,
        cfg: NemesisConfig,
        *,
        verify_ssl: bool = True,
        ca_file: str | None = None,
        connect_timeout: float = 10,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.cfg = cfg
        self.verify_ssl = verify_ssl
        # An explicit ca_file wins over the config's nemesis.ca_file; either replaces the system trust store.
        self.ca_file = ca_file or getattr(cfg, "ca_file", None)
        self.connect_timeout = connect_timeout
        self._transport = transport
        self._http: httpx.AsyncClient | None = None
        self._upload_slots = asyncio.Semaphore(4)

    async def __aenter__(self) -> "NemesisClient":
        limits = httpx.Limits(max_connections=10, max_keepalive_connections=5)
        self._http = httpx.AsyncClient(
            # A Nemesis API token (nem_...): the server reads the caller, their role and projects from it
            headers={"Authorization": f"Bearer {self.cfg.credential.token}"},
            verify=httpx_verify(self.verify_ssl, self.ca_file),
            timeout=httpx.Timeout(
                self.connect_timeout, connect=self.connect_timeout, read=520.0, write=520.0, pool=self.connect_timeout
            ),
            limits=limits,
            transport=self._transport,
        )
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if self._http is not None:
            client, self._http = self._http, None
            await client.aclose()

    @property
    def http(self) -> httpx.AsyncClient:
        if self._http is None:
            raise RuntimeError("NemesisClient must be used inside 'async with'")
        return self._http

    def _ensure_open(self) -> None:
        if self._http is None:
            raise RuntimeError("NemesisClient must be used inside 'async with'")

    def create_file_metadata(
        self, path: str, agent_id: str, project_id: UUID, source: str = UNKNOWN_SOURCE
    ) -> FileMetadata:
        return FileMetadata(
            agent_id=agent_id,
            source=source,
            project_id=project_id,
            timestamp=datetime.now(UTC),
            path=path,
        )

    async def _request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        for attempt in range(3):
            try:
                return await self.http.request(method, url, **kwargs)
            except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
                # An untrusted certificate stays untrusted: don't try again
                if attempt == 2 or is_tls_error(exc):
                    raise
                logger.warning(
                    "Nemesis %s connection failed; retrying in %s second(s) (%s/3)", method, attempt + 1, attempt + 2
                )
                await asyncio.sleep(attempt + 1)
        raise AssertionError("unreachable")

    async def post_file(
        self, file: BinaryIO | str | Path, metadata: FileMetadata
    ) -> FileWithMetadataResponse | ErrorResponse:
        self._ensure_open()
        if not metadata:
            raise ValueError("File metadata is required")
        owned = isinstance(file, (str, Path))
        stream: BinaryIO | None = None
        try:
            if owned:
                # Blocking checks and open on purpose: three syscalls on a local file, while httpx reads the stream
                # synchronously (in 64 KB pieces) during the upload anyway
                path = Path(file)
                if not path.exists():  # noqa: ASYNC240
                    raise FileNotFoundError(f"File not found: {path}")
                if not os.access(path, os.R_OK):
                    raise PermissionError(f"No read permission for {path}")
                stream = path.open("rb")  # noqa: ASYNC230
            else:
                stream = file
            async with self._upload_slots:
                response = await self._request(
                    "POST",
                    f"{self.cfg.url}/api/files",
                    files={
                        "file": ("file", stream, "application/octet-stream"),
                        "metadata": (None, metadata.model_dump_json(), "application/json"),
                    },
                    timeout=httpx.Timeout(520.0, connect=self.connect_timeout, pool=self.connect_timeout),
                )
            if response.status_code != 200:
                return ErrorResponse(detail=f"Error uploading file to Nemesis: {describe_status(response)}")
            return FileWithMetadataResponse(**response.json())
        except asyncio.CancelledError:
            raise
        except (FileNotFoundError, PermissionError) as exc:
            logger.exception("File access error uploading to Nemesis: %s", type(exc).__name__)
            return ErrorResponse(detail=str(exc))
        except Exception as exc:
            logger.exception("Upload request to Nemesis failed: %s", type(exc).__name__)
            return ErrorResponse(detail=f"Upload failed: {exc}")
        finally:
            if owned and stream is not None:
                stream.close()

    async def get_projects(self, path: str) -> Any:
        """The project list Nemesis answers at ``path`` (``/api/projects``, optionally with ``?name=``)."""
        self._ensure_open()
        response = await self._request("GET", f"{self.cfg.url}{path}")
        if response.status_code != 200:
            return ErrorResponse(detail=describe_status(response))
        return response.json()

    async def get_health(self, timeout: float = 10) -> HealthResponse | ErrorResponse:  # noqa: ASYNC109  # httpx timeout
        self._ensure_open()
        try:
            request_timeout = httpx.Timeout(timeout)
            response = await self._request("GET", f"{self.cfg.url}/api/system/upload-health", timeout=request_timeout)
            if response.status_code != 200:
                return ErrorResponse(detail=f"Error getting health status: {_status_reason(response)}")
            return HealthResponse(**response.json())
        except asyncio.CancelledError:
            raise
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
            # The fix is in the message; a traceback adds nothing
            return ErrorResponse(detail=connection_error_message(self.cfg.url, exc, CONNECTOR_TLS_FIX))
        except Exception as exc:
            logger.exception("Health request to Nemesis failed: %s", type(exc).__name__)
            return ErrorResponse(detail=f"Error getting health status: {exc}")

    async def get_api_info(self) -> APIInfo | ErrorResponse:
        self._ensure_open()
        try:
            response = await self._request("GET", f"{self.cfg.url}/api/")
            return (
                APIInfo(**response.json())
                if response.status_code == 200
                else ErrorResponse(detail=f"Error getting API info: {response.status_code}")
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            return ErrorResponse(detail=f"Error getting API info: {exc}")
