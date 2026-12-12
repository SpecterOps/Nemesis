import asyncio
import concurrent.futures
import json
import ntpath
import os
import posixpath
import re
import shutil
import tempfile
import threading
import zipfile
from collections.abc import Callable
from datetime import UTC, date, datetime
from pathlib import Path
from typing import IO, Any
from urllib.parse import urlparse
from uuid import UUID

import psycopg
import pytsk3
from common.data_issues import DataIssueKind, log_data_issue
from common.db import get_postgres_connection_str
from common.file_details import tsk_meta_details, zip_member_details
from common.helpers import get_drive_from_path
from common.logger import get_logger
from common.models import File as FileModel
from common.models2.api import (
    MAX_AGENT_ID_LENGTH,
    MAX_PROJECT_LENGTH,
    MAX_SOURCE_LENGTH,
    UNKNOWN_SOURCE,
    FileFilters,
    ensure_utc_datetime,
    is_known_source,
)
from common.projects import parse_project_id
from common.queues import FILES_NEW_FILE_TOPIC, FILES_PUBSUB
from common.scratch import project_scratch_dir
from common.storage import StorageS3
from dapr.aio.clients import DaprClient
from fastapi import HTTPException
from web_api.settings import get_settings

logger = get_logger(__name__)

# Dapr state store name for container processing
DAPR_STORE_NAME = "container_processing"

MOUNTED_CONTAINER_PATH = get_settings().mounted_container_path

# Column limits for container_processing (infra/postgres/01-schema.sql)
CONTAINER_METADATA_MAX_LENGTHS = {
    "agent_id": MAX_AGENT_ID_LENGTH,
    "project": MAX_PROJECT_LENGTH,  # a drop folder's config names its project (container_monitor resolves it)
    "source": MAX_SOURCE_LENGTH,
}
ORIGINAL_FILENAME_MAX_LENGTH = 255
REQUIRED_CONTAINER_METADATA_FIELDS = ("agent_id",)

# Chunk size used when copying extracted file content to temp files
EXTRACT_CHUNK_SIZE = 1024 * 1024

# Extracted members uploaded and published at once. The extraction thread writes the next member's temp file while
# these upload and waits while all are busy, so at most this many temp files (plus the one being written) exist.
MAX_PARALLEL_MEMBER_UPLOADS = 4


class ContainerMetadataError(ValueError):
    """Raised when container metadata is invalid (wrong type, missing, or too long)."""


class ExtractionCancelled(BaseException):
    """Stops the extraction thread once the coroutine waiting for it was cancelled (a BaseException, so the
    per-member `except Exception` handlers don't swallow it)."""


class ContainerExtractionError(Exception):
    """Raised when a container cannot be extracted at all (e.g. no readable filesystem)."""


def coerce_metadata_value(field: str, value: Any, required: bool = False) -> str | None:
    """Coerce a scalar metadata value (e.g. a YAML int like `project: 2024`) to str.

    Raises ContainerMetadataError for missing required values, non-scalar values
    (lists/dicts), booleans (usually a YAML ambiguity such as `project: yes`), and
    values exceeding the container_processing column limit.
    """
    if value is None:
        if required:
            raise ContainerMetadataError(f"Container metadata field '{field}' is required")
        return None

    if isinstance(value, bool):
        raise ContainerMetadataError(
            f"Container metadata field '{field}' must be a string, got boolean {value!r} (quote it in the config)"
        )
    if isinstance(value, str):
        coerced = value
    elif isinstance(value, int | float | date):
        coerced = value.isoformat() if isinstance(value, date) else str(value)
    else:
        raise ContainerMetadataError(f"Container metadata field '{field}' must be a string, got {type(value).__name__}")

    if required and not coerced.strip():
        raise ContainerMetadataError(f"Container metadata field '{field}' must not be empty")

    max_len = CONTAINER_METADATA_MAX_LENGTHS.get(field)
    if max_len is not None and len(coerced) > max_len:
        raise ContainerMetadataError(
            f"Container metadata field '{field}' is too long ({len(coerced)} > {max_len} characters)"
        )

    return coerced


def validate_container_metadata(metadata: dict[str, Any]) -> dict[str, Any]:
    """Validate/coerce agent_id, project_id, source and timestamp in-place and return the metadata.

    Rejections are logged as rejected_input data issues and raised as ContainerMetadataError.
    """
    try:
        project_id = parse_project_id(metadata.get("project_id"))
        if project_id is None:
            raise ContainerMetadataError("Container metadata field 'project_id' must be a project's id")
        metadata["project_id"] = project_id
        for field in CONTAINER_METADATA_MAX_LENGTHS:
            if field in metadata or field in REQUIRED_CONTAINER_METADATA_FIELDS:
                metadata[field] = coerce_metadata_value(
                    field, metadata.get(field), required=field in REQUIRED_CONTAINER_METADATA_FIELDS
                )
        if metadata.get("timestamp") is not None:
            metadata["timestamp"] = _parse_timestamp("timestamp", metadata["timestamp"]).isoformat()
        if metadata.get("source") is None:
            # An omitted source means "origin unknown" (see common.models2.api.UNKNOWN_SOURCE)
            metadata["source"] = UNKNOWN_SOURCE
    except ContainerMetadataError as e:
        log_data_issue(DataIssueKind.REJECTED_INPUT, field="container_metadata", reason=str(e))
        raise
    return metadata


def _is_valid_uri(uri: str) -> bool:
    try:
        result = urlparse(uri)
        return all([result.scheme, result.netloc])
    except Exception:
        return False


def normalize_container_path(path: str) -> str:
    """Normalize a container path the same way web_api.main.normalize_path does for /files uploads.

    Backslashes become forward slashes and Windows drive paths become "/C:/...", so that
    `posixpath.dirname` works and extracted member paths line up with uploaded file paths.
    """
    if not path or _is_valid_uri(path):
        return path

    if ntpath.isabs(path):
        path = ntpath.abspath(path)

    path = path.replace("\\", "/")

    drive = get_drive_from_path(path)
    if drive is not None and len(drive) == 2 and drive[1] == ":":
        path = "/" + path

    return path


def _parse_timestamp(field: str, value: Any) -> datetime:
    """Parse a container timestamp into aware UTC; values without a timezone are rejected."""
    try:
        return ensure_utc_datetime(value)
    except ValueError as e:
        raise ContainerMetadataError(f"Container metadata field '{field}' {e}") from e


class ContainerStatus:
    """Container processing status enumeration"""

    SUBMITTED = "submitted"
    PROCESSING = "processing"
    EXTRACTING = "extracting"
    EXTRACTED = "extracted"
    WORKFLOWS_COMPLETE = "workflows_complete"
    FAILED = "failed"


class ContainerType:
    """Supported container types"""

    ZIP = "zip"
    DD_IMAGE = "dd_image"


class ContainerProgress:
    """In-memory progress tracking for container processing"""

    def __init__(self):
        self._progress: dict[UUID, dict[str, Any]] = {}
        # Members of one container are published from several threads at once
        self._lock = threading.Lock()

    def initialize(self, container_id: UUID, total_files: int, total_bytes: int):
        """Initialize progress tracking for a container"""
        self._progress[container_id] = {
            "total_files": total_files,
            "total_bytes": total_bytes,
            "processed_files": 0,
            "processed_bytes": 0,
            "current_file": None,
            "started_at": datetime.now(UTC),
        }

    def update_file_progress(self, container_id: UUID, filename: str, file_size: int):
        """Update progress for a processed file"""
        with self._lock:
            progress = self._progress.get(container_id)
            if progress is not None:
                progress["processed_files"] += 1
                progress["processed_bytes"] += file_size
                progress["current_file"] = filename

    def get_progress(self, container_id: UUID) -> dict[str, Any] | None:
        """Get current progress for a container"""
        return self._progress.get(container_id)

    def cleanup(self, container_id: UUID):
        """Clean up progress tracking for completed container"""
        self._progress.pop(container_id, None)

    def get_container_info(self, container_id: UUID) -> dict[str, Any] | None:
        """Get container info including originating container ID"""
        return self._progress.get(container_id, {}).get("container_info")

    def set_container_info(self, container_id: UUID, container_info: dict[str, Any]):
        """Set container info for tracking"""
        if container_id in self._progress:
            self._progress[container_id]["container_info"] = container_info


class BaseContainerExtractor:
    """Base class for container extractors"""

    def __init__(self, storage: StorageS3, dapr_client: DaprClient, progress_tracker: ContainerProgress):
        self.storage = storage
        self.dapr_client = dapr_client
        self.progress_tracker = progress_tracker
        self.container_id: UUID | None = None
        self.file_metadata: dict[str, Any] | None = None
        self.file_filter = FilePathFilter()
        self.filter_stats = {"files_processed": 0, "files_skipped_by_filter": 0, "files_skipped_by_error": 0}
        # Counted from the extraction thread and from the member uploads at the same time
        self._stats_lock = threading.Lock()
        # Hand-off from the extraction thread to the event loop running extract_and_process
        self._loop: asyncio.AbstractEventLoop | None = None
        self._slots = threading.BoundedSemaphore(MAX_PARALLEL_MEMBER_UPLOADS)
        self._abort = threading.Event()
        self._pending: list[concurrent.futures.Future[bool]] = []
        # Where members are written before upload: the project's scratch directory (set by extract_and_process)
        self._scratch_dir: str | None = None

    def _count(self, stat: str) -> None:
        with self._stats_lock:
            self.filter_stats[stat] += 1

    def set_container_info(self, container_id: UUID, file_metadata: dict[str, Any]):
        """Set container processing information.

        Raises ContainerMetadataError if agent_id/project_id/source are missing, of the wrong type,
        or too long, so that a bad config fails up front instead of every extracted file failing.
        """
        validate_container_metadata(file_metadata)
        if not is_known_source(file_metadata["source"]):
            log_data_issue(
                DataIssueKind.SOURCE_DEFAULTED,
                field="container_processing.source",
                object_id=container_id,
            )

        self.container_id = container_id
        self.file_metadata = file_metadata

        # Normalize the container path (Windows paths -> "/C:/..."), matching /files uploads
        if self.file_metadata.get("path"):
            self.file_metadata["path"] = normalize_container_path(str(self.file_metadata["path"]))

        # Handle timestamp - use current UTC time if not provided
        if self.file_metadata.get("timestamp") is None:
            current_utc = datetime.now(UTC)
            self.file_metadata["timestamp"] = current_utc.isoformat()

        # Initialize file filter if provided
        filters = file_metadata.get("file_filters")
        if filters:
            if isinstance(filters, dict):
                filters = FileFilters(**filters)
            self.file_filter = FilePathFilter(filters)

            logger.info(
                "File filters configured for container",
                container_id=container_id,
                filter_stats=self.file_filter.get_filter_stats(),
            )
        else:
            self.file_filter = FilePathFilter()  # No filters

    def should_process_file(self, file_path: str, record_skip: bool = True) -> bool:
        """Check if a file should be processed based on filters.

        `record_skip=False` is used by the estimate pass so files are not counted twice in
        files_skipped_by_filter (once while estimating and again while extracting).
        """
        should_include = self.file_filter.should_include_file(file_path)

        if not should_include and record_skip:
            self._count("files_skipped_by_filter")

        return should_include

    def container_member_path(self, member_path: str) -> str:
        """Build the real path of a file extracted from this container."""
        if self.file_metadata is None:
            raise RuntimeError("file_metadata must be set via set_container_info before building paths")
        base_dir = posixpath.dirname(str(self.file_metadata.get("path", "")))
        member_path = member_path.replace("\\", "/")
        # Relative to the mounted folder (no leading "/")
        return posixpath.join(base_dir, member_path).removeprefix(f"{MOUNTED_CONTAINER_PATH}/")

    async def publish_file_message(
        self, file_size: int, object_id: UUID, real_path: str, details: dict[str, Any] | None = None
    ):
        """Publish file message to the message bus.

        ``details`` carries the member's times and ownership from the container (see common.file_details).
        """
        if self.file_metadata is None or self.container_id is None:
            raise RuntimeError("container_id and file_metadata must be set via set_container_info before publishing")
        file_message = FileModel(
            object_id=object_id,
            agent_id=self.file_metadata["agent_id"],
            project_id=self.file_metadata["project_id"],
            source=self.file_metadata["source"],
            timestamp=self.file_metadata["timestamp"],
            path=real_path,
            originating_object_id=self.file_metadata.get("originating_object_id"),
            nesting_level=(self.file_metadata.get("nesting_level", 0) + 1),
            originating_container_id=self.container_id,
            **(details or {}),
        )

        data = json.dumps(file_message.model_dump(exclude_unset=True, mode="json"))
        await self.dapr_client.publish_event(
            pubsub_name=FILES_PUBSUB,
            topic_name=FILES_NEW_FILE_TOPIC,
            data=data,
            data_content_type="application/json",
        )

        # Update progress and stats
        self.progress_tracker.update_file_progress(self.container_id, os.path.basename(real_path), file_size)
        self._count("files_processed")

        logger.info(
            "Published file message for extracted file",
            container_id=self.container_id,
            object_id=object_id,
        )

    async def extract_and_process(self, container_file_path: Path) -> int:
        """Extract the container and store each member; returns the number of files uploaded and published.

        Reading the container (zipfile / pytsk3) blocks, so it runs on a worker thread that writes each member to a
        temp file and hands it to this event loop, where up to MAX_PARALLEL_MEMBER_UPLOADS members are uploaded and
        published at once while extraction carries on.
        """
        self._loop = asyncio.get_running_loop()
        self._abort.clear()
        self._pending = []
        # The project's key, asked for once up front: a project that takes no data stops the extraction here
        assert self.file_metadata is not None
        key = await self.storage.keyring.get(self.file_metadata["project_id"], write=True)
        self._scratch_dir = str(project_scratch_dir(key.project_id))
        try:
            await asyncio.to_thread(self._extract, container_file_path)
        except Exception:
            # Extraction failed part way: members already handed off are still stored (and their temp files removed)
            await self._wait_for_members()
            raise
        except BaseException:
            # Cancelled: stop the extraction thread at its next member and drop the members not stored yet
            self._abort.set()
            for future in self._pending:
                future.cancel()
            raise
        stored = await self._wait_for_members()

        logger.info("Container extraction completed", container_id=self.container_id, stats=self.get_processing_stats())
        return stored

    async def _wait_for_members(self) -> int:
        """Wait for every member handed off so far; returns how many were stored."""
        pending, self._pending = self._pending, []
        return sum(await asyncio.gather(*(asyncio.wrap_future(future) for future in pending)))

    def _extract_member(
        self, write_content: Callable[[IO[bytes]], None], real_path: str, details: dict[str, Any] | None = None
    ) -> None:
        """(extraction thread) Write one member to a temp file and hand it to the event loop to upload and publish
        (_store_member, which owns the temp file from then on). Waits while MAX_PARALLEL_MEMBER_UPLOADS are in flight.
        """
        temp_path: str | None = None
        try:
            with tempfile.NamedTemporaryFile(dir=self._scratch_dir, delete=False) as temp_extracted:
                temp_path = temp_extracted.name
                write_content(temp_extracted)
            self._hand_off(temp_path, os.path.getsize(temp_path), real_path, details)
        except BaseException:
            if temp_path is not None:
                _remove_temp_file(temp_path)
            raise

    def _hand_off(self, temp_path: str, file_size: int, real_path: str, details: dict[str, Any] | None) -> None:
        loop = self._loop
        if loop is None:
            raise RuntimeError("members are only handed off while extract_and_process runs")
        while not self._slots.acquire(timeout=0.5):
            if self._abort.is_set():
                raise ExtractionCancelled
        if self._abort.is_set():
            self._slots.release()
            raise ExtractionCancelled
        try:
            future = asyncio.run_coroutine_threadsafe(
                self._store_member(temp_path, file_size, real_path, details), loop
            )
        except BaseException:
            self._slots.release()
            raise

        def done(future: concurrent.futures.Future[bool]) -> None:
            self._slots.release()
            if future.cancelled():  # possibly before _store_member started, so its cleanup never ran
                _remove_temp_file(temp_path)

        future.add_done_callback(done)
        self._pending.append(future)

    async def _store_member(
        self, temp_path: str, file_size: int, real_path: str, details: dict[str, Any] | None
    ) -> bool:
        """(event loop) Upload one extracted member and publish its file message; False (counted as an error) if
        either fails. The temp file is always removed. If publishing fails after the upload succeeded, the uploaded
        object is deleted (best-effort) so it is not orphaned in storage.
        """
        try:
            assert self.file_metadata is not None
            project_id = self.file_metadata["project_id"]
            object_id = await self.storage.upload_file(temp_path, project_id=project_id)
            try:
                await self.publish_file_message(file_size, object_id, real_path, details)
            except Exception:
                try:
                    deleted = await self.storage.delete_object(object_id, project_id=project_id)
                except Exception as delete_error:
                    deleted, error = False, type(delete_error).__name__
                else:
                    error = None
                if deleted:
                    logger.info(
                        "Deleted uploaded object after publish failure",
                        container_id=self.container_id,
                        object_id=object_id,
                    )
                else:
                    logger.warning(
                        "Failed to delete orphaned object after publish failure",
                        container_id=self.container_id,
                        object_id=object_id,
                        error=error,
                    )
                raise
            return True
        except Exception as e:
            logger.warning(f"Error processing an extracted file: {type(e).__name__}", container_id=self.container_id)
            self._count("files_skipped_by_error")
            return False
        finally:
            await asyncio.to_thread(_remove_temp_file, temp_path)

    def get_processing_stats(self) -> dict:
        """Get processing statistics including filter stats"""
        return {
            **self.filter_stats,
            "filter_config": self.file_filter.get_filter_stats() if self.file_filter else {"filters_enabled": False},
        }

    def _extract(self, container_file_path: Path) -> None:
        """(extraction thread) Read the container and pass each member to _extract_member."""
        raise NotImplementedError("Subclasses must implement _extract")

    def estimate_container_contents(self, container_file_path: Path) -> tuple[int, int]:
        """Estimate number of files and total size. Returns (file_count, total_size)."""
        raise NotImplementedError("Subclasses must implement estimate_container_contents")


def _remove_temp_file(path: str) -> None:
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    except Exception as cleanup_error:
        logger.warning(f"Error removing a temporary file: {type(cleanup_error).__name__}")


class FilePathFilter:
    """Handles file path filtering with glob and regex patterns"""

    def __init__(self, filters: FileFilters | None = None):
        self.filters = filters
        self.compiled_regex_include_patterns = []
        self.compiled_regex_exclude_patterns = []

        if filters:
            self._compile_regex_patterns()

    def _compile_regex_patterns(self):
        """Pre-compile regex patterns for performance (only used when pattern_type is 'regex')"""
        if not self.filters or self.filters.pattern_type != "regex":
            return

        if self.filters.include:
            self.compiled_regex_include_patterns = [
                re.compile(pattern, re.IGNORECASE) for pattern in self.filters.include
            ]
        if self.filters.exclude:
            self.compiled_regex_exclude_patterns = [
                re.compile(pattern, re.IGNORECASE) for pattern in self.filters.exclude
            ]

    def normalize_path(self, path: str) -> str:
        """Normalize path separators and format for consistent matching"""
        # Convert backslashes to forward slashes
        normalized = path.replace("\\", "/")

        return normalized

    def _matches_glob_pattern(self, normalized_path: str, pattern: str) -> bool:
        """Check if path matches a glob pattern using glob.fnmatch.filter"""
        return Path(normalized_path).match(pattern)

    def _matches_glob_patterns(self, normalized_path: str, patterns: list[str]) -> bool:
        """Check if path matches any glob pattern in the list"""
        for pattern in patterns:
            if self._matches_glob_pattern(normalized_path, pattern):
                return True
        return False

    def _matches_regex_patterns(self, normalized_path: str, compiled_patterns: list[re.Pattern]) -> bool:
        """Check if path matches any compiled regex pattern"""
        for pattern in compiled_patterns:
            if pattern.search(normalized_path):
                return True
        return False

    def should_include_file(self, file_path: str) -> bool:
        """
        Determine if a file should be included based on include/exclude patterns.

        Logic based on which patterns are provided:

        1. No filters: Include everything
        2. Only include patterns: Only include files matching include patterns (allowlist mode)
        3. Only exclude patterns: Include everything except files matching exclude patterns (blocklist mode)
        4. Both include and exclude: Include everything, apply excludes, then re-include matches from include patterns (exception mode)

        This creates a natural hierarchy where include patterns act as exceptions to exclusions when both are present.

        Args:
            file_path: The file path to check

        Returns:
            bool: True if file should be included, False if it should be skipped
        """
        if not self.filters:
            return True

        normalized_path = self.normalize_path(file_path)

        include_patterns = self.filters.include or []
        exclude_patterns = self.filters.exclude or []
        has_include_patterns = len(include_patterns) > 0
        has_exclude_patterns = len(exclude_patterns) > 0

        # Check if file matches include patterns
        include_match = False
        if has_include_patterns:
            if self.filters.pattern_type == "glob":
                include_match = self._matches_glob_patterns(normalized_path, include_patterns)
            else:  # regex
                include_match = self._matches_regex_patterns(normalized_path, self.compiled_regex_include_patterns)

        # Check if file matches exclude patterns
        exclude_match = False
        if has_exclude_patterns:
            if self.filters.pattern_type == "glob":
                exclude_match = self._matches_glob_patterns(normalized_path, exclude_patterns)
            else:  # regex
                exclude_match = self._matches_regex_patterns(normalized_path, self.compiled_regex_exclude_patterns)

        # Apply logic based on which patterns are present
        if has_include_patterns and has_exclude_patterns:
            # Both present: include all, apply excludes, then re-include matches from include (exception mode)
            if include_match:
                return True  # Include pattern acts as exception to exclude
            else:
                return not exclude_match  # Normal exclude logic

        elif has_include_patterns and not has_exclude_patterns:
            # Only include patterns: allowlist mode
            return include_match

        elif has_exclude_patterns and not has_include_patterns:
            # Only exclude patterns: blocklist mode
            return not exclude_match

        else:
            # No patterns (shouldn't reach here due to early return, but for completeness)
            return True

    def get_filter_stats(self) -> dict:
        """Counts of the configured filters, for logs (the patterns themselves can name paths: never logged)"""
        if not self.filters:
            return {"filters_enabled": False}

        return {
            "filters_enabled": True,
            "pattern_type": self.filters.pattern_type,
            "include_patterns_count": len(self.filters.include) if self.filters.include else 0,
            "exclude_patterns_count": len(self.filters.exclude) if self.filters.exclude else 0,
            "compiled_regex_include_count": len(self.compiled_regex_include_patterns),
            "compiled_regex_exclude_count": len(self.compiled_regex_exclude_patterns),
        }


class ZipContainerExtractor(BaseContainerExtractor):
    """ZIP file extractor that processes files sequentially with filtering"""

    def estimate_container_contents(self, container_file_path: Path) -> tuple[int, int]:
        """Estimate ZIP contents with filtering"""
        try:
            with zipfile.ZipFile(container_file_path, "r") as zip_ref:
                file_count = 0
                total_size = 0

                for info in zip_ref.infolist():
                    if info.is_dir():
                        continue

                    # Security checks (same as extraction)
                    if info.filename.startswith("/") or ".." in info.filename:
                        continue

                    if len(os.path.basename(info.filename)) > 255:
                        continue

                    # Apply file filters (don't record skips; extraction records them)
                    if not self.should_process_file(info.filename, record_skip=False):
                        continue

                    file_count += 1
                    total_size += info.file_size

                return file_count, total_size
        except Exception as e:
            logger.warning(f"Error estimating ZIP contents: {type(e).__name__}")
            return 0, 0

    def _extract(self, container_file_path: Path) -> None:
        """Extract ZIP file and process each file individually with filtering"""
        if self.file_metadata is None:
            raise RuntimeError("file_metadata must be set via set_container_info before extraction")
        zip_times_assumed_utc = 0

        try:
            with zipfile.ZipFile(container_file_path, "r") as zip_ref:
                for info in zip_ref.infolist():
                    if info.is_dir():
                        continue

                    # Security checks
                    if info.filename.startswith("/") or ".." in info.filename:
                        logger.warning("Skipping a member with an unsafe path", container_id=self.container_id)
                        self._count("files_skipped_by_error")
                        continue

                    if len(os.path.basename(info.filename)) > 255:
                        logger.warning("Skipping a member whose name is too long", container_id=self.container_id)
                        self._count("files_skipped_by_error")
                        continue

                    # Apply file filters
                    if not self.should_process_file(info.filename):
                        continue  # Skip this file due to filter

                    try:

                        def write_member(dest: IO[bytes], info: zipfile.ZipInfo = info) -> None:
                            with zip_ref.open(info) as src:
                                shutil.copyfileobj(src, dest, EXTRACT_CHUNK_SIZE)

                        real_path = self.container_member_path(info.filename)
                        self._extract_member(write_member, real_path, zip_member_details(info))
                        zip_times_assumed_utc += 1

                    except Exception as e:
                        logger.warning(f"Error processing a member: {type(e).__name__}", container_id=self.container_id)
                        self._count("files_skipped_by_error")

        except zipfile.BadZipFile as e:
            logger.exception(f"Error extracting ZIP file: {type(e).__name__}")
            raise ContainerExtractionError(f"Could not read ZIP file: {e}") from e
        except Exception as e:
            logger.exception(f"Error extracting ZIP file: {type(e).__name__}")
            raise

        if zip_times_assumed_utc:
            # ZIP records local wall-clock times with no timezone; they were stored as UTC
            log_data_issue(
                DataIssueKind.FILE_TIME_ASSUMED_UTC,
                field="files.file_modification_time",
                container_id=str(self.container_id),
                files=zip_times_assumed_utc,
            )


class DDImageContainerExtractor(BaseContainerExtractor):
    """DD disk image extractor that processes files from filesystem structures"""

    @staticmethod
    def _is_allocated_partition(part: Any) -> bool:
        flags: Any = getattr(part, "flags", None)
        try:
            return bool(int(flags) & int(pytsk3.TSK_VS_PART_FLAG_ALLOC))
        except (TypeError, ValueError):
            return flags == pytsk3.TSK_VS_PART_FLAG_ALLOC

    def _open_filesystems(self, img_info: pytsk3.Img_Info) -> list[tuple[str, pytsk3.FS_Info]]:
        """Open every readable filesystem in the image.

        Tries a filesystem at offset 0 first (a bare partition/volume image). If that fails,
        parses the partition table (MBR/GPT/...) with pytsk3.Volume_Info and opens the filesystem
        of each allocated partition at `part.start * block_size`.

        Returns a list of (path_prefix, fs_info). path_prefix is "" when there is a single
        filesystem, otherwise "partition<addr>" so files from different partitions don't collide.

        Raises ContainerExtractionError when no filesystem can be opened.
        """
        try:
            return [("", pytsk3.FS_Info(img_info, offset=0))]
        except Exception as e:
            fs_error = e
            logger.info(
                "No filesystem at offset 0, trying partition table",
                container_id=self.container_id,
                error=type(e).__name__,
            )

        try:
            volume = pytsk3.Volume_Info(img_info)
        except Exception as vol_error:
            raise ContainerExtractionError(
                f"Could not open a filesystem at offset 0 ({fs_error}) or parse a partition table ({vol_error})"
            ) from vol_error

        block_size = volume.info.block_size
        filesystems: list[tuple[str, pytsk3.FS_Info]] = []
        for part in volume:
            if not self._is_allocated_partition(part):
                continue
            offset = part.start * block_size
            try:
                fs_info = pytsk3.FS_Info(img_info, offset=offset)
            except Exception as e:
                logger.info(
                    "Could not open filesystem in partition",
                    container_id=self.container_id,
                    partition=part.addr,
                    description=getattr(part, "desc", b""),
                    offset=offset,
                    error=type(e).__name__,
                )
                continue
            filesystems.append((f"partition{part.addr}", fs_info))

        if not filesystems:
            raise ContainerExtractionError(
                f"No readable filesystem found at offset 0 ({fs_error}) or in any allocated partition"
            )

        if len(filesystems) == 1:
            return [("", filesystems[0][1])]
        return filesystems

    def estimate_container_contents(self, container_file_path: Path) -> tuple[int, int]:
        """Estimate DD image contents by parsing filesystem with filtering"""
        try:
            # Open the image file directly
            img_info = pytsk3.Img_Info(str(container_file_path))

            try:
                filesystems = self._open_filesystems(img_info)
            except ContainerExtractionError as e:
                logger.warning(f"Could not parse filesystem, will return 0 estimates: {type(e).__name__}")
                return 0, 0

            # Walk the filesystem to count files and calculate size
            file_count = 0
            total_size = 0

            def walk_directory(directory, path="", stack=None):
                """Recursively walk directory to count files with filtering"""
                nonlocal file_count, total_size

                if stack is None:
                    stack = []

                for entry in directory:
                    # Skip . and .. entries
                    if entry.info.name.name in [b".", b".."]:
                        continue

                    # Skip if entry doesn't have metadata
                    if not hasattr(entry.info.meta, "type"):
                        continue

                    try:
                        # Get the file name
                        filename = entry.info.name.name.decode("utf-8", errors="replace")
                        file_path = posixpath.join(path, filename)

                        # If it's a directory, recurse
                        if entry.info.meta.type == pytsk3.TSK_FS_META_TYPE_DIR:
                            try:
                                sub_directory = entry.as_directory()
                                # Prevent infinite loops
                                inode = entry.info.meta.addr
                                if inode not in stack:
                                    walk_directory(sub_directory, file_path, stack + [inode])
                            except Exception:
                                # Some directories might not be accessible
                                logger.debug("Directory not accessible", exc_info=True)
                        # If it's a regular file, count it with filtering
                        elif entry.info.meta.type == pytsk3.TSK_FS_META_TYPE_REG:
                            # Security checks (same as extraction)
                            if file_path.startswith("/") or ".." in file_path:
                                continue

                            if len(os.path.basename(filename)) > 255:
                                continue

                            # Apply file filters (don't record skips; extraction records them)
                            if not self.should_process_file(file_path, record_skip=False):
                                continue

                            # Skip empty files (same as extraction)
                            if entry.info.meta.size == 0:
                                continue

                            file_count += 1
                            if hasattr(entry.info.meta, "size"):
                                total_size += entry.info.meta.size

                    except Exception:
                        # Skip entries that can't be processed
                        logger.debug("Directory entry not processable", exc_info=True)
                        continue

            for _prefix, fs_info in filesystems:
                try:
                    walk_directory(fs_info.open_dir(path="/"))
                except Exception as e:
                    logger.warning(f"Error walking filesystem for estimate: {type(e).__name__}")

            return file_count, total_size

        except Exception as e:
            logger.warning(f"Error estimating DD image contents: {type(e).__name__}")
            return 0, 0

    def _extract(self, container_file_path: Path) -> None:
        """Extract DD image and process each file individually with filtering.

        Raises ContainerExtractionError if no filesystem in the image can be opened or read,
        so callers never treat an unreadable image as successfully processed.
        """
        if self.file_metadata is None:
            raise RuntimeError("file_metadata must be set via set_container_info before extraction")

        try:
            # Open the image file directly
            img_info = pytsk3.Img_Info(str(container_file_path))
        except Exception as e:
            logger.exception(f"Error opening DD image: {type(e).__name__}")
            raise ContainerExtractionError(f"Could not open disk image: {e}") from e

        filesystems = self._open_filesystems(img_info)

        readable_filesystems = 0
        for prefix, fs_info in filesystems:
            try:
                self._process_filesystem(fs_info, img_info, prefix)
                readable_filesystems += 1
            except ContainerExtractionError as e:
                logger.exception(type(e).__name__, container_id=self.container_id, partition=prefix or None)
                self._count("files_skipped_by_error")

        if readable_filesystems == 0:
            raise ContainerExtractionError("Could not read the root directory of any filesystem in the disk image")

    def _process_filesystem(self, fs_info: pytsk3.FS_Info, img_info: pytsk3.Img_Info, path_prefix: str = "") -> None:
        """Process files from a parsed filesystem.

        Raises ContainerExtractionError if the root directory cannot be opened.
        """
        if self.file_metadata is None:
            raise RuntimeError("file_metadata must be set via set_container_info before processing")

        def process_directory(directory, path=""):
            """Recursively process files in directory"""

            for entry in directory:
                # Skip . and .. entries
                if entry.info.name.name in [b".", b".."]:
                    continue

                # Skip if entry doesn't have metadata
                if not hasattr(entry.info.meta, "type"):
                    continue

                try:
                    # Get the file name
                    filename = entry.info.name.name.decode("utf-8", errors="replace")
                    file_path = posixpath.join(path, filename)

                    # If it's a directory, recurse
                    if entry.info.meta.type == pytsk3.TSK_FS_META_TYPE_DIR:
                        try:
                            sub_directory = entry.as_directory()
                            process_directory(sub_directory, file_path)
                        except Exception as e:
                            logger.debug(
                                f"Could not access a directory: {type(e).__name__}", container_id=self.container_id
                            )

                    # If it's a regular file, process it
                    elif entry.info.meta.type == pytsk3.TSK_FS_META_TYPE_REG:
                        # Security checks
                        if file_path.startswith("/") or ".." in file_path:
                            logger.warning("Skipping an entry with an unsafe path", container_id=self.container_id)
                            self._count("files_skipped_by_error")
                            continue

                        if len(os.path.basename(filename)) > 255:
                            logger.warning("Skipping an entry whose name is too long", container_id=self.container_id)
                            self._count("files_skipped_by_error")
                            continue

                        # Apply file filters
                        if not self.should_process_file(file_path):
                            continue

                        # Skip empty files
                        file_size = entry.info.meta.size
                        if file_size == 0:
                            logger.debug("Skipping an empty file", container_id=self.container_id)
                            continue

                        try:

                            def write_entry(dest: IO[bytes], entry=entry, file_size=file_size) -> None:
                                offset = 0
                                while offset < file_size:
                                    chunk = entry.read_random(offset, min(EXTRACT_CHUNK_SIZE, file_size - offset))
                                    if not chunk:
                                        break
                                    dest.write(chunk)
                                    offset += len(chunk)

                            member_path = posixpath.join(path_prefix, file_path) if path_prefix else file_path
                            real_path = self.container_member_path(member_path)
                            self._extract_member(write_entry, real_path, tsk_meta_details(entry.info.meta))

                        except Exception as e:
                            logger.warning(
                                f"Error processing an entry: {type(e).__name__}", container_id=self.container_id
                            )
                            self._count("files_skipped_by_error")

                except Exception as e:
                    logger.warning(f"Error processing entry: {type(e).__name__}")
                    self._count("files_skipped_by_error")

        # Start processing from root
        try:
            root_dir = fs_info.open_dir(path="/")
        except Exception as e:
            raise ContainerExtractionError(f"Error opening root directory: {e}") from e

        process_directory(root_dir)


class LargeContainerProcessor:
    """Main processor for large container files"""

    def __init__(self):
        self.storage = StorageS3()
        self.progress_tracker = ContainerProgress()
        self.extractors = {
            ContainerType.ZIP: ZipContainerExtractor,
            ContainerType.DD_IMAGE: DDImageContainerExtractor,
        }

        # Get postgres connection string from Dapr secrets
        self.postgres_connection_string = get_postgres_connection_str()

    def create_container_record(
        self,
        container_id: UUID,
        container_type: str,
        file_metadata: dict[str, Any],
        estimated_files: int,
        estimated_size: int,
    ) -> None:
        """Create initial container processing record in database"""
        original_filename = file_metadata.get("filename") or posixpath.basename(str(file_metadata.get("path", "")))
        if original_filename and len(original_filename) > ORIGINAL_FILENAME_MAX_LENGTH:
            logger.warning(
                "Truncating container filename to fit container_processing.original_filename",
                container_id=container_id,
                length=len(original_filename),
            )
            original_filename = original_filename[:ORIGINAL_FILENAME_MAX_LENGTH]
        try:
            with psycopg.connect(self.postgres_connection_string) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO container_processing (
                            container_id, container_type, original_filename, original_size,
                            agent_id, source, project_id, status, workflows_total,
                            processing_started_at
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                        (
                            container_id,
                            container_type,
                            original_filename,
                            file_metadata.get("size", 0),
                            file_metadata.get("agent_id"),
                            file_metadata.get("source"),
                            file_metadata.get("project_id"),
                            ContainerStatus.PROCESSING,
                            estimated_files,
                            datetime.now(UTC),
                        ),
                    )
                    conn.commit()

            logger.info(
                "Created container processing record", container_id=container_id, estimated_files=estimated_files
            )
        except Exception as e:
            logger.exception(f"Error creating container record: {type(e).__name__}", container_id=container_id)
            raise

    def update_container_status(self, container_id: UUID, status: str) -> None:
        """Update container status in database

        Args:
            container_id: Container UUID
            status: New status value
        """
        try:
            with psycopg.connect(self.postgres_connection_string) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        UPDATE container_processing
                        SET status = %s
                        WHERE container_id = %s
                    """,
                        (status, container_id),
                    )
                    conn.commit()

            logger.debug("Updated container status", container_id=container_id, status=status)
        except Exception as e:
            logger.exception(f"Error updating container status: {type(e).__name__}", container_id=container_id)

    def mark_container_failed(self, container_id: UUID, error_message: str) -> None:
        """Mark a container as failed and record the error message (best-effort)."""
        try:
            with psycopg.connect(self.postgres_connection_string) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        UPDATE container_processing
                        SET status = %s, error_message = %s, processing_completed_at = %s
                        WHERE container_id = %s
                    """,
                        (ContainerStatus.FAILED, error_message, datetime.now(UTC), container_id),
                    )
                    conn.commit()
        except Exception as e:
            logger.exception(f"Error marking container as failed: {type(e).__name__}", container_id=container_id)

    def record_container_error_message(self, container_id: UUID, error_message: str) -> None:
        """Record an error message for a container without changing its status (best-effort)."""
        try:
            with psycopg.connect(self.postgres_connection_string) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "UPDATE container_processing SET error_message = %s WHERE container_id = %s",
                        (error_message, container_id),
                    )
                    conn.commit()
        except Exception as e:
            logger.exception(f"Error recording container error message: {type(e).__name__}", container_id=container_id)

    def update_container_extraction_progress(
        self, container_id: UUID, total_files_extracted: int, total_bytes_extracted: int
    ) -> None:
        """Update container extraction completion in database (called when extraction is done)

        Args:
            container_id: Container UUID
            total_files_extracted: Final number of files extracted
            total_bytes_extracted: Final number of bytes extracted
        """
        try:
            logger.info(
                "Attempting to update container extraction progress in database",
                container_id=container_id,
                files_extracted=total_files_extracted,
                bytes_extracted=total_bytes_extracted,
                status=ContainerStatus.EXTRACTED,
            )

            with psycopg.connect(self.postgres_connection_string) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        UPDATE container_processing
                        SET total_files_extracted = %s,
                            total_bytes_extracted = %s,
                            status = %s
                        WHERE container_id = %s
                    """,
                        (total_files_extracted, total_bytes_extracted, ContainerStatus.EXTRACTED, container_id),
                    )
                    rows_affected = cur.rowcount
                    conn.commit()

            logger.info(
                "Successfully updated container extraction completion",
                container_id=container_id,
                files_extracted=total_files_extracted,
                bytes_extracted=total_bytes_extracted,
                rows_affected=rows_affected,
            )

            if rows_affected == 0:
                logger.warning(
                    "No rows were updated - container_id may not exist in database", container_id=container_id
                )
            else:
                # Verify the update by reading it back
                with psycopg.connect(self.postgres_connection_string) as conn:
                    with conn.cursor() as cur:
                        cur.execute(
                            """
                            SELECT status, total_files_extracted, total_bytes_extracted
                            FROM container_processing
                            WHERE container_id = %s
                        """,
                            (container_id,),
                        )
                        row = cur.fetchone()
                        if row:
                            logger.info(
                                "Verified database state after update",
                                container_id=container_id,
                                status=row[0],
                                total_files_extracted=row[1],
                                total_bytes_extracted=row[2],
                            )
                        else:
                            logger.error("Container not found in database after update", container_id=container_id)

        except Exception as e:
            logger.exception(
                f"Error updating container extraction progress: {type(e).__name__}",
                container_id=container_id,
                files=total_files_extracted,
                bytes=total_bytes_extracted,
            )

    def update_container_workflow_progress(
        self, container_id: UUID, file_size: int = 0, increment_completed: bool = False, increment_failed: bool = False
    ) -> bool:
        """Update workflow completion progress and return True if all workflows are complete"""
        try:
            with psycopg.connect(self.postgres_connection_string) as conn:
                with conn.cursor() as cur:
                    # Update counters and bytes processed (only for completed workflows)
                    if increment_completed:
                        cur.execute(
                            """
                            UPDATE container_processing
                            SET workflows_completed = workflows_completed + 1,
                                total_bytes_processed = total_bytes_processed + %s
                            WHERE container_id = %s
                        """,
                            (file_size, container_id),
                        )
                    elif increment_failed:
                        cur.execute(
                            """
                            UPDATE container_processing
                            SET workflows_failed = workflows_failed + 1
                            WHERE container_id = %s
                        """,
                            (container_id,),
                        )

                    # Check if all workflows are complete
                    cur.execute(
                        """
                        SELECT workflows_completed, workflows_failed, workflows_total
                        FROM container_processing
                        WHERE container_id = %s
                    """,
                        (container_id,),
                    )

                    row = cur.fetchone()
                    if row:
                        completed, failed, total = row
                        all_complete = (completed + failed) >= total

                        if all_complete:
                            cur.execute(
                                """
                                UPDATE container_processing
                                SET status = %s, processing_completed_at = %s
                                WHERE container_id = %s
                            """,
                                (ContainerStatus.WORKFLOWS_COMPLETE, datetime.now(UTC), container_id),
                            )

                            logger.info(
                                "Container processing completed",
                                container_id=container_id,
                                completed=completed,
                                failed=failed,
                                total=total,
                            )

                        conn.commit()
                        return all_complete

                    conn.commit()
                    return False

        except Exception as e:
            logger.exception(f"Error updating workflow progress: {type(e).__name__}", container_id=container_id)
            return False

    def get_container_status(self, container_id: UUID) -> dict[str, Any] | None:
        """Get container status from database"""
        try:
            with psycopg.connect(self.postgres_connection_string) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT container_id, container_type, status, total_files_extracted,
                               total_bytes_extracted, total_bytes_processed, workflows_completed,
                               workflows_failed, workflows_total, processing_started_at, processing_completed_at
                        FROM container_processing
                        WHERE container_id = %s
                    """,
                        (container_id,),
                    )

                    row = cur.fetchone()
                    if row:
                        return {
                            "container_id": row[0],
                            "container_type": row[1],
                            "status": row[2],
                            "total_files_extracted": row[3],
                            "total_bytes_extracted": row[4],
                            "total_bytes_processed": row[5],
                            "workflows_completed": row[6],
                            "workflows_failed": row[7],
                            "workflows_total": row[8],
                            "processing_started_at": row[9].isoformat() if row[9] else None,
                            "processing_completed_at": row[10].isoformat() if row[10] else None,
                        }
                    return None
        except Exception as e:
            logger.exception(f"Error getting container status: {type(e).__name__}", container_id=container_id)
            return None

    def detect_container_type(self, filename: str, container_file_path: Path) -> str | None:
        """Detect container type from file path"""
        filename_lower = filename.lower()

        # Check ZIP files by extension first
        if filename_lower.endswith(".zip"):
            return ContainerType.ZIP

        # Check disk images by extension - all formats supported by Sleuth Kit
        disk_image_extensions = (
            # Raw disk images
            ".dd",
            ".raw",
            ".img",
            ".image",
            ".bin",
            ".dmg",
            # Forensic formats
            ".e01",
            ".ex01",
            ".l01",
            ".lx01",
            ".ewf",
            ".s01",
        )

        if any(filename_lower.endswith(ext) for ext in disk_image_extensions):
            return ContainerType.DD_IMAGE

        # For unknown extensions, check file content
        try:
            if zipfile.is_zipfile(container_file_path):
                return ContainerType.ZIP
        except Exception as e:
            logger.warning(f"Error detecting container type: {type(e).__name__}")

        return None

    async def process_container_from_path(self, container_id: UUID, file_path: Path, metadata: dict) -> dict[str, Any]:
        """Process a container file from a filesystem path.

        Container reads and database updates run on worker threads; the extracted members are uploaded from the
        calling event loop.

        The returned dict has `success` = True only when at least one file was extracted and no
        file/filesystem errors occurred. Callers must not delete the source container unless
        `success` is True.

        Raises:
            ContainerMetadataError: metadata is invalid (checked before anything is extracted).
            ContainerExtractionError: the container could not be read at all (e.g. no filesystem).
        """
        record_created = False
        try:
            # Detect container type
            container_type = await asyncio.to_thread(
                self.detect_container_type, metadata.get("filename", file_path.name), file_path
            )

            if not container_type:
                raise HTTPException(status_code=400, detail="Unsupported container type")

            # Get appropriate extractor
            extractor_class = self.extractors[container_type]

            # One client per container, on the loop that publishes the members (the monitor runs its own loop)
            async with DaprClient() as dapr_client:
                extractor = extractor_class(self.storage, dapr_client, self.progress_tracker)
                extractor.set_container_info(container_id, metadata)

                # Estimate contents for progress tracking and create database record
                file_count, total_size = await asyncio.to_thread(extractor.estimate_container_contents, file_path)

                logger.debug(f"Estimated container contents: {file_count} files, {total_size} bytes")

                await asyncio.to_thread(
                    self.create_container_record, container_id, container_type, metadata, file_count, total_size
                )
                record_created = True

                # Initialize in-memory progress tracking
                self.progress_tracker.initialize(container_id, file_count, total_size)

                # Store container info for tracking
                self.progress_tracker.set_container_info(container_id, {"container_id": container_id})

                # Update status to EXTRACTING before starting extraction
                await asyncio.to_thread(self.update_container_status, container_id, ContainerStatus.EXTRACTING)

                # Process the container
                processed_files = await extractor.extract_and_process(file_path)

                # Update extraction completion in database with final counts
                progress = self.progress_tracker.get_progress(container_id)

                logger.info(
                    "Extraction complete, updating database",
                    container_id=container_id,
                    processed_files=processed_files,
                    progress_exists=progress is not None,
                )

                if progress:
                    processed_bytes = progress["processed_bytes"]
                    logger.info(
                        "Calling update_container_extraction_progress",
                        container_id=container_id,
                        processed_files=processed_files,
                        processed_bytes=processed_bytes,
                    )
                    await asyncio.to_thread(
                        self.update_container_extraction_progress, container_id, processed_files, processed_bytes
                    )
                else:
                    logger.error(
                        "Progress tracker returned None, cannot update extraction counts",
                        container_id=container_id,
                        processed_files=processed_files,
                    )
                    # Still try to update status to extracted even if we don't have byte counts
                    await asyncio.to_thread(self.update_container_status, container_id, ContainerStatus.EXTRACTED)

                stats = extractor.get_processing_stats()
                files_with_errors = stats.get("files_skipped_by_error", 0)

                error_message = None
                if files_with_errors:
                    error_message = f"{files_with_errors} file(s)/filesystem(s) failed to extract"
                elif processed_files == 0:
                    error_message = "No files were extracted from the container"

                success = error_message is None
                if not success:
                    logger.warning(
                        "Container extraction incomplete",
                        container_id=container_id,
                        processed_files=processed_files,
                        error_message=error_message,
                    )
                    await asyncio.to_thread(self.record_container_error_message, container_id, error_message)

                return {
                    "container_id": container_id,
                    "container_type": container_type,
                    "processed_files": processed_files,
                    "estimated_files": file_count,
                    "estimated_size": total_size,
                    "files_skipped_by_filter": stats.get("files_skipped_by_filter", 0),
                    "files_skipped_by_error": files_with_errors,
                    "status": ContainerStatus.EXTRACTED,
                    "success": success,
                    "error_message": error_message,
                }

        except Exception as e:
            logger.exception(f"Error processing container {container_id}: {type(e).__name__}")
            if record_created:
                await asyncio.to_thread(self.mark_container_failed, container_id, str(e))
            raise

    def get_container_progress(self, container_id: UUID) -> dict[str, Any]:
        """Get processing progress for a container"""
        progress = self.progress_tracker.get_progress(container_id)
        if not progress:
            return {"error": "Container not found or processing not started"}

        total_files = progress["total_files"]
        processed_files = progress["processed_files"]
        total_bytes = progress["total_bytes"]
        processed_bytes = progress["processed_bytes"]

        file_progress = (processed_files / total_files * 100) if total_files > 0 else 0
        byte_progress = (processed_bytes / total_bytes * 100) if total_bytes > 0 else 0

        return {
            "container_id": container_id,
            "progress_percent_files": round(file_progress, 2),
            "progress_percent_bytes": round(byte_progress, 2),
            "processed_files": processed_files,
            "total_files": total_files,
            "processed_bytes": processed_bytes,
            "total_bytes": total_bytes,
            "current_file": progress.get("current_file"),
            "started_at": progress["started_at"].isoformat(),
        }
