import asyncio
import os
import shutil
import threading
import time
import uuid
import zipfile
from pathlib import Path
from queue import Empty, Queue
from typing import Any
from uuid import UUID

import yaml
from common.logger import get_logger
from common.projects import parse_project_id
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer
from web_api.db import get_db_pool
from web_api.large_containers import (
    ContainerExtractionError,
    ContainerMetadataError,
    LargeContainerProcessor,
    coerce_metadata_value,
)
from web_api.settings import get_settings

logger = get_logger(__name__)

MOUNTED_CONTAINER_PATH = get_settings().mounted_container_path
CLEANUP_CONTAINERS_AFTER_PROCESSING = get_settings().cleanup_containers_after_processing
COMPLETED_FOLDER = "completed"
# Containers that could not be fully extracted are moved here instead of being deleted
FAILED_FOLDER = "failed"


def is_container_file(file_path: Path) -> bool:
    """
    Check if a file is a container that can be processed.
    Returns True for ZIP files and formats that can be processed by pytsk3.
    """
    if not file_path.is_file():
        return False

    filename_lower = file_path.name.lower()

    # Check ZIP files by extension first
    if filename_lower.endswith(".zip"):
        try:
            return zipfile.is_zipfile(file_path)
        except Exception:
            return False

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
        return True

    # For unknown extensions, check if it's a ZIP file
    try:
        if zipfile.is_zipfile(file_path):
            return True
    except OSError:
        pass

    return False


def find_config_file(start_path: Path, root_path: Path) -> Path | None:
    """
    Find config.yaml or settings.yaml (or .yml) starting from start_path
    and searching upward until root_path.

    Config format:

        metadata:
            agent_id: agent123
            project: example  # the project's name (any case) or id
            source: server1
        file_filters:
            pattern_type: regex # default of regex
            include:
                - "^(?:[A-Za-z]://|/)?[Ww]indows/[Ss]ystem32/config/"
            exclude:
                - "^(?:[A-Za-z]://|/)?[Ww]indows/"
                - "^(?:[A-Za-z]://|/)?[Pp]rogram [Ff]iles/"
                - "^(?:[A-Za-z]://|/)?[Pp]rogram [Ff]iles \\(x86\\)/"

    """
    current_path = start_path
    config_names = ["config.yaml", "config.yml", "settings.yaml", "settings.yml"]

    while True:
        # Check each possible config file name in the current directory
        for config_name in config_names:
            config_file = current_path / config_name
            if config_file.exists() and config_file.is_file():
                logger.info("Found a container config file")
                return config_file

        # Move up one directory
        parent = current_path.parent

        # Stop if we've reached the root path or can't go up further
        if current_path == root_path or current_path == parent:
            break

        current_path = parent

    logger.info("No container config file found")
    return None


def wait_for_file_stability(file_path: Path, max_wait_seconds: int = (60 * 60), check_interval: float = 20.0) -> bool:
    """
    Wait for a file to be stable (not being written to) before processing.

    Args:
        file_path: Path to the file to monitor
        max_wait_seconds: Maximum time to wait in seconds (default 5 minutes)
        check_interval: How often to check file stability in seconds

    Returns:
        True if file is stable, False if timeout occurred
    """
    if not file_path.exists():
        logger.warning("Container file does not exist")
        return False

    logger.info("Waiting for container file stability")

    start_time = time.time()
    last_size = -1
    last_mtime = -1
    stable_checks = 0
    required_stable_checks = max(3, int(60 / check_interval))  # At least 3 checks, or 60 seconds worth

    while time.time() - start_time < max_wait_seconds:
        try:
            stat = file_path.stat()
            current_size = stat.st_size
            current_mtime = stat.st_mtime

            # Check if file size and modification time haven't changed
            if current_size == last_size and current_mtime == last_mtime:
                stable_checks += 1
                if stable_checks >= required_stable_checks:
                    logger.info(f"Container file is stable after {time.time() - start_time:.1f}s")
                    return True
            else:
                # File changed, reset counter
                stable_checks = 0
                last_size = current_size
                last_mtime = current_mtime
                logger.debug(f"File still changing - size: {current_size}, mtime: {current_mtime}")

            time.sleep(check_interval)

        except Exception as e:
            logger.warning(f"Error checking container file stability: {type(e).__name__}")
            time.sleep(check_interval)

    logger.warning(f"Container file stability timeout after {max_wait_seconds}s")
    return False


def parse_config_file(config_path: Path | None, container_file: Path) -> dict[str, Any]:
    """
    Parse config file and return metadata with defaults.

    Raises ContainerMetadataError if the config file can't be parsed or its metadata has invalid
    types (e.g. a list or boolean). Scalar values such as `project: 2024` are coerced to str.
    A broken config must not silently fall back to defaults, because the container would then
    be ingested under the wrong project (and the source deleted afterwards). `project` is the name
    or id of the project, resolved when the container is picked up (resolve_project).
    """
    metadata = {
        "agent_id": "mounted_container",
        "project": None,
        "source": container_file.stem,  # base filename without extension
        "file_filters": None,
    }

    if not config_path:
        return metadata

    try:
        with open(config_path) as f:
            config = yaml.safe_load(f)
    except Exception as e:
        raise ContainerMetadataError(f"Error parsing config file {config_path}: {e}") from e

    if not config:
        return metadata

    if not isinstance(config, dict):
        raise ContainerMetadataError(f"Config file {config_path} must contain a mapping at the top level")

    # Extract metadata section
    if "metadata" in config:
        meta_section = config["metadata"]
        if meta_section is not None and not isinstance(meta_section, dict):
            raise ContainerMetadataError(f"Config file {config_path}: 'metadata' must be a mapping")
        for field in ("agent_id", "project", "source"):
            if meta_section and field in meta_section:
                try:
                    metadata[field] = coerce_metadata_value(
                        field, meta_section[field], required=field in ("agent_id", "project")
                    )
                except ContainerMetadataError as e:
                    raise ContainerMetadataError(f"Config file {config_path}: {e}") from e

    # Extract file_filters section
    if "file_filters" in config:
        filters = config["file_filters"]
        if filters is not None:
            if not isinstance(filters, dict):
                raise ContainerMetadataError(f"Config file {config_path}: 'file_filters' must be a mapping")
            # Set default pattern_type to 'regex' if not specified
            if "pattern_type" not in filters:
                filters["pattern_type"] = "regex"
        metadata["file_filters"] = filters

    logger.info("Parsed container config")

    return metadata


class ContainerFileHandler(FileSystemEventHandler):
    """Handler for container file events in the monitored directory"""

    def __init__(self, container_queue: Queue, root_path: Path):
        self.container_queue = container_queue
        self.root_path = root_path
        self.completed_path = root_path / COMPLETED_FOLDER
        self.failed_path = root_path / FAILED_FOLDER

    def _should_ignore_path(self, file_path: Path) -> bool:
        """Check if a path should be ignored (e.g., in completed or failed folder)"""
        resolved = file_path.resolve()
        for ignored in (self.completed_path, self.failed_path):
            try:
                resolved.relative_to(ignored.resolve())
                return True
            except ValueError:
                continue
        return False

    def on_created(self, event):
        """Called when a file is created"""
        if not event.is_directory:
            self._handle_file(Path(os.fsdecode(event.src_path)))

    def on_moved(self, event):
        """Called when a file is moved into the monitored directory"""
        if not event.is_directory:
            self._handle_file(Path(os.fsdecode(event.dest_path)))

    def _handle_file(self, file_path: Path):
        """Handle a new or moved file"""
        try:
            # Ignore files in completed folder
            if self._should_ignore_path(file_path):
                logger.debug("Ignoring a file in the completed/failed folder")
                return

            # Small delay to let file creation settle
            time.sleep(0.5)

            # Check if file still exists (could have been moved/deleted quickly)
            if not file_path.exists():
                logger.debug("Container file no longer exists, ignoring it")
                return

            # Check if it's a container file
            if is_container_file(file_path):
                logger.info("New container file detected")

                # Find config file
                config_path = find_config_file(file_path.parent, self.root_path)

                # Parse config and create metadata
                try:
                    metadata = parse_config_file(config_path, file_path)
                except ContainerMetadataError as e:
                    logger.exception(f"Invalid container config, not processing the file: {type(e).__name__}")
                    return

                # Add to processing queue
                self.container_queue.put({"file_path": file_path, "metadata": metadata})
            else:
                logger.debug("Non-container file ignored")

        except Exception as e:
            logger.exception(f"Error handling a container file: {type(e).__name__}")


def resolve_project(project: str | None) -> UUID | None:
    """The id of the project a container's config names, by id or by name (case-insensitively); None when there is
    no such project."""
    if not project:
        return None
    project_id = parse_project_id(project)
    with get_db_pool().connection() as conn:
        if project_id is not None:
            row = conn.execute("SELECT id FROM projects WHERE id = %s", (project_id,)).fetchone()
        else:
            row = conn.execute("SELECT id FROM projects WHERE lower(name) = lower(%s)", (project.strip(),)).fetchone()
    return row[0] if row else None


def _project_folder(project_id: UUID | None) -> str:
    """The folder a project's processed containers are kept in: named by the project's id, so housekeeping's expunge
    can remove them (remove_project_containers) and the folder names no project. "unknown" without a project."""
    return str(project_id) if project_id is not None else "unknown"


def remove_project_containers(project_id: UUID, root: Path | None = None) -> bool:
    """Delete the project's processed containers (completed and failed). Returns True when some are left."""
    root = root or Path(MOUNTED_CONTAINER_PATH)
    left = False
    for folder in (COMPLETED_FOLDER, FAILED_FOLDER):
        path = root / folder / str(project_id)
        shutil.rmtree(path, ignore_errors=True)
        left = left or path.exists()
    return left


class ContainerMonitor:
    """Monitor for container files with background processing"""

    def __init__(self):
        self.mounted_path = Path(MOUNTED_CONTAINER_PATH)
        self.completed_path = self.mounted_path / COMPLETED_FOLDER
        self.failed_path = self.mounted_path / FAILED_FOLDER
        self.container_queue = Queue()
        self.processor = LargeContainerProcessor()
        self.observer = None
        self.processing_thread = None
        self.running = False

        # Ensure completed directory exists
        self.completed_path.mkdir(exist_ok=True)

    def _delete_source_file(self, file_path: Path):
        """Delete a container file after successful processing"""
        try:
            file_path.unlink()
            logger.info("Deleted processed container")
        except Exception as e:
            logger.exception(f"Error deleting a processed container: {type(e).__name__}")

    def _move_to_folder(self, file_path: Path, dest_folder: Path):
        """Move a container file into dest_folder, avoiding name conflicts"""
        try:
            dest_folder.mkdir(parents=True, exist_ok=True)

            dest_path = dest_folder / file_path.name

            # Handle name conflicts by adding a counter
            counter = 1
            while dest_path.exists():
                dest_path = dest_folder / f"{file_path.stem}_{counter}{file_path.suffix}"
                counter += 1

            shutil.move(str(file_path), str(dest_path))
            logger.info("Moved container")

        except Exception as e:
            logger.exception(f"Error moving a container: {type(e).__name__}")

    def _move_to_completed(self, file_path: Path, project_id: UUID | None):
        """Move a container file to the completed folder (its project's folder in it)"""
        self._move_to_folder(file_path, self.completed_path / _project_folder(project_id))

    def _move_to_failed(self, file_path: Path, project_id: UUID | None):
        """Move a container that was not fully extracted to the failed folder (its project's folder in it; never
        delete it)"""
        self._move_to_folder(file_path, self.failed_path / _project_folder(project_id))

    def _process_containers(self):
        """Background thread function to process containers one at a time.

        The thread runs its own event loop for the extraction (its uploads are coroutines), so a large container never
        competes with requests on the API's loop.
        """
        logger.info("Container processing thread started")
        with asyncio.Runner() as runner:
            self._process_queue(runner)
        logger.info("Container processing thread stopped")

    def _process_queue(self, runner: asyncio.Runner):
        while self.running:
            try:
                # Get next container from queue (blocking with timeout)
                try:
                    container_info = self.container_queue.get(timeout=1.0)
                except Empty:  # Raised when the timeout hits
                    continue

                file_path = container_info["file_path"]
                metadata = container_info["metadata"]

                logger.info("Processing a mounted container")
                project_id = None

                try:
                    # Wait for file to be stable before processing
                    if not wait_for_file_stability(file_path):
                        logger.error("Container file stability timeout, skipping it")
                        continue

                    # The config names the project by name or id: resolved now, so a project created after the
                    # container was dropped is found
                    project_id = resolve_project(metadata.get("project"))
                    if project_id is None:
                        logger.error(
                            "The container's config names no existing project, keeping it in the failed folder"
                        )
                        self._move_to_failed(file_path, None)
                        continue

                    # Generate container ID
                    container_id = uuid.uuid4()

                    # Add file information to metadata
                    file_stats = file_path.stat()
                    processing_metadata = {k: v for k, v in metadata.items() if k != "project"}
                    processing_metadata.update(
                        {
                            "project_id": project_id,
                            "filename": file_path.name,
                            "path": str(file_path),
                            "content_type": "application/octet-stream",
                            "size": file_stats.st_size,
                            "source_type": "mounted_monitor",
                        }
                    )

                    # Process the container
                    result = runner.run(
                        self.processor.process_container_from_path(container_id, file_path, processing_metadata)
                    )

                    logger.info(
                        "Container processing completed",
                        container_id=container_id,
                        success=isinstance(result, dict) and result.get("success") is True,
                    )

                    # Only delete the source when extraction fully succeeded; otherwise keep the evidence
                    if not (isinstance(result, dict) and result.get("success") is True):
                        logger.error(
                            "Container was not fully extracted, keeping the source in the failed folder",
                            container_id=container_id,
                        )
                        self._move_to_failed(file_path, project_id)
                    elif CLEANUP_CONTAINERS_AFTER_PROCESSING:
                        self._delete_source_file(file_path)
                    else:
                        self._move_to_completed(file_path, project_id)

                except ContainerExtractionError as e:
                    logger.exception(
                        f"Could not extract container, keeping the source in the failed folder: {type(e).__name__}"
                    )
                    self._move_to_failed(file_path, project_id)

                except Exception as e:
                    logger.exception(f"Error processing a mounted container: {type(e).__name__}")

                finally:
                    self.container_queue.task_done()

            except Exception as e:
                logger.exception(f"Unexpected error in container processing thread: {type(e).__name__}")

    def _scan_existing_files(self):
        """Scan for existing container files on startup"""
        try:
            logger.info("Scanning for existing container files")

            for file_path in self.mounted_path.rglob("*"):
                # Skip files in completed/failed folders
                if any(folder in file_path.parents or file_path == folder for folder in self._ignored_folders()):
                    continue

                # Check if it's a container file
                if is_container_file(file_path):
                    logger.info("Found an existing container file")

                    # Find config file
                    config_path = find_config_file(file_path.parent, self.mounted_path)

                    # Parse config and create metadata
                    try:
                        metadata = parse_config_file(config_path, file_path)
                    except ContainerMetadataError as e:
                        logger.exception(f"Invalid container config, not processing the file: {type(e).__name__}")
                        continue

                    # Add to processing queue
                    self.container_queue.put({"file_path": file_path, "metadata": metadata})

        except Exception as e:
            logger.exception(f"Error scanning existing files: {type(e).__name__}")

    def _ignored_folders(self) -> tuple[Path, Path]:
        return (self.completed_path, self.failed_path)

    def start(self):
        """Start the container monitor"""
        if self.running:
            logger.warning("Container monitor is already running")
            return

        try:
            # Validate mounted path exists
            if not self.mounted_path.exists():
                logger.error("The mounted container folder does not exist")
                return

            logger.info("Starting container monitor")

            self.running = True

            # Start processing thread
            self.processing_thread = threading.Thread(
                target=self._process_containers, daemon=True, name="ContainerProcessor"
            )
            self.processing_thread.start()

            # Scan for existing files
            self._scan_existing_files()

            # Set up file system watcher
            event_handler = ContainerFileHandler(self.container_queue, self.mounted_path)
            self.observer = Observer()
            self.observer.schedule(event_handler, str(self.mounted_path), recursive=True)

            # Start monitoring
            self.observer.start()
            logger.info("Container file monitoring started")

        except Exception as e:
            logger.exception(f"Error starting container monitor: {type(e).__name__}")
            self.stop()

    def stop(self):
        """Stop the container monitor"""
        if not self.running:
            return

        logger.info("Stopping container monitor...")
        self.running = False

        # Stop file system observer
        if self.observer:
            self.observer.stop()
            if self.observer.is_alive():
                self.observer.join()
            self.observer = None

        # Wait for processing thread to finish
        if self.processing_thread and self.processing_thread.is_alive():
            logger.info("Waiting for container processing to complete...")
            self.processing_thread.join(timeout=30)  # Wait up to 30 seconds
            if self.processing_thread.is_alive():
                logger.warning("Container processing thread did not stop cleanly")

        logger.info("Container monitor stopped")

    def get_status(self) -> dict[str, Any]:
        """Get monitor status information"""
        return {
            "running": self.running,
            "mounted_path": str(self.mounted_path),
            "completed_path": str(self.completed_path),
            "failed_path": str(self.failed_path),
            "queue_size": self.container_queue.qsize(),
            "processing_thread_alive": self.processing_thread.is_alive() if self.processing_thread else False,
        }


# Global monitor instance
_monitor_instance: ContainerMonitor | None = None


def get_monitor() -> ContainerMonitor:
    """Get the global monitor instance"""
    global _monitor_instance
    if _monitor_instance is None:
        _monitor_instance = ContainerMonitor()
    return _monitor_instance


async def start_monitor():
    """Start the container monitor"""

    def _start():
        monitor = get_monitor()
        monitor.start()

    # Run in thread pool to avoid blocking
    loop = asyncio.get_event_loop()
    await loop.run_in_executor(None, _start)


async def stop_monitor():
    """Stop the container monitor"""

    def _stop():
        monitor = get_monitor()
        monitor.stop()

    # Run in thread pool to avoid blocking
    loop = asyncio.get_event_loop()
    await loop.run_in_executor(None, _stop)
