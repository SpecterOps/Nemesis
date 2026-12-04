# main.py
import json
import logging
import os
import ssl
import sys
import threading
import time
from pathlib import Path
from queue import Empty, Queue
from threading import Event, Thread
from typing import IO, cast

import click
import colorlog
import httpx
from nemesis_cli.file_details import local_file_details
from nemesis_cli.shared.log_safety import mask
from nemesis_cli.tls_trust import httpx_verify
from tqdm import tqdm

# Set up colored logging
handler = colorlog.StreamHandler()
handler.setFormatter(
    colorlog.ColoredFormatter(
        fmt="%(log_color)s%(levelname)-8s%(reset)s %(message)s",
        log_colors={
            "DEBUG": "cyan",
            "INFO": "green",
            "WARNING": "yellow",
            "ERROR": "red",
            "CRITICAL": "red,bg_white",
        },
    )
)

logger = colorlog.getLogger(__name__)
logger.addHandler(handler)
logger.propagate = False
logger.setLevel(logging.DEBUG)

# Timeouts (seconds). Connect/pool waits are short; read/write cover a slow server or a large upload, and apply per
# network operation (one chunk), not to the whole upload.
DEFAULT_CONNECT_TIMEOUT = 30.0
DEFAULT_READ_TIMEOUT = 300.0
DEFAULT_TIMEOUT = httpx.Timeout(DEFAULT_READ_TIMEOUT, connect=DEFAULT_CONNECT_TIMEOUT, pool=DEFAULT_CONNECT_TIMEOUT)
AUTH_CHECK_TIMEOUT = httpx.Timeout(30.0, connect=DEFAULT_CONNECT_TIMEOUT)

# Bytes read from disk per write while streaming an upload. httpx reads 64 KiB at a time, which costs a TLS record
# and a syscall round trip per 64 KiB; larger reads keep the upload fast while memory stays bounded per worker.
UPLOAD_CHUNK_SIZE = 1024 * 1024

# Upload retries: connection failures, 429 and 5xx are retried with exponential backoff (1s, 2s, 4s, ... capped).
UPLOAD_MAX_ATTEMPTS = 4
RETRY_BASE_DELAY = 1.0
RETRY_MAX_DELAY = 30.0
# Errors where the request didn't complete because the connection failed, so sending it again is safe. Read and
# write timeouts are not retried: the server may still be processing the upload, and each try already waited long.
RETRYABLE_ERRORS = (
    httpx.ConnectError,
    httpx.ConnectTimeout,
    httpx.PoolTimeout,
    httpx.RemoteProtocolError,
    httpx.ReadError,
    httpx.WriteError,
)


class UploadTracker:
    def __init__(self):
        self.successful = 0
        self.failed = 0
        self.bytes_uploaded = 0
        self.failures = []  # (path, error) tuples
        self.successes = []  # (path, bytes) tuples
        self.lock = threading.Lock()
        self.start_time = time.perf_counter()

    @property
    def total_files(self) -> int:
        """Total number of files processed (success + failed)"""
        return self.successful + self.failed

    def add_success(self, path: Path, bytes_uploaded: int):
        """Track a successful upload with path and bytes"""
        with self.lock:
            self.successful += 1
            self.bytes_uploaded += bytes_uploaded
            self.successes.append((path, bytes_uploaded))

    def add_failure(self, path: Path, error: str | None):
        """Track a failed upload with path and error message"""
        with self.lock:
            self.failed += 1
            self.failures.append((path, error))

    def format_bytes(self) -> str:
        """Convert bytes to human readable format"""
        bytes_remaining = self.bytes_uploaded
        for unit in ["B", "KB", "MB", "GB", "TB"]:
            if bytes_remaining < 1024.0:
                return f"{bytes_remaining:.2f} {unit}"
            bytes_remaining /= 1024.0
        return f"{bytes_remaining:.2f} PB"

    def get_failures(self) -> list[tuple[Path, str]]:
        """Get list of failures with their error messages"""
        with self.lock:
            return self.failures.copy()

    def get_successes(self) -> list[tuple[Path, int]]:
        """Get list of successful uploads with their sizes"""
        with self.lock:
            return self.successes.copy()

    def format_duration(self, seconds: float) -> str:
        """Convert seconds to HH:MM:SS format with total seconds"""
        hours = int(seconds // 3600)
        minutes = int((seconds % 3600) // 60)
        secs = seconds % 60
        return f"{hours:02d}:{minutes:02d}:{secs:05.2f} ({seconds:.2f}s)"

    def display_summary(self):
        """Display a summary of the upload operation"""
        total = self.total_files
        if total == 0:
            logger.info("No files were processed")
            return

        success_rate = (self.successful / total) * 100 if total > 0 else 0
        elapsed_time = time.perf_counter() - self.start_time
        files_per_sec = total / elapsed_time if elapsed_time > 0 else 0

        logger.info("\nUpload Summary:")
        logger.info("─" * 40)
        logger.info(f"Total Files:     {total:,}")
        logger.info(f"Successful:      {self.successful:,}")
        logger.info(f"Failed:          {self.failed:,}")
        logger.info(f"Success Rate:    {success_rate:.1f}%")
        logger.info(f"Data Uploaded:   {self.format_bytes()}")
        logger.info(f"Duration:        {self.format_duration(elapsed_time)}")
        logger.info(f"Speed:           {files_per_sec:.2f} files/sec")

        if self.failed > 0:
            logger.info("\nFailed Uploads:")
            logger.info("─" * 40)
            for path, error in self.get_failures():
                logger.warning(f"• {path}: {error}")


def parse_filters(
    filters_file: str | None,
    include_patterns: tuple[str, ...],
    exclude_patterns: tuple[str, ...],
    pattern_type: str,
) -> dict | None:
    """Parse filter options into the format expected by the API"""

    # If a filters file is provided, load it
    if filters_file:
        if include_patterns or exclude_patterns:
            raise ValueError("Cannot specify both --filters file and --include-pattern/--exclude-pattern options")

        try:
            with open(filters_file) as f:
                filters_data = json.load(f)

            # Validate the structure
            if not isinstance(filters_data, dict):
                raise ValueError("Filters file must contain a JSON object")

            # Ensure pattern_type is set if not specified in file
            if "pattern_type" not in filters_data:
                filters_data["pattern_type"] = pattern_type

            return filters_data

        except json.JSONDecodeError as e:
            raise ValueError(f"Invalid JSON in filters file: {e}") from e
        except Exception as e:
            raise ValueError(f"Error reading filters file: {e}") from e

    # If inline patterns are provided, build the filter object
    elif include_patterns or exclude_patterns:
        file_filters: dict = {"pattern_type": pattern_type}

        if include_patterns:
            file_filters["include"] = list(include_patterns)
        if exclude_patterns:
            file_filters["exclude"] = list(exclude_patterns)

        return file_filters

    return None


def validate_filters(file_filters: dict) -> None:
    """Validate the structure of file filters"""
    allowed_fields = {"include", "exclude", "pattern_type"}

    if not isinstance(file_filters, dict):
        raise ValueError("file_filters must be a dictionary")

    # Check for unknown fields
    unknown_fields = set(file_filters.keys()) - allowed_fields
    if unknown_fields:
        raise ValueError(f"Unknown filter fields: {', '.join(unknown_fields)}")

    # Validate pattern_type
    pattern_type = file_filters.get("pattern_type", "glob")
    if pattern_type not in ["glob", "regex"]:
        raise ValueError(f"pattern_type must be 'glob' or 'regex', got: {pattern_type}")

    # Validate include/exclude are lists of strings
    for field in ["include", "exclude"]:
        if field in file_filters:
            patterns = file_filters[field]
            if not isinstance(patterns, list):
                raise ValueError(f"{field} must be a list of strings")
            if not all(isinstance(p, str) for p in patterns):
                raise ValueError(f"All {field} patterns must be strings")

    # At least one of include or exclude should be present
    if not any(field in file_filters for field in ["include", "exclude"]):
        raise ValueError("At least one of 'include' or 'exclude' patterns must be specified")


UNKNOWN_SOURCE_WARNING = (
    "No --source given: Nemesis will record these files as 'unknown://unknown', and they won't be correlated with "
    "other files (registry hive pairing, Chromium key lookups, file listings). Pass e.g. --source host://WS01."
)


def warn_if_source_missing(source: str | None) -> None:
    """Warn once per command when the operator didn't say where the files came from."""
    if not source:
        logger.warning(UNKNOWN_SOURCE_WARNING)


def submit_main(
    debug: bool,
    paths: tuple[str, ...],
    host: str,
    recursive: bool,
    workers: int,
    token: str,
    project: str,
    agent_id: str,
    file_path: str,
    container: bool,
    source: str | None = None,
    filters: str | None = None,
    include_pattern: tuple[str, ...] = (),
    exclude_pattern: tuple[str, ...] = (),
    pattern_type: str = "glob",
    times: int = 1,
    folder: str | None = None,
    max_files: int | None = None,
    verify_ssl: bool = True,
    ca_file: str | None = None,
):
    """Submit files to Nemesis for processing.

    PATHS... One or more files or directories to upload. If a directory is specified,
    all files within it will be uploaded. Use -r to process subdirectories recursively.

    Examples:

        # Upload a single file:
        main.py submit /etc/issue

        # Upload a single file (backwards compatible):
        main.py submit -f /etc/issue

        # Upload multiple files and recursively folder contents:
        main.py submit /etc/issue /etc/timezone /etc/ -r

        # Change the API endpoint:
        main.py submit /etc/issue -h 10.0.0.1:8080

        # Authenticate with an API token (or set NEMESIS_API_TOKEN):
        main.py submit /etc/issue --project ASSESS-123 --token nem_...

        # Upload to a server with a self-signed certificate (insecure):
        main.py submit /etc/issue --ignore-cert-errors

        # Upload container with filters from file:
        main.py submit archive.zip --container --filters filters.json

        # Upload container with inline patterns:
        main.py submit archive.zip --container --include-pattern "*.exe" --exclude-pattern "*/temp/*"

        # Submit file exactly 10 times:
        main.py submit /etc/issue --times 10

        # Upload files with custom parent folder path:
        main.py submit /tmp/data --folder "C:\\Users\\Admin\\Documents" -r
        # Files at /tmp/data/file.txt will have path "C:\\Users\\Admin\\Documents\\file.txt"

        # Limit recursive upload to first 1000 files:
        main.py submit /large/directory -r --max-files 1000
    """
    try:
        if debug:
            logger.setLevel(logging.DEBUG)

        # Handle backwards compatibility with -f/--file option
        if file_path:
            if paths:
                logger.error("Cannot specify both PATHS and --file option")
                sys.exit(1)
            paths = (file_path,)

        if not paths:
            logger.error("No files or paths specified")
            sys.exit(1)

        # Validate times parameter
        if times < 1:
            logger.error("Times count must be at least 1")
            sys.exit(1)

        # Validate max_files parameter
        if max_files is not None and max_files <= 0:
            logger.error("Max files must be a positive integer")
            sys.exit(1)

        warn_if_source_missing(source)

        # Validate filter options
        file_filters = None
        if container and (filters or include_pattern or exclude_pattern):
            file_filters = parse_filters(filters, include_pattern, exclude_pattern, pattern_type)

        # Convert to Path objects
        path_objects = [Path(p) for p in paths]

        # Submit files
        success = submit_files(
            paths=path_objects,
            host=host,
            recursive=recursive,
            verbose=debug,
            workers=workers,
            token=token,
            project=project,
            agent_id=agent_id,
            container=container,
            source=source,
            file_filters=file_filters,
            times=times,
            folder=folder,
            max_files=max_files,
            verify_ssl=verify_ssl,
            ca_file=ca_file,
        )

        if not success:
            sys.exit(1)

    except Exception as e:
        click.echo(f"Error: {str(e)}", err=True)
        sys.exit(1)


def submit_files(
    paths: list[Path],
    host: str = "0.0.0.0:7443",
    recursive: bool = False,
    verbose: bool = False,
    workers: int = 5,
    token: str | None = None,
    project: str = "",
    agent_id: str = "submit.sh",
    container: bool = False,
    source: str | None = None,
    file_filters: dict | None = None,
    times: int = 1,
    folder: str | None = None,
    max_files: int | None = None,
    verify_ssl: bool = True,
    ca_file: str | None = None,
    timeout: httpx.Timeout = DEFAULT_TIMEOUT,
):
    """Submit files to Nemesis.

    ``ca_file`` is a PEM bundle of CAs to trust for Nemesis instead of the system store; it is ignored when
    ``verify_ssl`` is False. ``timeout`` is the per-request timeout for uploads.
    """

    # Normalize host: strip scheme if provided (we always use https://)
    host = host.rstrip("/")
    if host.startswith("https://"):
        host = host[len("https://") :]
    elif host.startswith("http://"):
        host = host[len("http://") :]

    # Validate that filters are only used with container mode
    if file_filters and not container:
        logger.error("File filters can only be used with --container flag")
        return False

    if not verify_ssl:
        logger.warning("HTTPS certificate verification is disabled; the connection to Nemesis can be intercepted")
        if ca_file:
            logger.warning("Ignoring the CA file because certificate verification is disabled")
    tls_verify = httpx_verify(verify_ssl, ca_file)
    # One client (connection pool) shared by the auth check and every upload thread
    with create_http_client(max_workers=workers, verify=tls_verify, timeout=timeout) as client:
        return _submit_with_client(
            client,
            paths,
            host,
            recursive,
            verbose,
            workers,
            token,
            project,
            agent_id,
            container,
            source,
            file_filters,
            times,
            folder,
            max_files,
        )


def _submit_with_client(
    client: httpx.Client,
    paths: list[Path],
    host: str,
    recursive: bool,
    verbose: bool,
    workers: int,
    token: str | None,
    project: str,
    agent_id: str,
    container: bool,
    source: str | None,
    file_filters: dict | None,
    times: int,
    folder: str | None,
    max_files: int | None,
) -> bool:
    # Validate authentication before starting uploads
    if not validate_auth(client, host, token):
        return False

    # Total submissions = times (which now represents total, not additional)
    total_submissions = times

    # Get list of files once
    temp_queue = Queue()
    total_files = stream_files(paths, recursive, temp_queue, max_files)

    if total_files == 0:
        logger.error("No files found to upload")
        return False

    # Convert queue to list for reuse across submissions
    files_to_submit = []
    while not temp_queue.empty():
        try:
            files_to_submit.append(temp_queue.get_nowait())
        except Empty:
            break

    # Calculate total operations for progress bar
    total_operations = total_files * total_submissions

    # Create shared structures for concurrent submission
    overall_tracker = UploadTracker()
    error_queue = Queue()
    stop_event = Event()

    if total_submissions > 1:
        logger.info(
            f"Starting {total_submissions} concurrent submissions ({total_files} files × {total_submissions} submissions = {total_operations} total operations)"
        )

    # Create progress bar for all operations
    with tqdm(
        total=total_operations,
        desc="Uploading files concurrently" if total_submissions > 1 else "Uploading files",
        unit="upload",
        bar_format="{l_bar}{bar}| {n_fmt}/{total_fmt} [{elapsed}<{remaining}]",
    ) as pbar:
        # Create worker threads - each handles multiple submissions of the same file
        threads = []
        file_submission_queue = Queue()

        # Populate queue with (file, submission_number) pairs
        for submission_num in range(total_submissions):
            for file_path in files_to_submit:
                file_submission_queue.put((file_path, submission_num))

        # Create worker threads
        for _ in range(min(workers, total_operations)):
            thread = Thread(
                target=concurrent_worker,
                args=(
                    file_submission_queue,
                    host,
                    client,
                    overall_tracker,
                    pbar,
                    error_queue,
                    stop_event,
                    verbose,
                    token,
                    project,
                    agent_id,
                    container,
                    source,
                    file_filters,
                    paths,
                    folder,
                ),
            )
            thread.start()
            threads.append(thread)

        # Wait for all threads to complete
        for thread in threads:
            thread.join()

    # Display final metrics
    overall_tracker.display_summary()
    return overall_tracker.failed == 0


def stream_files(paths: list[Path], recursive: bool, file_queue: Queue, max_files: int | None = None) -> int:
    """Stream files into the queue as they're discovered"""
    total_files = 0

    for path in paths:
        try:
            if path.is_file():
                file_queue.put(path)
                total_files += 1
                if max_files and total_files >= max_files:
                    logger.info(f"Reached maximum file limit of {max_files}")
                    return total_files
                continue

            pattern = "**/*" if recursive else "*"
            for item in path.glob(pattern):
                try:
                    if item.is_file():
                        file_queue.put(item)
                        total_files += 1
                        if max_files and total_files >= max_files:
                            logger.info(f"Reached maximum file limit of {max_files}")
                            return total_files
                except PermissionError:
                    logger.warning(f"Cannot access: {item}")
                except Exception as e:
                    logger.warning(f"Error with {item}: {str(e)}")

        except PermissionError:
            logger.exception(f"Cannot access path: {path}")
        except Exception as e:
            logger.exception(f"Error with path {path}: {str(e)}")

    return total_files


def _is_tls_error(exc: BaseException) -> bool:
    """True if ``exc`` (or an exception it was raised from) is a TLS/certificate error."""
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        if isinstance(current, ssl.SSLError):
            return True
        seen.add(id(current))
        current = current.__cause__ or current.__context__
    return "CERTIFICATE_VERIFY_FAILED" in str(exc)


def _tls_error_message(host_port: str, exc: BaseException) -> str:
    return (
        f"HTTPS certificate verification failed for {host_port}: {exc}. "
        "If the server uses a self-signed certificate, pass --ignore-cert-errors "
        "(or set NEMESIS_IGNORE_CERT_ERRORS=1)."
    )


def bearer_headers(token: str | None) -> dict[str, str]:
    """The Authorization header for a Nemesis API token (nem_...); nothing without one."""
    return {"Authorization": f"Bearer {token}"} if token else {}


def _error_detail(response: httpx.Response) -> str | None:
    """The reason Nemesis gave for refusing a request (the `detail` of its JSON answer), if it gave one."""
    try:
        detail = response.json().get("detail")
    except (ValueError, AttributeError):
        return None
    return detail if isinstance(detail, str) and detail else None


def validate_auth(
    client: httpx.Client,
    host_port: str,
    token: str | None = None,
    timeout: httpx.Timeout = AUTH_CHECK_TIMEOUT,
) -> bool:
    """
    Check the API token before starting uploads.
    Returns True if Nemesis accepts it, False otherwise (including when the server doesn't answer within
    ``timeout``).
    """
    try:
        # Answers any authenticated caller, whatever their role
        response = client.get(f"https://{host_port}/api/auth/me", headers=bearer_headers(token), timeout=timeout)
        if response.status_code == 401:
            logger.error(
                "Authentication failed: the token was not accepted (wrong, expired or revoked). "
                "Pass an API token with --token or NEMESIS_API_TOKEN."
            )
            return False
        elif response.status_code == 403:
            logger.error(f"Authorization failed: {_error_detail(response) or 'the token may not do this'}")
            return False
        elif response.status_code >= 400:
            logger.error(f"Unexpected server error during auth check: {response.status_code}")
            return False
        return True
    except httpx.TimeoutException:
        logger.exception(f"Timed out waiting for {host_port} when testing authentication")
        return False
    except httpx.ConnectError as e:
        if _is_tls_error(e):
            logger.exception(_tls_error_message(host_port, e))
        else:
            logger.exception(f"Could not connect to server when testing authentication: {host_port}")
        return False
    except httpx.HTTPError as e:
        logger.exception(f"Error during auth check: {str(e)}")
        return False


def calculate_metadata_path(file_path: Path, base_paths: list[Path] | None, folder: str | None) -> str:
    """
    Calculate the path to use in metadata, applying folder transformation if specified.

    If folder is provided:
    - Find the common base from base_paths
    - Calculate relative path from that base
    - Join with the folder parameter

    Otherwise, return the file path as-is.
    """
    if folder is None or not base_paths:
        return str(file_path)

    # Resolve to absolute paths
    abs_file_path = file_path.resolve()

    # Find which base path this file is under
    matching_base = None
    for base_path in base_paths:
        abs_base = base_path.resolve()
        try:
            # Check if file is under this base path
            abs_file_path.relative_to(abs_base)
            matching_base = abs_base
            break
        except ValueError:
            # Not under this base, try next
            continue

    if matching_base is None:
        # File is not under any base path, use as-is
        return str(file_path)

    # Calculate relative path from the matching base
    try:
        if matching_base.is_file():
            # Base is a file, so the relative part is just the filename
            rel_path = abs_file_path.name
        else:
            # Base is a directory, calculate relative path
            rel_path = abs_file_path.relative_to(matching_base)
    except ValueError:
        # Shouldn't happen, but fallback
        return str(file_path)

    # Normalize the relative path to use forward slashes
    rel_path_normalized = str(rel_path).replace("\\", "/")

    # If folder is empty string, return just the relative path without any prefix
    if folder == "":
        return rel_path_normalized

    # Ensure folder ends with path separator if it doesn't
    folder_normalized = folder.rstrip("/\\")

    # Join folder with relative path using Unix-style paths
    result = folder_normalized + "/" + rel_path_normalized

    return result


def create_metadata(
    path: str,
    project: str = "assess-test",
    agent_id: str = "submit.sh",
    source: str | None = None,
    file_filters: dict | None = None,
    local_path: Path | None = None,
) -> dict:
    """Create metadata dictionary for file submission.

    ``local_path`` is the file on this machine; when given, its times and ownership are sent too.
    """
    metadata: dict = {
        "agent_id": agent_id,
        "project": project,
        # "timestamp": datetime.now(UTC).isoformat(), # these have defaults in the submission API now
        # "expiration": datetime.now(UTC).replace(year=datetime.now().year + 1).isoformat(),
        "path": str(path),
    }
    if source:
        metadata["source"] = source
    if file_filters:
        # Validate filters before adding to metadata
        validate_filters(file_filters)
        metadata["file_filters"] = file_filters
    if local_path is not None:
        try:
            metadata.update(local_file_details(local_path))
        except OSError as e:
            logger.warning(f"Could not read times/ownership of {local_path}: {e}")
    return metadata


def create_http_client(
    max_workers: int = 20,
    verify: bool | ssl.SSLContext = True,
    timeout: httpx.Timeout = DEFAULT_TIMEOUT,
    transport: httpx.BaseTransport | None = None,
) -> httpx.Client:
    """
    Create the HTTP client shared by the auth check and all upload threads.

    Args:
        max_workers: Maximum number of concurrent workers (used to size the connection pool)
        verify: httpx ``verify`` value (see ``nemesis_cli.tls_trust.httpx_verify``): a verifying SSL context, True, or False
        timeout: default timeouts for every request
        transport: replaces the network transport (tests)
    """
    # Each worker needs a connection; add 50% for retries and overhead
    pool_size = max(20, int(max_workers * 1.5))
    return httpx.Client(
        verify=verify,
        timeout=timeout,
        limits=httpx.Limits(max_connections=pool_size, max_keepalive_connections=pool_size),
        transport=transport,
    )


def _retry_delay(attempt: int, response: httpx.Response | None = None) -> float:
    """Backoff before the next try: exponential and capped, or the server's Retry-After (also capped)."""
    delay = min(RETRY_MAX_DELAY, RETRY_BASE_DELAY * (2**attempt))
    if response is not None:
        try:
            retry_after = float(response.headers.get("Retry-After", ""))
        except ValueError:
            retry_after = None
        if retry_after is not None and retry_after >= 0:
            delay = min(RETRY_MAX_DELAY, retry_after)
    return delay


def _backoff_sleep(delay: float) -> None:
    time.sleep(delay)


def _is_retryable_status(status_code: int) -> bool:
    return status_code == 429 or status_code >= 500


class _ChunkedFile:
    """Read-only view of an open file whose reads are at least ``chunk_size`` bytes.

    httpx streams a multipart file field with ``read(64 KiB)``; this returns bigger chunks instead. ``fileno`` lets httpx
    get the size from fstat for Content-Length, and ``seek`` lets it rewind.
    """

    def __init__(self, f, chunk_size: int):
        self._f = f
        self._chunk_size = chunk_size

    def read(self, size: int = -1) -> bytes:
        return self._f.read(size if size < 0 else max(size, self._chunk_size))

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        return self._f.seek(offset, whence)

    def tell(self) -> int:
        return self._f.tell()

    def fileno(self) -> int:
        return self._f.fileno()


def upload_file(
    file_path: Path,
    host_port: str,
    client: httpx.Client,
    token: str | None = None,
    project: str = "",
    agent_id: str = "submit.sh",
    container: bool = False,
    source: str | None = None,
    file_filters: dict | None = None,
    base_paths: list[Path] | None = None,
    folder: str | None = None,
    max_attempts: int = UPLOAD_MAX_ATTEMPTS,
    chunk_size: int = UPLOAD_CHUNK_SIZE,
) -> tuple[bool, str | None, int]:
    """
    Upload one file, streaming it from disk (the multipart body is never built in memory).

    Connection errors, 429 and 5xx responses are retried, up to ``max_attempts`` tries in total, with exponential
    backoff; the file is reopened for each try. Other errors (4xx, such as a project the token can't
    submit to; read/write timeouts, local file errors) are not
    retried. Returns (success, error_message, bytes_uploaded); error_message is None on success.
    """
    endpoint = "/api/containers" if container else "/api/files"
    url = f"https://{host_port}{endpoint}"

    try:
        if not os.access(file_path, os.R_OK):
            raise PermissionError(f"No read permission for {file_path}")
        # Calculate the metadata path (transformed if folder is provided)
        metadata_path = calculate_metadata_path(file_path, base_paths, folder)
        # Containers' own times aren't stored; their extracted files get times from the archive instead
        metadata = create_metadata(
            metadata_path, project, agent_id, source, file_filters, local_path=None if container else file_path
        )
        metadata_json = json.dumps(metadata)
    except PermissionError:
        return False, f"Permission denied: {file_path}", 0
    except FileNotFoundError:
        return False, f"File not found: {file_path}", 0
    except Exception as e:
        return False, f"Unexpected error with {file_path}: {str(e)}", 0

    for attempt in range(max_attempts):
        last_try = attempt == max_attempts - 1
        try:
            with open(file_path, "rb") as f:
                file_size = os.fstat(f.fileno()).st_size
                # httpx reads the file in chunks while sending, so memory use doesn't grow with file size
                files = {
                    "file": (
                        file_path.name,
                        cast("IO[bytes]", _ChunkedFile(f, chunk_size)),
                        "application/octet-stream",
                    ),
                    "metadata": (None, metadata_json, "application/json"),
                }
                response = client.post(url, files=files, headers=bearer_headers(token))

            if _is_retryable_status(response.status_code) and not last_try:
                delay = _retry_delay(attempt, response)
                logger.debug(
                    f"HTTP {response.status_code} on attempt {attempt + 1}/{max_attempts} for {file_path}, "
                    f"retrying in {delay:g}s"
                )
                _backoff_sleep(delay)
                continue
            response.raise_for_status()
            return True, None, file_size

        except PermissionError:
            return False, f"Permission denied: {file_path}", 0
        except FileNotFoundError:
            return False, f"File not found: {file_path}", 0
        except httpx.HTTPStatusError as e:
            # Response bodies are masked in debug output
            error_msg = f"Upload failed: {file_path} - HTTP {e.response.status_code}"
            # Refused, not broken: the project doesn't exist, isn't the caller's or is archived, or the token lacks
            # the permission. Nemesis says which, and trying again changes nothing.
            if e.response.status_code in (401, 403, 409):
                reason = _error_detail(e.response)
                if e.response.status_code == 401:
                    reason = "the token was not accepted (wrong, expired or revoked)"
                if reason:
                    return False, f"{error_msg}: {reason}", 0
            if logger.isEnabledFor(logging.DEBUG):
                try:
                    response_body = e.response.text
                    if response_body:
                        error_msg += f"\nResponse body: {mask(response_body)}"
                except Exception:
                    pass  # If we can't get the response body, just use the original error
            return False, error_msg, 0
        except RETRYABLE_ERRORS as e:
            if isinstance(e, httpx.ConnectError) and _is_tls_error(e):
                return False, f"Upload failed: {file_path} - {_tls_error_message(host_port, e)}", 0
            if not last_try:
                delay = _retry_delay(attempt)
                logger.debug(
                    f"{type(e).__name__} on attempt {attempt + 1}/{max_attempts} for {file_path}, "
                    f"retrying in {delay:g}s: {e}"
                )
                _backoff_sleep(delay)
                continue
            return False, f"Upload failed after {max_attempts} attempts: {file_path} - {type(e).__name__}: {e}", 0
        except httpx.TimeoutException as e:
            return False, f"Upload timed out: {file_path} - {type(e).__name__}: {e}", 0
        except httpx.HTTPError as e:
            return False, f"Upload failed: {file_path} - {type(e).__name__}: {e}", 0
        except Exception as e:
            return False, f"Unexpected error with {file_path}: {str(e)}", 0

    return False, f"Upload failed after {max_attempts} attempts: {file_path}", 0


def concurrent_worker(
    queue: Queue,
    host_port: str,
    client: httpx.Client,
    tracker: UploadTracker,
    progress_bar: tqdm,
    error_queue: Queue,
    stop_event: Event,
    verbose: bool,
    token: str | None = None,
    project: str = "",
    agent_id: str = "submit.sh",
    container: bool = False,
    source: str | None = None,
    file_filters: dict | None = None,
    base_paths: list[Path] | None = None,
    folder: str | None = None,
):
    """Worker thread to process (file, submission_number) pairs from the queue"""
    while not stop_event.is_set():
        try:
            file_path, submission_num = queue.get_nowait()
        except Empty:
            break

        success, error, bytes_uploaded = upload_file(
            file_path, host_port, client, token, project, agent_id, container, source, file_filters, base_paths, folder
        )
        if success:
            tracker.add_success(file_path, bytes_uploaded)
            if verbose:
                logger.debug(f"✓ {file_path} submission #{submission_num} ({bytes_uploaded:,} bytes)")
        else:
            tracker.add_failure(file_path, error)
            if error:
                error_queue.put(error)
                logger.warning(f"✗ {file_path} submission #{submission_num}: {error}")

        progress_bar.update(1)
        progress_bar.set_description(
            f"Uploading (✓:{tracker.successful} ✗:{tracker.failed} | {tracker.format_bytes()})"
        )
        queue.task_done()


def worker(
    queue: Queue,
    host_port: str,
    client: httpx.Client,
    tracker: UploadTracker,
    progress_bar: tqdm,
    error_queue: Queue,
    stop_event: Event,
    verbose: bool,
    token: str | None = None,
    project: str = "",
    agent_id: str = "submit.sh",
    container: bool = False,
    source: str | None = None,
    file_filters: dict | None = None,
    base_paths: list[Path] | None = None,
    folder: str | None = None,
):
    """Worker thread to process files from the queue"""
    while not stop_event.is_set():
        try:
            file_path = queue.get_nowait()
        except Empty:
            break

        success, error, bytes_uploaded = upload_file(
            file_path, host_port, client, token, project, agent_id, container, source, file_filters, base_paths, folder
        )
        if success:
            tracker.add_success(file_path, bytes_uploaded)
            if verbose:
                logger.debug(f"✓ {file_path} ({bytes_uploaded:,} bytes)")
        else:
            tracker.add_failure(file_path, error)
            if error:
                error_queue.put(error)
                logger.warning(error)

        progress_bar.update(1)
        progress_bar.set_description(
            f"Uploading (✓:{tracker.successful} ✗:{tracker.failed} | {tracker.format_bytes()})"
        )
        queue.task_done()
