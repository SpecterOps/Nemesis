# src/workflow/containers.py
import json
import os
import pathlib
import shutil
import tarfile
import uuid
import zipfile
from typing import IO, Any

import py7zr
from common.data_issues import DataIssueKind, log_data_issue
from common.file_details import sevenzip_member_details, tar_member_details, zip_member_details
from common.helpers import calculate_file_hash, nesting_limit_reached
from common.logger import get_logger
from common.models import File, FileEnriched
from common.queues import FILES_NEW_FILE_TOPIC, FILES_PUBSUB
from dapr.aio.clients import DaprClient
from py7zr.compressor import SupportedMethods

logger = get_logger(__name__)

MAX_ARCHIVE_FILES = 10_000
MAX_EXTRACTED_ARCHIVE_SIZE = 2_147_483_648
COPY_CHUNK_SIZE = 1024 * 1024
# General-purpose flag bit 0: the member is encrypted (ZipCrypto, WinZip AES and strong encryption all set it).
ZIP_FLAG_ENCRYPTED = 0x1


class FileNotSupportedException(Exception):
    """Raised when a file is not supported"""

    pass


class ArchiveExtractionError(Exception):
    """Raised when there's an error during archive extraction"""

    pass


class ExtractionLimitExceeded(Exception):
    """Raised when an archive decompresses to more bytes than the extraction budget allows"""

    pass


def is_safe_path(base_path: str, path_to_check: str) -> bool:
    """
    Ensure the path doesn't escape the base directory.

    Args:
        base_path: The base directory that should contain all files
        path_to_check: The path to validate

    Returns:
        bool: True if the path is safe, False otherwise
    """
    try:
        resolved_base_path = pathlib.Path(base_path).resolve()
        resolved_path_to_check = pathlib.Path(path_to_check).resolve()
    except (OSError, RuntimeError):
        return False

    return resolved_path_to_check == resolved_base_path or resolved_base_path in resolved_path_to_check.parents


def is_safe_archive_member_name(filename: str) -> bool:
    """Return whether an archive member name is a relative path without traversal."""
    if not filename or "\x00" in filename:
        return False

    normalized_filename = filename.replace("\\", "/")
    posix_path = pathlib.PurePosixPath(normalized_filename)
    windows_path = pathlib.PureWindowsPath(filename)

    if posix_path.is_absolute() or windows_path.is_absolute() or windows_path.drive:
        return False

    return ".." not in posix_path.parts and all(len(part) <= 255 for part in posix_path.parts)


def _tar_regular_file_total(path: str, stop_after: int) -> int:
    """Sum the sizes recorded in a tar's member headers, stopping once the sum exceeds ``stop_after``.

    The tar is read as a stream, so a huge first member is noticed from its header alone
    instead of after decompressing it.
    """
    total = 0
    with tarfile.open(path, "r|*") as tf:
        for member in tf:
            if member.isreg():
                total += member.size
                if total > stop_after:
                    break
    return total


def estimate_container_size(path: str, limit: int | None = None) -> int:
    """Estimate a container's uncompressed size from its listing, or -1 when it can't be read.

    Archive listings are attacker-controlled, so this is only a pre-check:
    safe_extract_archive counts the bytes actually written and aborts on overflow.
    """
    limit = MAX_EXTRACTED_ARCHIVE_SIZE if limit is None else limit
    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as f:
                # Check for unreasonable compression ratio
                total_size = sum(zinfo.file_size for zinfo in f.filelist)
                compressed_size = sum(zinfo.compress_size for zinfo in f.filelist)
                if compressed_size > 0 and total_size / compressed_size > 1000:
                    logger.warning(f"Suspicious compression ratio detected: {total_size / compressed_size}")
                return total_size
        elif py7zr.is_7zfile(path):
            with py7zr.SevenZipFile(path) as f:
                return f.archiveinfo().uncompressed  # pyright: ignore[reportReturnType]
        elif tarfile.is_tarfile(path):
            return _tar_regular_file_total(path, stop_after=limit)
        else:
            # File is not a supported archive format
            return -1
    except Exception as e:
        logger.warning(f"Error in estimate_container_size: {e}")
        return -1


def _copy_limited(src: IO[bytes], dest_path: str, budget: int) -> int:
    """Copy ``src`` to a new file at ``dest_path``, raising once more than ``budget`` bytes are read.

    Returns the number of bytes written. The member's declared size is not trusted.
    """
    written = 0
    with open(dest_path, "wb") as out:
        while chunk := src.read(COPY_CHUNK_SIZE):
            written += len(chunk)
            if written > budget:
                raise ExtractionLimitExceeded(f"archive member {dest_path} exceeds the remaining extraction budget")
            out.write(chunk)
    return written


def _extract_zip(path: str, extract_dir: str, max_size: int, skipped_encrypted: list[str]) -> bool:
    with zipfile.ZipFile(path) as zf:
        members = zf.infolist()
        if len(members) > MAX_ARCHIVE_FILES:
            logger.warning(f"Too many files in archive ({len(members)}), possible zip bomb")
            return False

        total_extracted = 0
        for member in members:
            extract_path = os.path.join(extract_dir, member.filename)
            if not is_safe_archive_member_name(member.filename) or not is_safe_path(extract_dir, extract_path):
                logger.warning(f"Unsafe path in archive: {member.filename}")
                continue

            if member.is_dir():
                os.makedirs(extract_path, exist_ok=True)
                continue

            # Encrypted members can't be read without a password; skip them and keep the rest.
            if member.flag_bits & ZIP_FLAG_ENCRYPTED:
                logger.info("Skipping encrypted archive member", member=member.filename)
                skipped_encrypted.append(member.filename)
                continue

            if total_extracted + member.file_size > max_size:
                logger.warning("Max extraction size exceeded, possible zip bomb")
                return False

            os.makedirs(os.path.dirname(extract_path), exist_ok=True)
            with zf.open(member) as src:
                total_extracted += _copy_limited(src, extract_path, max_size - total_extracted)

    return True


def _encrypted_7z_members(sz: py7zr.SevenZipFile) -> set[str]:
    """Names of the 7z members stored in a folder (solid block) whose coders include encryption."""
    if not sz.needs_password():
        return set()
    return {f.filename for f in sz.files if f.folder is not None and SupportedMethods.needs_password(f.folder.coders)}


def _extract_7z(path: str, extract_dir: str, max_size: int, skipped_encrypted: list[str]) -> bool:
    # max_extract_size makes py7zr count decompressed bytes and raise DecompressionBombError on overflow.
    with py7zr.SevenZipFile(path, max_extract_size=max_size) as sz:
        members = sz.list()
        if len(members) > MAX_ARCHIVE_FILES:
            logger.warning(f"Too many files in archive ({len(members)}), possible archive bomb")
            return False

        encrypted = _encrypted_7z_members(sz)
        has_files = False
        total_uncompressed_size = 0
        safe_members = []
        for member in members:
            filename = member.filename

            # Reject the entire archive before extraction if it contains links
            # or any entry type other than a regular file or directory.
            if member.is_symlink or not (member.is_file or member.is_directory):
                logger.warning(f"Unsafe file type in 7z archive: {filename}")
                return False

            if not is_safe_archive_member_name(filename):
                logger.warning(f"Unsafe path in archive: {filename}")
                return False

            extract_path = os.path.join(extract_dir, filename)
            if not is_safe_path(extract_dir, extract_path):
                logger.warning(f"Path traversal attempt detected: {filename}")
                return False

            if member.is_file and filename in encrypted:
                logger.info("Skipping encrypted archive member", member=filename)
                skipped_encrypted.append(filename)
                continue

            if member.is_file:
                if member.uncompressed < 0:
                    logger.warning(f"Invalid uncompressed size for archive member: {filename}")
                    return False

                total_uncompressed_size += member.uncompressed
                if total_uncompressed_size > max_size:
                    logger.warning("Max extraction size exceeded, possible archive bomb")
                    return False
                has_files = True

            safe_members.append(filename)

        # py7zr asks for the password whenever an encrypted folder exists, even if none of its files
        # are targeted, so with nothing readable left there is nothing to extract.
        if has_files:
            sz.extract(path=extract_dir, targets=safe_members)

    # Verify the extracted tree as defense in depth. The checks above must
    # prevent links from being created in the first place.
    for root, dirs, files in os.walk(extract_dir):
        for item in dirs + files:
            item_path = os.path.join(root, item)
            if os.path.islink(item_path) or not is_safe_path(extract_dir, item_path):
                logger.warning(f"Unsafe path found after extraction: {item_path}")
                shutil.rmtree(extract_dir, ignore_errors=True)
                return False

    return True


def _extract_tar(path: str, extract_dir: str, max_size: int) -> bool:
    # Stream the tar so members are written as they are decompressed, and an oversized
    # member is refused from its header before any of it is decompressed.
    total_extracted = 0
    member_count = 0
    with tarfile.open(path, "r|*") as tf:
        for member in tf:
            member_count += 1
            if member_count > MAX_ARCHIVE_FILES:
                logger.warning(f"Too many files in archive (> {MAX_ARCHIVE_FILES}), possible archive bomb")
                return False

            # Only regular files and directories; links, devices and FIFOs are skipped.
            if not (member.isreg() or member.isdir()):
                logger.warning(f"Unsafe file type in archive: {member.name}, type {member.type}")
                continue

            extract_path = os.path.join(extract_dir, member.name)
            if not is_safe_archive_member_name(member.name) or not is_safe_path(extract_dir, extract_path):
                logger.warning(f"Unsafe path in archive: {member.name}")
                continue

            # The "data" extraction filter's checks (absolute paths, traversal, special files).
            try:
                tarfile.data_filter(member, extract_dir)
            except tarfile.FilterError as e:
                logger.warning(f"Unsafe archive member: {member.name}: {e}")
                continue

            if member.isdir():
                os.makedirs(extract_path, exist_ok=True)
                continue

            if total_extracted + member.size > max_size:
                logger.warning("Max extraction size exceeded, possible archive bomb")
                return False

            src = tf.extractfile(member)
            if src is None:
                continue
            os.makedirs(os.path.dirname(extract_path), exist_ok=True)
            with src:
                total_extracted += _copy_limited(src, extract_path, max_size - total_extracted)

    return True


def safe_extract_archive(
    path: str, extract_dir: str, max_size: int | None = None, skipped_encrypted: list[str] | None = None
) -> bool:
    """
    Safely extracts an archive file with additional security measures

    Args:
        path: Path to the archive file
        extract_dir: Directory to extract to
        max_size: Most bytes to write in total (defaults to MAX_EXTRACTED_ARCHIVE_SIZE)
        skipped_encrypted: If given, the names of encrypted members that were skipped are appended to it

    Returns:
        bool: True if extraction was successful, False otherwise
    """
    max_size = MAX_EXTRACTED_ARCHIVE_SIZE if max_size is None else max_size
    skipped_encrypted = [] if skipped_encrypted is None else skipped_encrypted
    try:
        if zipfile.is_zipfile(path):
            return _extract_zip(path, extract_dir, max_size, skipped_encrypted)
        elif py7zr.is_7zfile(path):
            return _extract_7z(path, extract_dir, max_size, skipped_encrypted)
        elif tarfile.is_tarfile(path):
            return _extract_tar(path, extract_dir, max_size)
        else:
            raise FileNotSupportedException("File is not a supported archive format")

    except ExtractionLimitExceeded as e:
        logger.warning("Max extraction size exceeded, possible archive bomb", error=str(e))
        return False
    except py7zr.exceptions.PasswordRequired:
        # Encrypted 7z headers: not even the member list can be read without the password.
        logger.info("Archive is encrypted, password required to list its members", path=path)
        return False
    except Exception:
        logger.exception(message="Error in safe_extract_archive")
        return False


def archive_member_details(path: str, object_id: uuid.UUID | None = None) -> dict[str, dict[str, Any]]:
    """Times and ownership of each archive member, keyed by its "/"-separated path inside the archive.

    Extracting to disk loses most of this (zipfile doesn't restore times), so it is read from the archive listing.
    ZIP times have no timezone and are taken as UTC; that is logged once per archive.
    """
    details: dict[str, dict[str, Any]] = {}
    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as zf:
                for info in zf.infolist():
                    if not info.is_dir():
                        details[info.filename.replace("\\", "/")] = zip_member_details(info)
            if details:
                log_data_issue(
                    DataIssueKind.FILE_TIME_ASSUMED_UTC,
                    field="files.file_modification_time",
                    object_id=object_id,
                    files=len(details),
                )
        elif py7zr.is_7zfile(path):
            with py7zr.SevenZipFile(path) as sz:
                for member in sz.list():
                    if not member.is_directory:
                        details[member.filename.replace("\\", "/")] = sevenzip_member_details(member.creationtime)
        elif tarfile.is_tarfile(path):
            with tarfile.open(path) as tf:
                for member in tf.getmembers():
                    if member.isfile():
                        details[member.name] = tar_member_details(member)
    except Exception:
        logger.warning("Could not read archive member times", archive=path, exc_info=True)
    return details


def extract_archive(path: str, max_size: int | None = None, skipped_encrypted: list[str] | None = None) -> str:
    """
    Extracts an archive file to a temporary directory and returns the
    temporary directory name. Encrypted members are skipped and, if given, listed in ``skipped_encrypted``.
    """
    # Create temporary directory
    tmp_dir = f"/tmp/{uuid.uuid4()}"
    os.makedirs(tmp_dir, exist_ok=True)

    # Extract using safe extraction
    if not safe_extract_archive(path, tmp_dir, max_size, skipped_encrypted):
        if os.path.exists(tmp_dir):
            shutil.rmtree(tmp_dir, ignore_errors=True)
        raise ArchiveExtractionError("Failed to safely extract archive")

    return tmp_dir


class ContainerExtractor:
    def __init__(
        self,
        storage,
        dapr_client: DaprClient,
        extracted_archive_size_limit: int = 1_073_741_824,  # 1GB default
        allowed_extensions: set | None = None,  # Optional whitelist of allowed file extensions
    ):
        """Initialize the ContainerProcessor with its dependencies.

        Args:
            storage: Storage backend for file operations
            dapr_client: Dapr client for message publishing
            extracted_archive_size_limit: Maximum size in bytes for extracted archives
            allowed_extensions: Set of allowed file extensions (e.g., {'.txt', '.pdf'})
        """
        self.storage = storage
        self.dapr_client = dapr_client
        self.extracted_archive_size_limit = extracted_archive_size_limit
        self.allowed_extensions = allowed_extensions

    def should_extract_archive(self, archive_size):
        """Check if archive should be extracted based on size."""
        if archive_size <= 0:
            logger.warning("Unable to determine archive size, extraction skipped")
            return False

        return archive_size < self.extracted_archive_size_limit

    def extract_archive(self, temp_file, file_enriched, skipped_encrypted: list[str] | None = None):
        """Extract the archive and handle extraction errors."""
        try:
            return extract_archive(temp_file.name, self.extracted_archive_size_limit, skipped_encrypted)
        except FileNotSupportedException:
            logger.warning(
                "File is not a supported archive format",
                path=file_enriched.path,
                file_path_on_disk=temp_file.name,
            )
        except ArchiveExtractionError:
            logger.warning(
                "Failed to safely extract archive",
                path=file_enriched.path,
                file_path_on_disk=temp_file.name,
            )
        return None

    def get_real_path(self, extracted_path, tmp_dir, file_enriched):
        """Calculate the real path for the extracted file with sanitization."""
        # Get the relative path from the extraction directory
        try:
            rel_path = os.path.relpath(extracted_path, tmp_dir)

            # Reject paths that try to go up the directory tree
            if rel_path.startswith(".."):
                logger.warning(f"Rejecting suspicious relative path: {rel_path}", archive_file_path=file_enriched.path)
                return None

            # Join with the destination base path
            base_dir = os.path.dirname(file_enriched.path)
            real_path = os.path.join(base_dir, rel_path)

            # Handle Windows path conversion if necessary
            if "\\" in file_enriched.path:
                real_path = real_path.replace("/", "\\")

            return real_path
        except Exception:
            logger.exception(
                message="Error calculating real path",
                extracted_path=extracted_path,
                archive_file_path=file_enriched.path,
            )
            return None

    async def publish_file_message(self, file_message: File):
        """Publish file message to the message bus."""
        data = json.dumps(file_message.model_dump(exclude_unset=True, mode="json"))
        await self.dapr_client.publish_event(
            pubsub_name=FILES_PUBSUB,
            topic_name=FILES_NEW_FILE_TOPIC,
            data=data,
            data_content_type="application/json",
        )

    async def process_extracted_file(self, extracted_file_path, tmp_dir, file_enriched, member_details=None):
        """Process a single extracted file with security checks.

        ``member_details`` maps archive member paths to their times/ownership (see archive_member_details).
        """
        try:
            # Skip if not a file or empty
            if not os.path.isfile(extracted_file_path) or os.path.getsize(extracted_file_path) <= 0:
                return False

            # Verify path is safe
            if not is_safe_path(tmp_dir, extracted_file_path):
                logger.warning(
                    f"Possible path traversal attempt: {extracted_file_path}", archive_file_path=file_enriched.path
                )
                return False

            # Check for symbolic links
            if os.path.islink(extracted_file_path):
                link_target = os.path.realpath(extracted_file_path)
                if not is_safe_path(tmp_dir, link_target):
                    logger.warning(
                        f"Potentially unsafe symbolic link: {extracted_file_path} -> {link_target}",
                        archive_file_path=file_enriched.path,
                    )
                    return False

            # Check filename length
            if len(os.path.basename(extracted_file_path)) > 255:
                logger.warning(
                    f"Filename too long, may be malicious: {extracted_file_path}", archive_file_path=file_enriched.path
                )
                return False

            # Check file extension if whitelist is provided
            if self.allowed_extensions:
                file_ext = os.path.splitext(extracted_file_path)[1].lower()
                if file_ext not in self.allowed_extensions:
                    logger.warning(
                        f"File has disallowed extension: {file_ext}",
                        extracted_file_path=extracted_file_path,
                        archive_file_path=file_enriched.path,
                    )
                    return False

            # Calculate the real path
            real_path = self.get_real_path(extracted_file_path, tmp_dir, file_enriched)
            if not real_path:
                return False

            # An archive that contains itself (a zip/gzip quine) would otherwise be extracted forever
            if calculate_file_hash(extracted_file_path, "sha256") == file_enriched.hashes.sha256.lower():
                logger.warning(
                    "Archive contains a copy of itself, skipping it",
                    extracted_file_path=extracted_file_path,
                    archive_file_path=file_enriched.path,
                )
                return False

            # Process the file
            object_id = self.storage.upload_file(extracted_file_path)
            nesting_level = (file_enriched.nesting_level or 0) + 1

            member_path = pathlib.PurePath(os.path.relpath(extracted_file_path, tmp_dir)).as_posix()
            file_message = File(
                object_id=object_id,
                agent_id=file_enriched.agent_id,
                source=file_enriched.source,
                project=file_enriched.project,
                timestamp=file_enriched.timestamp,
                expiration=file_enriched.expiration,
                path=real_path,
                originating_object_id=file_enriched.object_id,
                nesting_level=nesting_level,
                **(member_details or {}).get(member_path, {}),
            )

            await self.publish_file_message(file_message)

            logger.info(
                f"Submitted extracted file '{real_path}' to Nemesis",
                originating_object_id=file_enriched.object_id,
            )
            return True

        except Exception:
            logger.exception(
                message="process_archive error",
                extracted_file_path=extracted_file_path,
                archive_file_path=file_enriched.path,
            )

        return False

    async def extract(self, file_enriched: FileEnriched):
        """Process a container file and extract its contents."""
        if nesting_limit_reached(file_enriched.nesting_level):
            logger.warning(
                "Container is nested too deeply, not extracting it",
                path=file_enriched.path,
                object_id=file_enriched.object_id,
                nesting_level=file_enriched.nesting_level,
            )
            return

        try:
            with self.storage.download(file_enriched.object_id) as temp_file:
                archive_size = estimate_container_size(temp_file.name, self.extracted_archive_size_limit)

                if not self.should_extract_archive(archive_size):
                    logger.warning(
                        f"process_archive: '{file_enriched.path}' ({temp_file.name}) is over the projected decompressed limit of {self.extracted_archive_size_limit} bytes or size could not be determined"
                    )
                    return

                skipped_encrypted: list[str] = []
                tmp_dir = self.extract_archive(temp_file, file_enriched, skipped_encrypted)
                if not tmp_dir:
                    return
                member_details = archive_member_details(temp_file.name, object_id=file_enriched.object_id)

                try:
                    processed_files = 0
                    max_files_to_process = 10000  # Safety limit

                    # Use a safer method to walk the directory
                    for extracted_file_path in pathlib.Path(tmp_dir).glob("**/*"):
                        if processed_files >= max_files_to_process:
                            logger.warning(
                                f"Reached maximum number of files to process ({max_files_to_process})",
                                archive_file_path=file_enriched.path,
                            )
                            break

                        if await self.process_extracted_file(
                            str(extracted_file_path), tmp_dir, file_enriched, member_details
                        ):
                            processed_files += 1

                    logger.info(
                        "Files processed from archive",
                        archive_file_path=file_enriched.path,
                        processed_files=processed_files,
                        skipped_encrypted_files=len(skipped_encrypted),
                    )
                    if skipped_encrypted:
                        logger.info(
                            "Encrypted archive members were not extracted",
                            archive_file_path=file_enriched.path,
                            skipped_encrypted_files=len(skipped_encrypted),
                            members=skipped_encrypted[:50],
                        )
                finally:
                    # Clean up the extracted directory
                    if os.path.exists(tmp_dir):
                        shutil.rmtree(tmp_dir, ignore_errors=True)

        except Exception:
            logger.exception("Error processing container", file_enriched=file_enriched)
            raise
