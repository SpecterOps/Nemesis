"""The mounted folder's watcher: every archive dropped into the folder becomes an import on file-enrichment.

One pass (Watcher.tick), every SCAN_INTERVAL_SECONDS:

1. Scan the folder for files outside completed/, failed/, the claims folder and hidden folders. Every file is a
   candidate except by its name or role: the configs this watcher reads (config.CONFIG_NAMES), hidden files, files
   that are still being written by name (.part, .crdownload, ...) and the folder files desktops leave
   (is_candidate). The watcher parses nothing: a file whose name says no format (archive_format_from_name) is
   imported all the same, and the archive worker decides by its content (a ZIP renamed .dat is extracted; a stray
   README ends as not_archive, in the failed folder). A file is ready once its size and modification time have not
   changed for SETTLE_SECONDS.
2. Claim a ready file: read its nearest config (config.py), pick a new import ID, write the claim's record
   (<claims>/<import id>/claim.json), then move the file into the claim's folder with one rename (same filesystem:
   atomic, so the file is either still in the folder or claimed). The archive worker reads it there
   (MountedClaimSource: <import id>/archive<extension>, relative to its claims folder).
3. For every claim: ask file-enrichment for its import. Unknown: submit it (again) under the claim's import ID, so a
   claim made before a restart, or whose submission's answer was lost, ends up imported once. Running: wait.
   Ended: the file's extraction succeeded -> deleted (CLEANUP_CONTAINERS_AFTER_PROCESSING) or moved to
   completed/<project id>/; otherwise (not_archive too) -> moved to failed/<project id>/. A submission refused for
   good -> failed/<project id>/ when the refusal names the project (a closed one: its expunge deletes that folder),
   else failed/unknown/ (no such project, none named, a bad config). The claim's folder is removed last.

Restart: nothing is kept in memory that the claims folder does not hold, so the next pass picks every claim up where
it was (step 3 is the reconciliation).

Exactly one watcher may run (one replica, one process): two would claim the same files. There is no leader election.
"""

import json
import os
import shutil
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import UUID

from common.logger import get_logger
from common.worker_contracts.archive import archive_format_from_name

from . import coordinator
from .config import CONFIG_NAMES, ConfigError, find_config_file, parse_config_file

logger = get_logger(__name__)

COMPLETED_FOLDER = "completed"
FAILED_FOLDER = "failed"
UNKNOWN_PROJECT = "unknown"
CLAIM_RECORD = "claim.json"
MAX_FILENAME = 255  # file-enrichment's ImportRequest.original_filename
# Names of files that are still being written: browsers', download managers' and copy tools' partial files, editors'
# swap and backup files
PARTIAL_SUFFIXES = (".part", ".partial", ".crdownload", ".download", ".filepart", ".tmp", ".temp", ".swp", "~")
# Folder files desktops write (a hidden one, such as .DS_Store, is skipped as hidden)
DESKTOP_FILES = ("thumbs.db", "desktop.ini")


def is_candidate(name: str) -> bool:
    """Whether a file named NAME may be a container: anything but the configs, hidden files, partial copies and
    desktop folder files (by name only: the watcher reads no file's content)."""
    lower = name.lower()
    return not (
        lower.startswith(".") or lower in CONFIG_NAMES or lower in DESKTOP_FILES or lower.endswith(PARTIAL_SUFFIXES)
    )


@dataclass
class _Seen:
    size: int
    mtime_ns: int
    since: float


def claimed_name(original: str) -> str:
    """The claimed file's name: "archive" with the extension that says its format, or plain "archive" when the name
    says none (the original name is in the claim's record; the worker's claim path then holds no characters the
    contract refuses)."""
    lower = original.lower()
    if archive_format_from_name(lower) is None:
        return "archive"
    for suffix in (".tar.gz", ".tar.bz2", ".tar.xz"):
        if lower.endswith(suffix):
            return "archive" + suffix
    return "archive" + Path(lower).suffix


class Watcher:
    def __init__(
        self,
        intake: Path,
        claims: Path,
        *,
        settle_seconds: float,
        cleanup: bool,
        clock: Callable[[], float] = time.monotonic,
        submit: Callable[[dict[str, Any]], Awaitable[coordinator.ImportStatus]] = coordinator.submit_import,
        status: Callable[[UUID], Awaitable[coordinator.ImportStatus | None]] = coordinator.get_import,
    ) -> None:
        self.intake = intake
        self.claims = claims
        self.settle_seconds = settle_seconds
        self.cleanup = cleanup
        self._clock = clock
        self._submit = submit
        self._status = status
        self._seen: dict[Path, _Seen] = {}
        self.last_tick: float | None = None

    # --- the folder ---

    def _skipped(self) -> tuple[Path, ...]:
        return (self.claims, self.intake / COMPLETED_FOLDER, self.intake / FAILED_FOLDER)

    def candidates(self) -> list[Path]:
        """The candidate files in the folder (is_candidate), outside completed/, failed/, the claims folder and
        hidden folders (symlinks are not followed: only files in the folder are claimed)."""
        found = []
        skipped = self._skipped()
        for root, dirs, files in os.walk(self.intake):
            here = Path(root)
            dirs[:] = [
                d for d in dirs if here / d not in skipped and not d.startswith(".") and not (here / d).is_symlink()
            ]
            for name in files:
                path = here / name
                if is_candidate(name) and not path.is_symlink():
                    found.append(path)
        return found

    def settled(self, paths: list[Path]) -> list[Path]:
        """The files of PATHS unchanged for SETTLE_SECONDS (remembered across passes)."""
        now = self._clock()
        ready = []
        current = set(paths)
        for gone in [p for p in self._seen if p not in current]:
            del self._seen[gone]
        for path in paths:
            try:
                stat = path.stat()
            except FileNotFoundError:
                continue
            seen = self._seen.get(path)
            if seen is None or (seen.size, seen.mtime_ns) != (stat.st_size, stat.st_mtime_ns):
                self._seen[path] = _Seen(stat.st_size, stat.st_mtime_ns, now)
            elif now - seen.since >= self.settle_seconds:
                ready.append(path)
        return ready

    # --- claiming ---

    def claim(self, path: Path) -> UUID | None:
        """Claim PATH (see the module docstring); returns its import ID, or None when it was not claimed (its config
        is broken: it is moved to failed/unknown/; or it is gone)."""
        try:
            metadata = parse_config_file(find_config_file(path.parent, self.intake), path)
        except ConfigError as e:
            logger.warning("A container's config can't be used; moving it to the failed folder", error=type(e).__name__)
            self._move(path, self.intake / FAILED_FOLDER / UNKNOWN_PROJECT)
            return None
        import_id = uuid.uuid4()
        folder = self.claims / import_id.hex
        relative = path.relative_to(self.intake).as_posix()
        record = {
            "import_id": str(import_id),
            "original_path": relative,
            "original_filename": path.name[:MAX_FILENAME],
            "original_size": path.stat().st_size,
            "claimed_name": claimed_name(path.name),
            "metadata": metadata,
            "project_id": None,
        }
        folder.mkdir(parents=True)
        _write_record(folder, record)
        try:
            os.rename(path, folder / record["claimed_name"])
        except FileNotFoundError:
            shutil.rmtree(folder, ignore_errors=True)
            return None
        logger.info("Claimed a container", import_id=import_id)
        return import_id

    # --- claims ---

    def _claims(self) -> list[Path]:
        if not self.claims.is_dir():
            return []
        return sorted(p for p in self.claims.iterdir() if p.is_dir())

    def import_body(self, record: dict[str, Any]) -> dict[str, Any]:
        metadata = record["metadata"]
        return {
            "import_id": record["import_id"],
            "kind": "mounted",
            "project": metadata["project"],
            "agent_id": metadata["agent_id"],
            "source": metadata["source"],
            "path": "/" + record["original_path"],
            "original_filename": record["original_filename"],
            "original_size": record["original_size"],
            "claim_path": f"{UUID(record['import_id']).hex}/{record['claimed_name']}",
            "file_filters": metadata["file_filters"],
        }

    @staticmethod
    def _load_claim(folder: Path) -> dict[str, Any] | None:
        """The claim's record, or None for a claim that holds no claimed file (removed)."""
        try:
            record = json.loads((folder / CLAIM_RECORD).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            # Interrupted before its record was written: nothing was moved into it
            if not any(p.name != CLAIM_RECORD for p in folder.iterdir()):
                shutil.rmtree(folder, ignore_errors=True)
            return None
        if not (folder / record["claimed_name"]).exists():
            # Interrupted before the rename (the file was never claimed) or after its disposal
            shutil.rmtree(folder, ignore_errors=True)
            return None
        return record

    async def follow(self, folder: Path) -> None:
        """One claim's step (see the module docstring, step 3)."""
        record = self._load_claim(folder)
        if record is None:
            return
        import_id = UUID(record["import_id"])
        try:
            status = await self._status(import_id)
            if status is None:
                if not record["metadata"].get("project"):
                    raise coordinator.Refused(400, "the container's config names no project")
                status = await self._submit(self.import_body(record))
                logger.info("Submitted a claimed container", import_id=import_id)
        except coordinator.Refused as e:
            logger.warning(
                "The import of a claimed container was refused",
                import_id=import_id,
                status=e.status,
                project_known=e.project_id is not None,
            )
            project = str(e.project_id) if e.project_id is not None else None
            self._dispose(folder, record, succeeded=False, project=project)
            return
        except coordinator.Unavailable:
            logger.warning("file-enrichment is not available; the claim waits", import_id=import_id)
            return
        if record.get("project_id") != str(status.project_id):
            record["project_id"] = str(status.project_id)
            _write_record(folder, record)
        if status.extraction_ended:
            if status.outcome == coordinator.NOT_ARCHIVE:
                logger.info("A claimed file is not an archive or disk image", import_id=import_id)
            self._dispose(folder, record, succeeded=status.succeeded, project=str(status.project_id))

    def _dispose(self, folder: Path, record: dict[str, Any], *, succeeded: bool, project: str | None) -> None:
        archive = folder / record["claimed_name"]
        project_folder = project or UNKNOWN_PROJECT
        if succeeded and self.cleanup:
            archive.unlink(missing_ok=True)
        else:
            target = self.intake / (COMPLETED_FOLDER if succeeded else FAILED_FOLDER) / project_folder
            self._move(archive, target, name=record["original_filename"])
        shutil.rmtree(folder, ignore_errors=True)
        logger.info("Done with a claimed container", import_id=record["import_id"], succeeded=succeeded)

    @staticmethod
    def _move(path: Path, folder: Path, name: str | None = None) -> None:
        """Move PATH into FOLDER (as NAME), without replacing a file already there."""
        folder.mkdir(parents=True, exist_ok=True)
        name = name or path.name
        target = folder / name
        counter = 1
        while target.exists():
            stem, suffix = os.path.splitext(name)
            target = folder / f"{stem}_{counter}{suffix}"
            counter += 1
        try:
            os.rename(path, target)
        except FileNotFoundError:
            pass

    # --- one pass ---

    async def tick(self) -> None:
        for path in self.settled(self.candidates()):
            self._seen.pop(path, None)
            self.claim(path)
        for folder in self._claims():
            await self.follow(folder)
        self.last_tick = self._clock()

    def remove_project(self, project_id: UUID) -> bool:
        """Housekeeping's expunge: drop the project's processed containers and its claims (their imports were
        cancelled with the project). Returns True when something is left."""
        left = False
        for kept in (COMPLETED_FOLDER, FAILED_FOLDER):
            path = self.intake / kept / str(project_id)
            shutil.rmtree(path, ignore_errors=True)
            left = left or path.exists()
        for folder in self._claims():
            try:
                record = json.loads((folder / CLAIM_RECORD).read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if record.get("project_id") == str(project_id):
                shutil.rmtree(folder, ignore_errors=True)
                left = left or folder.exists()
        return left


def _write_record(folder: Path, record: dict[str, Any]) -> None:
    """Write the claim's record whole or not at all (a new file renamed over the old one)."""
    partial = folder / f".{CLAIM_RECORD}.tmp"
    partial.write_text(json.dumps(record), encoding="utf-8")
    os.replace(partial, folder / CLAIM_RECORD)


def same_filesystem(intake: Path, claims: Path) -> bool:
    """Whether a rename from INTAKE into CLAIMS is atomic (one filesystem)."""
    return intake.stat().st_dev == claims.stat().st_dev
