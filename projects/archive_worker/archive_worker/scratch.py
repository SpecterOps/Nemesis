"""Scratch space: every temporary file the worker writes lives in one directory per job, under the project's scratch
directory (common.scratch), and is removed when the job ends. Whatever a killed process left behind is removed when
the next one starts (wipe_scratch), so scratch never holds more than the running jobs' files.
"""

import shutil
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from uuid import UUID, uuid4

from common.logger import get_logger
from common.scratch import project_scratch_dir

logger = get_logger(__name__)


def wipe_scratch(root: Path) -> int:
    """Remove everything under ROOT (left by an earlier process of this worker); returns how many entries it held.
    Only this process writes there: one worker process per container."""
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    removed = 0
    for child in root.iterdir():
        removed += 1
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child, ignore_errors=True)
        else:
            child.unlink(missing_ok=True)
    if removed:
        logger.info("Removed scratch files left by an earlier run", entries=removed)
    return removed


@contextmanager
def job_scratch(root: Path, project_id: UUID, job_id: UUID) -> Generator[Path]:
    """An empty owner-only directory for one attempt of a job, removed (with everything in it) when the block ends.
    Each attempt gets its own: a redelivered job may still be running here when its retry starts."""
    path = project_scratch_dir(project_id, root) / f"job-{job_id}-{uuid4().hex[:12]}"
    path.mkdir(mode=0o700)
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)
