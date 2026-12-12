"""Scratch space: where a service keeps temporary copies of a project's data.

Each project's temporary files go under ``/tmp/nemesis/<project id>/`` (objects downloaded from storage land there:
common.storage), so expunging a project can remove what a service still holds of it, even files left behind by a
crash, without knowing their names.
"""

import shutil
from pathlib import Path
from uuid import UUID

SCRATCH_ROOT = Path("/tmp/nemesis")  # noqa: S108  # the services' own temp space, inside each container


def project_scratch_dir(project_id: UUID, root: Path = SCRATCH_ROOT) -> Path:
    """The project's scratch directory, created (owner-only) if it doesn't exist."""
    path = root / str(project_id)
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


def remove_project_scratch(project_id: UUID, root: Path = SCRATCH_ROOT) -> bool:
    """Delete the project's scratch directory and everything in it. Returns True when nothing of it is left."""
    path = root / str(project_id)
    shutil.rmtree(path, ignore_errors=True)
    return not path.exists()


def project_scratch_exists(project_id: UUID, root: Path = SCRATCH_ROOT) -> bool:
    return (root / str(project_id)).exists()
