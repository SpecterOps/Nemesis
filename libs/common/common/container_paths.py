"""Paths of files extracted from containers (archives and disk images).

A member's path is its container's path, CONTAINER_SEPARATOR, then the member's path inside the container:
``C:/collect.zip`` and ``Users/bob/notes.txt`` give ``C:/collect.zip!/Users/bob/notes.txt``. A member of a nested
container repeats it: ``C:/outer.zip!/inner.7z!/file.txt``. The members of a container are so kept apart from the
files beside it, and from the members of another container in the same folder.

These paths are for showing and browsing only. A real file or folder name may end in "!" (and a member's path comes
from the archive), so ``split_container_path`` can't tell such a name from a container: where a file came from is
its ``originating_container_id`` / ``originating_object_id``, never its path.
"""

CONTAINER_SEPARATOR = "!/"
# What a container's path ends with when it is the folder of its members (``C:/collect.zip!``)
CONTAINER_MARKER = CONTAINER_SEPARATOR[0]


def join_container_path(container_path: str, member_path: str) -> str:
    """The path of the member MEMBER_PATH (relative, "/"-separated) of the container at CONTAINER_PATH."""
    container = container_path.rstrip("/")
    member = member_path.lstrip("/")
    if not container:
        raise ValueError("a container needs a path")
    if not member:
        raise ValueError("a member needs a path")
    return f"{container}{CONTAINER_SEPARATOR}{member}"


def container_contents_path(container_path: str) -> str:
    """The folder a container's members are listed under: its path with CONTAINER_MARKER appended."""
    container = container_path.rstrip("/")
    if not container:
        raise ValueError("a container needs a path")
    return container + CONTAINER_MARKER


def split_container_path(path: str) -> tuple[tuple[str, ...], str]:
    """PATH as (the containers it is inside, outermost first, each as its full path; the path inside the innermost).

    ``C:/outer.zip!/inner.7z!/file.txt`` -> (("C:/outer.zip", "C:/outer.zip!/inner.7z"), "file.txt"); a path with no
    separator -> ((), path). Read from the path alone: see the module docstring."""
    parts = path.split(CONTAINER_SEPARATOR)
    containers = tuple(CONTAINER_SEPARATOR.join(parts[: i + 1]) for i in range(len(parts) - 1))
    return containers, parts[-1]
