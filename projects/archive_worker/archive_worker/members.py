"""What every format reports about a member, and the checks that decide whether it may be extracted.

A member's name is only ever metadata: members are written to temporary files the worker names itself and staged
under the slot IDs the coordinator derived, so no name can place a file anywhere. Unsafe names are still refused (as
today), since the coordinator joins the member's path to the archive's to name the child file.
"""

import pathlib
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol

from common.worker_contracts.archive import MemberFailureReason, MemberSecurityInfo
from common.worker_contracts.limits import MAX_MEMBER_PATH_CHARS, MAX_OWNER_CHARS

# The longest name one path component may have (today's check; most filesystems' limit)
MAX_NAME_CHARS = 255


class Writable(Protocol):
    def write(self, data: bytes, /) -> int: ...


class MemberError(Exception):
    """One member can't be extracted; the batch goes on. The message is fixed text, never data from the archive."""

    def __init__(self, reason: MemberFailureReason, message: str) -> None:
        super().__init__(message)
        self.reason = reason


@dataclass
class Entry:
    """One member, as its format records it.

    ``position``: the cursor position that resumes at this member (format-specific, JSON-serialisable).
    ``write(dest, size)``: copies the member's SIZE bytes to DEST (the format reads them); None when it isn't a
    regular file.
    """

    key: str
    path: str  # "/"-separated, as the archive names it (checked by unsafe_path_reason before use)
    filter_path: str  # what the import's filters are matched against
    size: int  # declared uncompressed size
    position: Any
    compressed_size: int | None = None
    is_dir: bool = False
    is_regular: bool = True
    encrypted: bool = False
    unsupported: bool = False  # a method the format's reader can't decompress
    details: dict[str, Any] = field(default_factory=dict)
    write: Callable[[Writable, int], Any] | None = None
    ordinal: int = 0  # set by the batch: the entry's place in the batch's walk


def normalize_member_path(name: str) -> str:
    """NAME with "\\" as "/" and empty and "." components dropped (the path the child file gets)."""
    parts = [part for part in name.replace("\\", "/").split("/") if part not in ("", ".")]
    return "/".join(parts)


def unsafe_path_reason(name: str) -> str | None:
    """Why NAME (a member's name as stored) is not extracted, or None: empty, a NUL, absolute (POSIX or Windows), a
    drive, a ".." component, a component over MAX_NAME_CHARS, or a path over MAX_MEMBER_PATH_CHARS."""
    if not name or "\x00" in name:
        return "empty name or NUL in name"
    posix = pathlib.PurePosixPath(name.replace("\\", "/"))
    windows = pathlib.PureWindowsPath(name)
    if posix.is_absolute() or windows.is_absolute() or windows.drive:
        return "absolute path"
    if ".." in posix.parts:
        return "path leaves the archive"
    if any(len(part) > MAX_NAME_CHARS for part in posix.parts):
        return "name too long"
    normalized = normalize_member_path(name)
    if not normalized or len(normalized) > MAX_MEMBER_PATH_CHARS:
        return "path empty or too long"
    return None


def member_times_and_security(details: dict[str, Any]) -> dict[str, Any]:
    """common.file_details' dict as ArchiveMember fields (owner and group cut to their column size, mode to 16 bits)."""
    fields: dict[str, Any] = {
        name: details[name]
        for name in ("creation_time", "access_time", "modification_time")
        if isinstance(details.get(name), datetime)
    }
    security = details.get("security_info")
    if isinstance(security, dict):
        owner, group, mode = security.get("owner"), security.get("group"), security.get("mode")
        info = MemberSecurityInfo(
            owner=_clean(owner) if owner is not None else None,
            group=_clean(group) if group is not None else None,
            mode=int(mode) & 0o177777 if isinstance(mode, int) else None,
        )
        if info.owner is not None or info.group is not None or info.mode is not None:
            fields["security_info"] = info
    return fields


def _clean(value: Any) -> str:
    return str(value).replace("\x00", "")[:MAX_OWNER_CHARS]
