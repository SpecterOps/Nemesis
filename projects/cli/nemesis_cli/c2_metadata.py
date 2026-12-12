"""Shared helpers for building Nemesis file metadata from C2 download records."""

from datetime import UTC, datetime


def as_utc(value: datetime | None) -> datetime:
    """Return ``value`` as an aware UTC datetime; naive values are taken to be UTC, and None means now."""
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def join_remote_path(directory: str | None, name: str | None) -> str:
    """Join a C2-reported directory and file name using the directory's own separator.

    Windows directories (``C:\\dir`` or ``\\\\server\\share``) keep backslashes; everything else uses ``/``.
    Either part may be empty.
    """
    directory = directory or ""
    name = name or ""
    if not directory:
        return name
    if not name:
        return directory
    separator = "\\" if "\\" in directory and "/" not in directory else "/"
    if directory.endswith(("\\", "/")):
        return f"{directory}{name}"
    return f"{directory}{separator}{name}"
