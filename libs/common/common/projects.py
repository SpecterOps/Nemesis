"""Project identifiers.

A project is identified by its id (projects.id, a UUID) everywhere: keys, payloads, headers, storage, logs. Its name
is a display label that can change.
"""

from uuid import UUID

# The project a new deployment starts with (named "default"), seeded with this fixed id
DEFAULT_PROJECT_ID = UUID("00000000-0000-0000-0000-000000000001")


def parse_project_id(value: object) -> UUID | None:
    """VALUE as a project id (a UUID, or its string form), or None when it isn't one."""
    if isinstance(value, UUID):
        return value
    if not isinstance(value, str):
        return None
    try:
        return UUID(value.strip())
    except ValueError:
        return None
