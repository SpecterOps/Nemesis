"""Project identifiers.

A project is identified by its id (projects.id, a UUID) everywhere: keys, payloads, headers, storage, logs. Its name
is a display label that can change.
"""

from uuid import UUID

# A project id for tests and examples. No deployment has it: the project a new one starts with (named "default") gets
# a random id like every other
EXAMPLE_PROJECT_ID = UUID("00000000-0000-0000-0000-000000000001")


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
