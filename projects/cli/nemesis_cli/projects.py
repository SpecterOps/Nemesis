"""Projects typed by a person (a name or an id) and the Nemesis project id they stand for.

Nemesis identifies a project by its id (a UUID); the name is a display label. Where a person names a project (the
--project option, a connector's settings), a UUID is taken as the id and anything else as a name, looked up once with
``GET /api/projects?name=<name>`` (a case-insensitive exact match) using the caller's credentials.
"""

from typing import Any
from urllib.parse import quote
from uuid import UUID

PROJECTS_PATH = "/api/projects"


def parse_project_id(typed: str) -> UUID | None:
    """The UUID ``typed`` spells, or None when it is a name."""
    try:
        return UUID(typed.strip())
    except (ValueError, AttributeError):
        return None


def project_lookup_path(typed: str) -> str:
    """The API path listing the project ``typed`` names: by name for a name, every reachable project for an id."""
    if parse_project_id(typed) is not None:
        return PROJECTS_PATH
    return f"{PROJECTS_PATH}?name={quote(typed.strip(), safe='')}"


def find_project(projects: Any, typed: str) -> dict | None:
    """The project in an API project list that ``typed`` names: by id for a UUID, else by name (case-insensitive).

    Raises ValueError when ``projects`` is not a list of projects with an ``id`` and a ``name``.
    """
    if not isinstance(projects, list) or not all(isinstance(p, dict) and "id" in p and "name" in p for p in projects):
        raise ValueError("not a list of projects")
    project_id = parse_project_id(typed)
    if project_id is not None:
        return next((p for p in projects if parse_project_id(str(p["id"])) == project_id), None)
    name = typed.strip().casefold()
    return next((p for p in projects if str(p["name"]).casefold() == name), None)


def unknown_project_message(typed: str) -> str:
    """Why a typed project can't be used: it doesn't exist, or these credentials can't reach it."""
    return f"Project '{typed}' does not exist or these credentials can't reach it."
