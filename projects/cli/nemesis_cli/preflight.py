"""Shared startup checks for C2 connectors."""

import asyncio
import logging
from uuid import UUID

import httpx
from nemesis_cli.http_errors import CONNECTOR_TLS_FIX, connection_error_message
from nemesis_cli.nemesis_client import NemesisClient, PreviewNemesisClient, UploadClient
from nemesis_cli.projects import find_project, parse_project_id, project_lookup_path, unknown_project_message
from nemesis_cli.shared.api import ErrorResponse

PROJECT_HELP = (
    "Name a project the connector's token reaches, by name or id. Projects are created, and access to them given, "
    "under Settings > Projects."
)


class PreflightError(RuntimeError):
    """Nemesis can't be used: its message says why and what to do, so it is reported without a traceback."""


async def check_nemesis_availability(
    client: NemesisClient,
    *,
    timeout: float,  # noqa: ASYNC109  # passed to get_health's HTTP request
    logger: logging.Logger,
) -> None:
    """Require a healthy Nemesis API before starting a connector."""
    # Dry runs must never reach Nemesis; fail locally if a preview backend is passed in by mistake.
    if isinstance(client, PreviewNemesisClient):
        raise RuntimeError("Preview uploads have no Nemesis health endpoint")
    logger.info("Checking Nemesis availability")
    health = await client.get_health(timeout=timeout)
    if isinstance(health, ErrorResponse):
        raise PreflightError(f"Nemesis preflight check failed for {client.cfg.url}: {health.detail}")
    if health.status != "healthy":
        raise PreflightError(
            f"Nemesis preflight check failed for {client.cfg.url}: service status is {health.status!r}"
        )
    logger.info("Nemesis preflight check passed")


async def resolve_project(client: UploadClient, typed: str, *, logger: logging.Logger) -> UUID:
    """The id of the Nemesis project a connector's settings name (by name or id), looked up once at start.

    A name is looked up with GET /api/projects?name= (case-insensitive), an id in GET /api/projects, with the
    connector's token. A dry run never reaches Nemesis: it uses the id, or a stand-in for a name.
    """
    if isinstance(client, PreviewNemesisClient):
        return client.preview_project_id(typed)
    if not isinstance(client, NemesisClient):
        raise TypeError(f"Cannot look up projects with {type(client).__name__}")
    try:
        listed = await client.get_projects(project_lookup_path(typed))
    except asyncio.CancelledError:
        raise
    except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
        raise PreflightError(connection_error_message(client.cfg.url, exc, CONNECTOR_TLS_FIX)) from exc
    except (httpx.HTTPError, ValueError) as exc:
        raise PreflightError(f"Looking up Nemesis project '{typed}' failed: {type(exc).__name__}") from exc
    if isinstance(listed, ErrorResponse):
        raise PreflightError(f"Looking up Nemesis project '{typed}' failed: {listed.detail}")
    try:
        found = find_project(listed, typed)
    except ValueError as exc:
        raise PreflightError(f"Nemesis answered the lookup of project '{typed}' with something unexpected") from exc
    if found is None:
        raise PreflightError(f"{unknown_project_message(typed)} {PROJECT_HELP}")
    project_id = parse_project_id(str(found["id"]))
    if project_id is None:
        raise PreflightError(f"Nemesis answered the lookup of project '{typed}' with an id that is not a UUID")
    logger.info("Uploading to Nemesis project %s", project_id)
    return project_id
