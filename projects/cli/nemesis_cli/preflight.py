"""Shared startup checks for C2 connectors."""

import logging

from nemesis_cli.nemesis_client import NemesisClient, PreviewNemesisClient
from nemesis_cli.shared.api import ErrorResponse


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
    logger.info("Checking Nemesis availability at %s", client.cfg.url)
    health = await client.get_health(timeout=timeout)
    if isinstance(health, ErrorResponse):
        raise PreflightError(f"Nemesis preflight check failed for {client.cfg.url}: {health.detail}")
    if health.status != "healthy":
        raise PreflightError(
            f"Nemesis preflight check failed for {client.cfg.url}: service status is {health.status!r}"
        )
    logger.info("Nemesis preflight check passed")
