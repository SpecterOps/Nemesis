import logging
import re
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from nemesis_cli.nemesis_client import NemesisClient, PreviewNemesisClient
from nemesis_cli.preflight import PreflightError, check_nemesis_availability
from nemesis_cli.shared.api import ErrorResponse, HealthResponse

LOGGER = logging.getLogger(__name__)


def client_returning(health) -> MagicMock:
    client = MagicMock(spec=NemesisClient)
    client.cfg = SimpleNamespace(url="https://nemesis.local")
    client.get_health = AsyncMock(return_value=health)
    return client


@pytest.mark.asyncio
async def test_healthy_nemesis_passes_with_the_given_timeout():
    client = client_returning(HealthResponse(status="healthy"))
    await check_nemesis_availability(client, timeout=7, logger=LOGGER)
    client.get_health.assert_awaited_once_with(timeout=7)


@pytest.mark.asyncio
async def test_error_response_fails_with_its_detail():
    client = client_returning(ErrorResponse(detail="Error getting health status: 503"))
    with pytest.raises(RuntimeError, match=re.escape("https://nemesis.local: Error getting health status: 503")):
        await check_nemesis_availability(client, timeout=1, logger=LOGGER)


@pytest.mark.asyncio
async def test_unhealthy_status_fails():
    client = client_returning(HealthResponse(status="degraded"))
    with pytest.raises(RuntimeError, match="service status is 'degraded'"):
        await check_nemesis_availability(client, timeout=1, logger=LOGGER)


@pytest.mark.asyncio
async def test_preview_client_fails_locally_before_network_access(monkeypatch):
    client = PreviewNemesisClient()
    get_health = AsyncMock()
    monkeypatch.setattr(client, "get_health", get_health, raising=False)
    with pytest.raises(RuntimeError, match="Preview uploads have no Nemesis health endpoint"):
        await check_nemesis_availability(client, timeout=1, logger=LOGGER)  # type: ignore[arg-type]
    get_health.assert_not_awaited()


@pytest.mark.asyncio
async def test_failure_is_a_preflight_error():
    client = client_returning(ErrorResponse(detail="Could not connect"))
    with pytest.raises(PreflightError):
        await check_nemesis_availability(client, timeout=1, logger=LOGGER)
