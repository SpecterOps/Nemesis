"""Nemesis preflight checks for the Outflank connector."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from nemesis_cli.config import Config
from nemesis_cli.shared.api import ErrorResponse, HealthResponse
from nemesis_cli.stage1_connector.stage1_connector import run_outflank_connector

MODULE = "nemesis_cli.stage1_connector.stage1_connector"


@pytest.fixture
def config():
    return Config(
        nemesis={"url": "https://nemesis.local", "credential": {"token": "nem_test"}},
        outflank=[{"url": "https://outflank.local", "credential": {"username": "connector", "password": "password"}}],
        conn_timeout_sec=5,
        validate_https_certs=True,
    )


@pytest.mark.asyncio
async def test_preflight_before_outflank(config):
    events = []

    def health(**kwargs):
        events.append("preflight")
        return HealthResponse(status="healthy")

    async def monitor(*args):
        events.append("monitor")

    with (
        patch(f"{MODULE}.NemesisClient") as client,
        patch(f"{MODULE}.setup_outflank_monitor", side_effect=monitor) as setup,
    ):
        client.return_value.__aenter__.return_value = client.return_value
        client.return_value.get_health = AsyncMock(side_effect=health)
        await run_outflank_connector(config, MagicMock())
        client.return_value.get_health.assert_called_once_with(timeout=5)
        assert setup.await_args.args[3] is client.return_value
    assert events == ["preflight", "monitor"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "health",
    [ErrorResponse(detail="Connection refused"), ErrorResponse(detail="HTTP 401"), HealthResponse(status="unhealthy")],
)
async def test_failed_preflight_prevents_outflank_startup(config, health):
    with patch(f"{MODULE}.NemesisClient") as client, patch(f"{MODULE}.setup_outflank_monitor") as setup:
        client.return_value.__aenter__.return_value = client.return_value
        client.return_value.get_health = AsyncMock(return_value=health)
        with pytest.raises(RuntimeError, match="Nemesis preflight check failed"):
            await run_outflank_connector(config, MagicMock())
        setup.assert_not_called()


@pytest.mark.asyncio
async def test_monitor_errors_propagate(config):
    with (
        patch(f"{MODULE}.NemesisClient") as client,
        patch(f"{MODULE}.setup_outflank_monitor", side_effect=RuntimeError("Server disconnected")),
    ):
        client.return_value.__aenter__.return_value = client.return_value
        client.return_value.get_health = AsyncMock(return_value=HealthResponse(status="healthy"))
        with pytest.raises(RuntimeError, match="Server disconnected"):
            await run_outflank_connector(config, MagicMock())


@pytest.mark.asyncio
async def test_no_servers_skips_preflight(config):
    config.outflank = []
    with patch(f"{MODULE}.NemesisClient") as client:
        await run_outflank_connector(config, MagicMock())
        client.assert_not_called()


@pytest.mark.parametrize("connector", ["connect-mythic", "connect-outflank"])
def test_failed_preflight_exits_nonzero(connector, tmp_path):
    from click.testing import CliRunner
    from nemesis_cli.main import cli

    config_path = tmp_path / "connector.yaml"
    config_path.write_text("{}")
    with (
        patch("nemesis_cli.main.load_config", return_value=MagicMock()),
        patch("nemesis_cli.main.start", side_effect=RuntimeError("Nemesis preflight check failed")),
        patch("nemesis_cli.main.run_outflank_connector", side_effect=RuntimeError("Nemesis preflight check failed")),
    ):
        result = CliRunner().invoke(cli, [connector, "--config", str(config_path)])
    assert result.exit_code == 1


@pytest.mark.parametrize("connector", ["connect-mythic", "connect-outflank", "connect-cobaltstrike"])
def test_preflight_error_is_one_line_without_traceback(connector, tmp_path, caplog):
    from click.testing import CliRunner
    from nemesis_cli.main import cli
    from nemesis_cli.preflight import PreflightError

    config_path = tmp_path / "connector.yaml"
    config_path.write_text("{}")
    error = PreflightError("Nemesis preflight check failed for https://n: HTTPS certificate verification failed")
    with (
        patch("nemesis_cli.main.load_config", return_value=MagicMock()),
        patch("nemesis_cli.main.start", side_effect=error),
        patch("nemesis_cli.main.run_outflank_connector", side_effect=error),
        patch("nemesis_cli.main.run_cobaltstrike_connector", side_effect=error),
    ):
        result = CliRunner().invoke(cli, [connector, "--config", str(config_path)])
    assert result.exit_code == 1
    combined = result.output + caplog.text
    assert "certificate verification failed" in combined
    assert "Traceback" not in combined
    assert "Unexpected error" not in combined
