"""Connector config lookup when --config is omitted, and --showconfig printing the packaged example."""

import logging
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from click.testing import CliRunner
from nemesis_cli.connector_config import (
    CONFIG_FILE_NAMES,
    config_search_paths,
    example_config,
    find_connector_config,
)
from nemesis_cli.main import cli

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "nemesis_cli" / "examples"
TOOLS = sorted(CONFIG_FILE_NAMES)


@pytest.fixture
def dirs(tmp_path, monkeypatch):
    """An empty working directory and XDG config dirs, all under tmp_path."""
    work, home, system = tmp_path / "work", tmp_path / "home-config", tmp_path / "etc-xdg"
    for directory in (work, home / "nemesis", system / "nemesis"):
        directory.mkdir(parents=True)
    monkeypatch.chdir(work)
    env = {"XDG_CONFIG_HOME": str(home), "XDG_CONFIG_DIRS": str(system)}
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    return work, home / "nemesis", system / "nemesis", env


@pytest.mark.parametrize("tool", TOOLS)
def test_example_config_is_the_packaged_file(tool):
    assert example_config(tool) == (EXAMPLES_DIR / CONFIG_FILE_NAMES[tool]).read_text()


def test_unknown_tool_is_rejected():
    with pytest.raises(ValueError, match="Unknown tool name"):
        example_config("sliver")


def test_search_order(dirs):
    work, home, system, env = dirs
    assert config_search_paths("mythic", environ=env) == [
        work / "settings_mythic.yaml",
        home / "settings_mythic.yaml",
        system / "settings_mythic.yaml",
    ]


def test_search_defaults_without_xdg_variables(tmp_path):
    paths = config_search_paths("outflank", cwd=tmp_path, environ={"HOME": "/home/op"})
    assert paths == [
        tmp_path / "settings_outflank.yaml",
        Path("/home/op/.config/nemesis/settings_outflank.yaml"),
        Path("/etc/xdg/nemesis/settings_outflank.yaml"),
    ]


@pytest.mark.parametrize("winner", [0, 1, 2])
def test_first_existing_file_wins(dirs, winner):
    work, home, system, env = dirs
    candidates = [work, home, system]
    for directory in candidates[winner:]:
        (directory / "settings_mythic.yaml").write_text("{}")
    assert find_connector_config("mythic", environ=env) == candidates[winner] / "settings_mythic.yaml"


def test_directory_with_the_config_name_is_skipped(dirs):
    work, home, _, env = dirs
    (work / "settings_mythic.yaml").mkdir()
    (home / "settings_mythic.yaml").write_text("{}")
    assert find_connector_config("mythic", environ=env) == home / "settings_mythic.yaml"


def test_nothing_found(dirs):
    assert find_connector_config("cobaltstrike", environ=dirs[3]) is None


# --- through the CLI ---


def invoke(*args: str):
    with (
        patch("nemesis_cli.main.load_config", return_value=MagicMock()) as load_config,
        patch("nemesis_cli.main.run_outflank_connector", new=AsyncMock()),
        patch("nemesis_cli.main.run_cobaltstrike_connector", new=AsyncMock()),
        patch("nemesis_cli.main.start", new=AsyncMock()) as start,
    ):
        result = CliRunner().invoke(cli, list(args))
    return result, load_config, start


@pytest.mark.parametrize("tool", TOOLS)
def test_showconfig_prints_example_without_any_config_file(dirs, tool):
    result, load_config, start = invoke(f"connect-{tool}", "--showconfig")
    assert result.exit_code == 0, result.output
    assert result.output == example_config(tool)
    load_config.assert_not_called()
    start.assert_not_called()


def test_showconfig_ignores_a_given_config(dirs, tmp_path):
    own = tmp_path / "mine.yaml"
    own.write_text("project: mine\n")
    result, _, _ = invoke("connect-outflank", "-c", str(own), "--showconfig")
    assert result.output == example_config("outflank")


@pytest.mark.parametrize("tool", TOOLS)
def test_missing_config_is_a_usage_error_naming_every_searched_path(dirs, tool):
    work, home, system, _ = dirs
    result, load_config, start = invoke(f"connect-{tool}")
    assert result.exit_code == 2
    name = CONFIG_FILE_NAMES[tool]
    for directory in (work, home, system):
        assert str(directory / name) in result.output
    assert f"nemesis connect-{tool} --showconfig > {home / name}" in result.output
    load_config.assert_not_called()
    start.assert_not_called()


@pytest.mark.parametrize("tool", ["outflank", "cobaltstrike"])
def test_found_config_is_used(dirs, tool):
    _, home, _, _ = dirs
    path = home / CONFIG_FILE_NAMES[tool]
    path.write_text("{}")
    result, load_config, _ = invoke(f"connect-{tool}")
    assert result.exit_code == 0, result.output
    assert load_config.call_args.args == (str(path), tool)


def test_found_config_is_used_by_mythic(dirs):
    work = dirs[0]
    (work / "settings_mythic.yaml").write_text("{}")
    result, _, start = invoke("connect-mythic")
    assert result.exit_code == 0, result.output
    assert start.call_args.args[0] == str(work / "settings_mythic.yaml")


def test_explicit_config_beats_search(dirs, tmp_path):
    (dirs[0] / "settings_outflank.yaml").write_text("{}")
    own = tmp_path / "mine.yaml"
    own.write_text("{}")
    result, load_config, _ = invoke("connect-outflank", "--config", str(own))
    assert result.exit_code == 0, result.output
    assert load_config.call_args.args[0] == str(own)


def test_explicit_missing_config_is_rejected(dirs, tmp_path):
    (dirs[0] / "settings_outflank.yaml").write_text("{}")
    result, load_config, _ = invoke("connect-outflank", "--config", str(tmp_path / "nope.yaml"))
    assert result.exit_code == 2
    assert "does not exist" in result.output
    load_config.assert_not_called()


def test_help_needs_no_config_and_names_the_search(dirs):
    result, _, _ = invoke("connect-mythic", "--help")
    assert result.exit_code == 0
    assert "~/.config/nemesis" in result.output
    assert "settings_mythic.yaml" in result.output


# --- the config file in use is logged at startup ---


@pytest.mark.parametrize(("tool", "label"), [("outflank", "Outflank"), ("cobaltstrike", "Cobalt Strike")])
def test_relative_config_is_logged_as_an_absolute_path(dirs, tool, label, caplog):
    caplog.set_level(logging.INFO)
    work = dirs[0]
    (work / "relative.yaml").write_text("{}")
    result, load_config, _ = invoke(f"connect-{tool}", "-c", "relative.yaml")
    assert result.exit_code == 0, result.output
    expected = str(work / "relative.yaml")
    assert load_config.call_args.args[0] == expected
    assert f"Starting {label} connector using the config file: {expected}" in caplog.text


def test_searched_config_is_logged(dirs, caplog):
    caplog.set_level(logging.INFO)
    home = dirs[1]
    (home / "settings_outflank.yaml").write_text("{}")
    result, _, _ = invoke("connect-outflank")
    assert result.exit_code == 0, result.output
    assert f"using the config file: {home / 'settings_outflank.yaml'}" in caplog.text


@pytest.mark.asyncio
async def test_mythic_logs_its_config_file(dirs, caplog, monkeypatch):
    from nemesis_cli.mythic_connector import mythic_connector

    caplog.set_level(logging.INFO)
    work = dirs[0]
    path = work / "settings_mythic.yaml"
    path.write_text("{}")
    monkeypatch.setattr(mythic_connector, "get_settings", lambda _path: MagicMock())
    with patch("nemesis_cli.mythic_connector.sync.SyncService") as service:
        service.return_value.run = AsyncMock()
        await mythic_connector.start("settings_mythic.yaml", debug=False)
    assert f"Starting Mythic connector using the config file: {path}" in caplog.text
