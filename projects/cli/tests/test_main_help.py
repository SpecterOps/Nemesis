"""The connector commands' --help output tells operators where processing state lives."""

from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner
from nemesis_cli.main import cli


@pytest.mark.parametrize("command", ["connect-outflank", "connect-cobaltstrike"])
def test_help_shows_xdg_state_dir(command, monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    result = CliRunner().invoke(cli, [command, "--help"], terminal_width=500)
    assert result.exit_code == 0
    assert "cache_db_path" in result.output
    assert str(tmp_path / "xdg" / "nemesis" / "connectors") in result.output


@pytest.mark.parametrize("command", ["connect-outflank", "connect-cobaltstrike"])
def test_help_falls_back_to_home_state_dir(command, monkeypatch, tmp_path):
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    result = CliRunner().invoke(cli, [command, "--help"], terminal_width=500)
    assert result.exit_code == 0
    assert str(tmp_path / ".local" / "state" / "nemesis" / "connectors") in result.output


def test_mythic_help_shows_db_path(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    result = CliRunner().invoke(cli, ["connect-mythic", "--help"], terminal_width=500)
    assert result.exit_code == 0
    assert "db.path" in result.output
    assert str(Path(tmp_path) / "xdg" / "nemesis" / "connectors") in result.output
    assert "cache_db_path" not in result.output


@pytest.mark.parametrize("command", ["submit", "monitor"])
def test_a_token_is_required_from_the_flag_the_environment_or_login(command, tmp_path, monkeypatch):
    monkeypatch.delenv("NEMESIS_API_TOKEN", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))  # no token kept by `nemesis login`
    with patch(f"nemesis_cli.main.{command}_main") as main:
        result = CliRunner().invoke(cli, [command, str(tmp_path), "--project", "p"])
    assert result.exit_code == 1
    assert "nemesis login" in result.output
    assert "--token" in result.output and "NEMESIS_API_TOKEN" in result.output
    main.assert_not_called()


@pytest.mark.parametrize("command", ["submit", "monitor"])
def test_project_is_required_and_has_no_default(command, tmp_path):
    result = CliRunner().invoke(cli, [command, str(tmp_path)])
    assert result.exit_code == 2
    assert "--project" in result.output


@pytest.mark.parametrize(
    ("command", "target"), [("submit", "nemesis_cli.main.submit_main"), ("monitor", "nemesis_cli.main.monitor_main")]
)
@pytest.mark.parametrize("source", ["env", "flag"])
def test_token_comes_from_the_flag_or_the_environment(command, target, source, tmp_path, monkeypatch):
    args = [command, str(tmp_path), "--project", "p"]
    if source == "flag":
        monkeypatch.setenv("NEMESIS_API_TOKEN", "nem_from_env")
        args += ["--token", "nem_from_flag"]
    else:
        monkeypatch.setenv("NEMESIS_API_TOKEN", "nem_from_env")
    with patch(target) as main:
        result = CliRunner().invoke(cli, args)
    assert result.exit_code == 0, result.output
    assert f"nem_from_{source}" in main.call_args.args
    assert not any(
        option in CliRunner().invoke(cli, [command, "--help"]).output for option in ("--password", "--username")
    )


def test_submit_file_option_needs_no_paths(tmp_path, monkeypatch):
    monkeypatch.setenv("NEMESIS_API_TOKEN", "nem_x")
    target = tmp_path / "x.zip"
    target.write_bytes(b"PK")
    with patch("nemesis_cli.main.submit_main") as main:
        result = CliRunner().invoke(cli, ["submit", "--container", "-f", str(target), "-j", "p"])
    assert result.exit_code == 0, result.output
    args = main.call_args.args
    assert args[1] == () and args[8] == str(target) and args[9] is True  # paths, file_path, container


def test_submit_without_paths_or_file_fails_clearly(tmp_path, monkeypatch):
    monkeypatch.setenv("NEMESIS_API_TOKEN", "nem_x")
    with patch("nemesis_cli.submit.submit_files") as submit_files, patch("nemesis_cli.submit.logger") as logger:
        result = CliRunner().invoke(cli, ["submit", "-j", "p"])
    assert result.exit_code == 1
    assert "pass PATHS... or -f FILE" in logger.error.call_args.args[0]
    submit_files.assert_not_called()


def test_submit_help_shows_paths_as_optional():
    output = CliRunner().invoke(cli, ["submit", "--help"]).output
    assert "[PATHS]..." in output and "-f, --file" in output


def test_monitor_has_the_short_options_of_submit(tmp_path, monkeypatch):
    monkeypatch.setenv("NEMESIS_API_TOKEN", "nem_x")
    with patch("nemesis_cli.main.monitor_main") as main:
        result = CliRunner().invoke(cli, ["monitor", str(tmp_path), "-j", "proj", "-s", "host://WS01"])
    assert result.exit_code == 0, result.output
    args = main.call_args.args
    assert args[4] == "proj" and args[9] == "host://WS01"
    output = CliRunner().invoke(cli, ["monitor", "--help"]).output
    assert "-j, --project" in output and "-s, --source" in output
