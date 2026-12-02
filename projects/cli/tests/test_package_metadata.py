"""The published package's metadata: name, version, license and the --version flag."""

import importlib.metadata
import tomllib
from pathlib import Path

import pytest
from click.testing import CliRunner
from nemesis_cli.main import cli
from nemesis_cli.version import DISTRIBUTION_NAME

CLI_DIR = Path(__file__).resolve().parent.parent
PYPROJECT = tomllib.loads((CLI_DIR / "pyproject.toml").read_text())


def test_distribution_name_matches_pyproject():
    assert PYPROJECT["project"]["name"] == DISTRIBUTION_NAME


def test_installed_metadata():
    meta = importlib.metadata.metadata(DISTRIBUTION_NAME)
    assert meta["License-Expression"] == "BSD-3-Clause"
    assert meta.get_all("License-File") == ["LICENSE"]
    assert meta["Author"] == "SpecterOps"
    assert meta["Maintainer"] == "SpecterOps"
    assert meta["Requires-Python"] == ">=3.13"


def test_only_the_nemesis_command_is_installed():
    assert PYPROJECT["project"]["scripts"] == {"nemesis": "nemesis_cli.main:main"}


def test_version_flag_prints_the_installed_version():
    result = CliRunner().invoke(cli, ["--version"])
    assert result.exit_code == 0
    assert result.output == f"nemesis, version {importlib.metadata.version(DISTRIBUTION_NAME)}\n"


def test_version_flag_needs_no_config_or_checkout(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert CliRunner().invoke(cli, ["--version"]).exit_code == 0


def test_license_matches_the_repo_license():
    root_license = CLI_DIR.parent.parent / "LICENSE"
    if not root_license.is_file():
        pytest.skip("not running from a Nemesis checkout")
    assert (CLI_DIR / "LICENSE").read_text() == root_license.read_text(), (
        "projects/cli/LICENSE must be a copy of the repo LICENSE (it ships in the wheel): cp ../../LICENSE LICENSE"
    )
