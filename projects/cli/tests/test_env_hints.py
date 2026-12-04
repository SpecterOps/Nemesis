"""Warnings for environment variables meant for Nemesis that aren't read as written (nemesis_cli/env_hints.py)."""

import pytest
from click.testing import CliRunner
from nemesis_cli.config import Config
from nemesis_cli.env_hints import canonical, env_hints, known_names, model_env_names
from nemesis_cli.main import cli


@pytest.fixture(scope="module")
def known():
    return known_names()


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        # Old names, with the new one when it exists
        ("MYTHIC_SYNC_DB__PATH", "set NEMESIS_MYTHIC__DB__PATH instead"),
        ("MYTHIC_SYNC_NETWORKING__CA_FILE", "set NEMESIS_MYTHIC__NETWORKING__CA_FILE instead"),
        ("MYTHIC_SYNC_PROJECT", "set NEMESIS_MYTHIC__PROJECT instead"),
        ("MYTHIC_SYNC_FOO", "are now NEMESIS_MYTHIC__<SECTION>__<KEY>"),
        # A single underscore where nested keys need two
        ("NEMESIS_MYTHIC_DB__PATH", "did you mean NEMESIS_MYTHIC__DB__PATH? Nested keys are separated by a double"),
        ("NEMESIS_MYTHIC__DB_PATH", "did you mean NEMESIS_MYTHIC__DB__PATH? Nested keys are separated by a double"),
        ("NEMESIS_OUTFLANK_NEMESIS_URL", "did you mean NEMESIS_OUTFLANK__NEMESIS__URL?"),
        # Case and extra underscores
        ("nemesis_build", "did you mean NEMESIS_BUILD?"),
        ("NEMESIS__ENVIRONMENT", "did you mean NEMESIS_ENVIRONMENT?"),
        ("Egress_Proxy_Symbols_Allow", "did you mean EGRESS_PROXY_SYMBOLS_ALLOW?"),
        # Typos
        ("NEMESIS_ENVIROMENT", "did you mean NEMESIS_ENVIRONMENT?"),
        ("NEMESIS_PROFILE", "did you mean NEMESIS_PROFILES?"),
        ("EGRESS_PROXY_LLM_ALLOWS", "did you mean EGRESS_PROXY_LLM_ALLOW?"),
        ("PHOENIX_ENABLE", "did you mean PHOENIX_ENABLED?"),
        ("SYMBOL_STORE", "did you mean SYMBOL_STORES?"),
        ("NEMESIS_MYTHIC__DATABASE__PATH", "did you mean NEMESIS_MYTHIC__DB__PATH?"),
        # Under a connector's prefix but nothing close: how its names are built
        ("NEMESIS_COBALTSTRIKE__WHATEVER", "is not a Cobalt Strike connector setting: its variables are"),
    ],
)
def test_hints(known, name, expected):
    (message,) = env_hints({name: "x"}, known)
    assert message.startswith(name) and expected in message


@pytest.mark.parametrize(
    "name",
    [
        "NEMESIS_ENVIRONMENT",  # read as written
        "NEMESIS_MYTHIC__DB__PATH",
        "NEMESIS_OUTFLANK__NEMESIS__URL",
        "nemesis_mythic__db__path",  # connector variables are read regardless of case
        "NEMESIS_PASSWORD",  # read elsewhere (.env)
        "NEMESIS_API_TOKEN",  # read elsewhere (submit, monitor)
        "NEMESIS_CPUS",
        "NEMESIS_SMOKE_TIMEOUT",  # test variables
        "NEMESIS_HOUSEKEEPING_TEST_POSTGRES_DSN",
        "NEMESIS_SOMETHING_UNRELATED",  # no close name: not ours to judge
        "EGRESS_PROXY_LLM_PASSWORD",
        "PHOENIX_ENDPOINT",  # another PHOENIX_ variable, not a typo
        "HOME",
        "PATH",
    ],
)
def test_no_hint(known, name):
    assert env_hints({name: "x"}, known) == []


def test_the_registry_covers_every_settings_variable(known):
    from nemesis_cli.ctl.settings import ENV_VARS

    assert set(ENV_VARS) <= known
    assert {"NEMESIS_MYTHIC__SYNC__PENDING_GIVE_UP_DAYS", "NEMESIS_COBALTSTRIKE__CONN_TIMEOUT_SEC"} <= known


def test_model_env_names_follows_nested_models():
    names = model_env_names("P__", Config)
    assert {"P__NEMESIS", "P__NEMESIS__URL", "P__NEMESIS__CREDENTIAL__TOKEN", "P__CONN_TIMEOUT_SEC"} <= names
    assert "P__OUTFLANK" in names  # a list: given whole, as JSON


def test_canonical():
    assert canonical("nemesis__mythic_db__path_") == "NEMESIS_MYTHIC_DB_PATH"


def test_the_cli_prints_the_hints_before_a_command(tmp_path, monkeypatch):
    root = tmp_path / "nemesis"
    root.mkdir()
    (root / "compose.base.yaml").write_text("")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("XDG_CONFIG_DIRS", str(tmp_path / "sys"))
    result = CliRunner().invoke(
        cli,
        ["config", "show", "--project-dir", str(root)],
        env={"MYTHIC_SYNC_DB__PATH": "/state", "NEMESIS_ENVIROMENT": "prod"},
    )
    assert result.exit_code == 0, result.output
    assert "Warning: MYTHIC_SYNC_DB__PATH is no longer read" in result.output
    assert "Warning: NEMESIS_ENVIROMENT is not read: did you mean NEMESIS_ENVIRONMENT?" in result.output
    # The command still runs (a warning, not an error)
    assert "project_dir" in result.output


def test_the_options_envvars_are_known(tmp_path, monkeypatch):
    root = tmp_path / "nemesis"
    root.mkdir()
    (root / "compose.base.yaml").write_text("")
    result = CliRunner().invoke(
        cli, ["config", "show", "--project-dir", str(root)], env={"NEMESIS_IGNORE_CERT_ERRORS": "1"}
    )
    assert "Warning" not in result.output
