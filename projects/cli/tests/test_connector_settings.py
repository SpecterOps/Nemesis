"""Connector settings: flags > NEMESIS_<CONNECTOR>__* environment variables > the YAML file > defaults
(nemesis_cli/config.py for Outflank and Cobalt Strike, nemesis_cli/mythic_connector/config.py for Mythic)."""

import json
import os
from pathlib import Path

import pytest
import yaml
from nemesis_cli.config import NEMESIS_TOKEN_HELP, env_prefix, load_config
from nemesis_cli.main import apply_ignore_cert_errors
from nemesis_cli.mythic_connector import config as mythic_config
from pydantic import ValidationError

SETTINGS_DIR = Path(__file__).resolve().parent.parent / "nemesis_cli" / "examples"


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    for key in list(os.environ):
        if key.startswith(("NEMESIS_MYTHIC__", "NEMESIS_OUTFLANK__", "NEMESIS_COBALTSTRIKE__")):
            monkeypatch.delenv(key)
    mythic_config.get_settings.cache_clear()
    yield
    mythic_config.get_settings.cache_clear()


def sample(tmp_path: Path, name: str, **changes) -> str:
    data = yaml.safe_load((SETTINGS_DIR / f"settings_{name}.yaml").read_text())
    data.update(changes)
    path = tmp_path / f"{name}.yaml"
    path.write_text(yaml.safe_dump(data))
    return str(path)


# --- Outflank and Cobalt Strike ---


def test_env_prefixes():
    assert (env_prefix("outflank"), env_prefix("cobaltstrike")) == ("NEMESIS_OUTFLANK__", "NEMESIS_COBALTSTRIKE__")


def test_the_environment_overrides_the_file(tmp_path, monkeypatch):
    path = sample(tmp_path, "outflank", conn_timeout_sec=30)
    monkeypatch.setenv("NEMESIS_OUTFLANK__CONN_TIMEOUT_SEC", "5")
    monkeypatch.setenv("NEMESIS_OUTFLANK__NEMESIS__EXPIRATION_DAYS", "7")
    monkeypatch.setenv("NEMESIS_OUTFLANK__CACHE_DB_PATH", str(tmp_path / "state"))
    cfg = load_config(path, "outflank")
    assert cfg.conn_timeout_sec == 5
    assert cfg.nemesis.expiration_days == 7  # nested key, merged into the file's [nemesis]
    assert str(cfg.nemesis.url).startswith("https://")  # the rest of [nemesis] still comes from the file
    assert cfg.cache_db_path == tmp_path / "state"


def test_a_list_comes_from_json(tmp_path, monkeypatch):
    path = sample(tmp_path, "outflank")
    entry = {"url": "https://other.local", "credential": {"username": "u", "password": "p"}}
    monkeypatch.setenv("NEMESIS_OUTFLANK__OUTFLANK", json.dumps([entry]))
    cfg = load_config(path, "outflank")
    assert [str(o.url) for o in cfg.outflank or []] == ["https://other.local"]


def test_each_connector_reads_only_its_own_variables(tmp_path, monkeypatch):
    monkeypatch.setenv("NEMESIS_COBALTSTRIKE__CONN_TIMEOUT_SEC", "5")
    assert load_config(sample(tmp_path, "outflank", conn_timeout_sec=30), "outflank").conn_timeout_sec == 30


def test_the_flag_wins_over_the_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("NEMESIS_COBALTSTRIKE__VALIDATE_HTTPS_CERTS", "true")
    cfg = load_config(sample(tmp_path, "cobaltstrike"), "cobaltstrike")
    assert cfg.validate_https_certs is True
    assert apply_ignore_cert_errors(cfg, True).validate_https_certs is False  # -k


def test_a_bad_environment_value_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("NEMESIS_OUTFLANK__CONN_TIMEOUT_SEC", "0")
    with pytest.raises(ValidationError, match="conn_timeout_sec"):
        load_config(sample(tmp_path, "outflank"), "outflank")


def test_a_missing_file_is_an_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_config(str(tmp_path / "none.yaml"), "outflank")


def test_the_state_directory_follows_xdg(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    data = yaml.safe_load((SETTINGS_DIR / "settings_outflank.yaml").read_text())
    data.pop("cache_db_path", None)
    path = tmp_path / "o.yaml"
    path.write_text(yaml.safe_dump(data))
    assert load_config(str(path), "outflank").cache_db_path == tmp_path / "xdg" / "nemesis" / "connectors"


# --- Mythic ---


def test_mythic_environment_overrides(tmp_path, monkeypatch):
    path = sample(tmp_path, "mythic", project="FILE-PROJECT")
    monkeypatch.setenv("NEMESIS_MYTHIC__PROJECT", "ENV-PROJECT")
    monkeypatch.setenv("NEMESIS_MYTHIC__SYNC__PENDING_GIVE_UP_DAYS", "3")
    monkeypatch.setenv("NEMESIS_MYTHIC__NETWORKING__TIMEOUT_SEC", "9")
    cfg = mythic_config.get_settings(path)
    assert (cfg.project, cfg.sync.pending_give_up_days, cfg.networking.timeout_sec) == ("ENV-PROJECT", 3, 9)
    assert cfg.mythic.url == "https://mythic.local:7443"  # untouched keys still come from the file


def test_mythic_defaults(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    data = yaml.safe_load((SETTINGS_DIR / "settings_mythic.yaml").read_text())
    for key in ("project", "db", "networking", "sync"):
        data.pop(key, None)
    data["mythic"].pop("agent_id", None)
    path = tmp_path / "m.yaml"
    path.write_text(yaml.safe_dump(data))
    cfg = mythic_config.get_settings(str(path))
    assert cfg.project == "ASSESS-TEST" and cfg.mythic.agent_id == "mythic"
    assert cfg.db.path == str(tmp_path / "xdg" / "nemesis" / "connectors")
    assert (cfg.networking.timeout_sec, cfg.networking.validate_https_certs) == (30, True)
    assert (cfg.sync.pending_give_up_days, cfg.sync.max_pending_subscriptions) == (7, 10)


@pytest.mark.parametrize(
    ("credential", "message"),
    [
        ({"username": "a", "password": "a", "token": "t"}, "not both"),
        ({"username": "a"}, "needs a username and password"),
        ({}, "needs a username and password"),
    ],
)
def test_mythic_credentials(tmp_path, credential, message):
    data = yaml.safe_load((SETTINGS_DIR / "settings_mythic.yaml").read_text())
    data["mythic"]["credential"] = credential
    path = tmp_path / "m.yaml"
    path.write_text(yaml.safe_dump(data))
    with pytest.raises(ValidationError, match=message):
        mythic_config.get_settings(str(path))


@pytest.mark.parametrize("name", ["mythic", "outflank", "cobaltstrike"])
def test_a_nemesis_username_and_password_is_refused_with_directions(tmp_path, name):
    """Nemesis takes an API token; the C2 server's own credential is unaffected."""
    data = yaml.safe_load((SETTINGS_DIR / f"settings_{name}.yaml").read_text())
    assert data["nemesis"]["credential"] == {"token": "nem_..."}
    data["nemesis"]["credential"] = {"username": "nemesis", "password": "p"}
    path = tmp_path / "c.yaml"
    path.write_text(yaml.safe_dump(data))
    with pytest.raises(ValidationError) as error:
        if name == "mythic":
            mythic_config.get_settings(str(path))
        else:
            load_config(str(path), name)
    assert NEMESIS_TOKEN_HELP in str(error.value)


def test_nemesis_token_from_the_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("NEMESIS_MYTHIC__NEMESIS__CREDENTIAL__TOKEN", "nem_from_env")
    monkeypatch.setenv("NEMESIS_OUTFLANK__NEMESIS__CREDENTIAL__TOKEN", "nem_from_env")
    assert mythic_config.get_settings(sample(tmp_path, "mythic")).nemesis.credential.token == "nem_from_env"
    assert load_config(sample(tmp_path, "outflank"), "outflank").nemesis.credential.token == "nem_from_env"


@pytest.mark.parametrize(
    ("section", "key", "value"),
    [
        ("sync", "pending_give_up_days", 0),
        ("sync", "max_pending_subscriptions", True),
        ("nemesis", "expiration_days", "x"),
    ],
)
def test_mythic_bad_values(tmp_path, section, key, value):
    data = yaml.safe_load((SETTINGS_DIR / "settings_mythic.yaml").read_text())
    data.setdefault(section, {})[key] = value
    path = tmp_path / "m.yaml"
    path.write_text(yaml.safe_dump(data))
    with pytest.raises(ValidationError, match=key):
        mythic_config.get_settings(str(path))


def test_mythic_unknown_keys_are_rejected(tmp_path):
    data = yaml.safe_load((SETTINGS_DIR / "settings_mythic.yaml").read_text())
    data["networking"]["timout_sec"] = 5  # a typo is an error, not silently ignored
    path = tmp_path / "m.yaml"
    path.write_text(yaml.safe_dump(data))
    with pytest.raises(ValidationError, match="timout_sec"):
        mythic_config.get_settings(str(path))
