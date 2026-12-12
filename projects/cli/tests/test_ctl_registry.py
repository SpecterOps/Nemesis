"""env.example and nemesis.toml.example list every setting with the same default, and compose has no defaults of its
own: env.example (for tools/nemesis-ctl.sh) and nemesis.toml.example (the nemesis CLI's built-in defaults) are the
only places a default lives."""

import json
import re
from pathlib import Path

import pytest
from nemesis_cli.ctl import envfile, registry
from nemesis_cli.ctl.compose import Controller, Deployment
from nemesis_cli.ctl.config import ConfigError, settings_environment, validate_tables
from nemesis_cli.ctl.settings import _defaults, environment_layers

REPO = Path(__file__).resolve().parents[3]
ENV_EXAMPLE = REPO / "env.example"
COMPOSE_FILES = [REPO / "compose.yaml", REPO / "compose.override.yaml"]

pytestmark = pytest.mark.skipif(not ENV_EXAMPLE.is_file(), reason="not in a Nemesis checkout")

# Compose variables the start scripts compute (never in env.example or nemesis.toml)
COMPUTED = {
    "NEMESIS_TLS_CERT_SHA256",
    "DAPR_TRUST_ANCHORS",
    "NEMESIS_MONITORING",
    "NEMESIS_LLM",
    "NEMESIS_DEV_ACCOUNTS",
    "S3_PROXY_URL",
} | set(envfile.s3_service_keys("seaweedfs", "", ""))


def _example_names() -> list[str]:
    return [
        line.split("=", 1)[0] for line in ENV_EXAMPLE.read_text().splitlines() if re.match(r"^[A-Z][A-Z0-9_]*=", line)
    ]


def _compose_refs(line: str, pattern: str) -> list[str]:
    """The variables a compose line takes from the environment: "$$" is compose's escape for a literal "$" (a variable
    the container's shell expands, such as LiteLLM's $${PROXY_BASE_URL%/}), not a setting."""
    return re.findall(pattern, line.replace("$$", ""))


def _compose_names() -> set[str]:
    names = set()
    for path in COMPOSE_FILES:
        for line in path.read_text().splitlines():
            if not line.lstrip().startswith("#"):
                names |= set(_compose_refs(line, r"\$\{([A-Z][A-Z0-9_]*)"))
    return {n for n in names if not n.endswith("_URLENC")} - COMPUTED


def _cli_defaults() -> dict[str, str]:
    """What the CLI passes compose with no nemesis.toml of its own (its built-in defaults)."""
    return settings_environment(_defaults(), {})


def test_every_compose_setting_is_in_env_example():
    assert _compose_names() - set(_example_names()) == set()


def test_compose_has_no_default_for_a_setting():
    for path in COMPOSE_FILES:
        for number, line in enumerate(path.read_text().splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue
            for name in _compose_refs(line, r"\$\{([A-Z][A-Z0-9_]*):?-"):
                assert name.endswith("_URLENC") or name in COMPUTED, f"{path.name}:{number}: {name} has a default"


def test_env_example_lists_each_setting_once():
    names = _example_names()
    assert len(names) == len(set(names))


def test_every_env_example_setting_is_a_cli_setting_or_a_secret():
    cli = set(_cli_defaults())
    missing = set(_example_names()) - cli - set(registry.SECRETS)
    assert missing == set(), f"no nemesis.toml key for {sorted(missing)}"


@pytest.mark.parametrize("name", sorted(set(_example_names()) - set(registry.SECRETS)) if ENV_EXAMPLE.is_file() else [])
def test_the_toml_default_is_env_examples(name):
    example = envfile.env_file_value(ENV_EXAMPLE, name)
    cli = _cli_defaults()[name]
    if name == "SYMBOL_STORES":
        assert json.loads(cli) == json.loads(example)
    else:
        assert cli == example, f"{name}: nemesis.toml.example gives {cli!r}, env.example {example!r}"


def test_every_cli_setting_is_in_env_example():
    assert set(_cli_defaults()) - set(_example_names()) == set()


def test_secrets_are_generated_except_the_optional_ones():
    for name in registry.SECRETS:
        value = envfile.env_file_value(ENV_EXAMPLE, name)
        if name in registry.OPTIONAL_SECRETS:
            assert value == ""
        else:
            assert envfile.RANDOM_PLACEHOLDER.search(value), name


def test_the_microsoft_symbol_store_is_explicit_and_enabled():
    stores = json.loads(envfile.env_file_value(ENV_EXAMPLE, "SYMBOL_STORES"))
    assert stores == [
        {"name": "Microsoft", "url": "https://msdl.microsoft.com/download/symbols", "enabled": True, "priority": 10}
    ]
    assert "msdl.microsoft.com" in envfile.env_file_value(ENV_EXAMPLE, "EGRESS_PROXY_SYMBOLS_ALLOW").split(",")


# --- the registry's checks ---


@pytest.mark.parametrize(
    ("table", "key", "value", "error"),
    [
        ("logging", "level", "LOUD", "one of DEBUG"),
        ("processing", "enrichment_module_workers", 0, "from 1"),
        ("processing", "enrichment_module_workers", "8", "a whole number"),
        ("processing", "ocr", "yes", "true or false"),
        ("processing", "pii_detection_threshold", 1.5, "to 1"),
        ("titus", "disabled_rules", "np.s3.1", "a list"),
        ("titus", "disabled_rules", ["a,b"], "without commas"),
        ("decompiler", "decompilers", [], "a non-empty list"),
        ("access", "url", "", "a non-empty string"),
        ("access", "port", 70000, "to 65535"),
        ("egress", "storage_ports", [0], "port numbers"),
    ],
)
def test_a_bad_value_is_refused_and_named(table, key, value, error):
    with pytest.raises(ConfigError, match=rf"t\.toml: {table}\.{key} must be .*{error}"):
        validate_tables({table: {key: value}}, "t.toml", Path.cwd())


def test_unknown_tables_and_keys_are_refused():
    with pytest.raises(ConfigError, match="unknown table"):
        validate_tables({"processsing": {}}, "t.toml", Path.cwd())
    with pytest.raises(ConfigError, match=r"unknown key\(s\) in \[titus\]: max_files"):
        validate_tables({"titus": {"max_files": 2}}, "t.toml", Path.cwd())
    with pytest.raises(ConfigError, match=r"unknown key\(s\) in \[secrets\]: password"):
        validate_tables({"secrets": {"password": "x"}}, "t.toml", Path.cwd())
    with pytest.raises(ConfigError, match=r"secrets\.nemesis_password must be a string"):
        validate_tables({"secrets": {"nemesis_password": 1}}, "t.toml", Path.cwd())


def test_a_toml_value_is_rendered_as_compose_reads_it():
    cfg = validate_tables(
        {
            "processing": {"ocr": True, "pii_detection_threshold": 0.5},
            "titus": {"disabled_rules": ["a", "b"]},
            "decompiler": {"cpus": 1.5},
            "egress": {"storage_ports": [9000, 9001]},
            "secrets": {"aws_access_key_id": "AKIA"},
        },
        "t.toml",
        Path.cwd(),
    )
    env = settings_environment(cfg, {})
    assert env["TIKA_USE_OCR"] == "true"
    assert env["PII_DETECTION_THRESHOLD"] == "0.5"
    assert env["DISABLED_RULES"] == "a,b"
    assert env["DECOMPILER_CPUS"] == "1.5"
    assert env["EGRESS_PROXY_STORAGE_PORTS"] == "9000,9001"
    assert cfg.secrets == {"AWS_ACCESS_KEY_ID": "AKIA"}
    assert "AWS_ACCESS_KEY_ID" not in env  # secrets go to the Controller, not the settings


def test_ocr_off_is_empty_for_compose():
    cfg = validate_tables({"processing": {"ocr": False}}, "t.toml", Path.cwd())
    assert settings_environment(cfg, {})["TIKA_USE_OCR"] == ""


def test_an_environment_variable_sets_a_service_setting():
    [(_label, values)] = [layer for layer in environment_layers({"LOG_LEVEL": "DEBUG"}) if layer[0] == "$LOG_LEVEL"]
    assert values == {"service": {"LOG_LEVEL": "DEBUG"}}
    with pytest.raises(ConfigError, match=r"\$DECOMPILER_JOBS is not a valid int"):
        environment_layers({"DECOMPILER_JOBS": "two"})
    with pytest.raises(ConfigError, match=r"\$LOG_LEVEL: logging.level must be one of"):
        environment_layers({"LOG_LEVEL": "LOUD"})


def test_an_empty_ocr_variable_turns_it_off():
    layers = dict(environment_layers({"TIKA_USE_OCR": ""}))
    assert layers["$TIKA_USE_OCR"] == {"service": {"TIKA_USE_OCR": False}}


# --- secrets ---


def test_a_toml_secret_wins_over_dotenv_and_an_optional_one_defaults_to_empty(tmp_path):
    (tmp_path / ".env").write_text('NEMESIS_PASSWORD="from-dotenv"\nLOG_LEVEL="DEBUG"\n')
    messages: list[str] = []
    c = Controller(tmp_path, environ={}, echo=messages.append)
    d = Deployment("prod", settings_env={"LOG_LEVEL": "INFO"}, secrets={"NEMESIS_PASSWORD": "from-toml"})
    c.apply_settings(d)
    assert c.environ["NEMESIS_PASSWORD"] == "from-toml"
    assert c.environ["LOG_LEVEL"] == "INFO"
    assert c.environ["AWS_ACCESS_KEY_ID"] == "" and c.environ["AWS_SECRET_ACCESS_KEY"] == ""
    assert any("LOG_LEVEL" in m and "nemesis.toml" in m for m in messages)


def test_the_environment_wins_over_a_toml_secret(tmp_path):
    c = Controller(tmp_path, environ={"NEMESIS_PASSWORD": "from-env"}, echo=lambda _m: None)
    c.apply_settings(Deployment("prod", secrets={"NEMESIS_PASSWORD": "from-toml"}))
    assert c.environ["NEMESIS_PASSWORD"] == "from-env"


def test_the_cli_creates_a_secrets_only_env_file(tmp_path):
    (tmp_path / "env.example").write_text(ENV_EXAMPLE.read_text())
    c = Controller(tmp_path, environ={}, echo=lambda _m: None)
    c.ensure_env_file()
    env = tmp_path / ".env"
    assert env.stat().st_mode & 0o777 == 0o600
    names = {line.split("=", 1)[0] for line in env.read_text().splitlines() if "=" in line and line[0] != "#"}
    assert names == set(registry.SECRETS) - set(registry.OPTIONAL_SECRETS)
    c.ensure_env_file()  # kept as it is


def test_a_missing_env_example_is_reported(tmp_path):
    from nemesis_cli.ctl.compose import CtlError

    with pytest.raises(CtlError, match=r"env\.example not found"):
        Controller(tmp_path, environ={}, echo=lambda _m: None).ensure_env_file()


@pytest.mark.parametrize(
    "url", ["https://nemesis.example.com", "https://nemesis.example.com/", "https://nemesis.example.com//"]
)
def test_url_reaches_compose_with_one_trailing_slash(url):
    """compose appends paths to NEMESIS_URL (Grafana's root URL is ${NEMESIS_URL}grafana)."""
    setting = next(s for s in registry.SETTINGS if s.env == "NEMESIS_URL")
    assert registry.render(setting, url) == "https://nemesis.example.com/"


@pytest.mark.parametrize("providers", [[], ["slack"], ["slack", "discord"]])
def test_project_alert_provider_allowlist_reaches_compose(providers):
    config = validate_tables(
        {
            "alerts": {
                "project_providers": providers,
                "project_servers": {"matrix": {"work": "https://matrix.example.com"}},
            }
        },
        "test",
        REPO,
    )
    env = settings_environment(config, {})
    assert env["PROJECT_ALERT_PROVIDERS"] == ",".join(providers)
    assert json.loads(env["PROJECT_ALERT_SERVERS"]) == {"matrix": {"work": "https://matrix.example.com"}}
