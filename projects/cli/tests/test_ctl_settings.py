"""Layered settings for start/stop/clean: flags > environment > --config > project > user > system > defaults,
merged key by key, with the layer that supplied each value (nemesis_cli/ctl/settings.py, nemesis_cli/settings_base.py, nemesis_cli/xdg.py)."""

import re
from pathlib import Path

import pytest
from click.testing import CliRunner
from nemesis_cli import xdg
from nemesis_cli.ctl.config import ConfigError, load_config, settings_environment
from nemesis_cli.ctl.settings import ENV_VARS, environment_layers, load_effective_config
from nemesis_cli.main import cli


@pytest.fixture
def checkout(tmp_path, monkeypatch):
    root = tmp_path / "nemesis"
    root.mkdir()
    (root / "compose.base.yaml").write_text("")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.delenv("NEMESIS_CONFIG", raising=False)
    monkeypatch.delenv("NEMESIS_PROJECT_DIR", raising=False)
    return root


def toml(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)
    return path


def deploy(**values: object) -> str:
    def fmt(v: object) -> str:
        if isinstance(v, bool):
            return str(v).lower()
        return str(v) if isinstance(v, int) else f'"{v}"'

    return "[deploy]\n" + "".join(f"{k} = {fmt(v)}\n" for k, v in values.items())


# --- XDG paths (the same on Linux and macOS) ---


def test_xdg_defaults_follow_home():
    env = {"HOME": "/home/u"}
    assert xdg.config_home(env) == Path("/home/u/.config")
    assert xdg.state_home(env) == Path("/home/u/.local/state")
    assert xdg.config_dirs(env) == [Path("/etc/xdg")]


def test_xdg_variables_win_and_relative_ones_are_ignored():
    env = {"HOME": "/home/u", "XDG_CONFIG_HOME": "/c", "XDG_STATE_HOME": "/s", "XDG_CONFIG_DIRS": "/a:rel:/b"}
    assert (xdg.config_home(env), xdg.state_home(env), xdg.config_dirs(env)) == (
        Path("/c"),
        Path("/s"),
        [Path("/a"), Path("/b")],
    )
    relative = {"HOME": "/home/u", "XDG_CONFIG_HOME": "cfg", "XDG_STATE_HOME": "st", "XDG_CONFIG_DIRS": "x:y"}
    assert xdg.config_home(relative) == Path("/home/u/.config")
    assert xdg.state_home(relative) == Path("/home/u/.local/state")
    assert xdg.config_dirs(relative) == [Path("/etc/xdg")]


# --- precedence: one test per edge ---


@pytest.fixture
def every_layer(checkout, tmp_path, monkeypatch):
    """environment set differently in every layer; returns the layer files."""
    system_low, system_high = tmp_path / "sys-low", tmp_path / "sys-high"
    monkeypatch.setenv("XDG_CONFIG_DIRS", f"{system_high}:{system_low}")  # most important first
    files = {
        "system-low": toml(system_low / "nemesis" / "nemesis.toml", deploy(environment="dev", wait_timeout=10)),
        "system-high": toml(system_high / "nemesis" / "nemesis.toml", deploy(environment="prod")),
        "user": toml(tmp_path / "xdg" / "nemesis" / "nemesis.toml", deploy(environment="dev")),
        "project": toml(checkout / "nemesis.toml", deploy(environment="prod")),
        "explicit": toml(tmp_path / "explicit.toml", deploy(environment="dev")),
    }
    return files


def test_each_layer_overrides_the_one_below(every_layer, checkout, monkeypatch):
    def env_source(**kwargs):
        cfg, _ = load_effective_config(kwargs.pop("config", None), None, cwd=checkout, **kwargs)
        return cfg.environment, cfg.source_of("environment")

    flags = {"environment": "prod"}
    monkeypatch.setenv("NEMESIS_ENVIRONMENT", "dev")
    assert env_source(config=every_layer["explicit"], flags=flags) == ("prod", "flag")
    assert env_source(config=every_layer["explicit"]) == ("dev", "$NEMESIS_ENVIRONMENT")
    monkeypatch.delenv("NEMESIS_ENVIRONMENT")
    assert env_source(config=every_layer["explicit"]) == ("dev", str(every_layer["explicit"]))
    assert env_source() == ("prod", str(every_layer["project"]))
    every_layer["project"].unlink()
    assert env_source() == ("dev", str(every_layer["user"]))
    every_layer["user"].unlink()
    assert env_source() == ("prod", str(every_layer["system-high"]))
    every_layer["system-high"].unlink()
    assert env_source() == ("dev", str(every_layer["system-low"]))
    every_layer["system-low"].unlink()
    assert env_source() == ("prod", "default")  # nemesis.toml.example's


def test_layers_merge_key_by_key(every_layer, checkout):
    cfg, _ = load_effective_config(None, None, cwd=checkout)
    # wait_timeout is only in the lowest file: it survives every layer above that doesn't set it
    assert cfg.wait_timeout == 10 and cfg.source_of("wait_timeout") == str(every_layer["system-low"])
    assert cfg.files == [every_layer[k] for k in ("system-low", "system-high", "user", "project")]


def test_egress_roles_merge_one_by_one(checkout, tmp_path, monkeypatch):
    toml(
        tmp_path / "xdg" / "nemesis" / "nemesis.toml",
        '[egress]\nllm = ["user.example"]\nalerting = ["hooks.slack.com"]\n',
    )
    toml(checkout / "nemesis.toml", '[egress]\nllm = ["project.example"]\n')
    monkeypatch.setenv("EGRESS_PROXY_SSO_ALLOW", "login.example.com sso.example.com")
    cfg, _ = load_effective_config(None, None, cwd=checkout)
    assert {role: cfg.egress_allow[role] for role in ("llm", "alerting", "sso", "titus")} == {
        "llm": ["project.example"],
        "alerting": ["hooks.slack.com"],
        "sso": ["login.example.com", "sso.example.com"],
        "titus": [],  # the default
    }
    assert cfg.source_of("egress_allow.alerting") == str(tmp_path / "xdg" / "nemesis" / "nemesis.toml")
    assert cfg.source_of("egress_allow.sso") == "$EGRESS_PROXY_SSO_ALLOW"


def test_explicit_config_is_the_highest_file_and_still_finds_the_project(checkout, tmp_path):
    explicit = toml(tmp_path / "elsewhere" / "n.toml", f'[deploy]\nproject_dir = "{checkout}"\nbuild = true\n')
    toml(checkout / "nemesis.toml", deploy(environment="prod", build=False))
    cfg, project = load_effective_config(explicit, None, cwd=tmp_path)
    assert project == checkout and (cfg.environment, cfg.build) == ("prod", True)


# --- the environment layer ---


@pytest.mark.parametrize(
    ("name", "value", "attribute", "expected"),
    [
        ("NEMESIS_ENVIRONMENT", "dev", "environment", "dev"),
        ("NEMESIS_PROFILES", "monitoring, llm", "profiles", ["monitoring", "llm"]),
        ("NEMESIS_PROFILES", "llm monitoring", "profiles", ["llm", "monitoring"]),
        ("NEMESIS_BUILD", "yes", "build", True),
        ("NEMESIS_BUILD", "FALSE", "build", False),
        ("NEMESIS_WAIT", "1", "wait", True),
        ("NEMESIS_WAIT_TIMEOUT", "90", "wait_timeout", 90),
        ("NEMESIS_ENRICHMENT_REPLICAS", "3", "enrichment_replicas", "3"),
        ("PHOENIX_ENABLED", "false", "phoenix_enabled", False),
        (
            "EGRESS_PROXY_LLM_ALLOW",
            "API.openai.com,~^cdn[0-9]+\\.Example\\.com$",
            "egress_allow",
            {"llm": ["api.openai.com", "~^cdn[0-9]+\\.Example\\.com$"]},
        ),
        ("EGRESS_PROXY_SYMBOLS_ALLOW", "", "egress_allow", {"symbols": []}),  # empty: nothing allowed
        ("EGRESS_PROXY_ALLOWED_PORTS", "443, 8443", "egress_ports", [443, 8443]),
        (
            "SYMBOL_STORES",
            '[{"name": "Corp", "url": "https://sym.corp.example", "enabled": true}]',
            "symbol_stores",
            [{"name": "Corp", "url": "https://sym.corp.example", "enabled": True}],
        ),
    ],
)
def test_every_variable_sets_its_setting(checkout, monkeypatch, name, value, attribute, expected):
    monkeypatch.setenv(name, value)
    cfg, _ = load_effective_config(None, None, cwd=checkout)
    value = getattr(cfg, attribute)
    if attribute == "egress_allow":  # one role; the others keep their defaults
        value = {role: value[role] for role in expected}
    assert value == expected
    assert name in ENV_VARS


@pytest.mark.parametrize(
    "name", ["NEMESIS_ENVIRONMENT", "NEMESIS_PROFILES", "NEMESIS_BUILD", "SYMBOL_STORES", "PHOENIX_ENABLED"]
)
def test_an_empty_variable_is_unset(checkout, monkeypatch, name):
    toml(checkout / "nemesis.toml", deploy(environment="prod", build=True))
    monkeypatch.setenv(name, "")
    cfg, _ = load_effective_config(None, None, cwd=checkout)
    assert (cfg.environment, cfg.build, [s["name"] for s in cfg.symbol_stores or []]) == ("prod", True, ["Microsoft"])


@pytest.mark.parametrize(
    ("name", "value", "message"),
    [
        ("NEMESIS_ENVIRONMENT", "staging", "$NEMESIS_ENVIRONMENT: deploy.environment must be one of dev, prod"),
        ("NEMESIS_PROFILES", "monitoring,grafana", "$NEMESIS_PROFILES: unknown profile(s) grafana"),
        ("NEMESIS_BUILD", "maybe", "$NEMESIS_BUILD must be true or false, got 'maybe'"),
        ("NEMESIS_WAIT_TIMEOUT", "10s", "$NEMESIS_WAIT_TIMEOUT must be a whole number, got '10s'"),
        ("NEMESIS_WAIT_TIMEOUT", "0", "$NEMESIS_WAIT_TIMEOUT: deploy.wait_timeout must be a positive number"),
        ("NEMESIS_ENRICHMENT_REPLICAS", "lots", "$NEMESIS_ENRICHMENT_REPLICAS: deploy.enrichment_replicas"),
        ("PHOENIX_ENABLED", "yes", "PHOENIX_ENABLED must be 'true' or 'false', got 'yes'."),
        (
            "EGRESS_PROXY_LLM_ALLOW",
            "https://api.openai.com",
            "$EGRESS_PROXY_LLM_ALLOW: egress.llm: invalid destination",
        ),
        ("EGRESS_PROXY_ALLOWED_PORTS", "https", "$EGRESS_PROXY_ALLOWED_PORTS must be a list of port numbers"),
        ("SYMBOL_STORES", "[{", "$SYMBOL_STORES is not valid JSON"),
        (
            "SYMBOL_STORES",
            '[{"name": "x", "url": "ftp://x"}]',
            "$SYMBOL_STORES: symbols.stores[0]: url must be an http(s) URL",
        ),
    ],
)
def test_a_bad_variable_is_named_in_the_error(name, value, message):
    with pytest.raises(ConfigError, match=re.escape(message)):
        environment_layers({name: value})


# --- the commands ---


def invoke(*args, env=None):
    return CliRunner().invoke(cli, list(args), env=env)


def test_config_show_names_each_source(checkout, tmp_path):
    toml(
        checkout / "nemesis.toml", deploy(environment="prod", wait_timeout=30) + '[egress]\nllm = ["api.openai.com"]\n'
    )
    result = invoke(
        "config",
        "show",
        "--build",
        "--project-dir",
        str(checkout),
        env={"NEMESIS_WAIT": "true", "NEMESIS_PROFILES": "llm"},
    )
    assert result.exit_code == 0, result.output
    shown = {line.split("=", 1)[0].strip(): line.split("=", 1)[1].strip() for line in result.output.splitlines()}
    project_file = str(checkout / "nemesis.toml")
    assert shown["deploy.environment"] == f"prod  (from: {project_file})"
    assert shown["deploy.build"] == "True  (from: flag)"
    assert shown["deploy.wait"] == "True  (from: $NEMESIS_WAIT)"
    assert shown["deploy.profiles"] == "llm  (from: $NEMESIS_PROFILES)"
    assert shown["deploy.wait_timeout"] == f"30s  (from: {project_file})"
    assert shown["egress.llm"] == f"api.openai.com  (from: {project_file})"
    assert shown["deploy.enrichment_replicas"] == "auto (prod)"  # the default: no source shown
    assert shown["logging.level"] == "INFO"


@pytest.fixture
def recorded(monkeypatch):
    from nemesis_cli.ctl.compose import Controller

    calls: list[list[str]] = []

    def fake_runner(argv, env, cwd, quiet):
        if argv[0].endswith("generate-version.sh"):
            Path(argv[1]).write_text("{}")
        if not quiet:
            calls.append(list(argv))
        return 1 if quiet else 0

    original = Controller.__init__

    def init(self, *args, **kwargs):
        kwargs["runner"] = fake_runner
        original(self, *args, **kwargs)

    monkeypatch.setattr(Controller, "__init__", init)
    return calls


def test_start_reads_its_settings_from_the_environment(checkout, recorded):
    (checkout / "tools").mkdir()
    (checkout / ".env").write_text('HASURA_ADMIN_SECRET="x"\nLITELLM_SALT_KEY="y"\nLITELLM_ADMIN_PASSWORD="z"\n')
    (checkout / "projects" / "frontend" / "public").mkdir(parents=True)
    result = invoke(
        "start", "--project-dir", str(checkout), env={"NEMESIS_ENVIRONMENT": "prod", "NEMESIS_PROFILES": "monitoring"}
    )
    assert result.exit_code == 0, result.output
    up = next(argv for argv in recorded if "up" in argv)
    assert "--profile" in up and up[up.index("--profile") + 1] == "monitoring"
    assert "Profiles: monitoring" in result.output


def test_a_flag_beats_the_environment_for_start(checkout, recorded):
    (checkout / "tools").mkdir()
    (checkout / ".env").write_text('HASURA_ADMIN_SECRET="x"\nLITELLM_SALT_KEY="y"\nLITELLM_ADMIN_PASSWORD="z"\n')
    (checkout / "projects" / "frontend" / "public").mkdir(parents=True)
    result = invoke(
        "start", "prod", "--no-monitoring", "--project-dir", str(checkout), env={"NEMESIS_PROFILES": "monitoring"}
    )
    assert result.exit_code == 0, result.output
    assert "Profiles: none" in result.output


def test_a_bad_variable_stops_the_command(checkout):
    result = invoke("start", "prod", "--project-dir", str(checkout), env={"NEMESIS_BUILD": "maybe"})
    assert result.exit_code == 1 and "$NEMESIS_BUILD must be true or false" in result.output


def test_config_show_applies_profile_switches(checkout):
    toml(checkout / "nemesis.toml", deploy(environment="prod") + 'profiles = ["monitoring"]\n')
    result = invoke("config", "show", "--llm", "--no-monitoring", "--project-dir", str(checkout))
    assert result.exit_code == 0, result.output
    assert re.search(r"^deploy\.profiles += llm  \(from: flag\)$", result.output, re.M)


# --- [storage] and the storage egress role ---


def test_storage_table_and_its_environment_variables(tmp_path, monkeypatch):
    from nemesis_cli.ctl.config import load_config
    from nemesis_cli.ctl.config import settings_environment as egress_environment

    for name in ("STORAGE_BACKEND", "S3_ENDPOINT"):
        monkeypatch.delenv(name, raising=False)
    path = tmp_path / "nemesis.toml"
    path.write_text(
        '[storage]\nbackend = "s3"\nendpoint = "https://s3.eu-west-1.amazonaws.com"\nregion = "eu-west-1"\n'
        'bucket = "nemesis-files"\n[egress]\nstorage = ["s3.eu-west-1.amazonaws.com"]\n'
    )
    cfg = load_config(path)
    env = egress_environment(cfg, {})
    assert {k: env[k] for k in ("STORAGE_BACKEND", "S3_ENDPOINT", "S3_REGION", "S3_BUCKET")} == {
        "STORAGE_BACKEND": "s3",
        "S3_ENDPOINT": "https://s3.eu-west-1.amazonaws.com",
        "S3_REGION": "eu-west-1",
        "S3_BUCKET": "nemesis-files",
    }
    assert env["EGRESS_PROXY_STORAGE_ALLOW"] == "s3.eu-west-1.amazonaws.com"
    # The environment wins
    assert "STORAGE_BACKEND" not in egress_environment(cfg, {"STORAGE_BACKEND": "seaweedfs"})


@pytest.mark.parametrize(
    ("toml", "message"),
    [
        ('[storage]\nbackend = "minio"\n', "storage.backend must be one of seaweedfs, s3"),
        ('[storage]\nendpoint = "s3.amazonaws.com"\n', "storage.endpoint must be an http:// or https:// URL"),
        ('[storage]\nendpoint = "https://h:99999"\n', "storage.endpoint must be bad port"),
        ('[storage]\nbucket = ""\n', "storage.bucket must be a non-empty string"),
        ('[storage]\nkey = "x"\n', "unknown key(s) in [storage]: key"),
        ('[egress]\nstorage = ["*.amazonaws.com"]\n', "egress.storage: invalid destination '*.amazonaws.com' (exact"),
        ('[egress]\nstorage = ["*"]\n', "egress.storage: invalid destination '*'"),
        ('[egress]\nstorage = ["10.0.0.300"]\n', "egress.storage: invalid destination '10.0.0.300' (not an IPv4"),
    ],
)
def test_bad_storage_settings(tmp_path, toml, message):
    from nemesis_cli.ctl.config import ConfigError, load_config

    path = tmp_path / "nemesis.toml"
    path.write_text(toml)
    with pytest.raises(ConfigError) as info:
        load_config(path)
    assert message in str(info.value)


def test_storage_from_the_environment_is_validated(monkeypatch):
    from nemesis_cli.ctl.config import ConfigError
    from nemesis_cli.ctl.settings import environment_layers

    with pytest.raises(ConfigError, match=r"\$STORAGE_BACKEND: storage.backend must be one of"):
        environment_layers({"STORAGE_BACKEND": "minio"})
    ((label, values),) = environment_layers({"S3_REGION": "eu-west-1"})
    assert (label, values) == ("$S3_REGION", {"storage": {"region": "eu-west-1"}})


# Retired settings: an old nemesis.toml still carries them; they are ignored with a warning
def test_a_retired_key_is_ignored_with_a_warning(checkout):
    path = toml(checkout / "nemesis.toml", "[llm]\nmcp_max_results = 100\nmax_budget = 5\n")
    cfg = load_config(path)
    assert cfg.service == {"LLM_MAX_BUDGET": 5}
    expected = (
        f"Warning: {path}: [llm] mcp_max_results (MCP_MAX_RESULTS) is no longer read and is ignored: "
        "the chatbot's old query tools were removed; delete this line."
    )
    assert cfg.warnings == [expected]
    assert "MCP_MAX_RESULTS" not in settings_environment(cfg, {})


def test_a_retired_key_with_a_wrong_type_is_ignored(checkout):
    cfg = load_config(toml(checkout / "nemesis.toml", '[llm]\nmcp_max_results = "lots"\n'))
    assert cfg.service == {}
    assert len(cfg.warnings) == 1


def test_an_unknown_key_is_still_refused(checkout):
    path = toml(checkout / "nemesis.toml", "[llm]\nmcp_max_results = 100\nmcp_max_rows = 1\n")
    with pytest.raises(ConfigError, match=r"unknown key\(s\) in \[llm\]: mcp_max_rows"):
        load_config(path)


def test_the_retired_variable_is_not_read_from_the_environment():
    assert "MCP_MAX_RESULTS" not in ENV_VARS
    assert environment_layers({"MCP_MAX_RESULTS": "5"}) == []


def test_start_warns_about_a_retired_key_and_does_not_pass_it_on(checkout):
    toml(checkout / "nemesis.toml", "[llm]\nmcp_max_results = 100\n")
    result = invoke("config", "show", "--project-dir", str(checkout))
    assert result.exit_code == 0, result.output
    assert "mcp_max_results (MCP_MAX_RESULTS) is no longer read" in result.output
    assert "llm.mcp_max_results" not in result.output
