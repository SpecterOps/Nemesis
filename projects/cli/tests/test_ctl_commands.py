"""nemesis.toml loading and the start/stop/clean/status/logs/config commands (docker is faked)."""

import os
import re
from pathlib import Path

import pytest
from click.testing import CliRunner
from nemesis_cli.ctl import devwatch, sizing
from nemesis_cli.ctl.compose import Controller, CtlError, Deployment, compose_command, owned_volumes, select_services
from nemesis_cli.ctl.config import MICROSOFT_SYMBOL_SHARDS, ConfigError, load_config
from nemesis_cli.ctl.config import settings_environment as egress_environment
from nemesis_cli.ctl.settings import load_effective_config
from nemesis_cli.main import cli


@pytest.fixture
def checkout(tmp_path, monkeypatch):
    root = tmp_path / "nemesis"
    (root / "tools").mkdir(parents=True)
    (root / "compose.base.yaml").write_text("")
    (root / "infra" / "litellm").mkdir(parents=True)
    (root / "infra" / "litellm" / "config.yml").write_text(
        "model_list: []\n"
    )  # with --llm, LiteLLM's config must exist
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.delenv("NEMESIS_CONFIG", raising=False)
    monkeypatch.delenv("NEMESIS_PROJECT_DIR", raising=False)
    monkeypatch.delenv("PHOENIX_ENABLED", raising=False)
    return root


@pytest.fixture
def calls(monkeypatch):
    """Record docker calls instead of running them."""
    recorded: list[tuple[list[str], dict[str, str]]] = []

    def fake_runner(argv, env, cwd, quiet):
        if argv[0].endswith("generate-version.sh"):
            Path(argv[1]).write_text("{}")
        if not quiet:
            recorded.append((list(argv), dict(env)))
        return 1 if quiet else 0  # `docker volume inspect` -> no existing data

    original_init = Controller.__init__

    def init(self, *args, **kwargs):
        kwargs["runner"] = fake_runner
        original_init(self, *args, **kwargs)

    monkeypatch.setattr(Controller, "__init__", init)
    return recorded


def invoke(*args):
    return CliRunner().invoke(cli, list(args))


def write_toml(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)
    return path


# --- config file ---


def test_load_config_values(tmp_path):
    cfg = load_config(
        write_toml(
            tmp_path / "n.toml",
            '[deploy]\nenvironment = "dev"\nprofiles = ["llm"]\nbuild = true\n'
            'phoenix_enabled = false\nproject_dir = "sub"\n',
        )
    )
    assert (cfg.environment, cfg.profiles, cfg.build, cfg.phoenix_enabled) == ("dev", ["llm"], True, False)
    assert cfg.project_dir == (tmp_path / "sub").resolve()


def test_empty_config_is_all_defaults(tmp_path):
    cfg = load_config(write_toml(tmp_path / "n.toml", ""))
    assert cfg.environment is None and cfg.profiles == [] and cfg.build is None


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ('[deploy]\nenvironment = "staging"', "environment must be one of"),
        ('[deploy]\nprofiles = ["grafana"]', "unknown profile"),
        ('[deploy]\nprofiles = "llm"', "list of strings"),
        ('[deploy]\nbuild = "yes"', "build must be a bool"),
        ("[deploy]\nbiuld = true", "unknown key"),
        ("deploy = 3", "must be a table"),
        ("[deploy\n", "invalid TOML"),
    ],
)
def test_invalid_config_is_rejected(tmp_path, body, message):
    with pytest.raises(ConfigError, match=message):
        load_config(write_toml(tmp_path / "n.toml", body))


def test_project_config_layers_over_user_config(checkout, tmp_path, monkeypatch):
    # Only the files' settings (not conftest's storage variables)
    for name in ("STORAGE_BACKEND", "S3_ENDPOINT"):
        monkeypatch.delenv(name)
    user = write_toml(tmp_path / "xdg" / "nemesis" / "nemesis.toml", '[deploy]\nenvironment = "dev"\nbuild = true\n')
    cfg, project = load_effective_config(None, None, cwd=checkout)
    assert cfg.environment == "dev" and project == checkout
    write_toml(checkout / "nemesis.toml", '[deploy]\nenvironment = "prod"\n')
    cfg, _ = load_effective_config(None, None, cwd=checkout)
    # The project file wins for what it sets; the user file's other keys stay (merged key by key)
    assert cfg.environment == "prod" and cfg.build is True
    assert cfg.files == [user, checkout / "nemesis.toml"]
    files = {key: source for key, source in cfg.sources.items() if source != "default"}
    assert files == {"environment": str(checkout / "nemesis.toml"), "build": str(user)}


def test_user_config_project_dir_used_outside_checkout(checkout, tmp_path):
    write_toml(tmp_path / "xdg" / "nemesis" / "nemesis.toml", f'[deploy]\nproject_dir = "{checkout}"\n')
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    _, project = load_effective_config(None, None, cwd=elsewhere)
    assert project == checkout


def test_project_found_from_subdirectory(checkout):
    sub = checkout / "projects" / "cli"
    sub.mkdir(parents=True)
    _, project = load_effective_config(None, None, cwd=sub)
    assert project == checkout


def test_bad_project_dir_is_rejected(tmp_path, checkout):
    with pytest.raises(ConfigError, match="not a Nemesis checkout"):
        load_effective_config(None, tmp_path)


# --- command building ---


@pytest.mark.parametrize(
    ("action", "deployment", "expected_env", "expected_argv"),
    [
        ("start", Deployment("prod"), {}, ["--profile", "seaweedfs", "--profile", "pii", "--profile", "ocr", "--profile", "mounted-containers", "-f", "compose.yaml", "up", "-d", "--remove-orphans"]),
        ("start", Deployment("prod", build=True), {}, ["--profile", "seaweedfs", "--profile", "pii", "--profile", "ocr", "--profile", "mounted-containers", "-f", "compose.yaml", "-f", "compose.prod.build.yaml", "up", "--build", "-d", "--remove-orphans"]),
        ("start", Deployment("dev"), {}, ["--profile", "seaweedfs", "--profile", "pii", "--profile", "ocr", "--profile", "mounted-containers", "up", "--build", "-d", "--remove-orphans"]),
        (
            "stop",
            Deployment("prod", frozenset({"llm", "monitoring"}), settings_env={"PHOENIX_ENABLED": "false"}),
            {"NEMESIS_MONITORING": "enabled", "NEMESIS_LLM": "enabled", "PHOENIX_ENABLED": "false"},
            ["--profile", "monitoring", "--profile", "llm", "--profile", "seaweedfs", "--profile", "pii", "--profile", "ocr", "--profile", "mounted-containers", "-f", "compose.yaml", "down", "--remove-orphans"],
        ),
        ("clean", Deployment("dev", frozenset({"llm"})), {"NEMESIS_LLM": "enabled"}, ["--profile", "llm", "--profile", "seaweedfs", "--profile", "pii", "--profile", "ocr", "--profile", "mounted-containers", "down", "--volumes", "--remove-orphans"]),
    ],
)  # fmt: skip
def test_compose_command(action, deployment, expected_env, expected_argv):
    env, argv = compose_command(action, deployment)
    assert env == expected_env
    assert argv == ["docker", "compose", *expected_argv]


# --- commands ---


def test_stop_uses_config_profiles_and_flags_override(checkout, calls, monkeypatch):
    monkeypatch.chdir(checkout)
    write_toml(checkout / "nemesis.toml", '[deploy]\nenvironment = "prod"\nprofiles = ["monitoring"]\n')
    result = invoke("stop", "--no-monitoring", "--llm")
    assert result.exit_code == 0, result.output
    argv, env = calls[-1]
    assert argv == [
        "docker",
        "compose",
        "--profile",
        "llm",
        "--profile",
        "seaweedfs",
        "--profile",
        "pii",
        "--profile",
        "ocr",
        "--profile",
        "mounted-containers",
        "-f",
        "compose.yaml",
        "down",
        "--remove-orphans",
    ]
    assert "NEMESIS_MONITORING" not in env
    assert env["NEMESIS_LLM"] == "enabled"


def test_cli_environment_overrides_config(checkout, calls):
    write_toml(checkout / "nemesis.toml", '[deploy]\nenvironment = "prod"\n')
    result = invoke("clean", "dev", "--project-dir", str(checkout))
    assert result.exit_code == 0, result.output
    assert calls[-1][0] == [
        "docker",
        "compose",
        "--profile",
        "seaweedfs",
        "--profile",
        "pii",
        "--profile",
        "ocr",
        "--profile",
        "mounted-containers",
        "down",
        "--volumes",
        "--remove-orphans",
    ]


def test_environment_defaults_to_prod(checkout, calls):
    result = invoke("stop", "--project-dir", str(checkout))
    assert result.exit_code == 0, result.output
    assert calls[-1][0][-4:] == ["-f", "compose.yaml", "down", "--remove-orphans"]


def test_build_rejected_for_stop_and_clean(checkout, calls):
    for command in ("stop", "clean"):
        result = invoke(command, "prod", "--build", "--project-dir", str(checkout))
        assert result.exit_code == 2
        assert "cannot be used" in result.output
    assert calls == []


def test_seed_writes_the_development_accounts_on_a_dev_start_only(checkout, calls, spawned):
    (checkout / ".env").write_text('HASURA_ADMIN_SECRET="x"\nLITELLM_SALT_KEY="y"\nLITELLM_ADMIN_PASSWORD="z"\n')
    (checkout / "projects" / "frontend" / "public").mkdir(parents=True)
    result = invoke("start", "dev", "--seed", "--project-dir", str(checkout))
    assert result.exit_code == 0, result.output
    up = [env for argv, env in calls if argv[:2] == ["docker", "compose"] and "up" in argv]
    assert up and all(env.get("NEMESIS_DEV_ACCOUNTS") == "true" for env in up)
    [(_, watcher)] = spawned  # a rebuild by the watcher seeds them too
    assert watcher["NEMESIS_DEV_ACCOUNTS"] == "true"

    result = invoke("start", "prod", "--seed", "--project-dir", str(checkout))
    assert result.exit_code == 2
    assert "only be used with 'start dev'" in result.output


def test_config_build_ignored_by_stop(checkout, calls):
    write_toml(checkout / "nemesis.toml", "[deploy]\nbuild = true\n")
    assert invoke("stop", "prod", "--project-dir", str(checkout)).exit_code == 0


def test_start_without_env_example_fails(checkout, calls):
    result = invoke("start", "prod", "--project-dir", str(checkout))
    assert result.exit_code == 1
    assert "env.example not found" in result.output
    assert calls == []


def test_start_creates_a_secrets_only_env_file(checkout, calls):
    (checkout / "env.example").write_text('LOG_LEVEL="INFO"\nHASURA_ADMIN_SECRET="<32_CHAR_RANDOM_STRING>"\n')
    (checkout / "projects" / "frontend" / "public").mkdir(parents=True)
    result = invoke("start", "prod", "--project-dir", str(checkout), "--enrichment-replicas", "1")
    assert result.exit_code == 0, result.output
    env = (checkout / ".env").read_text()
    assert "LOG_LEVEL" not in env and re.search(r'^HASURA_ADMIN_SECRET="[A-Za-z0-9]{32}"$', env, re.M)
    assert calls[-1][1]["LOG_LEVEL"] == "INFO"  # from nemesis.toml's defaults


def test_start_uses_config_build_and_phoenix(checkout, calls):
    (checkout / ".env").write_text('HASURA_ADMIN_SECRET="x"\nLITELLM_SALT_KEY="y"\nLITELLM_ADMIN_PASSWORD="z"\n')
    (checkout / "projects" / "frontend" / "public").mkdir(parents=True)
    write_toml(checkout / "nemesis.toml", '[deploy]\nbuild = true\nprofiles = ["llm"]\nphoenix_enabled = false\n')
    result = invoke("start", "prod", "--project-dir", str(checkout))
    assert result.exit_code == 0, result.output
    # No separate base-image build: compose builds the python base images the build files include
    assert not any("compose.base.yaml" in argv for argv, _ in calls)
    argv, env = calls[-1]
    assert argv[-4:] == ["up", "--build", "-d", "--remove-orphans"] and "compose.prod.build.yaml" in argv
    assert env["PHOENIX_ENABLED"] == "false"
    # version.json reaches the frontend image as a build arg; nothing is copied into the source tree
    assert env["NEMESIS_VERSION_JSON"] == "{}"
    assert not (checkout / "projects" / "frontend" / "public" / "version.json").exists()


@pytest.mark.parametrize(("url", "ok"), [("https://h:7443", False), ("https://h:7443/", True)])
def test_start_checks_a_nemesis_url_from_the_environment(checkout, calls, monkeypatch, url, ok):
    """nemesis.toml's access.url gets its "/" added; a NEMESIS_URL in the environment wins and must have one, as
    compose builds GF_SERVER_ROOT_URL as ${NEMESIS_URL}grafana."""
    (checkout / ".env").write_text('HASURA_ADMIN_SECRET="x"\n')
    (checkout / "projects" / "frontend" / "public").mkdir(parents=True)
    monkeypatch.setenv("NEMESIS_URL", url)
    result = invoke("start", "prod", "--project-dir", str(checkout))
    if ok:
        assert result.exit_code == 0, result.output
        assert calls[-1][1]["NEMESIS_URL"] == url
    else:
        assert result.exit_code == 1
        assert "NEMESIS_URL must end in '/', got 'https://h:7443'" in result.output
        assert not any("up" in argv for argv, _ in calls)


def test_dev_start_writes_version_json_only_at_the_repo_root(checkout, calls):
    """Dev mounts the repo-root version.json (served by vite.config.js); a copy under projects/ would be written by
    the root-run dev container's bind mount and block the next start."""
    (checkout / ".env").write_text('HASURA_ADMIN_SECRET="x"\nLITELLM_SALT_KEY="y"\nLITELLM_ADMIN_PASSWORD="z"\n')
    (checkout / "projects" / "frontend" / "public").mkdir(parents=True)
    result = invoke("start", "dev", "--project-dir", str(checkout))
    assert result.exit_code == 0, result.output
    assert (checkout / "version.json").read_text() == "{}"
    assert not (checkout / "projects" / "frontend" / "public" / "version.json").exists()
    assert calls[-1][1]["NEMESIS_VERSION_JSON"] == "{}"


def test_dry_run_runs_nothing_and_writes_nothing(checkout, calls):
    (checkout / ".env").write_text('HASURA_ADMIN_SECRET=""\n')
    result = invoke("start", "dev", "--monitoring", "--dry-run", "--project-dir", str(checkout))
    assert result.exit_code == 0, result.output
    assert calls == []
    assert (checkout / ".env").read_text() == 'HASURA_ADMIN_SECRET=""\n'
    assert (
        "NEMESIS_MONITORING=enabled docker compose --profile monitoring --profile seaweedfs --profile mounted-containers"
        " up --build -d" in result.output
    )
    assert "nothing was run" in result.output


def test_status_and_logs(checkout, calls):
    # stop/status/logs supply throwaway values for the settings compose.yaml requires
    (checkout / "compose.yaml").write_text("x: ${HASURA_ADMIN_SECRET:?must be set}\n")
    assert invoke("status", "prod", "--llm", "--project-dir", str(checkout)).exit_code == 0
    assert calls[-1][0] == [
        "docker",
        "compose",
        "--profile",
        "llm",
        "--profile",
        "seaweedfs",
        "--profile",
        "pii",
        "--profile",
        "ocr",
        "--profile",
        "mounted-containers",
        "-f",
        "compose.yaml",
        "ps",
    ]
    result = invoke("logs", "-e", "dev", "-f", "-n", "50", "web-api", "--project-dir", str(checkout))
    assert result.exit_code == 0, result.output
    assert calls[-1][0] == [
        "docker",
        "compose",
        "--profile",
        "seaweedfs",
        "--profile",
        "pii",
        "--profile",
        "ocr",
        "--profile",
        "mounted-containers",
        "logs",
        "-f",
        "--tail",
        "50",
        "web-api",
    ]
    assert calls[-1][1]["HASURA_ADMIN_SECRET"] == "unused-by-compose-down"


def test_config_init_and_show(checkout):
    result = invoke("config", "init", "--project-dir", str(checkout))
    assert result.exit_code == 0, result.output
    assert load_config(checkout / "nemesis.toml").environment == "prod"  # the example is valid
    assert invoke("config", "init", "--project-dir", str(checkout)).exit_code == 1  # no overwrite
    assert invoke("config", "init", "--force", "--project-dir", str(checkout)).exit_code == 0
    shown = invoke("config", "show", "--project-dir", str(checkout))
    assert shown.exit_code == 0
    assert re.search(r"^deploy\.environment += prod\b", shown.output, re.M), shown.output
    assert re.search(r"^symbols\.stores += Microsoft: https://msdl\.microsoft\.com/download/symbols \(enabled\)",
                     shown.output, re.M)  # fmt: skip
    assert re.search(r"^logging\.level += INFO\b", shown.output, re.M)
    assert "secrets." not in shown.output  # only with --secrets


def test_config_init_user(checkout, tmp_path):
    result = invoke("config", "init", "--user")
    assert result.exit_code == 0, result.output
    assert (tmp_path / "xdg" / "nemesis" / "nemesis.toml").is_file()


def test_invalid_config_reported_cleanly(checkout):
    write_toml(checkout / "nemesis.toml", "[deploy]\nnope = 1\n")
    result = invoke("stop", "prod", "--project-dir", str(checkout))
    assert result.exit_code == 1
    assert "unknown key(s) in [deploy]: nope" in result.output


# --- [egress]: egress-proxy allowlists ---


def test_egress_config_parsed(tmp_path):
    cfg = load_config(
        write_toml(
            tmp_path / "n.toml",
            '[egress]\nllm = ["bedrock-runtime.us-east-1.amazonaws.com", "API.OpenAI.com"]\n'
            'alerting = ["*.webhook.office.com"]\ntitus = []\nports = [443]\n',
        )
    )
    assert cfg.egress_allow == {
        "llm": ["bedrock-runtime.us-east-1.amazonaws.com", "api.openai.com"],
        "alerting": ["*.webhook.office.com"],
        "titus": [],
    }
    assert cfg.egress_ports == [443]


def test_egress_environment_and_precedence(tmp_path):
    cfg = load_config(
        write_toml(
            tmp_path / "n.toml", '[egress]\nllm = ["a.example.com", "*.b.example"]\ntitus = ["*"]\nports = [443, 80]\n'
        )
    )
    assert egress_environment(cfg, {}) == {
        "EGRESS_PROXY_LLM_ALLOW": "a.example.com,*.b.example",
        "EGRESS_PROXY_TITUS_ALLOW": "*",
        "EGRESS_PROXY_ALLOWED_PORTS": "443,80",
    }
    # A variable set in the environment wins over the file; roles not in the file are left to .env
    env = egress_environment(cfg, {"EGRESS_PROXY_LLM_ALLOW": "override.example"})
    assert "EGRESS_PROXY_LLM_ALLOW" not in env and "EGRESS_PROXY_ALERTING_ALLOW" not in env
    assert egress_environment(load_config(write_toml(tmp_path / "e.toml", "")), {}) == {}


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ('[egress]\nllm = "api.openai.com"\n', "must be a list of host names"),
        ("[egress]\nllm = [1]\n", "must be a list of host names"),
        ('[egress]\nllm = ["https://api.openai.com"]\n', "invalid destination"),
        ('[egress]\nllm = ["api.openai.com\\nmalicious: true"]\n', "invalid destination"),
        ('[egress]\nllm = ["a b"]\n', "invalid destination"),
        ('[egress]\nllm = ["*example.com"]\n', "invalid destination"),
        ('[egress]\nsymbols = ["~cdn[0-9]+.example"]\n', "a regex is ~^...$"),
        ('[egress]\nsymbols = ["~^cdn.example"]\n', "a regex is ~^...$"),
        ('[egress]\nsymbols = ["~^a\'b$"]\n', "a regex is ~^...$"),
        ('[egress]\nsymbols = ["~^a,b$"]\n', "a regex is ~^...$"),
        ('[egress]\nsymbols = ["~^(cdn$"]\n', "the regex doesn't compile"),
        ('[egress]\nopenai = ["api.openai.com"]\n', "unknown key(s) in [egress]: openai"),
        ("[egress]\nports = []\n", "non-empty list of port numbers"),
        ("[egress]\nports = [0]\n", "non-empty list of port numbers"),
        ("[egress]\nports = [70000]\n", "non-empty list of port numbers"),
        ('[egress]\nports = ["443"]\n', "non-empty list of port numbers"),
        ("[egress]\nports = [true]\n", "non-empty list of port numbers"),
        ('egress = "x"\n', "[egress] must be a table"),
    ],
)
def test_invalid_egress_config_is_rejected(tmp_path, body, message):
    with pytest.raises(ConfigError, match=re.escape(message)):
        load_config(write_toml(tmp_path / "n.toml", body))


def test_start_passes_egress_allowlists_to_compose(checkout, calls, monkeypatch):
    monkeypatch.delenv("EGRESS_PROXY_LLM_ALLOW", raising=False)
    monkeypatch.setenv("EGRESS_PROXY_ALERTING_ALLOW", "from-environment.example")
    (checkout / ".env").write_text('HASURA_ADMIN_SECRET="x"\nLITELLM_SALT_KEY="y"\nLITELLM_ADMIN_PASSWORD="z"\n')
    (checkout / "projects" / "frontend" / "public").mkdir(parents=True)
    write_toml(
        checkout / "nemesis.toml",
        '[egress]\nllm = ["bedrock-runtime.us-east-1.amazonaws.com", "api.openai.com"]\nalerting = ["hooks.slack.com"]\n',
    )
    result = invoke("start", "prod", "--project-dir", str(checkout))
    assert result.exit_code == 0, result.output
    _, env = calls[-1]
    assert env["EGRESS_PROXY_LLM_ALLOW"] == "bedrock-runtime.us-east-1.amazonaws.com,api.openai.com"
    assert env["EGRESS_PROXY_ALERTING_ALLOW"] == "from-environment.example"  # the environment wins
    shown = invoke("config", "show", "--project-dir", str(checkout))
    assert re.search(
        r"^egress\.llm += bedrock-runtime\.us-east-1\.amazonaws\.com, api\.openai\.com  \(from: .*nemesis\.toml\)$",
        shown.output,
        re.M,
    )
    assert re.search(
        r"^egress\.symbols += msdl\.microsoft\.com, ~\^vsblobprodscussu\S*\$$", shown.output, re.M
    )  # the default


def test_example_config_egress_section_lists_every_default(checkout):
    assert invoke("config", "init", "--project-dir", str(checkout)).exit_code == 0
    cfg = load_config(checkout / "nemesis.toml")
    assert cfg.egress_allow == {
        "llm": [],
        "alerting": [],
        "titus": [],
        "symbols": ["msdl.microsoft.com", MICROSOFT_SYMBOL_SHARDS],
        "sso": [],
        "connectors": [],
        "storage": [],
    }
    assert cfg.egress_ports == [443, 80]


# --- [symbols]: symbol stores for the decompiler service ---

SYMBOLS = """[symbols]
stores = [
  { name = "Microsoft", url = "https://msdl.microsoft.com/download/symbols", enabled = true, priority = 10 },
  { name = "Corp", url = "https://Symbols.Corp.example/sym", enabled = true, auth_type = "bearer", secret = "t" },
  { name = "Off", url = "https://off.example/sym" },
]
"""


def test_symbol_stores_become_symbol_stores_and_the_default_allowlist(tmp_path):
    import json

    cfg = load_config(write_toml(tmp_path / "n.toml", SYMBOLS))
    env = egress_environment(cfg, {})
    assert [s["name"] for s in json.loads(env["SYMBOL_STORES"])] == ["Microsoft", "Corp", "Off"]
    # Only the enabled stores' hosts, and the Azure blob hosts Microsoft's redirects downloads to
    assert env["EGRESS_PROXY_SYMBOLS_ALLOW"] == f"msdl.microsoft.com,symbols.corp.example,{MICROSOFT_SYMBOL_SHARDS}"


def test_microsofts_redirect_hosts_only_with_microsofts_store_enabled(tmp_path):
    corp_only = SYMBOLS.replace("enabled = true, priority = 10", "enabled = false, priority = 10")
    env = egress_environment(load_config(write_toml(tmp_path / "n.toml", corp_only)), {})
    assert env["EGRESS_PROXY_SYMBOLS_ALLOW"] == "symbols.corp.example"


def test_no_stores_means_none_and_nothing_allowed(tmp_path):
    env = egress_environment(load_config(write_toml(tmp_path / "n.toml", "[symbols]\nstores = []\n")), {})
    assert (env["SYMBOL_STORES"], env["EGRESS_PROXY_SYMBOLS_ALLOW"]) == ("[]", "")


def test_an_explicit_symbols_allowlist_wins(tmp_path):
    cfg = load_config(
        write_toml(tmp_path / "n.toml", SYMBOLS + '\n[egress]\nsymbols = ["msdl.microsoft.com", "cdn.example"]\n')
    )
    assert egress_environment(cfg, {})["EGRESS_PROXY_SYMBOLS_ALLOW"] == "msdl.microsoft.com,cdn.example"
    # And the environment wins over both
    env = egress_environment(cfg, {"EGRESS_PROXY_SYMBOLS_ALLOW": "x.example", "SYMBOL_STORES": "[]"})
    assert "EGRESS_PROXY_SYMBOLS_ALLOW" not in env and "SYMBOL_STORES" not in env


def test_no_symbols_table_changes_nothing(tmp_path):
    # Compose's defaults apply: Microsoft's store (seeded by the service) and its hosts
    env = egress_environment(load_config(write_toml(tmp_path / "n.toml", "")), {})
    assert "SYMBOL_STORES" not in env and "EGRESS_PROXY_SYMBOLS_ALLOW" not in env


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ('[symbols]\nstores = [{ name = "A", url = "ftp://a.example" }]\n', "url must be an http(s) URL"),
        ('[symbols]\nstores = [{ name = "A", url = "https://u:p@a.example" }]\n', "url must be an http(s) URL"),
        ('[symbols]\nstores = [{ name = "A", url = "https://a.example/?k=v" }]\n', "url must be an http(s) URL"),
        ('[symbols]\nstores = [{ name = "../A", url = "https://a.example" }]\n', "name must be"),
        (
            '[symbols]\nstores = [{ name = "A", url = "https://a.example" }, { name = "A", url = "https://b.example" }]\n',
            "duplicate store name",
        ),
        (
            '[symbols]\nstores = [{ name = "A", url = "https://a.example", enabled = "yes" }]\n',
            "enabled must be true or false",
        ),
        ('[symbols]\nstores = [{ name = "A", url = "https://a.example", priority = -1 }]\n', "priority must be"),
        (
            '[symbols]\nstores = [{ name = "A", url = "https://a.example", auth_type = "digest" }]\n',
            "auth_type must be",
        ),
        ('[symbols]\nstores = [{ name = "A", url = "https://a.example", token = "x" }]\n', "unknown key(s) token"),
        ("[symbols]\nservers = []\n", "unknown key(s) in [symbols]: servers"),
        ('[symbols]\nstores = "x"\n', "symbols.stores must be a list"),
    ],
)
def test_invalid_symbol_stores_are_rejected(tmp_path, body, message):
    with pytest.raises(ConfigError, match=re.escape(message)):
        load_config(write_toml(tmp_path / "n.toml", body))


def test_start_with_llm_needs_the_litellm_config_file(checkout, calls):
    (checkout / ".env").write_text('HASURA_ADMIN_SECRET="x"\nLITELLM_SALT_KEY="y"\nLITELLM_ADMIN_PASSWORD="z"\n')
    (checkout / "projects" / "frontend" / "public").mkdir(parents=True)
    write_toml(checkout / "nemesis.toml", '[llm]\nlitellm_config = "./infra/litellm/config.local.yml"\n')
    result = invoke("start", "prod", "--llm", "--project-dir", str(checkout), "--enrichment-replicas", "1")
    assert result.exit_code == 1
    assert "config.local.yml" in result.output and "LITELLM_CONFIG_FILE" in result.output
    assert "config.upstream.example.yml" in result.output
    assert calls == []


def test_start_with_llm_uses_a_local_litellm_config_file_that_exists(checkout, calls):
    (checkout / ".env").write_text('HASURA_ADMIN_SECRET="x"\nLITELLM_SALT_KEY="y"\nLITELLM_ADMIN_PASSWORD="z"\n')
    (checkout / "projects" / "frontend" / "public").mkdir(parents=True)
    (checkout / "infra" / "litellm" / "config.local.yml").write_text("model_list: []\n")
    write_toml(
        checkout / "nemesis.toml",
        '[llm]\nlitellm_config = "./infra/litellm/config.local.yml"\n'
        'upstream_litellm_api_base = "https://litellm.example.com/v1"\n'
        '[secrets]\nupstream_litellm_api_key = "sk-..."\n',
    )
    result = invoke("start", "prod", "--llm", "--project-dir", str(checkout), "--enrichment-replicas", "1")
    assert result.exit_code == 0, result.output
    env = calls[-1][1]
    assert env["LITELLM_CONFIG_FILE"] == "./infra/litellm/config.local.yml"
    assert env["UPSTREAM_LITELLM_API_BASE"] == "https://litellm.example.com/v1"
    assert env["UPSTREAM_LITELLM_API_KEY"] == "sk-..."


def test_the_litellm_config_file_is_not_needed_without_llm(checkout, calls):
    (checkout / ".env").write_text('HASURA_ADMIN_SECRET="x"\nLITELLM_SALT_KEY="y"\nLITELLM_ADMIN_PASSWORD="z"\n')
    (checkout / "projects" / "frontend" / "public").mkdir(parents=True)
    write_toml(checkout / "nemesis.toml", '[llm]\nlitellm_config = "./infra/litellm/config.local.yml"\n')
    result = invoke("start", "prod", "--project-dir", str(checkout), "--enrichment-replicas", "1")
    assert result.exit_code == 0, result.output


def test_the_upstream_litellm_variables_are_empty_by_default(checkout, calls):
    (checkout / ".env").write_text('HASURA_ADMIN_SECRET="x"\nLITELLM_SALT_KEY="y"\nLITELLM_ADMIN_PASSWORD="z"\n')
    (checkout / "projects" / "frontend" / "public").mkdir(parents=True)
    result = invoke("start", "prod", "--llm", "--project-dir", str(checkout), "--enrichment-replicas", "1")
    assert result.exit_code == 0, result.output
    env = calls[-1][1]
    assert env["UPSTREAM_LITELLM_API_BASE"] == "" and env["UPSTREAM_LITELLM_API_KEY"] == ""
    assert env["LITELLM_CONFIG_FILE"] == "./infra/litellm/config.yml"


def test_example_config_symbols_section_lists_microsoft_enabled(checkout):
    assert invoke("config", "init", "--project-dir", str(checkout)).exit_code == 0
    assert load_config(checkout / "nemesis.toml").symbol_stores == [
        {"name": "Microsoft", "url": "https://msdl.microsoft.com/download/symbols", "enabled": True, "priority": 10}
    ]


def test_regex_destinations_are_kept_as_written(tmp_path):
    body = "[egress]\nsymbols = ['Sym.Corp.Example', '~^cdn[0-9]+\\.Corp\\.example$']\n"
    cfg = load_config(write_toml(tmp_path / "n.toml", body))
    # Host names are lowercased; a regex isn't (its classes and escapes would change)
    assert cfg.egress_allow["symbols"] == ["sym.corp.example", r"~^cdn[0-9]+\.Corp\.example$"]
    assert egress_environment(cfg, {})["EGRESS_PROXY_SYMBOLS_ALLOW"] == r"sym.corp.example,~^cdn[0-9]+\.Corp\.example$"


def test_dev_start_watches_for_dependency_changes(checkout, calls, spawned):
    """After `up`, `docker compose watch --no-up` in the background with the same profiles; prod has none."""
    (checkout / ".env").write_text('HASURA_ADMIN_SECRET="x"\nLITELLM_SALT_KEY="y"\nLITELLM_ADMIN_PASSWORD="z"\n')
    (checkout / "projects" / "frontend" / "public").mkdir(parents=True)
    result = invoke("start", "dev", "--llm", "--project-dir", str(checkout))
    assert result.exit_code == 0, result.output
    [(argv, env)] = spawned
    assert argv == [
        "docker", "compose", "--profile", "llm", "--profile", "seaweedfs", "--profile", "mounted-containers", "watch",
        "--no-up",
    ]  # fmt: skip
    assert env["NEMESIS_LLM"] == "enabled" and env["NEMESIS_VERSION_JSON"] == "{}"
    assert "Watching for dependency changes in the background" in result.output
    spawned.clear()
    assert invoke("start", "prod", "--project-dir", str(checkout)).exit_code == 0
    assert spawned == []


def test_dry_run_shows_the_watcher_without_starting_it(checkout, calls, spawned):
    (checkout / ".env").write_text('HASURA_ADMIN_SECRET=""\n')
    result = invoke("start", "dev", "--dry-run", "--project-dir", str(checkout))
    assert result.exit_code == 0, result.output
    assert spawned == []
    assert "docker compose --profile seaweedfs --profile mounted-containers watch --no-up &" in result.output


# --- service names ---

DEFINED = ["postgres", "web-api", "web-api-dapr", "file-enrichment", "file-enrichment-dapr", "file-enrichment-2",
           "file-enrichment-2-dapr", "frontend", "scheduler", "scheduler-init"]  # fmt: skip
BASE = [
    "--profile",
    "seaweedfs",
    "--profile",
    "pii",
    "--profile",
    "ocr",
    "--profile",
    "mounted-containers",
    "-f",
    "compose.yaml",
]


@pytest.mark.parametrize(
    ("action", "deployment", "expected_argv"),
    [
        ("start", Deployment("prod", services=("frontend",)), [*BASE, "up", "-d", "frontend"]),
        ("start", Deployment("prod", build=True, services=("a", "b")), [*BASE, "-f", "compose.prod.build.yaml", "up", "--build", "-d", "a", "b"]),
        ("stop", Deployment("prod", services=("web-api", "web-api-dapr")), [*BASE, "down", "web-api", "web-api-dapr"]),
        ("clean", Deployment("prod", services=("frontend",)), [*BASE, "rm", "--stop", "--force", "--volumes", "frontend"]),
    ],
)  # fmt: skip
def test_compose_command_for_some_services(action, deployment, expected_argv):
    """No --remove-orphans (it would remove containers of services not named), and clean doesn't run `down
    --volumes SERVICE`, which also removes the volumes of the services it depends on."""
    assert compose_command(action, deployment)[1] == ["docker", "compose", *expected_argv]


@pytest.mark.parametrize(
    ("named", "selected"),
    [
        (["frontend"], ["frontend"]),
        (["web-api"], ["web-api", "web-api-dapr"]),
        (["web-api-dapr"], ["web-api-dapr"]),
        (["web-api-dapr", "web-api"], ["web-api-dapr", "web-api"]),
        (["file-enrichment"], ["file-enrichment", "file-enrichment-dapr", "file-enrichment-2", "file-enrichment-2-dapr"]),
        (["file-enrichment-2"], ["file-enrichment-2", "file-enrichment-2-dapr"]),
        (["scheduler"], ["scheduler"]),  # not scheduler-init
    ],
)  # fmt: skip
def test_select_services_adds_sidecars_and_replicas(named, selected):
    assert select_services(named, DEFINED) == selected


def test_select_services_refuses_unknown_names_listing_the_valid_ones():
    with pytest.raises(CtlError) as e:
        select_services(["web-api", "grafana", "webapi"], DEFINED)
    assert str(e.value).startswith("Unknown service(s): grafana, webapi. ")
    assert str(e.value).endswith(
        ": file-enrichment, file-enrichment-2, file-enrichment-2-dapr, "
        + ", ".join(
            ["file-enrichment-dapr", "frontend", "postgres", "scheduler", "scheduler-init", "web-api", "web-api-dapr"]
        )
    )


def test_owned_volumes():
    def uses(*names):
        return {"volumes": [{"type": "volume", "source": name, "target": "/x"} for name in names]}

    config = {
        "services": {
            "a": uses("only_a", "shared", "ext") | {"environment": {"X": "1"}},
            "b": uses("shared"),
            "c": {"volumes": [{"type": "bind", "source": "/srv", "target": "/srv"}]},
            "d": None,
        },
        "volumes": {"only_a": {"name": "p_only_a"}, "shared": {"name": "p_shared"}, "ext": {"external": True},
                    "unused": {"name": "p_unused"}},
    }  # fmt: skip
    assert owned_volumes(config, ["a"]) == ["p_only_a"]
    assert owned_volumes(config, ["a", "b"]) == ["p_only_a", "p_shared"]
    assert owned_volumes(config, ["c", "d"]) == []


@pytest.fixture
def compose_config(calls, monkeypatch):
    """`docker compose config` (the services, and the config) for the Controller; records each query."""
    queries: list[list[str]] = []

    def capturer(argv, env, cwd):
        queries.append(list(argv))
        if argv[-1] == "--services":
            return 0, "\n".join(DEFINED) + "\n"
        return 0, "services:\n  frontend: {}\n"

    patched_init = Controller.__init__

    def init(self, *args, **kwargs):
        kwargs["capturer"] = capturer
        patched_init(self, *args, **kwargs)

    monkeypatch.setattr(Controller, "__init__", init)
    return queries


def test_service_names_follow_the_environment_or_stand_alone(checkout, calls, compose_config):
    write_toml(checkout / "nemesis.toml", '[deploy]\nenvironment = "dev"\n')
    result = invoke("stop", "web-api", "--project-dir", str(checkout))
    assert result.exit_code == 0, result.output
    # No ENVIRONMENT: the settings' (dev: no -f), and the first argument is a service
    assert calls[-1][0] == ["docker", "compose", *BASE[:8], "down", "web-api", "web-api-dapr"]
    assert "Services: web-api, web-api-dapr" in result.output
    result = invoke("stop", "prod", "--project-dir", str(checkout), "frontend")
    assert result.exit_code == 0, result.output
    assert calls[-1][0] == ["docker", "compose", *BASE, "down", "frontend"]
    assert compose_config == [["docker", "compose", *BASE[:8], "config", "--services"],
                              ["docker", "compose", *BASE, "config", "--services"]]  # fmt: skip


def test_unknown_service_fails_before_any_docker_call(checkout, calls, compose_config):
    result = invoke("clean", "prod", "nope", "--project-dir", str(checkout))
    assert result.exit_code == 1
    assert "Error: Unknown service(s): nope." in result.output
    assert calls == []


def test_dry_run_lists_the_services_and_runs_nothing(checkout, calls, compose_config):
    (checkout / ".env").write_text('HASURA_ADMIN_SECRET=""\n')
    result = invoke("start", "prod", "--build", "--dry-run", "web-api", "--project-dir", str(checkout),
                    "--enrichment-replicas", "1")  # fmt: skip
    assert result.exit_code == 0, result.output
    assert calls == []
    assert "up --build -d web-api web-api-dapr" in result.output
    assert len(compose_config) == 1  # the names are checked in a dry run too


def test_clean_of_a_service_removes_only_its_volumes(checkout, calls, compose_config):
    result = invoke("clean", "prod", "frontend", "--project-dir", str(checkout))
    assert result.exit_code == 0, result.output
    assert calls[-1][0] == ["docker", "compose", *BASE, "rm", "--stop", "--force", "--volumes", "frontend"]
    assert compose_config[-1] == ["docker", "compose", "--profile", "*", *BASE, "config"]
    assert "none removed" in result.output


def test_stopping_some_dev_services_leaves_the_watcher_and_the_replicas(checkout, calls, compose_config, monkeypatch):
    stopped = []
    monkeypatch.setattr(devwatch, "stop", lambda *args: stopped.append(args))
    override = sizing.override_path(checkout, os.environ)
    override.parent.mkdir(parents=True, exist_ok=True)
    override.write_text("services: {}\n")
    for action in ("stop", "clean"):
        assert invoke(action, "dev", "frontend", "--project-dir", str(checkout)).exit_code == 0
        assert invoke(action, "prod", "frontend", "--project-dir", str(checkout)).exit_code == 0
    assert stopped == [] and override.is_file()
    assert invoke("stop", "prod", "--project-dir", str(checkout)).exit_code == 0
    assert len(stopped) == 1 and not override.exists()
