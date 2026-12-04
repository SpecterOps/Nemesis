"""docs/configuration.md ("Settings in Three Places") matches the code: every Helm value it names exists in the
chart's values.yaml, every variable is one the CLI or compose reads, and the defaults it gives are compose's and
Helm's."""

import re
from pathlib import Path

import pytest
import yaml
from nemesis_cli.ctl import envfile, registry
from nemesis_cli.ctl.settings import ENV_VARS

REPO = Path(__file__).resolve().parents[3]
DOC = REPO / "docs/configuration.md"
VALUES = REPO / "k8s/helm/nemesis/values.yaml"
COMPOSE = REPO / "compose.yaml"

pytestmark = pytest.mark.skipif(not DOC.is_file(), reason="not in a Nemesis checkout")


class _ComposeLoader(yaml.SafeLoader):
    """Reads Compose's !reset / !override tags as plain values."""


_ComposeLoader.add_multi_constructor(
    "!",
    lambda loader, _suffix, node: (
        loader.construct_scalar(node) if isinstance(node, yaml.ScalarNode) else loader.construct_sequence(node)
    ),
)


def _table(heading: str) -> list[list[str]]:
    """The rows (cells, without the header) of the first table under `## heading`."""
    lines = DOC.read_text().split(f"## {heading}\n", 1)[1].splitlines()
    end = next((i for i, line in enumerate(lines) if line.startswith("#")), len(lines))  # the next heading
    rows = [line for line in lines[:end] if line.startswith("|")]
    return [[cell.strip() for cell in row.strip("|").split("|")] for row in rows[2:]]


def _code(cell: str) -> str:
    match = re.search(r"`([^`]+)`", cell)
    return match.group(1) if match else ""


def _values() -> dict:
    return yaml.safe_load(VALUES.read_text())


def _helm_value(path: str):
    node = _values()
    for part in path.removesuffix(".*").split("."):
        if not isinstance(node, dict) or part not in node:
            raise KeyError(path)
        node = node[part]
    return node


def _compose_env() -> dict[str, dict[str, str]]:
    services = yaml.load(COMPOSE.read_text(), Loader=_ComposeLoader)["services"]  # noqa: S506 (a SafeLoader)
    envs = {}
    for name, svc in services.items():
        env = (svc or {}).get("environment") or {}
        envs[name] = dict(item.split("=", 1) for item in env) if isinstance(env, list) else env
    return envs


DEPLOY_ROWS = _table("Deployment (`nemesis` CLI)") if DOC.is_file() else []
SERVICE_ROWS = _table("Service Settings") if DOC.is_file() else []


def test_the_tables_were_found():
    assert len(DEPLOY_ROWS) >= 10 and len(SERVICE_ROWS) >= 30


@pytest.mark.parametrize("row", DEPLOY_ROWS, ids=lambda r: _code(r[1]) + ":" + _code(r[2]))
def test_deploy_rows(row):
    toml, env, helm = _code(row[0]), _code(row[1]), _code(row[2])
    table, key = re.fullmatch(r"\[(\w+)\] (\w+)", toml).groups()
    assert ENV_VARS[env][:2] == (table, key), f"{env} is not [{table}] {key}"
    _helm_value(helm)


@pytest.mark.parametrize("row", SERVICE_ROWS, ids=lambda r: r[0] + ":" + _code(r[1]))
def test_service_rows(row):
    services, var, dotenv, helm, default = row[0], _code(row[1]), _code(row[2]), _code(row[3]), _code(row[4])
    envs = _compose_env()
    targets = [s.strip() for s in services.split(",")] if services != "all" else ["web-api", "file-enrichment"]
    for service in targets:
        raw = str(envs[service][var])
        if dotenv:
            assert f"${{{dotenv}" in raw, f"{service}: {var} is not set from .env's {dotenv} ({raw})"
            compose_default = re.fullmatch(r"\$\{\w+:?-([^}]*)\}", raw)
            if compose_default and default:
                assert compose_default.group(1) == default, f"{var}: compose's default {compose_default.group(1)}"
            if re.fullmatch(r"\$\{\w+:?\?[^}]*\}", raw):
                # Required (no default in compose): env.example must list it, with the documented value
                example = envfile.env_file_value(REPO / "env.example", dotenv)
                assert example or not default, f"{dotenv} not in env.example"
                if default and default != "(required)":
                    assert example == default, f"{dotenv}: env.example has {example!r}"
        elif default:
            assert raw == default, f"{var}: compose sets {raw}"
    helm_default = _helm_value(helm)
    if default:
        assert str(helm_default) == default, f"{helm}: Helm's default is {helm_default!r}"
    # The nemesis.toml key that sets the .env variable (for the CLI)
    toml_key = _code(row[5])
    if dotenv and dotenv != "PHOENIX_ENABLED":
        assert toml_key == registry.BY_ENV[dotenv].name, f"{dotenv} is set by {registry.BY_ENV[dotenv].name}"
    elif dotenv == "PHOENIX_ENABLED":
        assert toml_key == "deploy.phoenix_enabled"
    else:
        assert toml_key == ""


def test_a_missing_helm_value_is_caught():
    with pytest.raises(KeyError):
        _helm_value("fileEnrichment.env.noSuchSetting")
