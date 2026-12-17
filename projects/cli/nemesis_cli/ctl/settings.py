"""The settings start/stop/clean use: every layer merged key by key, with one precedence (highest first):

  1. command-line flags
  2. environment variables (ENV_VARS below)
  3. --config PATH, or $NEMESIS_CONFIG
  4. <project dir>/nemesis.toml
  5. $XDG_CONFIG_HOME/nemesis/nemesis.toml (default ~/.config/nemesis/nemesis.toml)
  6. $XDG_CONFIG_DIRS/nemesis/nemesis.toml (default /etc/xdg/nemesis/nemesis.toml; most important first)
  7. built-in defaults: nemesis.toml.example (config.EXAMPLE_CONFIG), which sets every setting

A key set in a lower layer survives a higher layer that doesn't set it. Every layer is validated on its own
(nemesis_cli/ctl/config.py), so errors name the file or variable that holds the bad value.
"""

import json
import os
import re
import tomllib
from collections.abc import Mapping
from functools import cache
from pathlib import Path
from typing import Any, Literal

from nemesis_cli.ctl import registry
from nemesis_cli.ctl.config import (
    EGRESS_ROLES,
    EXAMPLE_CONFIG,
    PROJECT_CONFIG_NAME,
    STORAGE_VARIABLES,
    ConfigError,
    DeployConfig,
    load_config,
    resolve_project_dir,
    system_config_paths,
    user_config_path,
    validate_tables,
)
from nemesis_cli.ctl.sizing import REPLICAS_ENVVAR
from nemesis_cli.settings_base import FLAG, Layer, LayeredSettings
from pydantic import Field, PrivateAttr

# Settings and the environment variable that sets each one (nemesis.toml table and key, and how its value is read).
# The EGRESS_PROXY_*, PHOENIX_ENABLED, SYMBOL_STORES and service setting names are the ones Compose and
# tools/nemesis-ctl.sh use.
_BOOL, _INT, _TEXT, _LIST, _JSON, _SERVICE = "bool", "int", "text", "list", "json", "service"
ENV_VARS: dict[str, tuple[str, str, str]] = {
    "NEMESIS_ENVIRONMENT": ("deploy", "environment", _TEXT),
    "NEMESIS_PROFILES": ("deploy", "profiles", _LIST),
    "NEMESIS_BUILD": ("deploy", "build", _BOOL),
    "NEMESIS_WAIT": ("deploy", "wait", _BOOL),
    "NEMESIS_WAIT_TIMEOUT": ("deploy", "wait_timeout", _INT),
    REPLICAS_ENVVAR: ("deploy", "enrichment_replicas", _TEXT),
    "PHOENIX_ENABLED": ("deploy", "phoenix_enabled", _BOOL),
    **{f"EGRESS_PROXY_{role.upper()}_ALLOW": ("egress", role, _LIST) for role in EGRESS_ROLES},
    "EGRESS_PROXY_ALLOWED_PORTS": ("egress", "ports", _LIST),
    "SYMBOL_STORES": ("symbols", "stores", _JSON),
    **{name: ("storage", key, _TEXT) for key, name in STORAGE_VARIABLES.items()},
    **{s.env: (s.table, s.key, _SERVICE) for s in registry.SETTINGS},
}
# Empty means "nothing allowed" for an allowlist (as Compose and the egress proxy read it), and is a value for the
# service settings that may be empty (TIKA_USE_OCR: off); for the others it means unset, like an empty variable in .env
_EMPTY_IS_A_VALUE = {name for name, (table, _key, _kind) in ENV_VARS.items() if table == "egress"} | {
    s.env for s in registry.SETTINGS if s.empty_ok or (s.kind == registry.BOOL and s.false_value == "")
}
_TRUE, _FALSE = ("true", "1", "yes"), ("false", "0", "no")


class DeploySettings(LayeredSettings):
    """The merged settings (attribute names as on a DeployConfig layer); None means "not set anywhere"."""

    environment: Literal["dev", "prod"] | None = None
    build: bool | None = None
    profiles: list[str] = Field(default_factory=list)
    phoenix_enabled: bool | None = None
    wait: bool | None = None
    wait_timeout: int | None = None
    enrichment_replicas: str | int | None = None
    project_dir: Path | None = None
    egress_allow: dict[str, list[str]] = Field(default_factory=dict)
    egress_ports: list[int] | None = None
    symbol_stores: list[dict[str, Any]] | None = None
    storage: dict[str, str] = Field(default_factory=dict)
    service: dict[str, Any] = Field(default_factory=dict)
    secrets: dict[str, str] = Field(default_factory=dict)

    _sources: dict[str, str] = PrivateAttr(default_factory=dict)
    _files: list[Path] = PrivateAttr(default_factory=list)
    _warnings: list[str] = PrivateAttr(default_factory=list)

    @property
    def sources(self) -> dict[str, str]:
        """Which layer set each setting ("egress_allow.<role>" per role): "flag", "$NAME" or a file path."""
        return self._sources

    @property
    def files(self) -> list[Path]:
        """The config files read, lowest precedence first."""
        return self._files

    @property
    def warnings(self) -> list[str]:
        """Notices from reading the config files (retired keys that were ignored), for the caller to print."""
        return self._warnings

    @property
    def source(self) -> str | None:
        """The config files read, for messages (None when there were none)."""
        return ", ".join(str(f) for f in self._files) or None

    def source_of(self, key: str) -> str:
        return self._sources.get(key, DEFAULT)


def _parse(name: str, value: str, kind: str) -> object:
    """An environment variable's value as its nemesis.toml type (errors name the variable)."""
    if kind == _SERVICE:
        try:
            return registry.parse(registry.BY_ENV[name], value)
        except ValueError:
            setting = registry.BY_ENV[name]
            raise ConfigError(f"${name} is not a valid {setting.kind} ({setting.name}), got '{value}'") from None
    if kind == _BOOL:
        if name == "PHOENIX_ENABLED" and value not in ("true", "false"):
            # As tools/nemesis-ctl.sh reads it
            raise ConfigError(f"PHOENIX_ENABLED must be 'true' or 'false', got '{value}'.")
        if value.lower() in _TRUE:
            return True
        if value.lower() in _FALSE:
            return False
        raise ConfigError(f"${name} must be true or false, got '{value}'")
    if kind == _INT:
        if not re.fullmatch(r"[0-9]+", value.strip()):
            raise ConfigError(f"${name} must be a whole number, got '{value}'")
        return int(value)
    if kind == _LIST:
        items = [item for item in re.split(r"[,\s]+", value.strip()) if item]
        if name == "EGRESS_PROXY_ALLOWED_PORTS":
            if not all(item.isdigit() for item in items):
                raise ConfigError(f"$EGRESS_PROXY_ALLOWED_PORTS must be a list of port numbers, got '{value}'")
            return [int(item) for item in items]
        return items
    if kind == _JSON:
        try:
            return json.loads(value)
        except ValueError as e:
            raise ConfigError(f"${name} is not valid JSON: {e}") from e
    return value.strip()


def environment_layers(environ: Mapping[str, str]) -> list[Layer]:
    """One layer per set variable, validated like the same key in nemesis.toml (labelled "$NAME")."""
    layers: list[Layer] = []
    for name, (table, key, kind) in ENV_VARS.items():
        if name not in environ or (environ[name] == "" and name not in _EMPTY_IS_A_VALUE):
            continue
        value = _parse(name, environ[name], kind)
        cfg = validate_tables({table: {key: value}}, f"${name}", Path.cwd())
        layers.append((f"${name}", cfg.layer_values()))
    return layers


def file_layer(cfg: DeployConfig) -> Layer:
    return (str(cfg.source), cfg.layer_values())


DEFAULT = "default"


@cache
def _defaults() -> DeployConfig:
    return validate_tables(tomllib.loads(EXAMPLE_CONFIG), "nemesis.toml.example", Path.cwd())


def default_layer() -> Layer:
    """The built-in defaults: every setting, as nemesis.toml.example (and env.example) give it."""
    return (DEFAULT, _defaults().layer_values())


def load_effective_config(
    config_path: Path | None,
    project_dir: Path | None,
    cwd: Path | None = None,
    flags: Mapping[str, Any] | None = None,
    environ: Mapping[str, str] | None = None,
) -> tuple[DeploySettings, Path]:
    """Find the Nemesis checkout and merge every layer (see the module docstring for the order)."""
    environ = os.environ if environ is None else environ
    lower = [load_config(path) for path in reversed(system_config_paths()) if path.is_file()]
    if (user_path := user_config_path()).is_file():
        lower.append(load_config(user_path))
    explicit = load_config(config_path) if config_path is not None else None

    # The checkout: --project-dir, then the highest file layer that names one, then the working directory
    configured = next((c.project_dir for c in [explicit, *reversed(lower)] if c and c.project_dir), None)
    project = resolve_project_dir(project_dir, configured, cwd, environ)
    project_path = project / PROJECT_CONFIG_NAME
    files = list(lower)
    if project_path.is_file() and (config_path is None or project_path.resolve() != config_path.resolve()):
        files.append(load_config(project_path))
    if explicit is not None:
        files.append(explicit)

    layers = [default_layer(), *(file_layer(cfg) for cfg in files), *environment_layers(environ)]
    flag_values = {key: value for key, value in (flags or {}).items() if value is not None}
    settings, sources = DeploySettings.from_layers(layers, flag_values)
    settings._sources = sources
    settings._files = [cfg.source for cfg in files if cfg.source is not None]
    settings._warnings = [w for cfg in files for w in cfg.warnings]
    return settings, project


__all__ = [
    "DEFAULT",
    "FLAG",
    "ENV_VARS",
    "DeploySettings",
    "default_layer",
    "environment_layers",
    "load_effective_config",
]
