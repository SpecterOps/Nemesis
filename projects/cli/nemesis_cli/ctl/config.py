"""nemesis.toml: defaults for `nemesis start|stop|clean`, so they don't need the same flags every time.

This module parses and validates one file (a layer); nemesis_cli/ctl/settings.py merges the layers, key by key, with this
precedence (highest first):
  1. command-line flags
  2. environment variables (NEMESIS_ENVIRONMENT, NEMESIS_PROFILES, ...; see nemesis_cli/ctl/settings.py)
  3. --config PATH, or $NEMESIS_CONFIG
  4. <project dir>/nemesis.toml
  5. $XDG_CONFIG_HOME/nemesis/nemesis.toml (default ~/.config/nemesis/nemesis.toml)
  6. $XDG_CONFIG_DIRS/nemesis/nemesis.toml (default /etc/xdg/nemesis/nemesis.toml)
  7. built-in defaults
"""

import json
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

from nemesis_cli import xdg
from nemesis_cli.ctl import deploy, registry
from nemesis_cli.ctl.sizing import SizingError, parse_replicas

ENVIRONMENTS = ("dev", "prod")
PROFILES = ("monitoring", "llm")

CONFIG_ENVVAR = "NEMESIS_CONFIG"
PROJECT_DIR_ENVVAR = "NEMESIS_PROJECT_DIR"
PROJECT_CONFIG_NAME = "nemesis.toml"
# A file only the repo root has (projects/cli has its own compose.yaml)
PROJECT_MARKER = "compose.base.yaml"

_DEPLOY_KEYS = {
    "environment",
    "build",
    "profiles",
    "phoenix_enabled",
    "project_dir",
    "wait",
    "wait_timeout",
    "enrichment_replicas",
}


# [egress]: destinations each egress-proxy role may reach (infra/egress-proxy/entrypoint.sh), passed to Compose as
# EGRESS_PROXY_<ROLE>_ALLOW / EGRESS_PROXY_ALLOWED_PORTS
EGRESS_ROLES = ("llm", "alerting", "titus", "symbols", "sso", "connectors", "storage")
_EGRESS_KEYS = {*EGRESS_ROLES, "ports"}
# The entrypoint's HOST_RE: a host name, "*.domain" (the domain and its subdomains) or "*" (every public destination)
_LABEL = r"[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
EGRESS_HOST_RE = re.compile(rf"^(\*|(\*\.)?{_LABEL}(\.{_LABEL})*)$")
# The entrypoint's REGEX_RE: "~^regex$", an anchored regex over host names (no quote, comma or space)
EGRESS_REGEX_RE = re.compile(r"^~\^[\]A-Za-z0-9_.\\()|?*+{}\[-]+\$$")


# The storage role (an external object store) has its own listener that may reach private addresses: exact host
# names and IPv4 addresses only
_IPV4_RE = re.compile(r"^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$")


def storage_entry_error(entry: str) -> str | None:
    """Why `entry` can't be a storage destination, or None."""
    if m := _IPV4_RE.match(entry):
        return None if all(int(octet) <= 255 for octet in m.groups()) else "not an IPv4 address"
    if "*" in entry or entry.startswith("~") or not EGRESS_HOST_RE.match(entry):
        return "exact host names or IPv4 addresses only"
    return None


# [storage]: the object store (passed to Compose as STORAGE_BACKEND, S3_ENDPOINT, S3_REGION and S3_BUCKET)
STORAGE_BACKENDS = ("seaweedfs", "s3")
STORAGE_VARIABLES = {
    "backend": "STORAGE_BACKEND",
    "endpoint": "S3_ENDPOINT",
    "region": "S3_REGION",
    "bucket": "S3_BUCKET",
}


def storage_endpoint_error(endpoint: str) -> str | None:
    """Why `endpoint` can't be an S3 endpoint URL, or None (as the services check S3_ENDPOINT)."""
    url = urlsplit(endpoint.strip())
    try:
        url.port  # noqa: B018 (a bad port raises)
    except ValueError:
        return "bad port"
    if url.scheme not in ("http", "https") or not url.hostname or url.path not in ("", "/") or url.query:
        return "an http:// or https:// URL with a host and optional port"
    return None


def egress_entry_error(entry: str) -> str | None:
    """Why `entry` can't be an egress destination, or None (a regex must also compile)."""
    if entry.startswith("~"):
        if not EGRESS_REGEX_RE.match(entry):
            return "a regex is ~^...$, of regex characters only"
        try:
            re.compile(entry[1:])
        except re.error as e:
            return f"the regex doesn't compile: {e}"
        return None
    return None if EGRESS_HOST_RE.match(entry) else "use host names, *.domain, ~^regex$ or *"


class ConfigError(Exception):
    """The config file is invalid, or the Nemesis checkout could not be found."""


@dataclass
class DeployConfig:
    """One layer's settings (a file's, or an environment variable's). None means "not set" (a lower layer or the
    built-in default applies); `keys` names the settings this layer sets."""

    environment: str | None = None
    build: bool | None = None
    profiles: list[str] = field(default_factory=list)
    phoenix_enabled: bool | None = None
    wait: bool | None = None
    wait_timeout: int | None = None
    enrichment_replicas: str | int | None = None  # "auto" or a count
    project_dir: Path | None = None
    # [egress]: role -> allowed destinations, and the allowed destination ports (None: not set in the file)
    egress_allow: dict[str, list[str]] = field(default_factory=dict)
    egress_ports: list[int] | None = None
    # [symbols] stores: symbol stores the decompiler service adds at startup (SYMBOL_STORES); None: not set
    symbol_stores: list[dict[str, object]] | None = None
    # [storage]: backend, endpoint, region, bucket (only the keys set)
    storage: dict[str, str] = field(default_factory=dict)
    # The service settings (nemesis_cli/ctl/registry.py) this layer sets: variable name -> value as TOML gives it
    service: dict[str, object] = field(default_factory=dict)
    # [secrets]: variable name -> value (wins over the one generated in .env)
    secrets: dict[str, str] = field(default_factory=dict)
    source: Path | None = None  # file this was loaded from
    warnings: list[str] = field(default_factory=list)  # retired keys that were ignored
    keys: set[str] = field(default_factory=set)

    def layer_values(self) -> dict[str, object]:
        """The settings this layer sets, by name (what the layered settings merge)."""
        return {key: getattr(self, key) for key in self.keys}


def user_config_path() -> Path:
    return xdg.config_home() / "nemesis" / PROJECT_CONFIG_NAME


def system_config_paths() -> list[Path]:
    """$XDG_CONFIG_DIRS/nemesis/nemesis.toml, most important first."""
    return [directory / "nemesis" / PROJECT_CONFIG_NAME for directory in xdg.config_dirs()]


def _expect(value: object, kind: type, key: str, path: Path | str) -> None:
    if not isinstance(value, kind):
        raise ConfigError(f"{path}: deploy.{key} must be a {kind.__name__}, got {value!r}")


def load_config(path: Path) -> DeployConfig:
    """Parse and validate a nemesis.toml file."""
    try:
        with path.open("rb") as f:
            data = tomllib.load(f)
    except OSError as e:
        raise ConfigError(f"Cannot read config file {path}: {e.strerror}") from e
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"{path}: invalid TOML: {e}") from e
    cfg = validate_tables(data, path, path.parent)
    cfg.source = path
    return cfg


# Every nemesis.toml table: those read here, the service settings' (registry.py) and [secrets]
TABLES = tuple(dict.fromkeys(("deploy", "egress", "symbols", "storage", *registry.TABLES, "secrets")))
SECRET_KEYS = {name.lower(): name for name in registry.SECRETS}


def _table(data: dict, name: str, path: Path | str) -> dict:
    table = data.get(name, {})
    if not isinstance(table, dict):
        raise ConfigError(f"{path}: [{name}] must be a table")
    return table


def _load_service(data: dict, cfg: DeployConfig, path: Path | str) -> dict[str, dict]:
    """The registry's settings, from every table; returns each table without them (for the table's own keys)."""
    rest: dict[str, dict] = {}
    for name in TABLES:
        table = _table(data, name, path)
        settings = registry.keys_of(name)
        for key, value in table.items():
            if (setting := settings.get(key)) is None:
                continue
            if error := registry.check(setting, value):
                raise ConfigError(f"{path}: {setting.name} must be {error}, got {value!r}")
            cfg.service[setting.env] = value
        for key in table:
            if (retired := registry.RETIRED.get((name, key))) is not None:
                var, advice = retired
                cfg.warnings.append(
                    f"Warning: {path}: [{name}] {key} ({var}) is no longer read and is ignored: {advice}."
                )
        rest[name] = {
            key: value for key, value in table.items() if key not in settings and (name, key) not in registry.RETIRED
        }
    return rest


def _load_secrets(secrets: dict, cfg: DeployConfig, path: Path | str) -> None:
    if unknown := sorted(set(secrets) - set(SECRET_KEYS)):
        raise ConfigError(f"{path}: unknown key(s) in [secrets]: {', '.join(unknown)} ({', '.join(SECRET_KEYS)})")
    for key, value in secrets.items():
        if not isinstance(value, str):
            raise ConfigError(f"{path}: secrets.{key} must be a string")
        cfg.secrets[SECRET_KEYS[key]] = value


def validate_tables(data: dict, path: Path | str, base_dir: Path) -> DeployConfig:
    """Validate nemesis.toml's tables (TABLES) from a file or an environment variable; `path` names the layer in error
    messages, `base_dir` is what a relative project_dir is relative to."""
    if unknown := sorted(set(data) - set(TABLES)):
        raise ConfigError(f"{path}: unknown table(s) {', '.join(unknown)} (tables: {', '.join(TABLES)})")
    cfg = DeployConfig()
    rest = _load_service(data, cfg, path)
    _load_secrets(rest["secrets"], cfg, path)
    for name in registry.TABLES:
        if name not in ("deploy", "egress", "symbols", "storage") and (unknown := sorted(rest[name])):
            known = ", ".join(registry.keys_of(name))
            raise ConfigError(f"{path}: unknown key(s) in [{name}]: {', '.join(unknown)} ({known})")
    deploy = rest["deploy"]
    if unknown := sorted(set(deploy) - _DEPLOY_KEYS):
        raise ConfigError(f"{path}: unknown key(s) in [deploy]: {', '.join(unknown)}")

    cfg.keys = {key for key in deploy if key in _DEPLOY_KEYS}
    if "environment" in deploy:
        _expect(deploy["environment"], str, "environment", path)
        if deploy["environment"] not in ENVIRONMENTS:
            raise ConfigError(f"{path}: deploy.environment must be one of {', '.join(ENVIRONMENTS)}")
        cfg.environment = deploy["environment"]
    if "build" in deploy:
        _expect(deploy["build"], bool, "build", path)
        cfg.build = deploy["build"]
    if "phoenix_enabled" in deploy:
        _expect(deploy["phoenix_enabled"], bool, "phoenix_enabled", path)
        cfg.phoenix_enabled = deploy["phoenix_enabled"]
    if "wait" in deploy:
        _expect(deploy["wait"], bool, "wait", path)
        cfg.wait = deploy["wait"]
    if "wait_timeout" in deploy:
        timeout = deploy["wait_timeout"]
        if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
            raise ConfigError(f"{path}: deploy.wait_timeout must be a positive number of seconds, got {timeout!r}")
        cfg.wait_timeout = timeout
    if "enrichment_replicas" in deploy:
        try:
            parse_replicas(deploy["enrichment_replicas"])
        except SizingError as e:
            raise ConfigError(f"{path}: deploy.enrichment_replicas: {e}") from e
        cfg.enrichment_replicas = deploy["enrichment_replicas"]
    if "profiles" in deploy:
        profiles = deploy["profiles"]
        if not isinstance(profiles, list) or not all(isinstance(p, str) for p in profiles):
            raise ConfigError(f"{path}: deploy.profiles must be a list of strings")
        if unknown := sorted(set(profiles) - set(PROFILES)):
            raise ConfigError(f"{path}: unknown profile(s) {', '.join(unknown)}; choose from {', '.join(PROFILES)}")
        cfg.profiles = profiles
    if "project_dir" in deploy:
        _expect(deploy["project_dir"], str, "project_dir", path)
        # Relative paths are relative to the config file
        cfg.project_dir = (base_dir / Path(deploy["project_dir"]).expanduser()).resolve()
    _load_egress(rest["egress"], cfg, path)
    _load_symbols(rest["symbols"], cfg, path)
    _load_storage(rest["storage"], cfg, path)
    if cfg.service:
        cfg.keys.add("service")
    if cfg.secrets:
        cfg.keys.add("secrets")
    if cfg.storage:
        cfg.keys.add("storage")
    if cfg.egress_allow:
        cfg.keys.add("egress_allow")
    if cfg.egress_ports is not None:
        cfg.keys.add("egress_ports")
    if cfg.symbol_stores is not None:
        cfg.keys.add("symbol_stores")
    return cfg


def _load_egress(egress: object, cfg: DeployConfig, path: Path | str) -> None:
    """The [egress] table: lists of destinations per role, and `ports`."""
    if not isinstance(egress, dict):
        raise ConfigError(f"{path}: [egress] must be a table")
    if unknown := sorted(set(egress) - _EGRESS_KEYS):
        raise ConfigError(
            f"{path}: unknown key(s) in [egress]: {', '.join(unknown)} (roles: {', '.join(EGRESS_ROLES)}, ports, "
            "storage_ports)"
        )
    for role in EGRESS_ROLES:
        if role not in egress:
            continue
        hosts = egress[role]
        if not isinstance(hosts, list) or not all(isinstance(h, str) for h in hosts):
            raise ConfigError(f"{path}: egress.{role} must be a list of host names, got {hosts!r}")
        for host in hosts:
            if role == "storage" and (error := storage_entry_error(host)):
                raise ConfigError(f"{path}: egress.storage: invalid destination {host!r} ({error})")
            if error := egress_entry_error(host):
                raise ConfigError(f"{path}: egress.{role}: invalid destination {host!r} ({error})")
        cfg.egress_allow[role] = [h if h.startswith("~") else h.lower() for h in hosts]
    if "ports" in egress:
        ports = egress["ports"]
        if (
            not isinstance(ports, list)
            or not ports
            or not all(isinstance(p, int) and not isinstance(p, bool) and 1 <= p <= 65535 for p in ports)
        ):
            raise ConfigError(f"{path}: egress.ports must be a non-empty list of port numbers, got {ports!r}")
        cfg.egress_ports = ports


_STORE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$")
_STORE_KEYS = {"name", "url", "enabled", "priority", "auth_type", "secret"}


def _load_symbols(symbols: object, cfg: DeployConfig, path: Path | str) -> None:
    """The [symbols] table: `stores`, a list of symbol stores (validated like the decompiler service does)."""
    if not isinstance(symbols, dict):
        raise ConfigError(f"{path}: [symbols] must be a table")
    if unknown := sorted(set(symbols) - {"stores"}):
        raise ConfigError(f"{path}: unknown key(s) in [symbols]: {', '.join(unknown)} (stores, max_pdb_mb)")
    if "stores" not in symbols:
        return
    stores = symbols["stores"]
    if not isinstance(stores, list):
        raise ConfigError(f"{path}: symbols.stores must be a list of tables")
    names: set[str] = set()
    for i, store in enumerate(stores):
        where = f"{path}: symbols.stores[{i}]"
        if not isinstance(store, dict):
            raise ConfigError(f"{where} must be a table")
        if unknown := sorted(set(store) - _STORE_KEYS):
            raise ConfigError(f"{where}: unknown key(s) {', '.join(unknown)} ({', '.join(sorted(_STORE_KEYS))})")
        name, url = store.get("name"), store.get("url")
        if not isinstance(name, str) or not _STORE_NAME_RE.match(name):
            raise ConfigError(
                f"{where}: name must be letters, digits, spaces, '.', '_' or '-' (up to 64), got {name!r}"
            )
        if name in names:
            raise ConfigError(f"{where}: duplicate store name {name!r}")
        names.add(name)
        parts = urlsplit(url) if isinstance(url, str) else None
        if (
            parts is None
            or parts.scheme not in ("http", "https")
            or not parts.hostname
            or parts.username
            or parts.password
            or parts.query
            or parts.fragment
        ):
            raise ConfigError(
                f"{where}: url must be an http(s) URL with a host and no credentials or query, got {url!r}"
            )
        if not isinstance(store.get("enabled", False), bool):
            raise ConfigError(f"{where}: enabled must be true or false")
        priority = store.get("priority", 100)
        if isinstance(priority, bool) or not isinstance(priority, int) or not 0 <= priority <= 100000:
            raise ConfigError(f"{where}: priority must be a number from 0 to 100000, got {priority!r}")
        if store.get("auth_type", "none") not in ("none", "basic", "bearer"):
            raise ConfigError(f"{where}: auth_type must be none, basic or bearer")
        if "secret" in store and not isinstance(store["secret"], str):
            raise ConfigError(f"{where}: secret must be a string")
    cfg.symbol_stores = stores


# Where well-known stores redirect their downloads (msdl.microsoft.com: the Azure blob shards that exist,
# vsblobprodscussu1shard1-24 and vsblobprodscussu5shard1-90; the entrypoint's default symbols allowlist)
def _load_storage(storage: object, cfg: DeployConfig, path: Path | str) -> None:
    """The [storage] table: the object store (validated as the start scripts and services check it)."""
    if not isinstance(storage, dict):
        raise ConfigError(f"{path}: [storage] must be a table")
    if unknown := sorted(set(storage) - set(STORAGE_VARIABLES)):
        known = ", ".join([*STORAGE_VARIABLES, *registry.keys_of("storage")])
        raise ConfigError(f"{path}: unknown key(s) in [storage]: {', '.join(unknown)} ({known})")
    for key, value in storage.items():
        if not isinstance(value, str) or not value.strip():
            raise ConfigError(f"{path}: storage.{key} must be a non-empty string, got {value!r}")
    if "backend" in storage and storage["backend"] not in STORAGE_BACKENDS:
        raise ConfigError(f"{path}: storage.backend must be one of {', '.join(STORAGE_BACKENDS)}")
    if "endpoint" in storage and (error := storage_endpoint_error(storage["endpoint"])):
        raise ConfigError(f"{path}: storage.endpoint must be {error}, got {storage['endpoint']!r}")
    cfg.storage = {key: value.strip() for key, value in storage.items()}


MICROSOFT_SYMBOL_SHARDS = (
    r"~^vsblobprodscussu(1shard([1-9]|1[0-9]|2[0-4])|5shard([1-9]|[1-8][0-9]|90))\.blob\.core\.windows\.net$"
)
SYMBOL_STORE_REDIRECT_HOSTS = {"msdl.microsoft.com": (MICROSOFT_SYMBOL_SHARDS,)}


class SettingsValues(Protocol):
    """The settings settings_environment reads (a DeployConfig layer, or the merged DeploySettings)."""

    egress_allow: dict[str, list[str]]
    egress_ports: list[int] | None
    symbol_stores: list[dict[str, Any]] | None
    storage: dict[str, str]
    service: dict[str, Any]
    phoenix_enabled: bool | None


def symbol_store_hosts(cfg: SettingsValues) -> list[str]:
    """The hosts of the enabled [symbols] stores, and those they redirect downloads to: the default symbols egress
    allowlist."""
    hosts = {
        (urlsplit(str(store["url"])).hostname or "").lower()
        for store in cfg.symbol_stores or []
        if store.get("enabled", False)
    }
    hosts |= {redirect for host in hosts for redirect in SYMBOL_STORE_REDIRECT_HOSTS.get(host, ())}
    return sorted(h for h in hosts if h)


def settings_environment(
    cfg: SettingsValues, environ: Mapping[str, str], *, symbols_allow_from_stores: bool | None = None
) -> dict[str, str]:
    """The compose variables nemesis.toml sets: EGRESS_PROXY_* from [egress], SYMBOL_STORES from [symbols], the object
    store's (STORAGE_BACKEND, S3_*) from [storage], PHOENIX_ENABLED, and every service setting (registry.py). A
    variable already set in the environment is left out (it wins, as compose reads it); either one wins over .env.

    With `symbols_allow_from_stores` (default: when the layer has no [egress] symbols list), the enabled [symbols]
    stores' hosts (and, for Microsoft's, the hosts it redirects downloads to) become the symbols role's allowlist;
    another store that redirects downloads elsewhere also needs those hosts in [egress] symbols."""
    if symbols_allow_from_stores is None:
        symbols_allow_from_stores = "symbols" not in cfg.egress_allow
    env = {f"EGRESS_PROXY_{role.upper()}_ALLOW": ",".join(hosts) for role, hosts in cfg.egress_allow.items()}
    if cfg.symbol_stores is not None:
        env["SYMBOL_STORES"] = json.dumps(cfg.symbol_stores)
        if symbols_allow_from_stores:
            env["EGRESS_PROXY_SYMBOLS_ALLOW"] = ",".join(symbol_store_hosts(cfg))
    if cfg.egress_ports is not None:
        env["EGRESS_PROXY_ALLOWED_PORTS"] = ",".join(str(p) for p in cfg.egress_ports)
    env |= {STORAGE_VARIABLES[key]: value for key, value in cfg.storage.items()}
    if cfg.phoenix_enabled is not None:
        env["PHOENIX_ENABLED"] = "true" if cfg.phoenix_enabled else "false"
    env |= {name: registry.render(registry.BY_ENV[name], value) for name, value in cfg.service.items()}
    return {name: value for name, value in env.items() if name not in environ}


def is_project_dir(path: Path) -> bool:
    """A Nemesis checkout, or a deployment directory made by `nemesis init`."""
    return (path / PROJECT_MARKER).is_file() or deploy.is_deployment_dir(path)


def _find_upwards(start: Path) -> Path | None:
    for directory in (start, *start.parents):
        if is_project_dir(directory):
            return directory
    return None


def _installed_from_checkout() -> Path | None:
    """The checkout this package runs from (an editable or source install), if any."""
    return _find_upwards(Path(__file__).resolve().parent)


def resolve_project_dir(
    explicit: Path | None,
    configured: Path | None,
    cwd: Path | None = None,
    environ: Mapping[str, str] | None = None,
) -> Path:
    """Locate the Nemesis checkout or deployment: --project-dir/$NEMESIS_PROJECT_DIR, then a config file's
    deploy.project_dir, then the current directory or a parent, then the checkout this package was installed from,
    then the deployment `nemesis init` makes by default ($XDG_DATA_HOME/nemesis)."""
    candidates: list[tuple[str, Path | None]] = [
        ("--project-dir", explicit),
        ("deploy.project_dir", configured),
    ]
    for label, path in candidates:
        if path is None:
            continue
        path = path.expanduser().resolve()
        if not is_project_dir(path):
            raise ConfigError(
                f"{label} {path} is not a Nemesis checkout (no {PROJECT_MARKER}) or deployment "
                f"(no {deploy.MARKER_NAME}); `nemesis init --project-dir {path}` creates a deployment there"
            )
        return path
    found = _find_upwards((cwd or Path.cwd()).resolve()) or _installed_from_checkout()
    if found is None:
        default = deploy.default_deployment_dir(environ)
        if deploy.is_deployment_dir(default):
            return default
        raise ConfigError(
            "Could not find a Nemesis checkout or deployment. Run from inside a checkout, pass --project-dir "
            f"(or set ${PROJECT_DIR_ENVVAR}), or create a deployment with `nemesis init` (prod, prebuilt images)."
        )
    return found


# Also checked in as nemesis.toml.example at the repo root (tests/test_ctl_example_config.py keeps the two identical)
EXAMPLE_CONFIG = """\
# nemesis.toml - the configuration of a Nemesis deployment run with the nemesis CLI (`nemesis start|stop|clean`, which
# replaces tools/nemesis-ctl.sh). Copy it to nemesis.toml (or run `nemesis config init`) and edit it; it is the only
# file to edit: the CLI keeps just the secrets it generates in .env.
#
# Every setting is listed with its default (the CLI's built-in defaults are this file, and env.example has the same
# values for tools/nemesis-ctl.sh); a key you remove keeps its default. Settings are layered, highest first:
# command-line flags, environment variables (NEMESIS_ENVIRONMENT, NEMESIS_PROFILES, and each setting's variable, e.g.
# LOG_LEVEL), --config/$NEMESIS_CONFIG, <checkout>/nemesis.toml, ~/.config/nemesis/nemesis.toml,
# /etc/xdg/nemesis/nemesis.toml (XDG paths), then the defaults; files merge key by key, and `nemesis config show` lists
# each value and where it came from. The variable each setting sets in the services is named in env.example.

[access]
# The URL users open Nemesis at, used for links in findings and alerts (Grafana is served at <url>grafana). Its port
# must match `port`.
url = "https://localhost:7443/"
port = 7443   # the HTTPS port Nemesis listens on
# The first administrator account; its password is generated on the first start (`nemesis config show --secrets`
# prints it), or set it in [secrets]. Nemesis rewrites this account from these values at every start. Create the
# other users in the web UI.
user = "nemesis"
local_login = true      # false: no password sign-in (single sign-on only)
session_ttl_hours = 8   # hours a sign-in lasts
# Development only: let the identity provider and connectors use plain http:// URLs (anyone on the network path can
# then read their secrets and users' tokens, and sign in as anyone). Keep false.
allow_http_auth = false
# Whether outside MCP clients get write tools (agents write as their definitions allow either way), and the most
# characters one tool result holds (1000 or more)
mcp_write_tools = false
mcp_output_char_budget = 20000
# MCP writes: "default" (per tool: additive writes run at once, the rest wait for approval), "approve" (all wait) or
# "auto" (none wait: text planted in a file can then make a client write unseen); hours a write waits before it
# expires; how many writes one caller may have waiting
mcp_write_policy = "default"
mcp_action_ttl_hours = 72
mcp_max_pending_actions = 200
# The most characters of text a write tool takes inline (100 to 1000000); for add_transform uploads, the most bytes
# one may hold (default 100 MiB) and the seconds its single-use upload URL lasts (60 to 86400)
mcp_inline_text_chars = 16000
mcp_max_transform_bytes = 104857600
mcp_upload_ttl_seconds = 900
# The largest zip whose members read_file lists and reads (default 200 MiB)
mcp_max_zip_bytes = 209715200

[deploy]
# Environment used when none is given on the command line: "prod" or "dev".
environment = "prod"

# Profiles to enable for start/stop/clean: "monitoring", "llm".
# Keeping them here means stop/clean always match what start used.
profiles = []

# prod only: build images locally instead of using the published ones (dev always builds).
build = false

# start: after the containers are up, wait until every service is healthy (or a one-shot init
# container has finished), and fail if one exits with an error or the timeout passes.
wait = false
wait_timeout = 600   # seconds

# prod only: file-enrichment replicas, each with its own Dapr sidecar. "auto" sizes to the CPUs (1 up to 5 CPUs,
# 2 at 6-7, 3 at 8-9, then 4; $NEMESIS_CPUS overrides the detected count). $NEMESIS_ENRICHMENT_REPLICAS overrides this.
enrichment_replicas = "auto"

# With the llm profile: trace the agents' LLM calls to Phoenix (http://localhost:6006).
phoenix_enabled = false

# Tag of the Nemesis service images (ghcr.io/specterops/nemesis/*). `nemesis init` sets it to the CLI's release.
image_tag = "latest"

# Only useful in ~/.config/nemesis/nemesis.toml: the checkout to manage when not run from inside one.
# project_dir = "~/Nemesis"

# Single sign-on with an OpenID Connect provider (off while issuer_url is empty). Register Nemesis with the provider
# as a web application (authorization code flow with PKCE) whose redirect URI is <url>api/auth/oidc/callback, and
# allow the provider's hosts in [egress] sso. Its client secret, if it issued one, goes in [secrets]
# (oidc_client_secret). A user is matched by the provider's issuer and subject.
[sso]
issuer_url = ""                  # the issuer URL (it serves /.well-known/openid-configuration)
client_id = ""
display_name = "single sign-on"  # the provider's name on the sign-in button
scopes = "openid profile email"
# The token claim that lists the user's groups. A group in Nemesis that follows one of them has the same members, set
# at each sign-in: give it a system role and the provider's groups decide who holds it.
groups_claim = "groups"
required_group = ""              # only members of this group may sign in (empty: every user of the provider)
auto_provision = true            # false: only users an administrator created for the provider beforehand
default_role = ""                # a system role given to every user created at their first sign-in (empty: none)
# Accept access tokens the provider issued for this API (their audience is api_audience) as a way to call the API:
# for other systems that act for a user and hold the provider's tokens. The token says who is calling; their roles and
# projects are the Nemesis user's. api_audience must differ from client_id.
accept_access_tokens = false
api_audience = "nemesis-api"

[logging]
level = "INFO"                    # the Nemesis services: DEBUG, INFO, WARNING or ERROR
dapr = "info"                     # the Dapr sidecars: debug, info, warn or error
file_enrichment_dapr = "warn"     # file-enrichment's Dapr sidecar
workflow_runtime = "WARNING"      # the Dapr workflow runtime and client (file-enrichment, the agents)
workflow_client = "WARNING"

[processing]
# Files processed at once by each file-enrichment container, and documents converted at once by document-conversion
# (docs/performance.md).
enrichment_max_parallel_workflows = 5
documentconversion_max_parallel_workflows = 5
max_workflow_execution_time = 300           # seconds one file's enrichment (or conversion) may take
enrichment_module_timeout_seconds = 180     # one enrichment module on one file (below max_workflow_execution_time)
enrichment_module_workers = 8               # enrichment module calls at once in one file-enrichment container
yara_ruleset_check_seconds = 5              # how often each file-enrichment worker checks for changed YARA rules
max_extraction_nesting_level = 8            # levels of nested archives extracted
default_raw_retention_days = 90             # days a new project keeps its data after its end date
default_expiration_days = 100               # days finished agent runs about no file and decided MCP actions' content are kept
chat_retention_days = 90                   # days a chat is kept after its last message (0 = until the project's data is deleted)
# A host folder whose containers (disk images, archives) are imported as they appear (docs/containers.md); the
# default is an empty Docker volume.
mounted_container_path = "empty-mounted-containers"
# The two ways to submit a container: dropping it into mounted_container_path (off by default: true runs
# folder-watcher), and uploading it to the API's POST /containers (nemesis-cli --container; false turns it off). The
# web interface's Container Upload tab, which tracks them, is shown while either is on.
mounted_containers = false
container_upload_api = true
# A mounted container whose extraction succeeded is deleted (true) or moved to completed/<project id>/ (false), and the
# seconds (1 to 3600) a dropped file must stay unchanged before it is imported.
cleanup_mounted_containers = true
mounted_container_settle_seconds = 60
# PII detection in extracted text, and the confidence (0-1) a match needs (turning it on pulls the ~450 MB
# pii-model image)
enable_pii_detection = false
pii_detection_threshold = 0.7
# OCR text extraction from images/documents (significantly increases CPU use), and its languages
# (https://github.com/tesseract-ocr/tessdata_fast; English is built in, any other pulls the ~670 MB ocr-languages image)
ocr = false
ocr_languages = "eng"

[alerts]
# Where alerts go is set in the web UI (Settings > Alerts, and a project's Tools tab); allow the hosts each destination
# calls in [egress] alerting. Providers project managers may configure (the deployment's own destination may use
# any), and named HTTPS servers for self-hosted providers, e.g. { matrix = { work = "https://matrix.example.org" } }.
project_providers = []
project_servers = {}
# The web UI warns while free space on a SeaweedFS data disk is below this percentage (read from the metrics URL).
disk_space_alerts_enabled = true
disk_space_alert_threshold_percent = 5
seaweedfs_metrics_url = "http://seaweedfs:9324/metrics"

[llm]
# LiteLLM's spending limit for the agents: USD per budget period
max_budget = 100
budget_duration = "30d"
chat_default_context_tokens = 250000          # a chat's context limit when its definition and the gateway give none
phoenix_endpoint = "http://phoenix:6006/v1/traces"
triage_consensus_threshold = 3               # agents that must agree on an alert's triage
aws_region = "us-east-1"                     # Bedrock models' region (credentials: [secrets])
# The agent runtime (not active until the agents are ported to it: docs/agents.md#the-agent-runtime)
agents_paused = false                        # the global pause: no agent run starts
agents_max_concurrent_runs = 4               # runs in flight across every agent
agent_max_depth = 2                          # a run this deep can't launch another
agent_max_batch_size = 1000                  # runs one batch may create
# Each agent's defaults, for what its definition leaves out (single-shot: no tools; tool loop: MCP tools)
agent_max_attempts = 2                       # the first try and one retry (transient errors only)
agent_single_shot_max_requests = 3
agent_single_shot_timeout_seconds = 60
agent_tool_loop_max_requests = 30
agent_tool_loop_max_tool_calls = 50
agent_tool_loop_timeout_seconds = 600
agent_max_total_tokens = 300000              # input and output tokens of one attempt
agent_max_concurrent_runs = 2                # runs of one agent in flight
agent_max_runs_per_hour = 500                # runs one agent's triggers may start in an hour
agent_max_budget = 10                        # USD per agent_budget_duration, per agent
agent_budget_duration = "30d"
agent_breaker_threshold = 5                  # failed runs in a row that pause an agent
agent_lease_seconds = 120                    # a run's lease; a lapsed one is run again or failed
agent_shutdown_grace_seconds = 8             # time running runs get to end on stop
agent_litellm_key_mode = "auto"              # per_agent, single, or auto (per_agent with LiteLLM's admin key)
# LiteLLM's address: point it at a remote LiteLLM (then also set agent_litellm_key_mode = "single" and the
# litellm_api_key secret, that LiteLLM's key)
litellm_url = "http://litellm:4000"
# The bundled LiteLLM's config file (relative to the deployment directory). To serve its models from another LiteLLM, copy
# infra/litellm/config.upstream.example.yml to infra/litellm/config.local.yml (gitignored) and point this at it, then set
# upstream_litellm_api_base (e.g. "https://litellm.example.com/v1") and the upstream_litellm_api_key secret
# (docs/agents.md#chaining-to-another-litellm)
litellm_config = "./infra/litellm/config.yml"
upstream_litellm_api_base = ""

[titus]
max_concurrent_files = 2
max_file_size_mb = 200        # the largest file scanned
max_matches_per_file = 100
snippet_length = 512          # context kept around each match (characters)
# Scan inside archives (zip, jar, war, ear, apk, tar, tar.gz, 7z)
extract_archives = true
extract_max_file_size_mb = 10
extract_max_total_size_mb = 1000
extract_max_depth = 2
# Check found credentials against their services (also allow those APIs in [egress] titus)
enable_validation = false
validation_workers = 4
# Rule IDs not to scan with (np.s3.x time out on large files; np.linkedin.3 and kingfisher.jira.1 are noisy)
disabled_rules = ["np.s3.1", "np.s3.2", "np.linkedin.3", "kingfisher.jira.1"]
bulk_max_messages = 10            # scan requests per bulk batch
bulk_max_await_duration_ms = 1000

[decompiler]
decompilers = ["kuna"]          # offered on the Decompile button (projects/decompiler_service/README.md)
max_concurrent = 1              # decompilations at once
timeout_seconds = 1200          # per decompilation
jobs = 2                        # decompiler worker processes per decompilation
max_function_seconds = 60
cpus = 2                        # the container's limits
memory = "4g"
pdb_cache_mb = 4096             # the PDB cache (0: no cache)

[archive]
batch_slots = 3                         # extraction batches one worker runs at once
interactive_slots = 1                   # interactive ZIP reads (MCP read_file) at once besides them
interactive_wait_seconds = 5            # a read's wait for its slot (at most 30)
zip_call_seconds = 30                   # one interactive read in all (at most 50)
member_upload_concurrency = 4           # extracted members a batch uploads at once (1 to 16)
member_upload_window_bytes = 1073741824 # the bytes they may hold in scratch together
scratch_mb = 3584                       # scratch (in memory): batch_slots x member_upload_window_bytes + headroom
cpus = 2                                # the container's limits; memory covers the worker and its scratch
memory = "6g"
import_max_seconds = 21600              # one import in all (file-enrichment)
import_batches_per_run = 20             # batches an import's workflow commits before it continues as new (1 to 1000)
listing_timeout_seconds = 120           # an enrichment's wait for an archive's member listing (10 to 240)
stored_max_extracted_bytes = 1073741824 # the most a File Viewer extraction writes
# Destinations the egress proxy lets each role reach (docs/network.md): host names, "*.domain" (the domain and its
# subdomains), "~^regex$" (host names the anchored regex matches) or "*" (every public destination); an empty list
# allows nothing. Private and cloud-metadata addresses are always refused.
[egress]
llm = []                                 # LiteLLM's model providers, e.g. ["bedrock-runtime.us-east-1.amazonaws.com"]
alerting = []                            # the hosts alert destinations call, e.g. ["hooks.slack.com"]
titus = []                               # secret validation (only with enable_validation), e.g. ["api.github.com"]
# Symbol stores: Microsoft's store and the Azure blob shards it redirects downloads to. Remove this key to allow
# exactly the enabled [symbols] stores' hosts (and Microsoft's shards) instead.
symbols = ['msdl.microsoft.com', '~^vsblobprodscussu(1shard([1-9]|1[0-9]|2[0-4])|5shard([1-9]|[1-8][0-9]|90))\\.blob\\.core\\.windows\\.net$']
sso = []                                 # the single sign-on provider ([sso]), e.g. ["login.microsoftonline.com"]
connectors = []                          # the connectors admins add, and their authorization servers, e.g. ["mcp.example.com"]
# An external object store ([storage]): exact host names or IPv4 addresses only, and their ports (empty: the
# endpoint's host and port)
storage = []
storage_ports = []
ports = [443, 80]                        # destination ports for every other role

# Symbol stores (SYMSRV-layout HTTP(S) servers) the decompiler service queries for PDBs, added at startup when no store
# of that name exists yet (later edits are made on the Settings page). Querying a store tells it the PDB name and
# GUID of the binary being decompiled, so a store is disabled unless enabled; `stores = []` adds none. Other public
# stores: Mozilla https://symbols.mozilla.org, Chromium https://chromium-browser-symsrv.commondatastorage.googleapis.com,
# Intel https://software.intel.com/sites/downloads/symbols, NVIDIA https://driver-symbols.nvidia.com, Citrix
# https://ctxsym.citrix.com/symbols. A private store can authenticate: auth_type = "bearer" or "basic", secret = "...".
[symbols]
stores = [
  { name = "Microsoft", url = "https://msdl.microsoft.com/download/symbols", enabled = true, priority = 10 },
]
max_pdb_mb = 1024   # the largest PDB downloaded

# The object store for uploaded files: the bundled SeaweedFS, or any external S3-compatible store (AWS S3, MinIO, Ceph,
# R2, ...) reached through the egress proxy's storage listener (set its secret key in [secrets]; an external bucket
# must already exist).
[storage]
backend = "seaweedfs"                  # "seaweedfs" (bundled) or "s3" (external)
endpoint = "http://seaweedfs:8333"     # http:// or https://, a host and an optional port
region = "us-east-1"                   # the signing region (AWS: the bucket's region)
bucket = "files"
access_key = "nemesis"

[database]
postgres_user = "nemesis"
postgres_host = "postgres"
postgres_port = 5432
postgres_db = "enrichment"
postgres_parameters = "sslmode=disable"
rabbitmq_user = "nemesis"

# Secrets: generated on the first start and kept in .env (`nemesis config show --secrets` prints them). Set one here
# to choose it instead, e.g. the secret key of an external object store or AWS credentials for Bedrock models. Postgres
# and RabbitMQ keep the password they were first started with, so change those only on a new deployment.
[secrets]
# nemesis_password = "..."
# s3_secret_key = "..."
# aws_access_key_id = "..."
# aws_secret_access_key = "..."
# oidc_client_secret = "..."
# litellm_api_key = "..."           # the agents' one LiteLLM key (agent_litellm_key_mode = "single")
# upstream_litellm_api_key = "..."  # the key of the LiteLLM the bundled one chains to (upstream_litellm_api_base)
"""
