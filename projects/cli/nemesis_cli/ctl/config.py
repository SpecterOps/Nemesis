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
from nemesis_cli.ctl import deploy
from nemesis_cli.ctl.sizing import SizingError, parse_replicas

ENVIRONMENTS = ("dev", "prod")
PROFILES = ("monitoring", "jupyter", "llm")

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
EGRESS_ROLES = ("llm", "alerting", "titus", "jupyter", "symbols", "storage")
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
    source: Path | None = None  # file this was loaded from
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


def validate_tables(data: dict, path: Path | str, base_dir: Path) -> DeployConfig:
    """Validate nemesis.toml tables ([deploy], [egress], [symbols], [storage]) from a file or an environment variable; `path`
    names the layer in error messages, `base_dir` is what a relative project_dir is relative to."""
    deploy = data.get("deploy", {})
    if not isinstance(deploy, dict):
        raise ConfigError(f"{path}: [deploy] must be a table")
    if unknown := sorted(set(deploy) - _DEPLOY_KEYS):
        raise ConfigError(f"{path}: unknown key(s) in [deploy]: {', '.join(unknown)}")

    cfg = DeployConfig()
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
    _load_egress(data.get("egress", {}), cfg, path)
    _load_symbols(data.get("symbols", {}), cfg, path)
    _load_storage(data.get("storage", {}), cfg, path)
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
            f"{path}: unknown key(s) in [egress]: {', '.join(unknown)} (roles: {', '.join(EGRESS_ROLES)}, and ports)"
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
        raise ConfigError(f"{path}: unknown key(s) in [symbols]: {', '.join(unknown)} (stores)")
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
        raise ConfigError(f"{path}: unknown key(s) in [storage]: {', '.join(unknown)} ({', '.join(STORAGE_VARIABLES)})")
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


class EgressValues(Protocol):
    """The settings egress_environment reads (a DeployConfig layer, or the merged DeploySettings)."""

    egress_allow: dict[str, list[str]]
    egress_ports: list[int] | None
    symbol_stores: list[dict[str, Any]] | None
    storage: dict[str, str]


def symbol_store_hosts(cfg: EgressValues) -> list[str]:
    """The hosts of the enabled [symbols] stores, and those they redirect downloads to: the default symbols egress
    allowlist."""
    hosts = {
        (urlsplit(str(store["url"])).hostname or "").lower()
        for store in cfg.symbol_stores or []
        if store.get("enabled", False)
    }
    hosts |= {redirect for host in hosts for redirect in SYMBOL_STORE_REDIRECT_HOSTS.get(host, ())}
    return sorted(h for h in hosts if h)


def egress_environment(cfg: EgressValues, environ: Mapping[str, str]) -> dict[str, str]:
    """EGRESS_PROXY_* values for Compose from [egress], SYMBOL_STORES from [symbols], and the object store's settings
    (STORAGE_BACKEND, S3_*) from [storage]. A variable already set in
    the environment wins (as with PHOENIX_ENABLED); either one wins over .env, which Compose reads last.

    Without an [egress] symbols list, the enabled [symbols] stores' hosts (and, for Microsoft's, the hosts it redirects
    downloads to) become the symbols role's allowlist; another store that redirects downloads elsewhere also needs
    those hosts in [egress] symbols."""
    env = {f"EGRESS_PROXY_{role.upper()}_ALLOW": ",".join(hosts) for role, hosts in cfg.egress_allow.items()}
    if cfg.symbol_stores is not None:
        env["SYMBOL_STORES"] = json.dumps(cfg.symbol_stores)
        if "symbols" not in cfg.egress_allow:
            env["EGRESS_PROXY_SYMBOLS_ALLOW"] = ",".join(symbol_store_hosts(cfg))
    if cfg.egress_ports is not None:
        env["EGRESS_PROXY_ALLOWED_PORTS"] = ",".join(str(p) for p in cfg.egress_ports)
    env |= {STORAGE_VARIABLES[key]: value for key, value in cfg.storage.items()}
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
# nemesis.toml - defaults for the nemesis CLI (`nemesis start|stop|clean`, which replaces tools/nemesis-ctl.sh).
# Copy it to nemesis.toml (or run `nemesis config init`). Settings are layered, highest first: command-line flags,
# environment variables (NEMESIS_ENVIRONMENT, NEMESIS_PROFILES, ...), --config/$NEMESIS_CONFIG, <checkout>/nemesis.toml,
# ~/.config/nemesis/nemesis.toml, /etc/xdg/nemesis/nemesis.toml (XDG paths), then built-in defaults; files merge key by
# key, and `nemesis config show` lists each value and where it came from.
# Secrets and service settings stay in .env; this file only controls how the deployment is run.

[deploy]
# Environment used when none is given on the command line: "prod" or "dev".
environment = "prod"

# Profiles to enable for start/stop/clean: "monitoring", "jupyter", "llm".
# Keeping them here means stop/clean always match what start used.
profiles = []

# prod only: build images locally instead of using the published ones (dev always builds).
build = false

# start: after the containers are up, wait until every service is healthy (or a one-shot init
# container has finished), and fail if one exits with an error or the timeout passes.
wait = false
# wait_timeout = 600   # seconds

# prod only: file-enrichment replicas, each with its own Dapr sidecar. "auto" sizes to the CPUs (1 up to 5 CPUs,
# 2 at 6-7, 3 at 8-9, then 4; $NEMESIS_CPUS overrides the detected count). $NEMESIS_ENRICHMENT_REPLICAS overrides this.
# enrichment_replicas = "auto"

# With the llm profile: enable Phoenix LLM tracing. $PHOENIX_ENABLED overrides this.
# phoenix_enabled = true

# Only useful in ~/.config/nemesis/nemesis.toml: the checkout to manage when not run from inside one.
# project_dir = "~/Nemesis"

# Destinations the egress proxy lets each role reach (docs/network.md). Host names, "*.domain" (the domain and its
# subdomains), "~^regex$" (host names the anchored regex matches) or "*" (every public destination); private and
# cloud-metadata addresses are always refused.
# A role left out keeps its .env value (EGRESS_PROXY_<ROLE>_ALLOW); an empty list allows nothing.
# $EGRESS_PROXY_<ROLE>_ALLOW in the environment overrides this. tools/nemesis-ctl.sh does not read this file.
[egress]
# llm = ["bedrock-runtime.us-east-1.amazonaws.com"]      # LiteLLM's model providers
# alerting = ["hooks.slack.com", "*.webhook.office.com"] # Apprise notification services
# jupyter = ["pypi.org", "files.pythonhosted.org"]
# titus = ["api.github.com"]                             # secret validation (only with ENABLE_VALIDATION)
# symbols = ['symbols.corp.example', '~^sym[0-9]+\\.corp\\.example$']  # symbol stores ('~^regex$': host names it matches;
#                                                     # default: Microsoft's store and shards, or the enabled [symbols] stores' hosts)
# storage = ["minio.corp.example"]                      # an external object store ([storage] below); exact host
#                                                     # names or IPv4 addresses only (default: S3_ENDPOINT's host)
# ports = [443, 80]                                      # destination ports for every role

# Symbol stores (SYMSRV-layout HTTP(S) servers) the decompiler service queries for PDBs, added at startup when no store
# of that name exists yet (later edits are made on the Settings page). Querying a store tells it the PDB name and
# GUID of the binary being decompiled, so a store listed here is disabled unless enabled. Without stores (here or in
# $SYMBOL_STORES), Microsoft's public store is added, enabled; `stores = []` adds none.
# $SYMBOL_STORES (a JSON list) in the environment overrides this.
[symbols]
# stores = [
#   { name = "Microsoft", url = "https://msdl.microsoft.com/download/symbols", enabled = true, priority = 10 },
#   { name = "Corp", url = "https://symbols.corp.example/symbols", enabled = true, priority = 1, auth_type = "bearer", secret = "..." },
# ]

# The object store for uploaded files: the bundled SeaweedFS (the default), or any external S3-compatible store (AWS S3,
# MinIO, Ceph, R2, ...) reached through the egress proxy's storage listener. The store's keys stay in .env
# (S3_ACCESS_KEY, S3_SECRET_KEY), and an external bucket must already exist. A key left out keeps its .env value;
# $STORAGE_BACKEND, $S3_ENDPOINT, $S3_REGION and $S3_BUCKET in the environment override this.
[storage]
# backend = "s3"                                         # "seaweedfs" (bundled) or "s3" (external)
# endpoint = "https://s3.us-east-1.amazonaws.com"        # http:// or https://, a host and an optional port
# region = "us-east-1"                                   # the signing region (AWS: the bucket's region)
# bucket = "nemesis-files"
"""
