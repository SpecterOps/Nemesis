"""Static checks of the Docker Compose networks and the egress proxy (docs/network.md).

- Four networks: `internal` (Docker internal: no gateway, no external DNS, no published ports) holds every service
  but archive-worker and folder-watcher; only Traefik (its published port) and the egress proxy (its way out) are also
  on `edge`, the one routed network. So nothing reaches the internet except through the proxy. archive-worker (it
  parses untrusted archives) is only on `archive`, and folder-watcher (it holds the mounted folder) only on `watcher`,
  both internal, each with just the services it and its sidecar need.
- The parsers and Gotenberg (they open attacker-supplied files) get no proxy credentials; proxy variables only on the
  containers that need the internet, with NO_PROXY covering loopback and every service.
- Gotenberg is hardened (non-root, read-only root, no capabilities, limits, unused routes off).
- Every service a container talks to (connection URLs, Dapr service invocation, the Scheduler, the config files of
  Traefik/Prometheus/Alloy/...) is on a network it shares.
"""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from nemesis_cli.ctl import envfile, sizing
from nemesis_cli.ctl.config import MICROSOFT_SYMBOL_SHARDS

REPO = Path(__file__).resolve().parents[3]
COMPOSE = REPO / "compose.yaml"

pytestmark = pytest.mark.skipif(not COMPOSE.is_file(), reason="not in a Nemesis checkout")

NETWORKS = {"edge": {}, "internal": {"internal": True}, "archive": {"internal": True}, "watcher": {"internal": True}}
EDGE = {"traefik", "egress-proxy"}  # the only containers on the routed network
# archive-worker's only network, and the services that share it with the worker
ARCHIVE_ONLY = {"archive-worker"}
ARCHIVE_PEERS = {
    "web-api", "file-enrichment", "seaweedfs", "postgres", "scheduler", "sentry", "egress-proxy", "otel-collector",
    "prometheus",
}  # fmt: skip
# folder-watcher's only network, and the services that share it with the watcher: its sidecar's Sentry, the sidecars
# it calls (file-enrichment) and that call it (housekeeping), and with monitoring the collector and Prometheus
WATCHER_ONLY = {"folder-watcher"}
WATCHER_PEERS = {"file-enrichment", "housekeeping", "sentry", "otel-collector", "prometheus"}
PARSERS = {"file-enrichment", "document-conversion", "titus-scanner", "dotnet-service"}
PROXY_VARS = ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy")
# Containers allowed to use the egress proxy, and their role (the proxy user in their HTTPS_PROXY URL)
PROXY_CLIENTS = {"litellm": "llm", "alerting": "alerting", "decompiler-service": "symbols"}
# Dapr service invocation (caller app -> callee apps), as in the Helm chart's NetworkPolicies ($invoke)
INVOKES = {
    "web-api": {"file-enrichment", "alerting", "housekeeping", "gotenberg", "agents", "decompiler-service",
                "archive-worker"},
    "file-enrichment": {"gotenberg", "agents", "archive-worker"},
    "document-conversion": {"gotenberg"},
    "agents": {"gotenberg"},
    "alerting": {"agents"},
    "archive-worker": {"web-api", "file-enrichment"},  # object keys; activity results back to the coordinator
    "folder-watcher": {"file-enrichment"},  # its imports
    "housekeeping": {"folder-watcher"},  # a closed project's files
}  # fmt: skip
# Service names in the configuration files a service mounts
CONFIG_FILES = {
    "traefik": ["infra/traefik/config/routes.yml"],
    "prometheus": ["infra/prometheus/prometheus.yml"],
    "alloy": ["infra/alloy/config.alloy"],
    "otel-collector": ["infra/otel-collector/otel-collector-config.yaml"],
    "loki": ["infra/loki/local-config.yaml"],
    "grafana": [
        "infra/grafana/provisioning/datasources/loki.yaml",
        "infra/grafana/provisioning/datasources/prometheus.yaml",
        "infra/grafana/provisioning/datasources/tempo.yaml",
    ],
}


class _ComposeLoader(yaml.SafeLoader):
    """Reads Compose's !reset / !override tags as plain values."""


_ComposeLoader.add_multi_constructor(
    "!",
    lambda loader, _suffix, node: (
        loader.construct_scalar(node)
        if isinstance(node, yaml.ScalarNode)
        else loader.construct_sequence(node)
        if isinstance(node, yaml.SequenceNode)
        else loader.construct_mapping(node)
    ),
)


def _load(path: Path) -> dict:
    return yaml.load(path.read_text(), Loader=_ComposeLoader)  # noqa: S506 (a SafeLoader subclass)


def _compose() -> dict:
    return yaml.safe_load(COMPOSE.read_text())


def _services() -> dict:
    return _compose()["services"]


def _env(svc) -> dict[str, str]:
    env = svc.get("environment") or {}
    if isinstance(env, list):
        return dict(item.split("=", 1) for item in env)
    return {k: str(v) for k, v in env.items()}


def _nets(svc) -> set[str]:
    nets = svc.get("networks") or []
    return set(nets if isinstance(nets, list) else nets.keys())


def _netns_owner(name: str, services: dict) -> str:
    """The service whose network namespace NAME runs in (a sidecar shares its app's)."""
    mode = services[name].get("network_mode", "")
    return mode.removeprefix("service:") if mode.startswith("service:") else name


def _effective_nets(name: str, services: dict) -> set[str]:
    return _nets(services[_netns_owner(name, services)])


def _expected_nets(name: str) -> set[str]:
    if name in ARCHIVE_ONLY:
        return {"archive"}
    if name in WATCHER_ONLY:
        return {"watcher"}
    nets = {"edge", "internal"} if name in EDGE else {"internal"}
    return nets | ({"archive"} if name in ARCHIVE_PEERS else set()) | ({"watcher"} if name in WATCHER_PEERS else set())


def _non_internal(compose: dict) -> set[str]:
    return {name for name, cfg in compose["networks"].items() if not (cfg or {}).get("internal")}


def _app_of_sidecar(svc) -> str | None:
    command = svc.get("command")
    if isinstance(command, list) and command[:1] == ["./daprd"]:
        return command[command.index("--app-id") + 1]
    return None


def _references(text: str, names: set[str]) -> set[str]:
    """Service names TEXT addresses as a host: name:port, //name, @name, or a ${VAR:-name} default."""
    found = set()
    for name in names:
        pattern = rf"(?:(?<=//)|(?<=@)|(?<=:-)|(?<=['\"\s=,\[]))({re.escape(name)})(?=:\d|/|\}}|['\"\s,\]]|$)"
        if re.search(pattern, text):
            found.add(name)
    return found


def test_networks_edge_internal_archive_and_watcher():
    compose = _compose()
    assert compose["networks"] == NETWORKS
    assert _non_internal(compose) == {"edge"}
    services = compose["services"]
    assert {name for name, svc in services.items() if "edge" in _nets(svc)} == EDGE
    assert {name for name, svc in services.items() if "archive" in _nets(svc)} == ARCHIVE_ONLY | ARCHIVE_PEERS
    assert {name for name, svc in services.items() if "watcher" in _nets(svc)} == WATCHER_ONLY | WATCHER_PEERS
    for name, svc in services.items():
        if "network_mode" not in svc:
            assert _nets(svc) == _expected_nets(name), name


def test_archive_worker_shares_no_network_with_the_queue_or_the_internet():
    """It reaches its sidecar's dependencies, web-api and the store; never RabbitMQ, Hasura or the routed network."""
    services = _services()
    worker = _effective_nets("archive-worker", services)
    assert worker == {"archive"}
    for name in ("rabbitmq", "hasura", "traefik", "frontend", "gotenberg", "alerting", "housekeeping"):
        assert not worker & _nets(services[name]), name


def test_archive_worker_is_hardened():
    svc = _services()["archive-worker"]
    assert svc["user"] == "1000:1000"
    assert svc["read_only"] is True
    assert svc["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in svc["security_opt"]
    limits = svc["deploy"]["resources"]["limits"]
    assert limits["pids"] == 512 and "cpus" in limits and "memory" in limits
    tmpfs = {entry.split(":")[0]: entry for entry in svc["tmpfs"]}
    assert set(tmpfs) == {"/tmp/nemesis", "/tmp"}
    assert "size=${ARCHIVE_SCRATCH_MB:?" in tmpfs["/tmp/nemesis"]
    assert _env(svc)["SCRATCH_DIR"] == "/tmp/nemesis"
    # The mounted containers only to read (folder-watcher claims and moves the files)
    assert [v for v in svc["volumes"] if ":/mounted-containers" in v] == [
        "${MOUNTED_CONTAINER_PATH:?MOUNTED_CONTAINER_PATH must be set}:/mounted-containers:ro"
    ]
    # No proxy, no database or queue credentials in the app
    env = _env(svc)
    assert not set(PROXY_VARS + ("NO_PROXY", "no_proxy")) & set(env)
    assert not [k for k in env if k.startswith(("POSTGRES", "RABBITMQ", "HASURA"))]
    sidecar = _env(_services()["archive-worker-dapr"])
    assert set(sidecar) == {"DAPR_API_TOKEN", "DAPR_TRUST_ANCHORS", "DAPR_SENTRY_TOKEN_FILE", "DAPR_HOST_IP",
                            "APP_API_TOKEN", "POSTGRES_STATESTORE_URL"}  # fmt: skip


def test_folder_watcher_shares_no_network_with_the_data_stores_or_the_archive_worker():
    """It reaches Sentry and the sidecars it calls or is called by; no database, queue, store, archive-worker or the
    routed network."""
    services = _services()
    watcher = _effective_nets("folder-watcher", services)
    assert watcher == {"watcher"}
    for name in ("postgres", "rabbitmq", "seaweedfs", "hasura", "traefik", "egress-proxy", "web-api", "archive-worker",
                 "scheduler", "gotenberg"):  # fmt: skip
        assert not watcher & _nets(services[name]), name


def test_folder_watcher_is_hardened_and_holds_no_credentials():
    services = _services()
    svc = services["folder-watcher"]
    # Only with the mounted folder (the start scripts add the profile for ENABLE_MOUNTED_CONTAINERS=true), one of it
    assert svc["profiles"] == services["folder-watcher-dapr"]["profiles"] == ["mounted-containers"]
    assert "deploy" not in svc or "replicas" not in svc["deploy"]
    assert svc["user"] == "1000:1000"
    assert svc["read_only"] is True
    assert svc["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in svc["security_opt"]
    limits = svc["deploy"]["resources"]["limits"]
    assert (limits["cpus"], limits["memory"], limits["pids"]) == ("0.5", "256m", 128)
    # The folder read-write, the claims on the same mount (a claim is one rename)
    assert [v for v in svc["volumes"] if ":/mounted-containers" in v] == [
        "${MOUNTED_CONTAINER_PATH:?MOUNTED_CONTAINER_PATH must be set}:/mounted-containers"
    ]
    env = _env(svc)
    assert (env["MOUNTED_CONTAINER_PATH"], env["CLAIMS_PATH"]) == ("/mounted-containers", "/mounted-containers/.claims")
    # No proxy, database, queue, object store or secret store
    assert not set(PROXY_VARS + ("NO_PROXY", "no_proxy")) & set(env)
    assert not [k for k in env if k.startswith(("POSTGRES", "RABBITMQ", "HASURA", "S3_", "STORAGE_"))]
    sidecar = services["folder-watcher-dapr"]
    assert set(_env(sidecar)) == {"DAPR_API_TOKEN", "DAPR_TRUST_ANCHORS", "DAPR_SENTRY_TOKEN_FILE", "DAPR_HOST_IP",
                                 "APP_API_TOKEN"}  # fmt: skip
    # No component at all, and no Scheduler (no workflows, actors or jobs)
    assert "empty:/dapr/components:ro" in sidecar["volumes"]
    assert not [v for v in sidecar["volumes"] if "/dapr/components/" in v]
    assert "--scheduler-host-address" not in sidecar["command"]
    assert set(sidecar["depends_on"]) == {"sentry", "folder-watcher"}


def test_every_service_has_explicit_networks():
    """A service without networks would land on Compose's `default` network, which is not internal."""
    services = _services()
    for name, svc in services.items():
        mode = svc.get("network_mode")
        if mode is None:
            assert _nets(svc), f"{name} has no networks"
            assert _nets(svc) <= set(_compose()["networks"]), name
        else:
            assert not _nets(svc), name
            assert mode == "none" or (mode.startswith("service:") and mode.removeprefix("service:") in services), name


def test_only_traefik_publishes_ports():
    assert {name for name, svc in _services().items() if svc.get("ports")} == {"traefik"}


def test_parsers_and_gotenberg_have_no_proxy_variables():
    services = _services()
    for name in PARSERS | {"gotenberg", "gotenberg-dapr"}:
        env = _env(services[name])
        assert not set(PROXY_VARS + ("NO_PROXY", "no_proxy")) & set(env), name
    # Only Titus (secret validation, only while ENABLE_VALIDATION is on) may use the proxy, via its own variable
    url = _env(services["titus-scanner"])["VALIDATION_PROXY_URL"]
    assert url.startswith("http://titus:${EGRESS_PROXY_TITUS_PASSWORD_URLENC:-${EGRESS_PROXY_TITUS_PASSWORD:?")
    assert url.endswith("}}@egress-proxy:3128")


def test_web_api_uses_the_proxy_only_for_single_sign_on_and_connectors():
    """The web API reaches the identity provider through the proxy's sso role and the connectors through the
    connectors role, each with its own variable: nothing else it does (or a library it uses) picks the proxy up from
    the environment."""
    env = _env(_services()["web-api"])
    assert not set(PROXY_VARS + ("NO_PROXY", "no_proxy")) & set(env)
    var = "EGRESS_PROXY_SSO_PASSWORD"
    assert env["OIDC_PROXY_URL"] == f"http://sso:${{{var}_URLENC:-${{{var}:?{var} must be set}}}}@egress-proxy:3128"
    assert env["CONNECTORS_PROXY_URL"] == _connectors_proxy_url()
    assert env["NEMESIS_SECRETS_KEY"] == "${NEMESIS_SECRETS_KEY:?NEMESIS_SECRETS_KEY must be set}"


def _connectors_proxy_url() -> str:
    var = "EGRESS_PROXY_CONNECTORS_PASSWORD"
    return f"http://connectors:${{{var}_URLENC:-${{{var}:?{var} must be set}}}}@egress-proxy:3128"


def test_agents_use_the_proxy_only_for_connectors():
    """The chatbot's calls to connectors leave through the proxy's connectors role, with its own variable; the key
    that encrypts the connectors' stored credentials stays with the web API."""
    env = _env(_services()["agents"])
    assert not set(PROXY_VARS + ("NO_PROXY", "no_proxy")) & set(env)
    assert env["CONNECTORS_PROXY_URL"] == _connectors_proxy_url()
    assert "NEMESIS_SECRETS_KEY" not in env
    proxy = _services()["egress-proxy"]["environment"]
    assert (
        proxy["EGRESS_PROXY_CONNECTORS_ALLOW"]
        == "${EGRESS_PROXY_CONNECTORS_ALLOW?EGRESS_PROXY_CONNECTORS_ALLOW must be set}"
    )


def test_gotenberg_is_hardened():
    svc = _services()["gotenberg"]
    assert svc["image"].startswith("gotenberg/gotenberg:9.10.3@sha256:")
    assert svc["user"] == "1001:1001"  # the image's gotenberg user, without its root supplementary group
    assert svc["read_only"] is True
    assert svc["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in svc["security_opt"]
    tmpfs = {entry.split(":")[0]: entry for entry in svc["tmpfs"]}
    assert set(tmpfs) == {"/tmp", "/home/gotenberg"}
    assert all("size=" in entry for entry in tmpfs.values())
    limits = svc["deploy"]["resources"]["limits"]
    assert limits["memory"] == "2G"
    assert limits["cpus"] == "2"
    assert limits["pids"] == 512
    assert "pids_limit" not in svc  # Compose refuses both
    command = svc["command"]
    for flag in (
        "--pdf-disable-routes=true",
        "--pdf-disable-stages=true",
        "--api-disable-download-from=true",
        "--webhook-disable=true",
        "--chromium-disable-javascript=true",
        "--chromium-deny-private-ips=true",
        "--chromium-deny-public-ips=true",
        "--libreoffice-deny-private-ips=true",
        "--libreoffice-deny-public-ips=true",
        "--chromium-allow-list=^file:///tmp/",
        "--chromium-deny-list=^(?!file:///tmp/)",
    ):
        assert flag in command, flag
    # The routes Nemesis uses stay on
    assert not any(a.startswith(("--chromium-disable-routes", "--libreoffice-disable-routes")) for a in command)
    assert "curl" in svc["healthcheck"]["test"]


def test_gotenberg_sidecar_needs_no_scheduler_or_collector_only_sentry():
    services = _services()
    assert services["gotenberg-dapr"]["network_mode"] == "service:gotenberg"
    command = services["gotenberg-dapr"]["command"]
    assert "--scheduler-host-address" not in command
    # Sentry signs its mTLS certificate
    assert set(services["gotenberg-dapr"].get("depends_on", {})) == {"gotenberg", "sentry"}
    config = yaml.safe_load((REPO / "infra/dapr/configuration/gotenberg.yaml").read_text())
    assert "tracing" not in config["spec"]


def test_prometheus_scrapes_every_sidecar_directly():
    """Every service shares `internal` with Prometheus: no relay through the OTel collector."""
    prometheus = yaml.safe_load((REPO / "infra/prometheus/prometheus.yml").read_text())
    jobs = {job["job_name"]: job for job in prometheus["scrape_configs"]}
    assert "workers-metrics" not in jobs
    sidecars = {t for sc in jobs["dapr-sidecars"]["static_configs"] for t in sc["targets"]}
    assert {f"{app}:9090" for app in PARSERS | {"gotenberg", "archive-worker", "folder-watcher"}} <= sidecars
    collector = yaml.safe_load((REPO / "infra/otel-collector/otel-collector-config.yaml").read_text())
    assert set(collector["receivers"]) == {"otlp"}
    assert not any(name.startswith("prometheus") for name in collector["exporters"])
    assert set(collector["service"]["pipelines"]) == {"traces"}


def test_proxy_variables_only_on_the_proxy_clients():
    services = _services()
    with_vars = {name for name, svc in services.items() if set(PROXY_VARS) & set(_env(svc))}
    assert with_vars == set(PROXY_CLIENTS)
    for name, role in PROXY_CLIENTS.items():
        env = _env(services[name])
        var = f"EGRESS_PROXY_{role.upper()}_PASSWORD"
        expected = f"http://{role}:${{{var}_URLENC:-${{{var}:?{var} must be set}}}}@egress-proxy:3128"
        for key in PROXY_VARS:
            assert env[key] == expected, (name, key)
        assert env["NO_PROXY"] == env["no_proxy"], name


def test_no_proxy_covers_loopback_and_every_service():
    services = _services()
    # Every service that serves something (one-shot init containers serve nothing)
    names = {n for n, svc in services.items() if "network_mode" not in svc and svc.get("restart") != "no"}
    for name in PROXY_CLIENTS:
        entries = _env(services[name])["NO_PROXY"].split(",")
        assert {"localhost", "127.0.0.1", "::1"} <= set(entries), name
        assert names <= set(entries), (name, sorted(names - set(entries)))
    titus = _env(services["titus-scanner"])["VALIDATION_NO_PROXY"].split(",")
    assert {"seaweedfs", "rabbitmq", "postgres"} <= set(titus)


def test_no_sidecar_gets_proxy_variables():
    for name, svc in _services().items():
        if _app_of_sidecar(svc):
            assert not {k.upper() for k in _env(svc)} & {"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"}, name


def test_litellm_routes_aiohttp_through_the_proxy_and_uses_the_local_cost_map():
    env = _env(_services()["litellm"])
    assert env["AIOHTTP_TRUST_ENV"] == "True"
    assert env["LITELLM_LOCAL_MODEL_COST_MAP"] == "True"


def test_referenced_services_share_a_network():
    services = _services()
    names = {n for n, svc in services.items() if "network_mode" not in svc} | {"rabbitmq-node"}
    aliases = {"rabbitmq-node": "rabbitmq"}
    checked = 0
    for name, svc in services.items():
        # (NO_PROXY lists every service name: not references)
        texts = [str(v) for k, v in _env(svc).items() if "NO_PROXY" not in k.upper()]
        texts += [
            " ".join(map(str, svc["command"])) if isinstance(svc.get("command"), list) else str(svc.get("command", ""))
        ]
        texts += [str(svc.get("entrypoint", ""))]
        texts += [(REPO / f).read_text() for f in CONFIG_FILES.get(name, [])]
        refs = set().union(*(_references(t, names) for t in texts)) - {name, _netns_owner(name, services)}
        mine = _effective_nets(name, services)
        for ref in refs:
            target = aliases.get(ref, ref)
            if target not in services:
                continue
            assert mine & _nets(services[target]), f"{name} references {target} but shares no network with it"
            checked += 1
    assert checked > 50  # the references were actually found


def test_dapr_invocation_and_scheduler_share_a_network():
    services = _services()
    sidecars = {_app_of_sidecar(svc): name for name, svc in services.items() if _app_of_sidecar(svc)}
    for caller, callees in INVOKES.items():
        for callee in callees:
            assert _effective_nets(sidecars[caller], services) & _effective_nets(sidecars[callee], services), (
                caller,
                callee,
            )
    for app, sidecar in sidecars.items():
        command = services[sidecar]["command"]
        if "--scheduler-host-address" in command:
            assert _effective_nets(sidecar, services) & _nets(services["scheduler"]), app
        # Its certificate comes from Sentry
        assert _effective_nets(sidecar, services) & _nets(services["sentry"]), app
    assert _nets(services["scheduler"]) & _nets(services["sentry"])


def test_dapr_resolves_app_ids_through_docker_dns():
    """mDNS needs a multicast route, which internal networks don't have: every sidecar listens for other sidecars on
    a fixed port, and every configuration resolves <app-id> to that port by name."""
    services = _services()
    for name, svc in services.items():
        if _app_of_sidecar(svc):
            command = svc["command"]
            assert command[command.index("--dapr-internal-grpc-port") + 1] == "50050", name
    configs = sorted((REPO / "infra/dapr/configuration").glob("*.yaml"))
    assert len(configs) > 10
    for path in configs:
        spec = yaml.safe_load(path.read_text())["spec"]
        assert spec["nameResolution"] == {"component": "nameformat", "configuration": {"format": "{appid}:50050"}}, path


def test_every_sidecar_advertises_its_app_by_name():
    """A sidecar gives the Scheduler (actor placement) the address other sidecars call its actors at. Left to Dapr
    that is its first interface's IP, and Docker orders an app's interfaces anew on each start: for file-enrichment
    (internal, archive, watcher) it was often not the `archive` one, which archive-worker can't reach, so every
    activity result came back through Dapr's 5 s retry. The app's service name resolves on each network."""
    services = _services()
    sidecars = {name: svc for name, svc in services.items() if _app_of_sidecar(svc)}
    assert len(sidecars) >= 10
    for name, svc in sidecars.items():
        owner = _netns_owner(name, services)
        assert owner != name, name  # in its app's network namespace
        assert _env(svc).get("DAPR_HOST_IP") == owner, name


def test_egress_proxy_is_hardened():
    svc = _services()["egress-proxy"]
    assert svc["image"].startswith("ghcr.io/vey-oss/vey-proxy:1.15.2-debian@sha256:")
    assert svc["read_only"] is True
    assert svc["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in svc["security_opt"]
    assert svc["user"] == "65534:65534"
    assert svc["deploy"]["resources"]["limits"]["memory"] == "128M"
    assert "vey-proxy-ctl" in svc["healthcheck"]["test"]
    assert svc["logging"]["driver"] == "json-file"
    assert any(t.startswith("/run/vey-proxy:") for t in svc["tmpfs"])
    env = _env(svc)
    # The allowlists come from env.example (compose has no defaults; an empty list allows nothing): nothing for
    # LiteLLM and Apprise until configured; Titus only with validation on
    for role in ("LLM", "ALERTING", "SYMBOLS", "TITUS", "STORAGE"):
        name = f"EGRESS_PROXY_{role}_ALLOW"
        assert env[name] == f"${{{name}?{name} must be set}}"
    example = REPO / "env.example"
    assert envfile.env_file_value(example, "EGRESS_PROXY_LLM_ALLOW") == ""
    assert envfile.env_file_value(example, "EGRESS_PROXY_ALERTING_ALLOW") == ""
    # Microsoft's public symbol store (enabled by default) and exactly the Azure blob shards it redirects downloads to,
    # the same as the entrypoint's own default
    assert (
        envfile.env_file_value(example, "EGRESS_PROXY_SYMBOLS_ALLOW") == "msdl.microsoft.com," + MICROSOFT_SYMBOL_SHARDS
    )
    assert env["ENABLE_VALIDATION"] == "${ENABLE_VALIDATION:?ENABLE_VALIDATION must be set}"
    for role in ("LLM", "ALERTING", "TITUS"):
        assert env[f"EGRESS_PROXY_{role}_PASSWORD"].startswith(f"${{EGRESS_PROXY_{role}_PASSWORD:?"), role


def test_egress_proxy_entrypoint_matches_the_helm_copy():
    script = REPO / "infra/egress-proxy/entrypoint.sh"
    assert script.read_text() == (REPO / "k8s/helm/nemesis/files/egress-proxy-entrypoint.sh").read_text()


# A debug file's stand-in sidecar is on its app's networks, so the workers can still call it: archive-worker (on
# `archive`) asks web-api for keys and sends file-enrichment its activity results; folder-watcher (on `watcher`) calls
# file-enrichment's import routes
DEBUG_SIDECAR_NETS = {
    "web-api-dapr": {"internal", "archive"},
    "file-enrichment-dapr": {"internal", "archive", "watcher"},
}


def test_dev_and_debug_files_add_only_the_dev_host_network():
    """Development files may publish ports, which needs a non-internal network (dev-host): only for those services."""
    for path, allowed in (
        (REPO / "compose.override.yaml", {"postgres"}),
        (REPO / "projects/web_api/docker-compose.debug.yml", {"web-api-dapr", "seaweedfs"}),
        (REPO / "projects/file_enrichment/docker-compose.debug.yml",
         {"file-enrichment-dapr", "seaweedfs", "otel-collector", "postgres"}),
    ):  # fmt: skip
        doc = _load(path)
        assert set(doc.get("networks", {})) == {"dev-host"}, path
        assert not (doc["networks"]["dev-host"] or {}).get("internal"), path
        joined = {name for name, svc in doc["services"].items() if "dev-host" in _nets(svc)}
        assert joined == allowed, path
        for name in joined:
            # A stand-in sidecar also joins its app's other networks (below)
            expected = DEBUG_SIDECAR_NETS.get(name, {"internal"}) | {"dev-host"}
            assert _nets(doc["services"][name]) == expected, (path, name)
        for name, svc in doc["services"].items():
            if svc.get("ports"):
                assert name in allowed, (path, name)


# --- the resolved configuration (needs the docker CLI with the compose plugin) ---

DOCKER = shutil.which("docker")
PLACEHOLDERS = {
    "DAPR_API_TOKEN": "t",
    "POSTGRES_USER": "u",
    "POSTGRES_PASSWORD": "p",
    "RABBITMQ_USER": "u",
    "RABBITMQ_PASSWORD": "p",
    "S3_ACCESS_KEY": "a",
    "S3_SECRET_KEY": "s",
    "HASURA_ADMIN_SECRET": "h",
    "LITELLM_ADMIN_PASSWORD": "l",
    "LITELLM_SALT_KEY": "sk-s",
    "NEMESIS_URL": "https://localhost:7443/",
    "EGRESS_PROXY_LLM_PASSWORD": "pl",
    "EGRESS_PROXY_ALERTING_PASSWORD": "pa",
    "EGRESS_PROXY_TITUS_PASSWORD": "pt",
    "EGRESS_PROXY_SYMBOLS_PASSWORD": "ps",
    "EGRESS_PROXY_SSO_PASSWORD": "po",
    "EGRESS_PROXY_CONNECTORS_PASSWORD": "pc",
    "NEMESIS_SECRETS_KEY": "k",
    "RABBITMQ_UI_TOKEN_KEY": "r",
}


def _resolved(tmp_path: Path, *args: str, seaweedfs: bool = True) -> dict:
    """compose's resolved configuration (as the start scripts run it: with the bundled SeaweedFS's profile for
    STORAGE_BACKEND=seaweedfs, the env.example default)."""
    if seaweedfs:
        args = (*args, "--profile", "seaweedfs")
    env_file = tmp_path / "placeholders.env"  # never the checkout's .env
    # env.example's settings (every one compose requires), with these placeholders for its secrets
    example = [
        line
        for line in (REPO / "env.example").read_text().splitlines()
        if not any(line.startswith(f"{name}=") for name in PLACEHOLDERS)
    ]
    # and what the start scripts derive (never in .env): the services' S3 keys, the S3 proxy, the Dapr trust anchors
    from nemesis_cli.ctl import envfile

    derived = {**envfile.s3_service_keys("seaweedfs", "a", "s"), "S3_PROXY_URL": "", "DAPR_TRUST_ANCHORS": "anchors"}
    settings = {**PLACEHOLDERS, **derived}
    env_file.write_text("\n".join(example) + "\n" + "".join(f"{k}={v}\n" for k, v in settings.items()))

    def config(*profiles: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [DOCKER, "compose", "--env-file", str(env_file), *args, *profiles, "config", "--format", "json"],
            cwd=REPO, capture_output=True, text=True, check=False, env={"PATH": "/usr/bin:/bin:/usr/local/bin"},
        )  # fmt: skip

    proc = config()
    if proc.returncode != 0 and "is not a docker command" in proc.stderr:
        pytest.skip("docker compose unavailable")
    base_images = False
    if proc.returncode != 0 and "as additional contexts" in proc.stderr:
        # An older Compose resolves the python base images' build contexts (compose.base.yaml) only with their profile
        proc, base_images = config("--profile", "build-only"), True
    assert proc.returncode == 0, proc.stderr
    resolved = json.loads(proc.stdout)
    if base_images:  # built, never run: they and the default network they bring are not what the tests check
        resolved["services"] = {n: s for n, s in resolved["services"].items() if not n.startswith("python-base-")}
        resolved["networks"].pop("default", None)
    return resolved


@pytest.mark.skipif(DOCKER is None, reason="docker unavailable")
@pytest.mark.parametrize(
    "args",
    [
        ["-f", "compose.yaml"],
        ["-f", "compose.yaml", "--profile", "monitoring", "--profile", "llm", "--profile", "mounted-containers"],
        [
            "-f",
            "compose.yaml",
            "-f",
            "compose.prod.build.yaml",
            "--profile",
            "monitoring",
            "--profile",
            "llm",
            "--profile",
            "mounted-containers",
        ],
        [
            "--profile",
            "monitoring",
            "--profile",
            "llm",
            "--profile",
            "mounted-containers",
        ],  # dev (compose.override.yaml)
    ],
    ids=["prod", "prod-all-profiles", "prod-build", "dev-all-profiles"],
)
def test_resolved_config(tmp_path, args):
    config = _resolved(tmp_path, *args)
    dev = "-f" not in args
    assert set(config["networks"]) == {"edge", "internal", "archive", "watcher"} | ({"dev-host"} if dev else set())
    for network in ("internal", "archive", "watcher"):
        assert config["networks"][network]["internal"] is True
    assert ("folder-watcher" in config["services"]) == ("mounted-containers" in args)
    assert not config["networks"]["edge"].get("internal")
    for name, svc in config["services"].items():
        if "network_mode" in svc:
            assert not svc.get("networks"), name
            continue
        nets = set(svc.get("networks") or {})
        expected = _expected_nets(name)
        if dev and name == "postgres":
            expected = expected | {"dev-host"}
        assert nets == expected, name


@pytest.mark.skipif(DOCKER is None, reason="docker unavailable")
def test_the_dev_idp_file_only_changes_web_api(tmp_path):
    """compose.dev-idp.yaml (opt-in, development): web-api joins the development provider's network and reaches it
    without the proxy; nothing else changes."""
    plain = _resolved(tmp_path, "-f", "compose.yaml")
    config = _resolved(tmp_path, "-f", "compose.yaml", "-f", "compose.dev-idp.yaml")
    network = config["networks"]["dev-idp"]
    assert (network["name"], network["external"]) == ("nemesis-dev-idp_default", True)
    web_api = config["services"]["web-api"]
    assert set(web_api["networks"]) == {"internal", "archive", "dev-idp"}
    env = web_api["environment"]
    assert env["OIDC_ISSUER_URL"] == "http://idp.nemesis.test:8180/realms/nemesis-dev"
    assert (env["OIDC_CLIENT_ID"], env["OIDC_PROXY_URL"]) == ("nemesis", "")
    assert env["OIDC_DEFAULT_ROLE"] == "Operator" and "OIDC_GROUP_ROLE_MAP" not in env
    for name, svc in config["services"].items():
        if name != "web-api":
            assert svc == plain["services"][name], name
    # Without the file, single sign-on is off and web-api stays on the internal network
    assert plain["services"]["web-api"]["environment"]["OIDC_ISSUER_URL"] == ""
    assert set(plain["services"]["web-api"]["networks"]) == {"internal", "archive"}


@pytest.mark.skipif(DOCKER is None, reason="docker unavailable")
@pytest.mark.parametrize(
    ("debug_file", "sidecar", "published"),
    [
        ("projects/web_api/docker-compose.debug.yml", "web-api-dapr", {"seaweedfs"}),
        (
            "projects/file_enrichment/docker-compose.debug.yml",
            "file-enrichment-dapr",
            {"seaweedfs", "otel-collector", "postgres"},
        ),
    ],
)
def test_debug_files_keep_the_network_layout(tmp_path, debug_file, sidecar, published):
    """A debug file runs the app on the host and the sidecar in its own network namespace, standing in for the app on
    the app's networks (archive-worker and folder-watcher still reach it)."""
    config = _resolved(tmp_path, "-f", "compose.yaml", "-f", debug_file, "--profile", "monitoring")
    services = config["services"]
    app = sidecar.removesuffix("-dapr")
    assert services[app]["network_mode"] == "none"
    assert not services[app].get("networks")
    nets = services[sidecar]["networks"]
    assert set(nets) == DEBUG_SIDECAR_NETS[sidecar] | {"dev-host"}
    for network in DEBUG_SIDECAR_NETS[sidecar]:
        assert nets[network]["aliases"] == [app], network
    # It advertises the app's name for its actors, which the aliases resolve to it on each network
    assert services[sidecar]["environment"]["DAPR_HOST_IP"] == app
    for name in published:
        assert set(services[name]["networks"]) == _expected_nets(name) | {"dev-host"}, name
    for name, svc in services.items():
        if name not in published | {sidecar, app} and "network_mode" not in svc:
            assert set(svc["networks"]) == _expected_nets(name), name


@pytest.mark.skipif(DOCKER is None, reason="docker unavailable")
def test_enrichment_replicas_get_the_same_networks(tmp_path):
    override = tmp_path / sizing.OVERRIDE_NAME
    override.write_text(sizing.render_override(REPO, 3, build=False))
    services = _resolved(tmp_path, "-f", "compose.yaml", "-f", str(override))["services"]
    for n in (2, 3):
        assert set(services[f"file-enrichment-{n}"]["networks"]) == set(services["file-enrichment"]["networks"])
        assert set(services[f"file-enrichment-{n}"]["networks"]) == {"internal", "archive", "watcher"}
        assert services[f"file-enrichment-{n}-dapr"]["network_mode"] == f"service:file-enrichment-{n}"
        assert not services[f"file-enrichment-{n}-dapr"].get("networks")
        # Each sidecar advertises its own replica, and keeps the rest of the inherited environment
        env = services[f"file-enrichment-{n}-dapr"]["environment"]
        assert env["DAPR_HOST_IP"] == f"file-enrichment-{n}"
        assert env["DAPR_SENTRY_TOKEN_FILE"] == "/dapr/sentry-token"
    assert services["file-enrichment-dapr"]["environment"]["DAPR_HOST_IP"] == "file-enrichment"


def test_titus_has_no_internet_by_default():
    """Titus secret validation is off, and even when it is turned on its allowlist starts empty."""
    root = Path(__file__).resolve().parents[3]
    compose_text = (root / "compose.yaml").read_text()
    assert (
        "EGRESS_PROXY_TITUS_ALLOW: ${EGRESS_PROXY_TITUS_ALLOW?EGRESS_PROXY_TITUS_ALLOW must be set}\n" in compose_text
    )
    assert "ENABLE_VALIDATION=${ENABLE_VALIDATION:?ENABLE_VALIDATION must be set}" in compose_text
    assert envfile.env_file_value(root / "env.example", "EGRESS_PROXY_TITUS_ALLOW") == ""
    assert envfile.env_file_value(root / "env.example", "ENABLE_VALIDATION") == "false"
    for entrypoint in ("infra/egress-proxy/entrypoint.sh", "k8s/helm/nemesis/files/egress-proxy-entrypoint.sh"):
        assert '"titus:EGRESS_PROXY_TITUS_PASSWORD:EGRESS_PROXY_TITUS_ALLOW:" \\' in (root / entrypoint).read_text()
    values = (root / "k8s/helm/nemesis/values.yaml").read_text()
    assert '    titus: ""\n' in values and 'enableValidation: "false"' in values


def test_seaweedfs_and_the_scheduler_stay_reachable_on_any_network():
    """Kept so that adding networks later doesn't break them: SeaweedFS binds only the one address it detects unless
    told otherwise, and the Scheduler would broadcast one of its IPs to the sidecars (unreachable from another
    network) instead of its service name."""
    root = Path(__file__).resolve().parents[3]
    compose_text = (root / "compose.yaml").read_text()
    flags = _seaweedfs_flags(compose_text)
    assert flags["-s3.ip.bind"] == flags["-metricsIp"] == "0.0.0.0"
    assert '"--override-broadcast-host-port",\n        "scheduler:50007",' in compose_text


def _seaweedfs_flags(compose_text: str) -> dict[str, str]:
    import yaml

    command = yaml.safe_load(compose_text)["services"]["seaweedfs"]["command"].split()
    assert command[0] == "server"
    return dict(arg.split("=", 1) if "=" in arg else (arg, "") for arg in command[1:])


def test_seaweedfs_serves_only_s3_and_metrics_on_the_network():
    """The master, volume and filer servers have no authentication (the filer lists and serves every object): they
    listen on loopback only, and the Iceberg and Lance catalogs are off. S3 checks every request's signature."""
    root = Path(__file__).resolve().parents[3]
    flags = _seaweedfs_flags((root / "compose.yaml").read_text())
    assert flags["-ip"] == flags["-ip.bind"] == "127.0.0.1"
    assert flags["-s3.port.iceberg"] == flags["-s3.port.lance"] == "0"
    assert flags["-s3.port"] == "8333" and flags["-metricsPort"] == "9324"
    assert not {"-iam", "-webdav", "-sftp", "-admin"} & set(flags)
    assert not [f for f in flags if f.endswith(".ip.bind") and f != "-s3.ip.bind"]


def test_the_default_symbols_allowlist_is_the_same_everywhere():
    """Compose, the entrypoint (and its Helm copy) and Helm values default to Microsoft's store and shards."""
    import yaml

    default = "msdl.microsoft.com," + MICROSOFT_SYMBOL_SHARDS
    for entrypoint in ("infra/egress-proxy/entrypoint.sh", "k8s/helm/nemesis/files/egress-proxy-entrypoint.sh"):
        assert (
            f'"symbols:EGRESS_PROXY_SYMBOLS_PASSWORD:EGRESS_PROXY_SYMBOLS_ALLOW:{default}"'
            in (REPO / entrypoint).read_text()
        )
    values = yaml.safe_load((REPO / "k8s/helm/nemesis/values.yaml").read_text())
    assert values["egressProxy"]["allow"]["symbols"] == default


@pytest.mark.parametrize(
    ("host", "allowed"),
    [
        ("vsblobprodscussu5shard1.blob.core.windows.net", True),
        ("vsblobprodscussu5shard47.blob.core.windows.net", True),
        ("vsblobprodscussu5shard90.blob.core.windows.net", True),
        ("vsblobprodscussu1shard24.blob.core.windows.net", True),
        ("vsblobprodscussu5shard91.blob.core.windows.net", False),
        ("vsblobprodscussu5shard0.blob.core.windows.net", False),
        ("vsblobprodscussu5shard047.blob.core.windows.net", False),
        ("vsblobprodscussu1shard25.blob.core.windows.net", False),
        ("vsblobprodscussu3shard1.blob.core.windows.net", False),
        ("attackerstore.blob.core.windows.net", False),
        ("vsblobprodscussu5shard1.blob.core.windows.net.evil.example", False),
        ("xvsblobprodscussu5shard1.blob.core.windows.net", False),
    ],
)
def test_microsofts_shard_pattern_allows_only_the_shards_that_exist(host, allowed):
    assert bool(re.match(MICROSOFT_SYMBOL_SHARDS[1:], host)) is allowed


START_SCRIPTS = "start Nemesis with tools/nemesis-ctl.sh or the nemesis CLI"
S3_CLIENTS = {
    "web-api", "file-enrichment", "document-conversion", "housekeeping", "decompiler-service", "agents",
    "titus-scanner", "dotnet-service", "archive-worker",
}  # fmt: skip


def test_every_s3_client_gets_the_storage_settings():
    services = _services()
    for name in S3_CLIENTS:
        env = _env(services[name])
        for var in ("STORAGE_BACKEND", "S3_ENDPOINT", "S3_REGION", "S3_BUCKET"):
            assert env[var] == f"${{{var}:?{var} must be set}}", (name, var)
        assert env["S3_PROXY_URL"] == f"${{S3_PROXY_URL?{START_SCRIPTS}}}", name
    # Nothing else talks to the store (Loki keeps its logs on its own volume)
    others = {n for n, svc in services.items() if "S3_ENDPOINT" in _env(svc)} - S3_CLIENTS
    assert others == set()
    assert "S3_ACCESS_KEY" not in _env(services["loki"]) and "depends_on" not in services["loki"]


def test_the_bundled_store_is_behind_its_profile():
    services = _services()
    assert services["seaweedfs"]["profiles"] == ["seaweedfs"]
    for name, svc in services.items():
        dependency = (svc.get("depends_on") or {}).get("seaweedfs") if isinstance(svc.get("depends_on"), dict) else None
        if dependency:
            assert dependency.get("required") is False, name


@pytest.mark.skipif(DOCKER is None, reason="docker unavailable")
def test_the_bundled_store_probes_faster_during_startup(tmp_path):
    service = _resolved(tmp_path, "-f", "compose.yaml")["services"]["seaweedfs"]
    assert service["environment"]["SEAWEEDFS_BUCKET_RETRY_INTERVAL"] == "0.5"
    healthcheck = service["healthcheck"]
    assert healthcheck["start_period"] == "30s"
    assert healthcheck["start_interval"] == "1s"
    assert healthcheck["interval"] == "30s"


@pytest.mark.skipif(DOCKER is None, reason="docker unavailable")
def test_an_external_store_runs_no_seaweedfs(tmp_path):
    """STORAGE_BACKEND=s3: the start scripts leave the seaweedfs profile off; compose still resolves (the
    dependencies on seaweedfs are optional)."""
    services = _resolved(tmp_path, "-f", "compose.yaml", "--profile", "llm", seaweedfs=False)["services"]
    assert "seaweedfs" not in services
    assert S3_CLIENTS <= set(services)


@pytest.mark.skipif(DOCKER is None, reason="docker unavailable")
def test_compose_accepts_the_teardown_placeholders(tmp_path):
    """stop/clean of a deployment whose .env lacks the required settings: compose runs on the placeholders alone
    (they must parse where compose checks them, e.g. a published port)."""
    from nemesis_cli.ctl import envfile

    required = envfile.required_compose_settings(COMPOSE)
    placeholders = envfile.placeholders_for_compose_down(tmp_path / "missing.env", required, {})
    env_file = tmp_path / "placeholders.env"
    env_file.write_text("".join(f"{k}={v}\n" for k, v in placeholders.items()))
    profiles = ["--profile", "monitoring", "--profile", "llm", "--profile", "seaweedfs"]
    proc = subprocess.run(
        [DOCKER, "compose", "--env-file", str(env_file), "-f", "compose.yaml", *profiles, "config", "--quiet"],
        cwd=REPO, capture_output=True, text=True, check=False, env={"PATH": "/usr/bin:/bin:/usr/local/bin"},
    )  # fmt: skip
    assert proc.returncode == 0, proc.stderr
