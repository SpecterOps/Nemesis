"""Static checks of the Docker Compose network isolation and the egress proxy (docs/network.md).

- Only Traefik (ingress) and the egress proxy (egress) are on networks routed off the host; everything else is on
  internal networks, so nothing reaches the internet except through the proxy.
- The parsers (they open attacker-supplied files) get no internet and no proxy credentials; Gotenberg shares a network
  only with its callers.
- Every service a container talks to (connection URLs, Dapr service invocation, the Scheduler, the config files of
  Traefik/Prometheus/Alloy/...) is on a network it shares.
- Proxy variables only on the containers that need the internet, with NO_PROXY covering loopback and every service.
"""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from cli.ctl import sizing

REPO = Path(__file__).resolve().parents[3]
COMPOSE = REPO / "compose.yaml"

pytestmark = pytest.mark.skipif(not COMPOSE.is_file(), reason="not in a Nemesis checkout")

ROUTED = {"ingress", "egress"}  # the only non-internal networks
PARSERS = {"file-enrichment", "document-conversion", "titus-scanner", "dotnet-service"}
PROXY_VARS = ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy")
# Containers allowed to use the egress proxy, and their role (the proxy user in their HTTPS_PROXY URL)
PROXY_CLIENTS = {"litellm": "llm", "alerting": "alerting", "jupyter": "jupyter"}
# Dapr service invocation (caller app -> callee apps), as in the Helm chart's NetworkPolicies ($invoke)
INVOKES = {
    "web-api": {"file-enrichment", "alerting", "housekeeping", "gotenberg", "agents"},
    "file-enrichment": {"gotenberg", "agents"},
    "document-conversion": {"gotenberg"},
    "agents": {"gotenberg"},
    "alerting": {"agents"},
}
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


def test_only_traefik_and_the_proxy_reach_outside():
    compose = _compose()
    assert _non_internal(compose) == ROUTED
    services = compose["services"]
    on_routed = {name for name, svc in services.items() if _nets(svc) & ROUTED}
    assert on_routed == {"traefik", "egress-proxy"}
    assert _nets(services["traefik"]) & ROUTED == {"ingress"}
    assert _nets(services["egress-proxy"]) & ROUTED == {"egress"}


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


def test_parsers_have_no_internet_and_no_proxy_variables():
    services = _services()
    for name in PARSERS:
        assert not _nets(services[name]) & ROUTED, name
        env = _env(services[name])
        assert not set(PROXY_VARS + ("NO_PROXY", "no_proxy")) & set(env), name
    # Only Titus (secret validation, only while ENABLE_VALIDATION is on) may use the proxy, via its own variable
    assert {n for n in PARSERS if "proxy" in _nets(services[n])} == {"titus-scanner"}
    url = _env(services["titus-scanner"])["VALIDATION_PROXY_URL"]
    assert url.startswith("http://titus:${EGRESS_PROXY_TITUS_PASSWORD_URLENC:-${EGRESS_PROXY_TITUS_PASSWORD:?")
    assert url.endswith("}}@egress-proxy:3128")


def test_gotenberg_shares_a_network_only_with_its_callers():
    services = _services()
    assert _nets(services["gotenberg"]) == {"render"}
    assert services["gotenberg-dapr"]["network_mode"] == "service:gotenberg"
    render = {name for name, svc in services.items() if "render" in _nets(svc)}
    callers = {app for app, callees in INVOKES.items() if "gotenberg" in callees}
    # Prometheus scrapes its (and its sidecar's) metrics
    assert render == {"gotenberg", "prometheus"} | callers
    # Its sidecar needs no Scheduler and no trace collector (neither is on the render network)
    command = services["gotenberg-dapr"]["command"]
    assert "--scheduler-host-address" not in command
    assert set(services["gotenberg-dapr"].get("depends_on", {})) == {"gotenberg"}
    config = yaml.safe_load((REPO / "infra/dapr/configuration/gotenberg.yaml").read_text())
    assert "tracing" not in config["spec"]


def test_llm_network():
    services = _services()
    llm = {name for name, svc in services.items() if "llm" in _nets(svc)}
    assert llm == {"litellm", "phoenix", "agents"}


def test_proxy_network_and_variables_only_on_the_proxy_clients():
    services = _services()
    on_proxy = {name for name, svc in services.items() if "proxy" in _nets(svc)}
    assert on_proxy == {"egress-proxy", "titus-scanner"} | set(PROXY_CLIENTS)
    with_vars = {name for name, svc in services.items() if set(PROXY_VARS) & set(_env(svc))}
    assert with_vars == set(PROXY_CLIENTS)
    for name, role in PROXY_CLIENTS.items():
        env = _env(services[name])
        var = f"EGRESS_PROXY_{role.upper()}_PASSWORD"
        expected = f"http://{role}:${{{var}_URLENC:-${{{var}:?{var} must be set in .env - tools/nemesis-ctl.sh generates one}}}}@egress-proxy:3128"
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


def test_egress_proxy_is_hardened():
    svc = _services()["egress-proxy"]
    assert svc["image"] == "ghcr.io/vey-oss/vey-proxy:1.15.2-debian"
    assert svc["read_only"] is True
    assert svc["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in svc["security_opt"]
    assert svc["user"] == "65534:65534"
    assert svc["deploy"]["resources"]["limits"]["memory"] == "128M"
    assert "vey-proxy-ctl" in svc["healthcheck"]["test"]
    assert svc["logging"]["driver"] == "json-file"
    assert any(t.startswith("/run/vey-proxy:") for t in svc["tmpfs"])
    env = _env(svc)
    # Nothing allowed for LiteLLM and Apprise until configured; PyPI for Jupyter; Titus only with validation on
    assert env["EGRESS_PROXY_LLM_ALLOW"] == "${EGRESS_PROXY_LLM_ALLOW:-}"
    assert env["EGRESS_PROXY_ALERTING_ALLOW"] == "${EGRESS_PROXY_ALERTING_ALLOW:-}"
    assert env["EGRESS_PROXY_JUPYTER_ALLOW"] == "${EGRESS_PROXY_JUPYTER_ALLOW-pypi.org,files.pythonhosted.org}"
    assert env["ENABLE_VALIDATION"] == "${ENABLE_VALIDATION:-false}"
    for role in ("LLM", "ALERTING", "TITUS", "JUPYTER"):
        assert env[f"EGRESS_PROXY_{role}_PASSWORD"].startswith(f"${{EGRESS_PROXY_{role}_PASSWORD:?"), role


def test_egress_proxy_entrypoint_matches_the_helm_copy():
    script = REPO / "infra/egress-proxy/entrypoint.sh"
    assert script.read_text() == (REPO / "k8s/helm/nemesis/files/egress-proxy-entrypoint.sh").read_text()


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
        for name, svc in doc["services"].items():
            if svc.get("ports"):
                assert name in allowed, (path, name)


# --- the resolved configuration (needs the docker CLI with the compose plugin) ---

DOCKER = shutil.which("docker")
PLACEHOLDERS = {
    "NEMESIS_LOGIN_HTPASSWD": "n:x",
    "DAPR_API_TOKEN": "t",
    "CHATBOT_DB_PASSWORD": "c",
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
    "EGRESS_PROXY_JUPYTER_PASSWORD": "pj",
}


def _resolved(tmp_path: Path, *args: str) -> dict:
    env_file = tmp_path / "placeholders.env"  # never the checkout's .env
    env_file.write_text("".join(f"{k}={v}\n" for k, v in PLACEHOLDERS.items()))
    proc = subprocess.run(
        [DOCKER, "compose", "--env-file", str(env_file), *args, "config", "--format", "json"],
        cwd=REPO, capture_output=True, text=True, check=False, env={"PATH": "/usr/bin:/bin:/usr/local/bin"},
    )  # fmt: skip
    if proc.returncode != 0 and "is not a docker command" in proc.stderr:
        pytest.skip("docker compose unavailable")
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


@pytest.mark.skipif(DOCKER is None, reason="docker unavailable")
@pytest.mark.parametrize(
    "args",
    [
        ["-f", "compose.yaml"],
        ["-f", "compose.yaml", "--profile", "monitoring", "--profile", "llm", "--profile", "jupyter"],
        ["-f", "compose.yaml", "-f", "compose.prod.build.yaml", "--profile", "monitoring", "--profile", "llm"],
        ["--profile", "monitoring", "--profile", "llm", "--profile", "jupyter"],  # dev (compose.override.yaml)
    ],
    ids=["prod", "prod-all-profiles", "prod-build", "dev-all-profiles"],
)
def test_resolved_config(tmp_path, args):
    config = _resolved(tmp_path, *args)
    routed = {n for n, cfg in config["networks"].items() if not cfg.get("internal")}
    dev = "-f" not in args
    assert routed == ROUTED | ({"dev-host"} if dev else set())
    assert "default" not in config["networks"]
    for name, svc in config["services"].items():
        nets = set(svc.get("networks") or {})
        if nets & ROUTED:
            assert name in {"traefik", "egress-proxy"}, name
        if "dev-host" in nets:
            assert dev and name == "postgres", name


@pytest.mark.skipif(DOCKER is None, reason="docker unavailable")
def test_enrichment_replicas_get_the_same_networks(tmp_path):
    override = tmp_path / sizing.OVERRIDE_NAME
    override.write_text(sizing.render_override(REPO, 3, build=False))
    services = _resolved(tmp_path, "-f", "compose.yaml", "-f", str(override))["services"]
    for n in (2, 3):
        assert set(services[f"file-enrichment-{n}"]["networks"]) == set(services["file-enrichment"]["networks"])
        assert services[f"file-enrichment-{n}-dapr"]["network_mode"] == f"service:file-enrichment-{n}"
        assert not services[f"file-enrichment-{n}-dapr"].get("networks")


def test_titus_has_no_internet_by_default():
    """Titus secret validation is off, and even when it is turned on its allowlist starts empty."""
    root = Path(__file__).resolve().parents[3]
    compose_text = (root / "compose.yaml").read_text()
    assert "EGRESS_PROXY_TITUS_ALLOW: ${EGRESS_PROXY_TITUS_ALLOW:-}\n" in compose_text
    assert "ENABLE_VALIDATION=${ENABLE_VALIDATION:-false}" in compose_text
    for entrypoint in ("infra/egress-proxy/entrypoint.sh", "k8s/helm/nemesis/files/egress-proxy-entrypoint.sh"):
        assert '"titus:EGRESS_PROXY_TITUS_PASSWORD:EGRESS_PROXY_TITUS_ALLOW:" \\' in (root / entrypoint).read_text()
    values = (root / "k8s/helm/nemesis/values.yaml").read_text()
    assert '    titus: ""\n' in values and 'enableValidation: "false"' in values
