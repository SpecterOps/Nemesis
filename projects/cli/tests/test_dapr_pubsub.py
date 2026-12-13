"""Pubsub failure handling (#224): retries, then dead-lettering, never an endless requeue.

- Every pubsub component except `files` sets requeueInFailure false and is retried by the Resiliency policy, so a
  message that keeps failing ends in its dead-letter queue.
- `files` keeps requeueInFailure true: its RETRY is backpressure (no workflow slot free), and its handlers answer
  DROP for messages that can never succeed.
- Every Dapr sidecar in Compose loads the Resiliency file, and the Helm chart says the same as Compose.
"""

from pathlib import Path

import pytest
import yaml
from nemesis_cli.ctl import envfile

REPO = Path(__file__).resolve().parents[3]
COMPOSE = REPO / "compose.yaml"
PUBSUB_DIR = REPO / "infra/dapr/components/pubsub"
RESILIENCY = REPO / "infra/dapr/components/resiliency.yaml"
HELM_DAPR = REPO / "k8s/helm/nemesis/templates/dapr"

pytestmark = pytest.mark.skipif(not COMPOSE.is_file(), reason="not in a Nemesis checkout")

REQUEUEING = {"files"}


def _metadata(component: dict) -> dict[str, str]:
    return {m["name"].lower(): str(m.get("value")).lower() for m in component["spec"]["metadata"] if "value" in m}


def _compose_components() -> dict[str, dict[str, str]]:
    out = {}
    for path in PUBSUB_DIR.glob("*.yaml"):
        doc = yaml.safe_load(path.read_text())
        out[doc["metadata"]["name"]] = _metadata(doc)
    return out


def _helm_requeue() -> dict[str, str]:
    """name -> requeueInFailure from the Helm templates (read as text: they're Go templates)."""
    out = {}
    for path in HELM_DAPR.glob("pubsub-*.yaml"):
        lines = path.read_text().splitlines()
        name = next(line.split(":", 1)[1].strip() for line in lines if line.startswith("  name:"))
        i = next(i for i, line in enumerate(lines) if "name: requeueInFailure" in line)
        out[name] = lines[i + 1].split(":", 1)[1].strip().strip('"').lower()
    return out


def test_only_files_requeues_and_everything_dead_letters():
    components = _compose_components()
    assert len(components) == 10
    for name, meta in components.items():
        assert meta["enabledeadletter"] == "true", name
        assert meta["requeueinfailure"] == ("true" if name in REQUEUEING else "false"), name


def test_resiliency_retries_every_dead_lettering_component():
    doc = yaml.safe_load(RESILIENCY.read_text())
    assert doc["kind"] == "Resiliency"
    retry = doc["spec"]["policies"]["retries"]["pubsubDelivery"]
    assert retry["policy"] == "exponential"
    assert 0 < int(retry["maxRetries"]) < 100  # bounded: never -1 (forever)
    targets = doc["spec"]["targets"]["components"]
    assert set(targets) == set(_compose_components()) - REQUEUEING
    assert all(t == {"inbound": {"retry": "pubsubDelivery"}} for t in targets.values())


def test_every_dapr_sidecar_with_pubsub_loads_the_resiliency_file():
    services = yaml.safe_load(COMPOSE.read_text())["services"]
    checked = 0
    for name, svc in services.items():
        mounts = [v if isinstance(v, str) else v.get("source", "") for v in svc.get("volumes", [])]
        if not any("infra/dapr/components/pubsub/" in m for m in mounts):
            continue
        checked += 1
        assert any("resiliency.yaml:/dapr/components/resiliency.yaml" in m for m in mounts), name
    assert checked >= 6


def test_helm_matches_compose():
    assert _helm_requeue() == {name: meta["requeueinfailure"] for name, meta in _compose_components().items()}
    template = (HELM_DAPR / "resiliency.yaml").read_text()
    names = template.split("range list", 1)[1].split("}}", 1)[0]
    assert {n.strip('"') for n in names.split()} == set(_compose_components()) - REQUEUEING


def test_agents_may_publish_to_alerting_in_compose_and_helm():
    """A cancelled triage run hands its finding back to alerting (finding_triage_cancelled on the alerting component):
    the agents sidecar loads that component, and Helm scopes it to agents too when the LLM services are deployed."""
    services = yaml.safe_load(COMPOSE.read_text())["services"]
    assert (
        "./infra/dapr/components/pubsub/alerting.yaml:/dapr/components/alerting.yaml:ro"
        in (services["agents-dapr"]["volumes"])
    )
    scopes = (HELM_DAPR / "pubsub-alerting.yaml").read_text().split("\nscopes:\n", 1)[1]
    assert scopes.splitlines()[:2] == ["  - alerting", "  - file-enrichment"]
    assert "{{- if .Values.llm.enabled }}\n  - {{ .Values.llm.agents.dapr.appId }}\n  {{- end }}" in scopes


# --- prefetch vs RabbitMQ's consumer_timeout (#225) ---

RABBITMQ_CONFS = [REPO / "infra/rabbitmq/rabbitmq.conf", REPO / "k8s/helm/nemesis/files/rabbitmq.conf"]
HELM_VALUES = REPO / "k8s/helm/nemesis/values.yaml"
# Helm values key for each component
HELM_KEYS = {
    "agents": "agents",
    "alerting": "alerting",
    "decompiler": "decompiler",
    "document-conversion": "documentConversion",
    "dotnet": "dotnet",
    "dpapi": "dpapi",
    "files": "files",
    "mcp": "mcp",
    "titus": "titus",
    "workflow-monitor": "workflowMonitor",
}


def _consumer_timeout_ms(path: Path) -> int:
    for line in path.read_text().splitlines():
        if line.strip().startswith("consumer_timeout"):
            return int(line.split("=", 1)[1])
    raise AssertionError(f"no consumer_timeout in {path}")


def test_consumer_timeout_is_set_and_the_same_everywhere():
    timeouts = {_consumer_timeout_ms(p) for p in RABBITMQ_CONFS}
    assert timeouts == {3_600_000}


def test_slow_consumers_prefetch_only_what_they_can_work_on():
    prefetch = {name: int(meta["prefetchcount"]) for name, meta in _compose_components().items()}
    services = yaml.safe_load(COMPOSE.read_text())["services"]
    env = services["titus-scanner"]["environment"]
    assert "BULK_MAX_MESSAGES=${BULK_MAX_MESSAGES:?BULK_MAX_MESSAGES must be set}" in env
    bulk = envfile.env_file_value(COMPOSE.parent / "env.example", "BULK_MAX_MESSAGES")  # its value
    # Titus acks a bulk batch only when all of it is scanned: hold one batch at a time
    assert prefetch["titus"] == int(bulk) <= 10
    # dotnet-service decompiles one assembly at a time
    assert prefetch["dotnet"] <= 2
    assert prefetch["files"] <= 20
    assert prefetch["document-conversion"] <= 20


def test_helm_prefetch_matches_compose():
    values = yaml.safe_load(HELM_VALUES.read_text())
    helm = {name: int(values["dapr"]["pubsub"][key]["prefetchCount"]) for name, key in HELM_KEYS.items()}
    compose = {name: int(meta["prefetchcount"]) for name, meta in _compose_components().items()}
    assert helm == compose
    assert int(values["titusScanner"]["env"]["bulkMaxMessages"]) == helm["titus"]
