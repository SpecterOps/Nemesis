#!/usr/bin/env bash
# Render-time checks for NetworkPolicies, ServiceAccounts and RBAC. Requires helm and python3 with PyYAML.
# Run: ./k8s/helm/tests/test_network_rbac_render.sh
set -euo pipefail

CHART="$(cd "$(dirname "${BASH_SOURCE[0]}")/../nemesis" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

render() { # render OUTFILE [helm args...]
  local out=$1
  shift
  helm template nemesis "$CHART" "$@" > "$out"
}
ALL=(--set llm.enabled=true --set monitoring.enabled=true --set mountedContainers.enabled=true)

render "$TMP/all.yaml" "${ALL[@]}"
render "$TMP/minimal.yaml" --set monitoring.enabled=false
render "$TMP/llm-nomon.yaml" --set llm.enabled=true --set monitoring.enabled=false
render "$TMP/off.yaml" "${ALL[@]}" --set networkPolicies.enabled=false
render "$TMP/no-egress.yaml" "${ALL[@]}" --set networkPolicies.egress.restrict=false
render "$TMP/no-proxy.yaml" "${ALL[@]}" --set egressProxy.enabled=false
render "$TMP/proxy-custom.yaml" "${ALL[@]}" --set 'egressProxy.allowedPorts={443}' \
  --set-string 'egressProxy.allow.llm=api.openai.com\,*.openai.azure.com' --set titusScanner.env.enableValidation=true
render "$TMP/extras.yaml" "${ALL[@]}" \
  --set 'networkPolicies.extraIngressFrom[0].namespaceSelector.matchLabels.team=edge' \
  --set 'networkPolicies.egress.extraCidrs[0]=169.254.20.10/32' \
  --set 'networkPolicies.egress.extraRules.titusScanner[0].to[0].ipBlock.cidr=0.0.0.0/0' \
  --set 'networkPolicies.egress.extraRules.titusScanner[0].ports[0].port=443' \
  --set 'networkPolicies.ingressController.namespaceSelector.matchLabels.kubernetes\.io/metadata\.name=traefik'

python3 - "$TMP" "$(cd "$CHART/../../.." && pwd)" <<'EOF'
import sys
from pathlib import Path

import yaml

tmp = Path(sys.argv[1])
repo = Path(sys.argv[2])
failures = 0


def check(desc, cond):
    global failures
    print(("ok   - " if cond else "FAIL - ") + desc)
    failures += 0 if cond else 1


def docs(name):
    return [d for d in yaml.safe_load_all((tmp / name).read_text()) if d]


def kind(objs, k):
    return [d for d in objs if d["kind"] == k]


def pod_specs(objs):
    """(name, labels, annotations, pod spec) for every workload and bare Pod."""
    out = []
    for d in objs:
        if d["kind"] in ("Deployment", "StatefulSet", "DaemonSet", "Job"):
            t = d["spec"]["template"]
            out.append((d["metadata"]["name"], t["metadata"].get("labels", {}), t["metadata"].get("annotations") or {}, t["spec"]))
        elif d["kind"] == "Pod":
            out.append((d["metadata"]["name"], d["metadata"].get("labels", {}), d["metadata"].get("annotations") or {}, d["spec"]))
    return out


TRAEFIK = "traefik@kube-system"
KEDA = "ns:keda"


def peer_name(p):
    if "ipBlock" in p:
        return "cidr:" + p["ipBlock"]["cidr"]
    ns = p.get("namespaceSelector")
    pod = p.get("podSelector")
    if ns is not None:
        ns_name = (ns.get("matchLabels") or {}).get("kubernetes.io/metadata.name", str(ns))
        if pod and (pod.get("matchLabels") or {}).get("app.kubernetes.io/name") == "traefik":
            return f"traefik@{ns_name}"
        return f"ns:{ns_name}"
    return (pod.get("matchLabels") or {}).get("app.kubernetes.io/name", "*")


def ingress_edges(objs):
    """{(target app, source, port)}; port None = every port."""
    edges = set()
    for np in kind(objs, "NetworkPolicy"):
        target = (np["spec"]["podSelector"].get("matchLabels") or {}).get("app.kubernetes.io/name", "*")
        for rule in np["spec"].get("ingress") or []:
            ports = [p["port"] for p in rule.get("ports", [])] or [None]
            for peer in rule.get("from", [{"*": None}]):
                src = "ANY" if "*" in peer else peer_name(peer)
                for port in ports:
                    edges.add((target, src, port))
    return edges


def allowed(edges, target, src, port):
    return (target, src, port) in edges or (target, src, None) in edges


objs = docs("all.yaml")
nps = kind(objs, "NetworkPolicy")
edges = ingress_edges(objs)
pods = pod_specs(objs)
pod_names = {labels.get("app.kubernetes.io/name") for _, labels, _, _ in pods}

# --- NetworkPolicies ---
deny = [n for n in nps if n["metadata"]["name"] == "default-deny-ingress"]
check("default-deny ingress policy exists", len(deny) == 1)
check(
    "default-deny selects every pod and allows nothing",
    deny and deny[0]["spec"]["podSelector"] == {} and deny[0]["spec"]["policyTypes"] == ["Ingress"]
    and not deny[0]["spec"].get("ingress"),
)
check("every policy is in the release namespace", all(n["metadata"]["namespace"] == "nemesis" for n in nps))
check("no ingress rule is open to every source", not any(src == "ANY" for _, src, _ in edges))

referenced = set()
for n in nps:
    referenced.add((n["spec"]["podSelector"].get("matchLabels") or {}).get("app.kubernetes.io/name"))
    for rule in n["spec"].get("ingress") or []:
        for peer in rule.get("from", []):
            if "podSelector" in peer and "namespaceSelector" not in peer:
                referenced.add((peer["podSelector"].get("matchLabels") or {}).get("app.kubernetes.io/name"))
    for rule in n["spec"].get("egress") or []:
        for peer in rule.get("to", []):
            if "podSelector" in peer and "namespaceSelector" not in peer:
                referenced.add((peer["podSelector"].get("matchLabels") or {}).get("app.kubernetes.io/name"))
referenced.discard(None)
check(f"every app named in a policy is a rendered pod (unknown: {sorted(referenced - pod_names)})", referenced <= pod_names)
check(
    "pods carry the labels the policies select on",
    all({"app.kubernetes.io/name", "app.kubernetes.io/instance"} <= set(labels) for _, labels, _, _ in pods),
)

expected = [
    # Traefik -> every routed service
    ("frontend", TRAEFIK, 3000), ("web-api", TRAEFIK, 8000), ("hasura", TRAEFIK, 8080),
    # Hasura asks web-api who each GraphQL caller is; agent runs call its MCP server
    ("web-api", "hasura", 8000), ("web-api", "agents", 8000),
    ("rabbitmq", TRAEFIK, 15672), ("grafana", TRAEFIK, 3000), ("litellm", TRAEFIK, 4000),
    ("phoenix", TRAEFIK, 6006),
    # data stores
    ("pgbouncer", "web-api", 5432), ("pgbouncer", "file-enrichment", 5432), ("pgbouncer", "hasura", 5432),
    ("pgbouncer", "document-conversion", 5432), ("pgbouncer", "decompiler-service", 5432),
    ("pgbouncer", "alerting", 5432), ("pgbouncer", "agents", 5432),
    ("postgres", "pgbouncer", 5432), ("postgres", "litellm", 5432), ("postgres", "phoenix", 5432),
    ("postgres", "postgres-exporter", 5432),
    # housekeeping's cleanup locks are session advisory locks: straight to PostgreSQL, past transaction pooling
    ("postgres", "housekeeping", 5432),
    # agents (and its sidecar): to web-api's MCP server, LiteLLM, Phoenix (traces), the object store, RabbitMQ (pub/sub)
    ("web-api", "agents", 8000), ("litellm", "agents", 4000), ("phoenix", "agents", 6006),
    ("seaweedfs", "agents", 8333), ("rabbitmq", "agents", 5672),
    ("rabbitmq", "file-enrichment", 5672), ("rabbitmq", "web-api", 5672), ("rabbitmq", "dotnet-service", 5672),
    ("rabbitmq", "titus-scanner", 5672), ("rabbitmq", "document-conversion", 5672), ("rabbitmq", "alerting", 5672),
    ("rabbitmq", KEDA, 5672), ("rabbitmq", "web-api", 15672), ("rabbitmq", "prometheus", 15692),
    ("seaweedfs", "file-enrichment", 8333), ("seaweedfs", "web-api", 8333), ("seaweedfs", "titus-scanner", 8333),
    ("seaweedfs", "dotnet-service", 8333),
    ("seaweedfs", "housekeeping", 8333), ("seaweedfs", "prometheus", 9324), ("seaweedfs", "web-api", 9324),
    # Dapr service invocation (internal gRPC)
    ("file-enrichment", "web-api", 50002), ("housekeeping", "web-api", 50002),
    ("agents", "web-api", 50002), ("agents", "alerting", 50002),
    ("gotenberg", "web-api", 50002), ("gotenberg", "file-enrichment", 50002),
    ("gotenberg", "document-conversion", 50002),
    ("file-enrichment", "file-enrichment", 50002), ("document-conversion", "document-conversion", 50002),
    # Object keys: every service that reads or writes objects asks web-api
    ("web-api", "file-enrichment", 50002), ("web-api", "document-conversion", 50002),
    ("web-api", "decompiler-service", 50002), ("web-api", "agents", 50002), ("web-api", "titus-scanner", 50002),
    ("web-api", "dotnet-service", 50002),
    # Project expunge: housekeeping calls every service that holds workflows or scratch files
    ("web-api", "housekeeping", 50002), ("file-enrichment", "housekeeping", 50002),
    ("document-conversion", "housekeeping", 50002), ("decompiler-service", "housekeeping", 50002),
    ("agents", "housekeeping", 50002), ("folder-watcher", "housekeeping", 50002),
    # archive-worker: file-enrichment schedules its activities (and its sidecar answers back), web-api asks it for
    # interactive ZIP reads, it asks web-api for object keys
    ("archive-worker", "file-enrichment", 50002), ("file-enrichment", "archive-worker", 50002),
    ("archive-worker", "web-api", 50002), ("web-api", "archive-worker", 50002),
    # folder-watcher submits and follows its imports on file-enrichment
    ("file-enrichment", "folder-watcher", 50002),
    # observability
    ("file-enrichment", "prometheus", 9090), ("gotenberg", "prometheus", 9464), ("file-enrichment", "prometheus", 8001),
    # agent run metrics
    ("agents", "prometheus", 8000),
    ("otel-collector", "file-enrichment", 4317), ("otel-collector", "gotenberg", 4317), ("tempo", "otel-collector", 4317),
    ("loki", "alloy", 3100), ("loki", "grafana", 3100), ("prometheus", "grafana", 9090), ("tempo", "grafana", 3200),
    ("tempo", "prometheus", 3200), ("alloy", "prometheus", 12345),  # Alloy serves the node's host metrics
    ("postgres-exporter", "prometheus", 9187), ("grafana", "prometheus", 3000), ("litellm", "agents", 4000),
]
for target, src, port in expected:
    check(f"allows {src} -> {target}:{port}", allowed(edges, target, src, port))

forbidden = [
    # Prometheus and Tempo have no ingress route: only Grafana reads them
    ("prometheus", TRAEFIK, 9090), ("tempo", TRAEFIK, 3200), ("tempo", "file-enrichment", 3200),
    ("alloy", "grafana", 12345),
    ("pgbouncer", "gotenberg", 5432), ("rabbitmq", "gotenberg", 5672),
    # titus-scanner and dotnet-service never log in to the database (their sidecars don't load the state store)
    ("pgbouncer", "titus-scanner", 5432), ("pgbouncer", "dotnet-service", 5432),
    ("postgres", "web-api", 5432), ("postgres", "hasura", 5432), ("pgbouncer", "housekeeping", 5432),
    ("seaweedfs", "gotenberg", 8333), ("seaweedfs", "loki", 8333), ("seaweedfs", "web-api", 9333), ("seaweedfs", "web-api", 8080),
    ("seaweedfs", "web-api", 8888), ("hasura", "file-enrichment", 8080), ("hasura", "gotenberg", 8080),
    ("hasura", "agents", 8080), ("hasura", "alerting", 8080), ("hasura", "web-api", 8080),
    ("web-api", "gotenberg", 50002), ("agents", "file-enrichment", 50002), ("web-api", "alerting", 50002),
    # alerting takes no service invocation: it works from its queue
    ("alerting", "web-api", 50002),
    ("housekeeping", "file-enrichment", 50002), ("alerting", "housekeeping", 50002),
    ("file-enrichment", "web-api", 8001), ("litellm", "file-enrichment", 4000), ("postgres", TRAEFIK, 5432),
    # folder-watcher: only housekeeping invokes it, and it reaches no data store
    ("folder-watcher", "web-api", 50002), ("folder-watcher", "file-enrichment", 50002),
    ("folder-watcher", "archive-worker", 50002), ("archive-worker", "folder-watcher", 50002),
    ("web-api", "folder-watcher", 50002), ("pgbouncer", "folder-watcher", 5432),
    ("rabbitmq", "folder-watcher", 5672), ("seaweedfs", "folder-watcher", 8333),
    ("housekeeping", "archive-worker", 50002),
    # only Hasura and the agents runtime reach web-api's port directly
    ("web-api", "file-enrichment", 8000), ("web-api", "alerting", 8000), ("web-api", "agents", 4000),
    # agents reaches Postgres only through pgbouncer, as nemesis_agents (its database, Phoenix's and LiteLLM's); nothing
    # but its sidecar's callers reaches it
    ("postgres", "agents", 5432), ("agents", "file-enrichment", 8000), ("agents", "web-api", 8000),
]
for target, src, port in forbidden:
    check(f"denies {src} -> {target}:{port}", not allowed(edges, target, src, port))
check(
    "no policy opens the Dapr sidecar API ports (3500, 50001)",
    not any(port in (3500, 50001) for _, src, port in edges if src != "test-connection"),
)
check("only seaweedfs itself reaches every seaweedfs port", {s for t, s, p in edges if t == "seaweedfs" and p is None} == {"seaweedfs"})
dapr_pods = {labels["app.kubernetes.io/name"] for _, labels, ann, _ in pods if ann.get("dapr.io/enabled") == "true"}
check("every Dapr pod has a sidecar policy", {t for t, _, p in edges if p == 50002} == dapr_pods)

# agent run metrics: the pod is annotated for the nemesis-apps scrape job, and only Prometheus may reach /metrics
agents_ann = next(ann for _, labels, ann, _ in pods if labels.get("app.kubernetes.io/name") == "agents")
check(
    "agents is annotated for Prometheus (port 8000, /metrics)",
    agents_ann.get("prometheus.io/scrape") == "true" and agents_ann.get("prometheus.io/port") == "8000"
    and agents_ann.get("prometheus.io/path") == "/metrics",
)
dash_maps = {d["metadata"]["name"] for d in kind(objs, "ConfigMap")}
grafana = next(d for d in kind(objs, "Deployment") if d["metadata"]["name"] == "grafana")
grafana_volumes = {v["name"] for v in grafana["spec"]["template"]["spec"]["volumes"]}
check("the agents dashboard is a ConfigMap mounted into grafana", "grafana-dashboard-agents" in dash_maps and "dashboard-agents" in grafana_volumes)
check("only prometheus reaches agents' app port", {s for t, s, p in edges if t == "agents" and p == 8000} == {"prometheus"})
nomon_edges = ingress_edges(docs("llm-nomon.yaml"))
check("without monitoring nothing opens agents' app port", not any(t == "agents" and p == 8000 for t, _, p in nomon_edges))

# egress (restrict-egress-<app>; the internal DNS resolver's policies are checked in test_internal_dns_render.sh)
def restrict_egress(objs):
    return {n["spec"]["podSelector"]["matchLabels"]["app.kubernetes.io/name"]: n for n in kind(objs, "NetworkPolicy")
            if n["metadata"]["name"].startswith("restrict-egress-")}


DNS_POLICIES = {"allow-nemesis-dns", "restrict-dns-egress"}
egress = restrict_egress(objs)
parsers = {"file-enrichment", "document-conversion", "titus-scanner", "dotnet-service", "decompiler-service", "gotenberg"}
# Pods that used to reach the internet directly: now only through the egress proxy
proxied = {"alerting", "litellm", "phoenix", "agents"}
# Untrusted archive parsing, and the mounted folder's watcher: restricted whatever egress.restrict and
# egressProxy.enabled say
isolated = {"archive-worker", "folder-watcher"}
check(f"egress is restricted for every parser pod, every former internet client and the proxy (got {sorted(egress)})",
      set(egress) == parsers | proxied | isolated | {"egress-proxy"})


def egress_peers(np):
    return [(peer_name(p), tuple(sorted(x["port"] for x in r.get("ports", [])))) for r in np["spec"]["egress"] for p in r["to"]]


for app in sorted(parsers | proxied):
    peers = egress_peers(egress[app])
    check(f"{app}: egress allows DNS to the internal resolver only", ("nemesis-dns", (1053, 1053)) in peers
          and not any(n == "ns:kube-system" for n, _ in peers))
    dapr = (app in parsers or app in ("alerting", "agents")) and app != "gotenberg"
    check(f"{app}: egress {'allows' if dapr else 'does not allow'} the whole Dapr control plane", (("ns:dapr-system", ()) in peers) == dapr)
    check(f"{app}: no internet or ipBlock egress by default", not any(n.startswith("cidr:") for n, _ in peers))
for app in sorted((parsers - {"gotenberg"}) | proxied):
    check(f"{app}: egress allows this namespace (the egress proxy included)", ("*", ()) in egress_peers(egress[app]))

# the egress proxy
proxy_rules = egress["egress-proxy"]["spec"]["egress"]
proxy_peers = egress_peers(egress["egress-proxy"])
check("egress-proxy: egress allows DNS", ("ns:kube-system", (53, 53)) in proxy_peers)
check("egress-proxy: the internet only on 80/443", ("cidr:0.0.0.0/0", (80, 443)) in proxy_peers)
check("egress-proxy: no namespace-wide egress", ("*", ()) not in proxy_peers)
excepts = [set(p["ipBlock"].get("except", [])) for r in proxy_rules for p in r["to"] if "ipBlock" in p]
check("egress-proxy: the internet rule excludes the private, link-local and CGNAT ranges",
      excepts and {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "127.0.0.0/8"} <= excepts[0])
others_with_internet = [a for a, n in egress.items() if a != "egress-proxy" and any(x.startswith("cidr:0.0.0.0") for x, _ in egress_peers(n))]
check("only the egress proxy has internet egress", not others_with_internet)
for client in ("alerting", "titus-scanner", "litellm", "web-api", "agents"):
    check(f"allows {client} -> egress-proxy:3128", allowed(edges, "egress-proxy", client, 3128))
for other in ("phoenix", "housekeeping", "file-enrichment", "gotenberg", "hasura", "frontend"):
    check(f"denies {other} -> egress-proxy:3128", not allowed(edges, "egress-proxy", other, 3128))

workloads = {d["metadata"]["name"]: d for d in kind(objs, "Deployment")}
proxy_pod = workloads["egress-proxy"]["spec"]["template"]["spec"]
proxy_ctr = proxy_pod["containers"][0]
check("egress-proxy runs as non-root with a read-only root filesystem and no capabilities",
      proxy_pod["securityContext"]["runAsNonRoot"] and proxy_pod["securityContext"]["runAsUser"] == 65534
      and proxy_ctr["securityContext"]["readOnlyRootFilesystem"] and proxy_ctr["securityContext"]["capabilities"]["drop"] == ["ALL"]
      and proxy_ctr["securityContext"]["allowPrivilegeEscalation"] is False)
check("egress-proxy has a small memory limit", proxy_ctr["resources"]["limits"]["memory"] == "128Mi")
check("egress-proxy image is pinned", proxy_ctr["image"].startswith("ghcr.io/vey-oss/vey-proxy:1.15.2-debian@sha256:"))


def env_of(name, container=0):
    return {e["name"]: e for e in workloads[name]["spec"]["template"]["spec"]["containers"][container]["env"]}


proxy_env = env_of("egress-proxy")
check("egress-proxy: llm and alerting allow nothing by default",
      proxy_env["EGRESS_PROXY_LLM_ALLOW"]["value"] == "" and proxy_env["EGRESS_PROXY_ALERTING_ALLOW"]["value"] == "")
check("egress-proxy: no jupyter role", not [k for k in proxy_env if "JUPYTER" in k])
check("egress-proxy: titus only with validation (off by default)", proxy_env["ENABLE_VALIDATION"]["value"] == "false")
check("egress-proxy: passwords come from the nemesis-egress-proxy Secret",
      all(proxy_env[f"EGRESS_PROXY_{r}_PASSWORD"]["valueFrom"]["secretKeyRef"]["name"] == "nemesis-egress-proxy"
          for r in ("LLM", "ALERTING", "TITUS", "SSO", "CONNECTORS")))
check("egress-proxy: the sso role exists and allows nothing by default", proxy_env["EGRESS_PROXY_SSO_ALLOW"]["value"] == "")
check("egress-proxy: the connectors role exists and allows nothing by default",
      proxy_env["EGRESS_PROXY_CONNECTORS_ALLOW"]["value"] == "")
for name, role in (("alerting", "alerting"), ("litellm", "llm")):
    env = env_of(name)
    check(f"{name}: HTTPS_PROXY is its role's proxy URL",
          all(env[k]["valueFrom"]["secretKeyRef"] == {"name": "nemesis-egress-proxy", "key": f"{role}-url"}
              for k in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy")))
    no_proxy = env["NO_PROXY"]["value"].split(",")
    check(f"{name}: NO_PROXY covers loopback and the cluster", {"localhost", "127.0.0.1", "::1", ".svc", ".cluster.local", "hasura", "postgres"} <= set(no_proxy))
check("litellm: aiohttp honors the proxy variables", env_of("litellm")["AIOHTTP_TRUST_ENV"]["value"] == "True")
titus_env = env_of("titus-scanner")
check("titus-scanner: only the validation proxy URL, no proxy variables",
      titus_env["VALIDATION_PROXY_URL"]["valueFrom"]["secretKeyRef"]["key"] == "titus-url"
      and not {"HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"} & set(titus_env))
web_env = env_of("web-api")
check("web-api: only the single sign-on and connectors proxy URLs (the sso and connectors roles)",
      web_env["OIDC_PROXY_URL"]["valueFrom"]["secretKeyRef"] == {"name": "nemesis-egress-proxy", "key": "sso-url"}
      and web_env["CONNECTORS_PROXY_URL"]["valueFrom"]["secretKeyRef"] == {"name": "nemesis-egress-proxy", "key": "connectors-url"})
check("agents: only the connectors proxy URL (the connectors role)",
      env_of("agents")["CONNECTORS_PROXY_URL"]["valueFrom"]["secretKeyRef"] == {"name": "nemesis-egress-proxy", "key": "connectors-url"})
check("web-api: the key that encrypts the connectors' credentials comes from nemesis-secrets",
      web_env["NEMESIS_SECRETS_KEY"]["valueFrom"]["secretKeyRef"] == {"name": "nemesis-secrets", "key": "NEMESIS_SECRETS_KEY"})
check("web-api: single sign-on is off by default, with every setting passed and no group-to-role map",
      {k: web_env[k]["value"] for k in ("OIDC_ISSUER_URL", "OIDC_CLIENT_ID", "OIDC_DISPLAY_NAME", "OIDC_SCOPES", "OIDC_GROUPS_CLAIM",
                                        "OIDC_REQUIRED_GROUP", "OIDC_AUTO_PROVISION", "OIDC_DEFAULT_ROLE",
                                        "OIDC_ACCEPT_ACCESS_TOKENS", "OIDC_API_AUDIENCE")}
      == {"OIDC_ISSUER_URL": "", "OIDC_CLIENT_ID": "", "OIDC_DISPLAY_NAME": "single sign-on", "OIDC_SCOPES": "openid profile email",
          "OIDC_GROUPS_CLAIM": "groups", "OIDC_REQUIRED_GROUP": "", "OIDC_AUTO_PROVISION": "true", "OIDC_DEFAULT_ROLE": "",
          "OIDC_ACCEPT_ACCESS_TOKENS": "false", "OIDC_API_AUDIENCE": "nemesis-api"}
      and "OIDC_GROUP_ROLE_MAP" not in web_env)
check("web-api: the client secret comes from nemesis-secrets",
      web_env["OIDC_CLIENT_SECRET"]["valueFrom"]["secretKeyRef"] == {"name": "nemesis-secrets", "key": "OIDC_CLIENT_SECRET"})
check("web-api: links and the redirect URI use the deployment's URL", web_env["NEMESIS_URL"]["value"].endswith("/"))
for name in ("web-api", "file-enrichment", "document-conversion", "dotnet-service", "gotenberg", "housekeeping", "agents", "hasura"):
    check(f"{name}: no proxy variables", not {"HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"} & set(env_of(name)))
secret = next(d for d in kind(objs, "Secret") if d["metadata"]["name"] == "nemesis-egress-proxy")
check("the proxy URLs carry the generated passwords",
      all(secret["stringData"][f"{r}-url"] == f"http://{r}:{secret['stringData'][f'EGRESS_PROXY_{r.upper()}_PASSWORD']}@egress-proxy:3128"
          for r in ("llm", "alerting", "titus", "sso", "connectors")))
script = next(d for d in kind(objs, "ConfigMap") if d["metadata"]["name"] == "egress-proxy")["data"]["entrypoint.sh"]
check("the entrypoint ConfigMap is infra/egress-proxy/entrypoint.sh",
      script.rstrip("\n") == (repo / "infra/egress-proxy/entrypoint.sh").read_text().rstrip("\n"))

custom = docs("proxy-custom.yaml")
c_proxy = {d["metadata"]["name"]: d for d in kind(custom, "Deployment")}["egress-proxy"]["spec"]["template"]["spec"]["containers"][0]
c_env = {e["name"]: e.get("value") for e in c_proxy["env"]}
check("allowlists and ports come from values", c_env["EGRESS_PROXY_LLM_ALLOW"] == "api.openai.com,*.openai.azure.com"
      and c_env["EGRESS_PROXY_ALLOWED_PORTS"] == "443" and c_env["ENABLE_VALIDATION"] == "true")
c_np = {n["metadata"]["name"]: n for n in kind(custom, "NetworkPolicy")}["restrict-egress-egress-proxy"]
check("the proxy NetworkPolicy follows allowedPorts", ("cidr:0.0.0.0/0", (443,)) in egress_peers(c_np))

no_proxy_docs = docs("no-proxy.yaml")
check("egressProxy.enabled=false renders no proxy", not [d for d in no_proxy_docs if "egress-proxy" in d["metadata"]["name"]])
np_egress = set(restrict_egress(no_proxy_docs))
check("egressProxy.enabled=false leaves the former internet clients unrestricted", np_egress == parsers | isolated)
np_workloads = {d["metadata"]["name"]: d for d in kind(no_proxy_docs, "Deployment")}
check("egressProxy.enabled=false sets no proxy variables",
      not any(e["name"] in ("HTTPS_PROXY", "VALIDATION_PROXY_URL") for d in np_workloads.values()
              for c in d["spec"]["template"]["spec"]["containers"] for e in c.get("env", [])))
gt = egress_peers(egress["gotenberg"])
check("gotenberg: no namespace-wide egress", ("*", ()) not in gt)
check("gotenberg: egress only to the resolver and otel-collector in the namespace",
      [p for p in gt if not p[0].startswith("ns:")] == [("nemesis-dns", (1053, 1053)), ("otel-collector", (4317,))])
check("gotenberg: the Dapr control plane only on its sidecar's ports (sentry, operator, scheduler)",
      [p for p in gt if p[0].startswith("ns:")] == [("ns:dapr-system", (6500, 50001, 50006))])
aw = egress_peers(egress["archive-worker"])
check(f"archive-worker: no internet, no proxy, no namespace-wide egress (got {aw})",
      not [p for p in aw if p[0].startswith("cidr:") or p[0] in ("*", "egress-proxy")])
check("archive-worker: Postgres only through pgbouncer, never RabbitMQ",
      not {"postgres", "rabbitmq"} & {p[0] for p in aw} and any(p[0] == "pgbouncer" for p in aw))
fw = egress_peers(egress["folder-watcher"])
check(f"folder-watcher: egress only to DNS, its sidecar's control plane, file-enrichment's sidecar and traces (got {fw})",
      sorted(fw) == sorted([("nemesis-dns", (1053, 1053)), ("ns:dapr-system", (6500, 50001, 50006)),
                            ("file-enrichment", (50002,)), ("otel-collector", (4317,))]))
check("minimal: no folder-watcher without the mounted folder",
      not [d for d in docs("minimal.yaml") if "folder-watcher" in d["metadata"]["name"]])
gt_dapr = next(r for r in egress["gotenberg"]["spec"]["egress"] for p in r["to"] if "namespaceSelector" in p)["to"][0]
check("gotenberg: the Dapr control plane rule selects only sentry, operator and the scheduler",
      gt_dapr["podSelector"]["matchExpressions"] == [{"key": "app", "operator": "In", "values": ["dapr-sentry", "dapr-operator", "dapr-scheduler-server"]}])

# toggles
off = docs("off.yaml")
check("networkPolicies.enabled=false renders no NetworkPolicy", not kind(off, "NetworkPolicy"))
no_egress = docs("no-egress.yaml")
check("egress.restrict=false drops only the egress policies (the DNS pinning and archive-worker's stay)",
      {n["metadata"]["name"] for n in kind(no_egress, "NetworkPolicy") if "Egress" in n["spec"]["policyTypes"]}
      == DNS_POLICIES | {f"restrict-egress-{a}" for a in isolated}
      and len(kind(no_egress, "NetworkPolicy")) == len(nps) - len(egress) + len(isolated))
minimal = docs("minimal.yaml")
min_names = {labels.get("app.kubernetes.io/name") for _, labels, _, _ in pod_specs(minimal)}
min_refs = set()
for n in kind(minimal, "NetworkPolicy"):
    for rule in n["spec"].get("ingress") or []:
        min_refs |= {(p["podSelector"].get("matchLabels") or {}).get("app.kubernetes.io/name") for p in rule.get("from", []) if "podSelector" in p and "namespaceSelector" not in p}
min_refs.discard(None)  # podSelector: {} (the internal resolver serves every pod)
check(f"minimal render names only rendered pods (unknown: {sorted(min_refs - min_names)})", min_refs <= min_names)
check("minimal render has no empty allow policy", all(n["spec"].get("ingress") for n in kind(minimal, "NetworkPolicy") if n["metadata"]["name"].startswith("allow-")))

extras = docs("extras.yaml")
x_edges = ingress_edges(extras)
check("extraIngressFrom reaches the routed services", allowed(x_edges, "web-api", "ns:{'matchLabels': {'team': 'edge'}}", 8000))
check("ingressController.namespaceSelector is honored", allowed(x_edges, "frontend", "traefik@traefik", 3000))
check("extraIngressFrom does not reach the data stores", not allowed(x_edges, "postgres", "ns:{'matchLabels': {'team': 'edge'}}", 5432))
x_egress = {a: egress_peers(n) for a, n in restrict_egress(extras).items()}
check("extraCidrs reach every restricted pod", all(("cidr:169.254.20.10/32", ()) in p for p in x_egress.values()))
check("per-app extraRules apply only to that app",
      ("cidr:0.0.0.0/0", (443,)) in x_egress["titus-scanner"]
      and all(("cidr:0.0.0.0/0", (443,)) not in p for a, p in x_egress.items() if a != "titus-scanner"))

# --- ServiceAccounts and RBAC ---
for name in ("all.yaml", "minimal.yaml"):
    rendered = docs(name)
    roles = kind(rendered, "Role") + kind(rendered, "ClusterRole")
    secret_rules = [r for role in roles for r in role.get("rules", []) if "secrets" in r.get("resources", []) or "*" in r.get("resources", [])]
    check(f"{name}: no Role grants list/watch on secrets", not any({"list", "watch", "*"} & set(r["verbs"]) for r in secret_rules))
    check(f"{name}: every Role touching secrets names them (resourceNames)", all(r.get("resourceNames") for r in secret_rules))
    check(f"{name}: dapr-secret-reader is gone", not [r for r in roles if r["metadata"]["name"] == "dapr-secret-reader"])
    bindings = kind(rendered, "RoleBinding") + kind(rendered, "ClusterRoleBinding")
    check(f"{name}: nothing is bound to the default ServiceAccount",
          not any(s.get("kind") == "ServiceAccount" and s.get("name") == "default" for b in bindings for s in b.get("subjects", [])))
    sas = {d["metadata"]["name"]: d for d in kind(rendered, "ServiceAccount")}
    for pname, labels, ann, spec in pod_specs(rendered):
        app = labels.get("app.kubernetes.io/name", pname)
        sa = spec.get("serviceAccountName", "default")
        if app == "prometheus":
            check("prometheus keeps its token for pod discovery", sa == "prometheus" and spec.get("automountServiceAccountToken") is not False)
            continue
        if app == "nemesis-dns":
            check("the internal resolver mounts its token (kubernetes plugin watches)", sa == "nemesis-dns" and spec.get("automountServiceAccountToken") is True)
            continue
        check(f"{name}: {app} mounts no ServiceAccount token", spec.get("automountServiceAccountToken") is False)
        check(f"{name}: {app} ServiceAccount exists", sa == "default" or sa in sas)
        if ann.get("dapr.io/enabled") == "true":
            check(f"{name}: {app} (Dapr) runs as its own ServiceAccount", sa == app)
            check(f"{name}: {app} sidecar has the built-in Kubernetes secret store disabled",
                  ann.get("dapr.io/disable-builtin-k8s-secret-store") == "true")
    check(f"{name}: Nemesis ServiceAccounts mount no token",
          all(s.get("automountServiceAccountToken") is False for n, s in sas.items() if n != "prometheus"))
    bound = {s["name"] for b in bindings for s in b.get("subjects", [])}
    check(f"{name}: only prometheus and the internal resolver have RBAC", bound <= {"prometheus", "nemesis-dns"})

if failures:
    print(f"{failures} check(s) failed")
    sys.exit(1)
print("All checks passed")
EOF
