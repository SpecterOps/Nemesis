#!/usr/bin/env bash
# Render-time checks for NetworkPolicies, ServiceAccounts and RBAC. Requires helm and python3 with PyYAML.
# Run: ./k8s/helm/tests/test_network_rbac_render.sh
set -euo pipefail

CHART="$(cd "$(dirname "${BASH_SOURCE[0]}")/../nemesis" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

LOGIN='n:$apr1$abcdefgh$AbCdEfGhIjKlMnOpQrStUv'
render() { # render OUTFILE [helm args...]
  local out=$1
  shift
  helm template nemesis "$CHART" --set-string "credentials.basicAuthUsers=$LOGIN" "$@" > "$out"
}
ALL=(--set llm.enabled=true --set jupyter.enabled=true --set monitoring.enabled=true)

render "$TMP/all.yaml" "${ALL[@]}"
render "$TMP/minimal.yaml" --set monitoring.enabled=false
render "$TMP/off.yaml" "${ALL[@]}" --set networkPolicies.enabled=false
render "$TMP/no-egress.yaml" "${ALL[@]}" --set networkPolicies.egress.restrict=false
render "$TMP/extras.yaml" "${ALL[@]}" \
  --set 'networkPolicies.extraIngressFrom[0].namespaceSelector.matchLabels.team=edge' \
  --set 'networkPolicies.egress.extraCidrs[0]=169.254.20.10/32' \
  --set 'networkPolicies.egress.extraRules.titusScanner[0].to[0].ipBlock.cidr=0.0.0.0/0' \
  --set 'networkPolicies.egress.extraRules.titusScanner[0].ports[0].port=443' \
  --set 'networkPolicies.ingressController.namespaceSelector.matchLabels.kubernetes\.io/metadata\.name=traefik'

python3 - "$TMP" <<'EOF'
import sys
from pathlib import Path

import yaml

tmp = Path(sys.argv[1])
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
    ("rabbitmq", TRAEFIK, 15672), ("grafana", TRAEFIK, 3000), ("prometheus", TRAEFIK, 9090),
    ("jaeger", TRAEFIK, 16686), ("jupyter", TRAEFIK, 8888), ("litellm", TRAEFIK, 4000),
    ("phoenix", TRAEFIK, 6006), ("agents", TRAEFIK, 5000),
    # data stores
    ("pgbouncer", "web-api", 5432), ("pgbouncer", "file-enrichment", 5432), ("pgbouncer", "hasura", 5432),
    ("pgbouncer", "titus-scanner", 5432), ("pgbouncer", "agents", 5432), ("pgbouncer", "housekeeping", 5432),
    ("postgres", "pgbouncer", 5432), ("postgres", "litellm", 5432), ("postgres", "phoenix", 5432),
    ("postgres", "grafana", 5432), ("postgres", "postgres-exporter", 5432), ("postgres", "agents", 5432),
    ("rabbitmq", "file-enrichment", 5672), ("rabbitmq", "web-api", 5672), ("rabbitmq", "dotnet-service", 5672),
    ("rabbitmq", "titus-scanner", 5672), ("rabbitmq", "document-conversion", 5672), ("rabbitmq", "alerting", 5672),
    ("rabbitmq", KEDA, 5672), ("rabbitmq", "web-api", 15672), ("rabbitmq", "prometheus", 15692),
    ("seaweedfs", "file-enrichment", 8333), ("seaweedfs", "web-api", 8333), ("seaweedfs", "titus-scanner", 8333),
    ("seaweedfs", "dotnet-service", 8333), ("seaweedfs", "loki", 8333), ("seaweedfs", "seaweedfs-init", 8333),
    ("seaweedfs", "housekeeping", 8333), ("seaweedfs", "prometheus", 9324),
    ("hasura", "alerting", 8080), ("hasura", "agents", 8080), ("hasura", "jupyter", 8080),
    # Dapr service invocation (internal gRPC)
    ("file-enrichment", "web-api", 50002), ("housekeeping", "web-api", 50002), ("alerting", "web-api", 50002),
    ("agents", "web-api", 50002), ("agents", "alerting", 50002), ("agents", "file-enrichment", 50002),
    ("gotenberg", "web-api", 50002), ("gotenberg", "file-enrichment", 50002),
    ("gotenberg", "document-conversion", 50002), ("gotenberg", "agents", 50002),
    ("file-enrichment", "file-enrichment", 50002), ("document-conversion", "document-conversion", 50002),
    # observability
    ("file-enrichment", "prometheus", 9090), ("gotenberg", "prometheus", 9464), ("file-enrichment", "prometheus", 8001),
    ("otel-collector", "file-enrichment", 4317), ("otel-collector", "gotenberg", 4317), ("jaeger", "otel-collector", 4317),
    ("loki", "alloy", 3100), ("loki", "grafana", 3100), ("prometheus", "grafana", 9090),
    ("node-exporter", "prometheus", 9100), ("postgres-exporter", "prometheus", 9187), ("litellm", "agents", 4000),
]
for target, src, port in expected:
    check(f"allows {src} -> {target}:{port}", allowed(edges, target, src, port))

forbidden = [
    ("postgres", "jupyter", 5432), ("pgbouncer", "jupyter", 5432), ("pgbouncer", "gotenberg", 5432),
    ("rabbitmq", "jupyter", 5672), ("rabbitmq", "gotenberg", 5672), ("seaweedfs", "jupyter", 8333),
    ("seaweedfs", "gotenberg", 8333), ("seaweedfs", "web-api", 9333), ("seaweedfs", "web-api", 8080),
    ("seaweedfs", "web-api", 8888), ("hasura", "file-enrichment", 8080), ("hasura", "gotenberg", 8080),
    ("web-api", "jupyter", 8000), ("file-enrichment", "jupyter", 50002), ("web-api", "gotenberg", 50002),
    ("file-enrichment", "web-api", 8001), ("litellm", "file-enrichment", 4000), ("postgres", TRAEFIK, 5432),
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

# egress
egress = {n["spec"]["podSelector"]["matchLabels"]["app.kubernetes.io/name"]: n for n in nps if "Egress" in n["spec"]["policyTypes"]}
parsers = {"file-enrichment", "document-conversion", "titus-scanner", "dotnet-service", "gotenberg"}
check("egress is restricted for every parser pod", set(egress) == parsers)


def egress_peers(np):
    return [(peer_name(p), tuple(sorted(x["port"] for x in r.get("ports", [])))) for r in np["spec"]["egress"] for p in r["to"]]


for app in sorted(parsers):
    peers = egress_peers(egress[app])
    check(f"{app}: egress allows DNS", ("ns:kube-system", (53, 53)) in peers)
    check(f"{app}: egress allows the Dapr control plane", ("ns:dapr-system", ()) in peers)
    check(f"{app}: no internet or ipBlock egress by default", not any(n.startswith("cidr:") for n, _ in peers))
for app in sorted(parsers - {"gotenberg"}):
    check(f"{app}: egress allows this namespace", ("*", ()) in egress_peers(egress[app]))
gt = egress_peers(egress["gotenberg"])
check("gotenberg: no namespace-wide egress", ("*", ()) not in gt)
check("gotenberg: egress only to otel-collector in the namespace", [p for p in gt if not p[0].startswith("ns:")] == [("otel-collector", (4317,))])

# toggles
off = docs("off.yaml")
check("networkPolicies.enabled=false renders no NetworkPolicy", not kind(off, "NetworkPolicy"))
no_egress = docs("no-egress.yaml")
check("egress.restrict=false drops only the egress policies",
      not [n for n in kind(no_egress, "NetworkPolicy") if "Egress" in n["spec"]["policyTypes"]]
      and len(kind(no_egress, "NetworkPolicy")) == len(nps) - len(parsers))
minimal = docs("minimal.yaml")
min_names = {labels.get("app.kubernetes.io/name") for _, labels, _, _ in pod_specs(minimal)}
min_refs = set()
for n in kind(minimal, "NetworkPolicy"):
    for rule in n["spec"].get("ingress") or []:
        min_refs |= {(p["podSelector"].get("matchLabels") or {}).get("app.kubernetes.io/name") for p in rule.get("from", []) if "podSelector" in p and "namespaceSelector" not in p}
check(f"minimal render names only rendered pods (unknown: {sorted(min_refs - min_names)})", min_refs <= min_names)
check("minimal render has no empty allow policy", all(n["spec"].get("ingress") for n in kind(minimal, "NetworkPolicy") if n["metadata"]["name"].startswith("allow-")))

extras = docs("extras.yaml")
x_edges = ingress_edges(extras)
check("extraIngressFrom reaches the routed services", allowed(x_edges, "web-api", "ns:{'matchLabels': {'team': 'edge'}}", 8000))
check("ingressController.namespaceSelector is honored", allowed(x_edges, "frontend", "traefik@traefik", 3000))
check("extraIngressFrom does not reach the data stores", not allowed(x_edges, "postgres", "ns:{'matchLabels': {'team': 'edge'}}", 5432))
x_egress = {n["spec"]["podSelector"]["matchLabels"]["app.kubernetes.io/name"]: egress_peers(n) for n in kind(extras, "NetworkPolicy") if "Egress" in n["spec"]["policyTypes"]}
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
        check(f"{name}: {app} mounts no ServiceAccount token", spec.get("automountServiceAccountToken") is False)
        check(f"{name}: {app} ServiceAccount exists", sa == "default" or sa in sas)
        if ann.get("dapr.io/enabled") == "true":
            check(f"{name}: {app} (Dapr) runs as its own ServiceAccount", sa == app)
            check(f"{name}: {app} sidecar has the built-in Kubernetes secret store disabled",
                  ann.get("dapr.io/disable-builtin-k8s-secret-store") == "true")
    check(f"{name}: Nemesis ServiceAccounts mount no token",
          all(s.get("automountServiceAccountToken") is False for n, s in sas.items() if n != "prometheus"))
    bound = {s["name"] for b in bindings for s in b.get("subjects", [])}
    check(f"{name}: only prometheus has RBAC", bound <= {"prometheus"})

if failures:
    print(f"{failures} check(s) failed")
    sys.exit(1)
print("All checks passed")
EOF
