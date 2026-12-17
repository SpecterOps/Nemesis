#!/usr/bin/env bash
# Render-time checks for the internal DNS resolver (templates/infra/internal-dns.yaml): it forwards nothing upstream,
# every pod but the egress proxy uses it, and the NetworkPolicies send DNS only to it. Requires helm and python3 with
# PyYAML. Run: ./k8s/helm/tests/test_internal_dns_render.sh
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
render "$TMP/ip.yaml" "${ALL[@]}" --set internalDns.clusterIP=172.20.0.53 --set namespace=other \
  --set 'internalDns.apiServer.cidrs={10.0.0.1/32}'
render "$TMP/off.yaml" "${ALL[@]}" --set internalDns.enabled=false
render "$TMP/no-np.yaml" "${ALL[@]}" --set networkPolicies.enabled=false
render "$TMP/no-egress.yaml" "${ALL[@]}" --set networkPolicies.egress.restrict=false
render "$TMP/no-proxy.yaml" "${ALL[@]}" --set egressProxy.enabled=false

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


def find(objs, k, name):
    return next((d for d in objs if d["kind"] == k and d["metadata"]["name"] == name), None)


def pod_specs(objs):
    """{app name: pod spec} for every workload and bare Pod."""
    out = {}
    for d in objs:
        if d["kind"] in ("Deployment", "StatefulSet", "DaemonSet", "Job"):
            t = d["spec"]["template"]
            out[t["metadata"]["labels"]["app.kubernetes.io/name"]] = t["spec"]
        elif d["kind"] == "Pod":
            out[d["metadata"]["labels"]["app.kubernetes.io/name"]] = d["spec"]
    return out


def policies(objs):
    return {n["metadata"]["name"]: n for n in kind(objs, "NetworkPolicy")}


def dns_rules(np):
    """The egress rules of NP that allow port 53 or the resolver's port 1053."""
    return [r for r in np["spec"].get("egress", []) if any(p.get("port") in (53, 1053) for p in r.get("ports", []))]


RESOLVER = [{"podSelector": {"matchLabels": {"app.kubernetes.io/name": "nemesis-dns", "app.kubernetes.io/instance": "nemesis"}}}]
RESOLVER_PORTS = [{"protocol": "UDP", "port": 1053}, {"protocol": "TCP", "port": 1053}]

objs = docs("all.yaml")
corefile = find(objs, "ConfigMap", "nemesis-dns")["data"]["Corefile"]
words = corefile.split()

# --- the resolver ---
check("the Corefile forwards nothing upstream (no forward/grpc/proxy/etcd plugin)",
      not {"forward", "grpc", "proxy", "etcd", "route53", "clouddns", "azure"} & set(words))
check("the Corefile answers the cluster zones with the kubernetes plugin",
      "kubernetes cluster.local in-addr.arpa ip6.arpa {" in corefile)
check("the kubernetes plugin answers only the release namespace and dapr-system",
      "namespaces nemesis dapr-system\n" in corefile)
check("the kubernetes plugin has no pod records", "pods disabled" in corefile)
root = corefile[corefile.index(".:1053 {"):]
check("every other name is refused (acl block in the root zone)", "acl {\n        block\n    }" in root)
check("refused lookups are logged", "class denial error" in root)
check("it listens on an unprivileged port", "cluster.local:1053 in-addr.arpa:1053 ip6.arpa:1053 {" in corefile)

svc = find(objs, "Service", "nemesis-dns")
ip = svc["spec"]["clusterIP"]
check("its Service has a fixed ClusterIP (the fallback without cluster access)", ip == "10.43.0.53")
check("its Service maps port 53 to the resolver's port",
      sorted((p["protocol"], p["port"], p["targetPort"]) for p in svc["spec"]["ports"]) == [("TCP", 53, "dns-tcp"), ("UDP", 53, "dns")])
dep = find(objs, "Deployment", "nemesis-dns")["spec"]["template"]["spec"]
ctr = dep["containers"][0]
check("the resolver image is pinned", ctr["image"].startswith("coredns/coredns:1.13.1@sha256:"))
check("the resolver runs as non-root with RuntimeDefault seccomp",
      dep["securityContext"]["runAsNonRoot"] and dep["securityContext"]["runAsUser"] == 65532
      and dep["securityContext"]["seccompProfile"] == {"type": "RuntimeDefault"})
check("the resolver has a read-only root filesystem, no privilege escalation, only the binary's file capability",
      ctr["securityContext"] == {"readOnlyRootFilesystem": True, "allowPrivilegeEscalation": False,
                                 "capabilities": {"drop": ["ALL"], "add": ["NET_BIND_SERVICE"]}})
check("the resolver itself does not use cluster-first DNS", dep["dnsPolicy"] == "Default" and "dnsConfig" not in dep)
role = find(objs, "ClusterRole", "nemesis-nemesis-dns")
check("its ClusterRole only lists/watches services, namespaces and endpointslices",
      role["rules"] == [{"apiGroups": [""], "resources": ["services", "namespaces"], "verbs": ["list", "watch"]},
                        {"apiGroups": ["discovery.k8s.io"], "resources": ["endpointslices"], "verbs": ["list", "watch"]}])
binding = find(objs, "ClusterRoleBinding", "nemesis-nemesis-dns")
check("its ClusterRoleBinding binds only the resolver's ServiceAccount",
      binding["subjects"] == [{"kind": "ServiceAccount", "name": "nemesis-dns", "namespace": "nemesis"}]
      and binding["roleRef"]["name"] == "nemesis-nemesis-dns")

# --- pod DNS ---
SEARCHES = ["nemesis.svc.cluster.local", "svc.cluster.local", "cluster.local"]
for name in ("all.yaml", "minimal.yaml", "no-np.yaml", "no-proxy.yaml"):
    pods = pod_specs(docs(name))
    for app, spec in sorted(pods.items()):
        if app in ("egress-proxy", "nemesis-dns"):
            continue
        check(f"{name}: {app} resolves through the internal resolver only",
              spec.get("dnsPolicy") == "None"
              and spec.get("dnsConfig") == {"nameservers": [ip], "searches": SEARCHES, "options": [{"name": "ndots", "value": "5"}]})
pods = pod_specs(objs)
check("every pod of the full render is covered", len(pods) > 25)
check("the egress proxy keeps the cluster DNS (it resolves the allowed destinations)",
      "dnsPolicy" not in pods["egress-proxy"] and "dnsConfig" not in pods["egress-proxy"])

custom = docs("ip.yaml")
c_pods = pod_specs(custom)
check("internalDns.clusterIP sets the Service address", find(custom, "Service", "nemesis-dns")["spec"]["clusterIP"] == "172.20.0.53")
check("internalDns.clusterIP is every pod's nameserver",
      all(s["dnsConfig"]["nameservers"] == ["172.20.0.53"] for a, s in c_pods.items() if a not in ("egress-proxy", "nemesis-dns")))
check("the search domains follow the namespace",
      c_pods["web-api"]["dnsConfig"]["searches"][0] == "other.svc.cluster.local"
      and "namespaces other dapr-system\n" in find(custom, "ConfigMap", "nemesis-dns")["data"]["Corefile"])
check("internalDns.apiServer.cidrs narrows the resolver's egress",
      [p["ipBlock"]["cidr"] for r in policies(custom)["allow-nemesis-dns"]["spec"]["egress"] for p in r["to"]] == ["10.0.0.1/32"])

# --- NetworkPolicies ---
nps = policies(objs)
restricted = {n["spec"]["podSelector"]["matchLabels"]["app.kubernetes.io/name"]: n for k, n in nps.items() if k.startswith("restrict-egress-")}
for app, np in sorted(restricted.items()):
    rules = dns_rules(np)
    if app == "egress-proxy":
        check("egress-proxy: DNS to kube-dns",
              len(rules) == 1 and rules[0]["to"][0]["podSelector"] == {"matchLabels": {"k8s-app": "kube-dns"}}
              and rules[0]["to"][0]["namespaceSelector"] == {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}})
    else:
        check(f"{app}: DNS only to the internal resolver", rules == [{"to": RESOLVER, "ports": RESOLVER_PORTS}])
kube_dns_clients = {app for app, np in restricted.items()
                    for r in np["spec"]["egress"] for p in r.get("to", []) if "namespaceSelector" in p
                    and p["namespaceSelector"].get("matchLabels", {}).get("kubernetes.io/metadata.name") == "kube-system"}
check("only the egress proxy may reach kube-system (kube-dns)", kube_dns_clients == {"egress-proxy"})

allow = nps["allow-nemesis-dns"]["spec"]
check("the resolver accepts DNS from every pod in the namespace, on its port only",
      allow["ingress"] == [{"from": [{"podSelector": {}}], "ports": RESOLVER_PORTS}])
check("the resolver reaches only the API server ports",
      allow["policyTypes"] == ["Ingress", "Egress"] and len(allow["egress"]) == 1
      and sorted(p["port"] for p in allow["egress"][0]["ports"]) == [443, 6443])

pin = nps["restrict-dns-egress"]["spec"]
(expr,) = pin["podSelector"]["matchExpressions"]
check("the DNS pinning policy selects every pod without a restrict-egress policy",
      expr["key"] == "app.kubernetes.io/name" and expr["operator"] == "NotIn"
      and set(expr["values"]) == set(restricted) | {"nemesis-dns"})
dns_rule, other = pin["egress"]
check("pinned pods send DNS only to the resolver", dns_rule == {"to": RESOLVER, "ports": RESOLVER_PORTS})
ranges = sorted((p["protocol"], p["port"], p["endPort"]) for p in other["ports"])
check("pinned pods reach anything else on every port but 53",
      "to" not in other and ranges == [("TCP", 1, 52), ("TCP", 54, 65535), ("UDP", 1, 52), ("UDP", 54, 65535)])

no_egress = policies(docs("no-egress.yaml"))
ne_pin = no_egress["restrict-dns-egress"]["spec"]["podSelector"]["matchExpressions"][0]["values"]
# archive-worker and folder-watcher keep their own egress policies (they pin DNS themselves) even with
# egress.restrict=false
check("egress.restrict=false: the pinning policy covers every pod but the proxy, the resolver, archive-worker and "
      "folder-watcher", sorted(ne_pin) == ["archive-worker", "egress-proxy", "folder-watcher", "nemesis-dns"])
no_proxy = policies(docs("no-proxy.yaml"))
check("egressProxy.enabled=false: the former internet clients are pinned too",
      not {"alerting", "litellm", "phoenix", "agents"} & set(no_proxy["restrict-dns-egress"]["spec"]["podSelector"]["matchExpressions"][0]["values"]))
check("networkPolicies.enabled=false renders the resolver without policies",
      not kind(docs("no-np.yaml"), "NetworkPolicy") and find(docs("no-np.yaml"), "Deployment", "nemesis-dns"))

# --- internalDns.enabled=false restores the cluster DNS ---
off = docs("off.yaml")
check("disabled: no resolver objects", not [d for d in off if "nemesis-dns" in d["metadata"]["name"]])
check("disabled: no pod overrides its DNS", not any("dnsPolicy" in s or "dnsConfig" in s for s in pod_specs(off).values()))
off_nps = policies(off)
check("disabled: no DNS pinning policy", "restrict-dns-egress" not in off_nps and "allow-nemesis-dns" not in off_nps)
check("disabled: restricted pods send DNS to kube-dns again",
      all(dns_rules(n)[0]["to"][0].get("podSelector") == {"matchLabels": {"k8s-app": "kube-dns"}}
          and [p["port"] for p in dns_rules(n)[0]["ports"]] == [53, 53]
          for k, n in off_nps.items() if k.startswith("restrict-egress-")))

if failures:
    print(f"{failures} check(s) failed")
    sys.exit(1)
print("All checks passed")
EOF
