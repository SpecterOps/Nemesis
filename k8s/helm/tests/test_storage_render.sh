#!/usr/bin/env bash
# Render-time checks for the object store (storage.backend): the bundled SeaweedFS, or an external S3-compatible store
# reached through the egress proxy's storage listener. Requires helm and python3 with PyYAML.
# Run: ./k8s/helm/tests/test_storage_render.sh
set -euo pipefail

CHART="$(cd "$(dirname "${BASH_SOURCE[0]}")/../nemesis" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

render() { # render OUTFILE [helm args...]
  local out=$1
  shift
  helm template nemesis "$CHART" "$@" > "$out"
}
ALL=(--set llm.enabled=true --set monitoring.enabled=true)
EXTERNAL=(--set storage.backend=s3 --set-string credentials.s3.accessKey=ak --set-string credentials.s3.secretKey=sk)

render "$TMP/bundled.yaml" "${ALL[@]}"
render "$TMP/lan.yaml" "${ALL[@]}" "${EXTERNAL[@]}" --set storage.s3.endpoint=http://10.0.0.5:9000 \
  --set storage.s3.bucket=nemesis --set storage.s3.region=eu-west-1
render "$TMP/aws.yaml" "${ALL[@]}" "${EXTERNAL[@]}" --set storage.s3.endpoint=https://s3.us-east-1.amazonaws.com
render "$TMP/custom.yaml" "${ALL[@]}" "${EXTERNAL[@]}" --set storage.s3.endpoint=http://minio1.corp.example:9000 \
  --set-string "egressProxy.allow.storage=minio1.corp.example\\,minio2.corp.example" --set 'egressProxy.storagePorts={9000,9001}'
# Renders that must fail, with their messages
fail_render() { # fail_render NAME [helm args...]
  local name=$1
  shift
  if render "$TMP/$name.yaml" "$@" 2> "$TMP/$name.err"; then echo "rendered" > "$TMP/$name.status"; else echo "failed" > "$TMP/$name.status"; fi
}
fail_render no-endpoint "${EXTERNAL[@]}"
fail_render bad-endpoint "${EXTERNAL[@]}" --set storage.s3.endpoint=s3.amazonaws.com
fail_render seaweedfs-endpoint "${EXTERNAL[@]}" --set storage.s3.endpoint=http://seaweedfs:8333
fail_render no-secret --set storage.backend=s3 --set storage.s3.endpoint=https://s3.example
fail_render bad-backend --set storage.backend=minio

python3 - "$TMP" "$CHART" <<'EOF'
import hashlib
import sys
from pathlib import Path

import yaml

tmp = Path(sys.argv[1])
chart = Path(sys.argv[2])
failures = 0


def check(desc, cond):
    global failures
    print(("ok   - " if cond else "FAIL - ") + desc)
    failures += not cond


def docs(name):
    return [d for d in yaml.safe_load_all((tmp / name).read_text()) if d]


def find(objs, kind, name):
    return next((d for d in objs if d["kind"] == kind and d["metadata"]["name"] == name), None)


def env(objs, workload):
    d = next(d for d in objs if d["kind"] in ("Deployment", "StatefulSet") and d["metadata"]["name"] == workload)
    out = {}
    for e in d["spec"]["template"]["spec"]["containers"][0].get("env", []):
        out[e["name"]] = e["value"] if "value" in e else "secret:" + e["valueFrom"]["secretKeyRef"]["key"]
    return out


S3_CLIENTS = ["web-api", "file-enrichment", "document-conversion", "titus-scanner", "dotnet-service",
              "decompiler-service", "housekeeping", "agents", "archive-worker"]

def proxy_ingress(objs):
    policy = find(objs, "NetworkPolicy", "allow-egress-proxy")
    rules = {}
    for rule in policy["spec"]["ingress"]:
        names = sorted(p["podSelector"]["matchLabels"]["app.kubernetes.io/name"] for p in rule["from"] if "podSelector" in p)
        for port in rule["ports"]:
            rules[port["port"]] = names
    return rules


def proxy_egress(objs):
    policy = find(objs, "NetworkPolicy", "restrict-egress-egress-proxy")
    return [(r["to"][0]["ipBlock"]["except"], sorted(p["port"] for p in r["ports"]))
            for r in policy["spec"]["egress"] if "ipBlock" in r["to"][0]]


# --- the bundled store (default) ---
bundled = docs("bundled.yaml")
seaweedfs = find(bundled, "StatefulSet", "seaweedfs")
check("bundled: SeaweedFS renders and creates its bucket itself (no init Job)",
      seaweedfs is not None and find(bundled, "Job", "seaweedfs-init") is None
      and {"name": "S3_BUCKET", "value": "files"} in seaweedfs["spec"]["template"]["spec"]["containers"][0]["env"]
      and "bucket-ready" in str(seaweedfs["spec"]["template"]["spec"]["containers"][0]["readinessProbe"]))
for app in S3_CLIENTS:
    e = env(bundled, app)
    check(f"bundled: {app} gets the bundled store, no proxy",
          (e["STORAGE_BACKEND"], e["S3_ENDPOINT"], e["S3_BUCKET"], e["S3_REGION"]) == ("seaweedfs", "http://seaweedfs:8333", "files", "us-east-1")
          and "S3_PROXY_URL" not in e)
check("bundled: the proxy has no storage destinations", env(bundled, "egress-proxy")["EGRESS_PROXY_STORAGE_ALLOW"] == "")
check("bundled: only the proxy clients reach the proxy", list(proxy_ingress(bundled)) == [3128])
check("bundled: the proxy's egress keeps the private ranges blocked", len(proxy_egress(bundled)) == 1)
seaweedfs_np = find(bundled, "NetworkPolicy", "allow-seaweedfs")
check("bundled: the S3 clients reach SeaweedFS",
      seaweedfs_np is not None and "seaweedfs-init" not in str(seaweedfs_np) and "dotnet-service" in str(seaweedfs_np))
check("bundled: prometheus scrapes SeaweedFS", "seaweedfs:9324" in str(find(bundled, "ConfigMap", "prometheus-config")))

# Each service's own identity: its keys in its environment, derived as the entrypoint (and the start scripts) do
IDENTITY = {"web-api": "web-api", "file-enrichment": "file-enrichment", "document-conversion": "document-conversion",
            "titus-scanner": "titus", "dotnet-service": "dotnet", "decompiler-service": "decompiler",
            "housekeeping": "housekeeping", "agents": "agents", "archive-worker": "archive-worker"}
keys = find(bundled, "Secret", "nemesis-secrets")["stringData"]
master = keys["S3_SECRET_KEY"]
for app, identity in IDENTITY.items():
    suffix = identity.upper().replace("-", "_")
    e = env(bundled, app)
    check(f"bundled: {app} gets its own S3 keys",
          (e["S3_ACCESS_KEY"], e["S3_SECRET_KEY"]) == (f"secret:S3_ACCESS_KEY_{suffix}", f"secret:S3_SECRET_KEY_{suffix}"))
    check(f"bundled: {app}'s keys are its identity's",
          keys[f"S3_ACCESS_KEY_{suffix}"] == f"nemesis-{identity}"
          and keys[f"S3_SECRET_KEY_{suffix}"] == hashlib.sha256(f"{identity}:{master}".encode()).hexdigest())
check("bundled: no app gets the admin keys",
      not [d for d in bundled if d["kind"] in ("Deployment", "StatefulSet")
           and {"secret:S3_ACCESS_KEY", "secret:S3_SECRET_KEY"} & set(env(bundled, d["metadata"]["name"]).values())
           and d["metadata"]["name"] != "seaweedfs"])
sw = find(bundled, "StatefulSet", "seaweedfs")["spec"]["template"]["spec"]["containers"][0]
args = dict(a.split("=", 1) if "=" in a else (a, "") for a in sw["args"][1:])
check("bundled: SeaweedFS's master, volume and filer listen on loopback",
      args.get("-ip") == args.get("-ip.bind") == "127.0.0.1")
check("bundled: only S3 and the metrics listen on the pod network",
      args.get("-s3.ip.bind") == args.get("-metricsIp") == "0.0.0.0"
      and args.get("-s3.port.iceberg") == args.get("-s3.port.lance") == "0")
check("bundled: the SeaweedFS Service exposes S3 and the metrics only",
      sorted(port["port"] for port in find(bundled, "Service", "seaweedfs")["spec"]["ports"]) == [8333, 9324])
entrypoint = find(bundled, "ConfigMap", "seaweedfs-entrypoint")["data"]["entrypoint.sh"]
check("bundled: SeaweedFS's entrypoint is the compose one",
      entrypoint.rstrip("\n") == (chart.parents[2] / "infra/seaweedfs/entrypoint.sh").read_text().rstrip("\n")
      and (chart / "files/seaweedfs-entrypoint.sh").read_text() == (chart.parents[2] / "infra/seaweedfs/entrypoint.sh").read_text())
check("bundled: SeaweedFS scopes the identities to the bucket", {"name": "S3_BUCKET", "value": "files"} in sw["env"])

# --- an external store on the LAN ---
lan = docs("lan.yaml")
check("lan: no SeaweedFS objects", not [d for d in lan if "seaweedfs" in d["metadata"]["name"] and d["kind"] != "ConfigMap"])
check("lan: no SeaweedFS NetworkPolicy", find(lan, "NetworkPolicy", "allow-seaweedfs") is None)
check("lan: prometheus doesn't scrape SeaweedFS", "seaweedfs:9324" not in str(find(lan, "ConfigMap", "prometheus-config")))
for app in S3_CLIENTS:
    e = env(lan, app)
    check(f"lan: {app} reaches the store through the proxy",
          (e["STORAGE_BACKEND"], e["S3_ENDPOINT"], e["S3_BUCKET"], e["S3_REGION"], e["S3_PROXY_URL"])
          == ("s3", "http://10.0.0.5:9000", "nemesis", "eu-west-1", "secret:storage-url"))
lan_keys = find(lan, "Secret", "nemesis-secrets")["stringData"]
check("lan: every service uses the external store's own keys",
      all(lan_keys[f"S3_ACCESS_KEY_{i.upper().replace('-', '_')}"] == "ak"
          and lan_keys[f"S3_SECRET_KEY_{i.upper().replace('-', '_')}"] == "sk" for i in IDENTITY.values()))
secret = find(lan, "Secret", "nemesis-egress-proxy")["stringData"]
check("lan: the storage URL is the proxy's storage listener", secret["storage-url"].startswith("http://storage:")
      and secret["storage-url"].endswith("@egress-proxy:3129"))
p = env(lan, "egress-proxy")
check("lan: the storage user may reach the endpoint's host and port",
      (p["EGRESS_PROXY_STORAGE_ALLOW"], p["EGRESS_PROXY_STORAGE_PORTS"], p["EGRESS_PROXY_STORAGE_PORT"]) == ("10.0.0.5", "9000", "3129"))
service = find(lan, "Service", "egress-proxy")
check("lan: the proxy Service exposes the storage listener", 3129 in [port["port"] for port in service["spec"]["ports"]])
ingress = proxy_ingress(lan)
check("lan: every S3 client (and only they) reaches the storage listener", ingress.get(3129) == sorted(S3_CLIENTS))
check("lan: the other proxy clients keep 3128", "alerting" in ingress[3128] and "file-enrichment" not in ingress[3128])
egress = proxy_egress(lan)
check("lan: the proxy may reach private addresses only on the storage ports",
      len(egress) == 2 and "10.0.0.0/8" in egress[0][0] and egress[1][1] == [9000] and "10.0.0.0/8" not in egress[1][0]
      and {"127.0.0.0/8", "169.254.0.0/16"} <= set(egress[1][0]))
loki = find(lan, "ConfigMap", "loki-config")["data"]["local-config.yaml"]
check("lan: Loki keeps its logs on its own volume", "object_store: filesystem" in loki and "seaweedfs" not in loki
      and "S3_ACCESS_KEY" not in env(lan, "loki"))

# --- AWS (https, default port) and explicit destinations ---
aws = env(docs("aws.yaml"), "egress-proxy")
check("aws: https without a port allows 443 on the endpoint's host and the bucket's virtual host",
      (aws["EGRESS_PROXY_STORAGE_ALLOW"], aws["EGRESS_PROXY_STORAGE_PORTS"])
      == ("s3.us-east-1.amazonaws.com,files.s3.us-east-1.amazonaws.com", "443"))
custom = env(docs("custom.yaml"), "egress-proxy")
check("custom: egressProxy.allow.storage and storagePorts win",
      (custom["EGRESS_PROXY_STORAGE_ALLOW"], custom["EGRESS_PROXY_STORAGE_PORTS"]) == ("minio1.corp.example,minio2.corp.example", "9000,9001"))

# --- renders that fail ---
for name, message in [
    ("no-endpoint", "storage.s3.endpoint is required for storage.backend=s3"),
    ("bad-endpoint", "storage.s3.endpoint must be an http:// or https:// URL"),
    ("seaweedfs-endpoint", "storage.backend=s3 is an external store"),
    ("no-secret", "credentials.s3.secretKey (the external store's secret key) is required"),
    ("bad-backend", 'storage.backend must be seaweedfs or s3, got "minio"'),
]:
    check(f"{name}: the render fails naming the setting",
          (tmp / f"{name}.status").read_text().strip() == "failed" and message in (tmp / f"{name}.err").read_text())

if failures:
    print(f"{failures} check(s) failed")
    sys.exit(1)
print("All checks passed")
EOF
