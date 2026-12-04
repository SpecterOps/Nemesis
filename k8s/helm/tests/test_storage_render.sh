#!/usr/bin/env bash
# Render-time checks for the object store (storage.backend): the bundled SeaweedFS, or an external S3-compatible store
# reached through the egress proxy's storage listener. Requires helm and python3 with PyYAML.
# Run: ./k8s/helm/tests/test_storage_render.sh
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

python3 - "$TMP" <<'EOF'
import sys
from pathlib import Path

import yaml

tmp = Path(sys.argv[1])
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
              "decompiler-service", "housekeeping", "agents"]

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
check("bundled: SeaweedFS and its bucket Job render",
      find(bundled, "StatefulSet", "seaweedfs") and find(bundled, "Job", "seaweedfs-init"))
check("bundled: the init Job creates storage.s3.bucket only",
      "s3://files " in str(find(bundled, "Job", "seaweedfs-init")) and "loki-data" not in str(find(bundled, "Job", "seaweedfs-init")))
for app in S3_CLIENTS:
    e = env(bundled, app)
    check(f"bundled: {app} gets the bundled store, no proxy",
          (e["STORAGE_BACKEND"], e["S3_ENDPOINT"], e["S3_BUCKET"], e["S3_REGION"]) == ("seaweedfs", "http://seaweedfs:8333", "files", "us-east-1")
          and "S3_PROXY_URL" not in e)
check("bundled: the proxy has no storage destinations", env(bundled, "egress-proxy")["EGRESS_PROXY_STORAGE_ALLOW"] == "")
check("bundled: only the proxy clients reach the proxy", list(proxy_ingress(bundled)) == [3128])
check("bundled: the proxy's egress keeps the private ranges blocked", len(proxy_egress(bundled)) == 1)
seaweedfs_np = find(bundled, "NetworkPolicy", "allow-seaweedfs")
check("bundled: the S3 clients (and the bucket Job) reach SeaweedFS",
      seaweedfs_np is not None and "seaweedfs-init" in str(seaweedfs_np) and "dotnet-service" in str(seaweedfs_np))
check("bundled: prometheus scrapes SeaweedFS", "seaweedfs:9324" in str(find(bundled, "ConfigMap", "prometheus-config")))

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
check("aws: https without a port allows 443 on the endpoint's host",
      (aws["EGRESS_PROXY_STORAGE_ALLOW"], aws["EGRESS_PROXY_STORAGE_PORTS"]) == ("s3.us-east-1.amazonaws.com", "443"))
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
