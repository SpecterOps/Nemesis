#!/usr/bin/env bash
# Render-time security checks for the Nemesis Helm chart. Requires helm and python3 with PyYAML.
# Run: ./k8s/helm/tests/test_security_render.sh
set -euo pipefail

CHART="$(cd "$(dirname "${BASH_SOURCE[0]}")/../nemesis" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

render() { # render OUTFILE [helm args...]
  local out=$1
  shift
  helm template nemesis "$CHART" --set llm.enabled=true --set monitoring.enabled=true "$@" > "$out"
}

render "$TMP/default.yaml"
# The plain chart (no optional stacks) renders without any setting
helm template nemesis "$CHART" > "$TMP/minimal.yaml"
render "$TMP/explicit.yaml" --set credentials.litellm.adminPassword=custom --set credentials.litellm.saltKey=sk-salt
render "$TMP/legacy.yaml" --set llm.litellm.env.litellmAdminPassword=legacy
render "$TMP/hosted.yaml" --set ingress.host=nemesis.example
# Credentials with every character that breaks YAML quoting or URL parsing
QUOTED_PG='pa"ss w@rd:/#%?&+\\'
QUOTED_DB=()
for role in api alerting web enrichment conversion decompiler housekeeping agents hasura litellm phoenix dapr exporter pgbouncer; do
  QUOTED_DB+=(--set-string "credentials.${role}DbPassword=${QUOTED_PG}")
done
render "$TMP/quoted.yaml" --set-string "credentials.postgres.password=${QUOTED_PG}" "${QUOTED_DB[@]}" \
  --set-string 'credentials.rabbitmq.password=r@bbit:/#%"+ x' \
  --set-string 'credentials.kedaDbPassword=k3d@:/#%"+ a'

python3 - "$TMP" "$(cd "$CHART/../../.." && pwd)" <<'EOF'
import sys
from pathlib import Path

import json
import re
from urllib.parse import unquote, urlsplit

import yaml

tmp = Path(sys.argv[1])
failures = 0


def check(desc, cond):
    global failures
    print(("ok   - " if cond else "FAIL - ") + desc)
    failures += 0 if cond else 1


def docs(name):
    return [d for d in yaml.safe_load_all((tmp / name).read_text()) if d]


def find(objs, kind, name):
    return next(d for d in objs if d["kind"] == kind and d["metadata"]["name"] == name)


def container_env(deploy, container):
    c = next(c for c in deploy["spec"]["template"]["spec"]["containers"] if c["name"] == container)
    return {e["name"]: e for e in c.get("env", [])}


def secret_ref(env, name):
    return env[name].get("valueFrom", {}).get("secretKeyRef", {})


default = docs("default.yaml")
secrets = find(default, "Secret", "nemesis-secrets")["stringData"]

# --- NEM-SEC-005: LiteLLM keys ---
master, salt = secrets["LITELLM_MASTER_KEY"], secrets["LITELLM_SALT_KEY"]
check("LiteLLM master key is generated, not the public default", master.startswith("sk-") and master != "sk-admin123")
check("LiteLLM master key is long", len(master) >= 40)
check("LiteLLM salt is generated and differs from the master key", salt.startswith("sk-") and salt != master)
check("no admin123 anywhere in rendered output", "admin123" not in (tmp / "default.yaml").read_text())

litellm_env = container_env(find(default, "Deployment", "litellm"), "litellm")
check("litellm reads master key from the secret", secret_ref(litellm_env, "LITELLM_MASTER_KEY").get("key") == "LITELLM_MASTER_KEY")
check("litellm reads salt from the secret", secret_ref(litellm_env, "LITELLM_SALT_KEY").get("key") == "LITELLM_SALT_KEY")
check("LiteLLM receives a base URL without a trailing slash", not litellm_env["PROXY_BASE_URL"]["value"].endswith("/"))
phoenix_env = container_env(find(default, "Deployment", "phoenix"), "phoenix")
check("Phoenix uses the ingress operations sign-in", phoenix_env["PHOENIX_ENABLE_AUTH"]["value"] == "false")
agents_env = container_env(find(default, "Deployment", "agents"), "agents")
check("agents reads the same master key", secret_ref(agents_env, "LITELLM_ADMIN_KEY").get("key") == "LITELLM_MASTER_KEY")

explicit = find(docs("explicit.yaml"), "Secret", "nemesis-secrets")["stringData"]
check("explicit adminPassword is used", explicit["LITELLM_MASTER_KEY"] == "sk-custom")
check("explicit saltKey is used", explicit["LITELLM_SALT_KEY"] == "sk-salt")
legacy = find(docs("legacy.yaml"), "Secret", "nemesis-secrets")["stringData"]
check("legacy llm.litellm.env.litellmAdminPassword is honored", legacy["LITELLM_MASTER_KEY"] == "sk-legacy")

# --- NEM-SEC-011: Grafana ---
grafana_env = container_env(find(default, "Deployment", "grafana"), "grafana")
web_api_c = next(c for c in find(default, "Deployment", "web-api")["spec"]["template"]["spec"]["containers"] if c["name"] == "web-api")
check("web-api probes use the public /healthz (/system/health needs a signed-in user)",
      web_api_c["readinessProbe"]["httpGet"]["path"] == "/healthz" and web_api_c["livenessProbe"]["httpGet"]["path"] == "/healthz")
check("grafana anonymous users are Editors (Explore; only system:Operate gets past the proxy)",
      grafana_env["GF_AUTH_ANONYMOUS_ORG_ROLE"]["value"] == "Editor")
check("grafana has no accounts (no default admin/admin, no login form, no basic auth)",
      grafana_env["GF_SECURITY_DISABLE_INITIAL_ADMIN_CREATION"]["value"] == "true"
      and grafana_env["GF_AUTH_DISABLE_LOGIN_FORM"]["value"] == "true" and grafana_env["GF_AUTH_BASIC_ENABLED"]["value"] == "false"
      and grafana_env["GF_AUTH_DISABLE_LOGIN"]["value"] == "true")
check("grafana installs no plugins from grafana.com at startup", grafana_env["GF_PLUGINS_PREINSTALL_DISABLED"]["value"] == "true")

# --- NEM-SEC-007: Gotenberg must not reach Dapr/Kubernetes secrets ---
deployments = [d for d in default if d["kind"] == "Deployment"]
dapr_apps = {
    d["spec"]["template"]["metadata"]["annotations"]["dapr.io/app-id"]
    for d in deployments
    if (d["spec"]["template"]["metadata"].get("annotations") or {}).get("dapr.io/enabled") == "true"
}
gotenberg = find(default, "Deployment", "gotenberg")
gt_pod = gotenberg["spec"]["template"]
gt_ann = gt_pod["metadata"]["annotations"]
check("gotenberg sidecar has no secrets volume mount", "dapr.io/volume-mounts" not in gt_ann)
check("gotenberg pod has no dapr-secrets volume", all(v["name"] != "dapr-secrets" for v in gt_pod["spec"].get("volumes", [])))
check("gotenberg uses its own Dapr configuration", gt_ann["dapr.io/config"] == "gotenberg-dapr-config")
check("gotenberg uses its own ServiceAccount", gt_pod["spec"].get("serviceAccountName") == "gotenberg")
check("gotenberg ServiceAccount exists", any(d["kind"] == "ServiceAccount" and d["metadata"]["name"] == "gotenberg" for d in default))
bindings = [d for d in default if d["kind"] in ("RoleBinding", "ClusterRoleBinding")]
check(
    "gotenberg ServiceAccount has no RBAC bindings",
    all(s.get("name") != "gotenberg" for b in bindings for s in b.get("subjects", [])),
)
gt_config = find(default, "Configuration", "gotenberg-dapr-config")
denied = {s["storeName"] for s in gt_config["spec"]["secrets"]["scopes"] if s["defaultAccess"] == "deny"}
check("gotenberg Dapr config denies every secret store", denied == {"nemesis-secret-store", "kubernetes"})

# Gotenberg hardening: non-root, read-only root, no capabilities, in-memory scratch volumes, unused routes off
gt_spec = gt_pod["spec"]
gt_ctr = next(c for c in gt_spec["containers"] if c["name"] == "gotenberg")
check("gotenberg pod runs non-root with RuntimeDefault seccomp",
      gt_spec["securityContext"]["runAsNonRoot"] is True and gt_spec["securityContext"]["seccompProfile"] == {"type": "RuntimeDefault"})
check("gotenberg container: the image's user, read-only root filesystem, no capabilities, no privilege escalation",
      gt_ctr["securityContext"] == {"runAsUser": 1001, "runAsGroup": 1001, "readOnlyRootFilesystem": True,
                                    "allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}})
gt_mounts = {m["mountPath"]: m["name"] for m in gt_ctr["volumeMounts"]}
gt_vols = {v["name"]: v for v in gt_spec["volumes"]}
check("gotenberg writes only to /tmp and its home directory", gt_mounts == {"/tmp": "tmp", "/home/gotenberg": "home"})
check("gotenberg's scratch volumes are in memory and size-capped",
      gt_vols["tmp"]["emptyDir"] == {"medium": "Memory", "sizeLimit": "512Mi"}
      and gt_vols["home"]["emptyDir"] == {"medium": "Memory", "sizeLimit": "64Mi"})
check("gotenberg has CPU and memory limits", gt_ctr["resources"]["limits"] == {"cpu": "1", "memory": "2Gi"})
gt_args = gt_ctr["command"]
for flag in ("--pdf-disable-routes=true", "--pdf-disable-stages=true", "--api-disable-download-from=true",
             "--webhook-disable=true", "--chromium-disable-javascript=true", "--chromium-deny-private-ips=true",
             "--libreoffice-deny-public-ips=true"):
    check(f"gotenberg runs with {flag}", flag in gt_args)
check("gotenberg keeps the routes Nemesis uses (chromium, libreoffice)",
      not any(a.startswith(("--chromium-disable-routes", "--libreoffice-disable-routes")) for a in gt_args))

web_ann = find(default, "Deployment", "web-api")["spec"]["template"]["metadata"]["annotations"]
check("other sidecars still mount the secrets file", web_ann.get("dapr.io/volume-mounts") == "dapr-secrets:/dapr/secrets")

scopes = set(find(default, "Component", "nemesis-secret-store").get("scopes") or [])
check("nemesis-secret-store is scoped and excludes gotenberg", scopes and "gotenberg" not in scopes)
check("nemesis-secret-store keeps every other Dapr app", scopes == dapr_apps - {"gotenberg"})
# agents' sidecar loads no state store: it runs no workflows and keeps its LiteLLM keys in its own table
check("statestore is loaded only by the apps that run workflows (as in Compose)",
      set(find(default, "Component", "statestore")["scopes"]) == {"file-enrichment", "document-conversion", "archive-worker"})

# --- The operations tools behind the operations sign-in (web-api decides; forwardAuth) ---

routes = find(default, "IngressRoute", "nemesis-ingress")["spec"]["routes"]
OPS = "nemesis-operations-auth"
# The same check for the RabbitMQ UI, forwarding only the cookie
SIGN_INS = {OPS, "nemesis-rabbitmq-operations-auth"}


def route(match_part):
    return next(r for r in routes if match_part in r["match"])


# Every route starts with the per-client rate limit (checked below); the other checks look at what follows it
RATE = "nemesis-rate-limit"


def all_mw_names(r):
    return [m["name"] for m in r.get("middlewares", [])]


def mw_names(r):
    names = all_mw_names(r)
    return names[1:] if names[:1] == [RATE] else names


check("every route starts with the rate limit (compose: on the whole websecure entry point)",
      routes and all(all_mw_names(r)[:1] == [RATE] for r in routes))
check("the rate limit is Traefik's per-client rateLimit, as compose's (100/s, burst 200)",
      find(default, "Middleware", RATE)["spec"] == {"rateLimit": {"average": 100, "burst": 200}})


ops_mw = find(default, "Middleware", OPS)["spec"]
check("operations sign-in is a forwardAuth to web-api's /auth/operations/check",
      set(ops_mw) == {"forwardAuth"}
      and ops_mw["forwardAuth"]["address"] == "http://web-api.nemesis.svc.cluster.local:8000/auth/operations/check")
check("operations sign-in forwards only what web-api needs",
      ops_mw["forwardAuth"]["authRequestHeaders"] == ["Cookie", "Authorization", "Accept", "Sec-Fetch-Mode"])
check("operations sign-in returns no headers to the backends", "authResponseHeaders" not in ops_mw["forwardAuth"])

ops_paths = ("/rabbitmq", "/grafana", "/llm", "/phoenix")
for p in ops_paths:
    r = next(r for r in routes if r["match"] == f"PathPrefix(`{p}`)")
    check(f"{p} needs the operations sign-in first", mw_names(r)[:1] and mw_names(r)[0] in SIGN_INS)
check("no route for /prometheus, /jaeger, /tempo or /jupyter (Grafana shows metrics and traces)",
      not [r for r in routes if any(p in r["match"] for p in ("/prometheus", "/jaeger", "/tempo", "/jupyter"))])
check("no basic auth middleware anywhere", not [d for d in default if d["kind"] == "Middleware" and "basicAuth" in d["spec"]])
check("no basic auth users secret", not [d for d in default if d["kind"] == "Secret" and "basic-auth" in d["metadata"]["name"]])
# Grafana's anonymous Editor can read a data source's stored URL from its API: no database credentials may reach it
grafana_docs = [d for d in default if "grafana" in d["metadata"]["name"] and d["kind"] in ("ConfigMap", "Deployment")]
grafana_text = json.dumps(grafana_docs)
check("Grafana gets no database password", grafana_docs and secrets["POSTGRES_PASSWORD"] not in grafana_text)
check("Grafana has no Postgres data source", '"type: postgres' not in grafana_text and "POSTGRES_CONNECTION_STRING" not in grafana_text)

rmq_routes = [r for r in routes if "/rabbitmq" in r["match"]]
rmq = route("PathPrefix(`/rabbitmq`)")
check("one rabbitmq route", rmq_routes == [rmq] and rmq["match"] == "PathPrefix(`/rabbitmq`)")
check("rabbitmq route: only the operations sign-in (then RabbitMQ's own login)",
      mw_names(rmq) == ["nemesis-rabbitmq-operations-auth"])
RMQ_PASSWORD = secrets["RABBITMQ_PASSWORD"]
check("rabbitmq password is generated (no public default)", len(RMQ_PASSWORD) >= 32 and RMQ_PASSWORD != "Qwerty12345")
rmq_mw = find(default, "Middleware", "nemesis-rabbitmq-operations-auth")["spec"]["forwardAuth"]
check("rabbitmq sign-in asks web-api like the other tools", rmq_mw["address"] == ops_mw["forwardAuth"]["address"])
check("rabbitmq sign-in forwards the cookie, never the UI's Authorization header",
      rmq_mw["authRequestHeaders"] == ["Cookie", "Accept", "Sec-Fetch-Mode"] and "authResponseHeaders" not in rmq_mw)
check("the proxy holds no RabbitMQ credentials",
      not [d for d in default if d["kind"] == "Middleware" and "headers" in d["spec"]
           and "Authorization" in (d["spec"]["headers"].get("customRequestHeaders") or {})])
rmq_env = {e["name"]: e for e in find(default, "StatefulSet", "rabbitmq")["spec"]["template"]["spec"]["containers"][0]["env"]}
check("rabbitmq gets the UI token key from the secret",
      rmq_env["RABBITMQ_UI_TOKEN_KEY"]["valueFrom"]["secretKeyRef"] == {"name": "nemesis-secrets", "key": "RABBITMQ_UI_TOKEN_KEY"})
check("rabbitmq.conf encrypts the UI token with it",
      "management.credential_encryption_secret = $(RABBITMQ_UI_TOKEN_KEY)" in find(default, "ConfigMap", "rabbitmq-config")["data"]["rabbitmq.conf"])
check("no RabbitMQ UI gate cookie machinery",
      not [d for d in default if d["kind"] in ("Middleware", "Secret") and any(
          x in d["metadata"]["name"] for x in ("rabbitmq-auth", "rabbitmq-session", "rabbitmq-anonymous", "gate-cookie"))])

# Nemesis itself is not behind the operations sign-in (users sign in to Nemesis; web-api and Hasura check every
# request); the operations tools are
ui, api, graphql = (
    next(r for r in routes if r["match"] == f"PathPrefix(`{p}`)") for p in ("/", "/api", "/hasura/v1/graphql"))
check("the UI, the API and the GraphQL endpoint have no operations sign-in",
      all(OPS not in mw_names(r) for r in (ui, api, graphql)))
# The console and the metadata API need the admin secret, which also works on the GraphQL endpoint and never expires:
# nobody but the services may hold it, so they have neither a route nor (for the console) Hasura's own switch
check("nothing of Hasura but the GraphQL endpoint is routed",
      [r["match"] for r in routes if "/hasura" in r["match"]] == ["PathPrefix(`/hasura/v1/graphql`)"])
check("Hasura's console is off",
      container_env(find(default, "Deployment", "hasura"), "hasura")["HASURA_GRAPHQL_ENABLE_CONSOLE"]["value"] == "false")
check("every other route needs the operations sign-in",
      all(SIGN_INS & set(mw_names(r)) for r in routes if r not in (ui, api, graphql) and "Sec-Fetch-Site" not in r["match"]))
check("the MCP endpoint is not routed", not [r for r in routes if "/mcp" in r["match"]])
hosted_routes = find(docs("hosted.yaml"), "IngressRoute", "nemesis-ingress")["spec"]["routes"]
check("with ingress.host, every route still starts with the rate limit", all(all_mw_names(r)[:1] == [RATE] for r in hosted_routes))
check("with ingress.host, the operations routes keep the operations sign-in",
      all(mw_names(r)[:1] and mw_names(r)[0] in SIGN_INS for r in hosted_routes if any(f"PathPrefix(`{p}`)" in r["match"] for p in ops_paths)
          and "/hasura/v1/graphql" not in r["match"]))
minimal = docs("minimal.yaml")
for app in ("web-api", "alerting"):
    check(f"{app}: NEMESIS_LLM follows llm.enabled (on here, off in the plain chart)",
          container_env(find(default, "Deployment", app), app)["NEMESIS_LLM"]["value"] == "enabled"
          and container_env(find(minimal, "Deployment", app), app)["NEMESIS_LLM"]["value"] == "disabled")
check("the plain chart still has the operations sign-in", find(minimal, "Middleware", OPS)["spec"]["forwardAuth"])

# --- Grafana reads Tempo and Prometheus in-cluster; the collector sends traces to Tempo ---
ds = find(default, "ConfigMap", "grafana-datasources")["data"]
tempo_ds = yaml.safe_load(ds["tempo.yaml"])["datasources"][0]
check("grafana has a tempo datasource (uid tempo, the Help page's Traces link) on the in-cluster service",
      tempo_ds["type"] == "tempo" and tempo_ds["uid"] == "tempo" and tempo_ds["access"] == "proxy"
      and tempo_ds["url"] == "http://tempo:3200")
for name, uid in (("prometheus.yaml", "prometheus"), ("loki.yaml", "loki")):
    check(f"grafana's {uid} datasource has the stable uid {uid} (dashboards, the Help menu's Explore links)",
          yaml.safe_load(ds[name])["datasources"][0]["uid"] == uid)
check("no jaeger or node-exporter objects remain",
      not [d for d in default if any(x in d["metadata"]["name"] for x in ("jaeger", "node-exporter")) and "dashboard" not in d["metadata"]["name"]])
otel_cfg = yaml.safe_load(find(default, "ConfigMap", "otel-collector-config")["data"]["otel-collector-config.yaml"])
check("the collector exports traces to tempo:4317", otel_cfg["exporters"]["otlp_grpc/tempo"]["endpoint"] == "tempo:4317"
      and otel_cfg["service"]["pipelines"]["traces"]["exporters"] == ["otlp_grpc/tempo"])
tempo = find(default, "Deployment", "tempo")["spec"]["template"]["spec"]
tempo_cfg = yaml.safe_load(find(default, "ConfigMap", "tempo-config")["data"]["tempo.yaml"])
check("tempo runs as its non-root user with a read-only root filesystem",
      tempo["securityContext"]["runAsNonRoot"] is True and tempo["containers"][0]["securityContext"]["readOnlyRootFilesystem"] is True)
check("tempo keeps traces on its volume for 72h",
      tempo_cfg["storage"]["trace"]["backend"] == "local"
      and tempo_cfg["backend_worker"]["compaction"]["block_retention"] == "72h"
      and "provider" not in tempo_cfg["backend_scheduler"])

# --- log shipping (Alloy): node log files only, no Kubernetes API access ---
alloy = find(default, "DaemonSet", "alloy")["spec"]["template"]["spec"]
check("no promtail objects remain", not [d for d in default if "promtail" in d["metadata"]["name"]])
check("no cluster-wide RBAC for log shipping (the only ClusterRole is the internal DNS resolver's)",
      {d["metadata"]["name"] for d in default if d["kind"] in ("ClusterRole", "ClusterRoleBinding")} == {"nemesis-nemesis-dns"})
check("alloy mounts no ServiceAccount token", alloy.get("automountServiceAccountToken") is False)
alloy_c = alloy["containers"][0]
host_paths = {v["name"]: v["hostPath"]["path"] for v in alloy["volumes"] if "hostPath" in v}
check("alloy's host paths: the pod logs, and /proc, /sys, / and udev data for host metrics",
      host_paths == {"pods-log": "/var/log/pods", "host-proc": "/proc", "host-sys": "/sys", "host-root": "/",
                     "host-udev": "/run/udev/data"})
check("alloy mounts every host path read-only",
      all(m.get("readOnly") for m in alloy_c["volumeMounts"] if m["name"] in host_paths))
check("alloy has no host network, PID namespace or privileges",
      not alloy.get("hostNetwork") and not alloy.get("hostPID") and not alloy_c["securityContext"].get("privileged"))
sc = alloy_c["securityContext"]
check("alloy drops all capabilities and can't escalate", sc["capabilities"]["drop"] == ["ALL"] and sc["allowPrivilegeEscalation"] is False and sc["readOnlyRootFilesystem"] is True)
alloy_cfg = find(default, "ConfigMap", "alloy-config")["data"]["config.alloy"]
check("alloy reads only this namespace's pod logs", '"/var/log/pods/nemesis_*/*/*.log"' in alloy_cfg)
check("alloy serves host metrics from the host's /proc, /sys and /",
      'prometheus.exporter.unix "host"' in alloy_cfg and 'procfs_path = "/host/proc"' in alloy_cfg)
prom_cfg = yaml.safe_load(find(default, "ConfigMap", "prometheus-config")["data"]["prometheus.yml"])
node_job = next(j for j in prom_cfg["scrape_configs"] if j["job_name"] == "node-exporter")
check("prometheus scrapes each alloy pod's host metrics (job node-exporter, instance = node)",
      node_job["metrics_path"] == "/api/v0/component/prometheus.exporter.unix.host/metrics"
      and node_job["kubernetes_sd_configs"][0]["role"] == "pod"
      and {"source_labels": ["__meta_kubernetes_pod_node_name"], "target_label": "instance"} in node_job["relabel_configs"])

# --- cross-site (CSRF) block, same rule as Compose ---
compose_rule = " ".join(
    yaml.safe_load(Path(sys.argv[2], "infra/traefik/config/cross-site.yml").read_text())["http"]["routers"]["block-cross-site"]["rule"].split()
)
block = route("Sec-Fetch-Site")
check("cross-site route uses the same rule as Compose", " ".join(block["match"].split()) == compose_rule)
check("cross-site route outranks every other route", block["priority"] > max(r.get("priority", 0) for r in routes if r is not block))
check("cross-site route refuses with the deny middleware", mw_names(block) == ["nemesis-deny-all"])
check("cross-site route avoids cross-provider references", all("@" not in s["name"] for s in block["services"]))
deny = find(default, "Middleware", "nemesis-deny-all")["spec"]
check("deny middleware allows no address", deny == {"ipAllowList": {"sourceRange": ["255.255.255.255/32"]}})
hosted = find(docs("hosted.yaml"), "IngressRoute", "nemesis-ingress")["spec"]["routes"]
hosted_block = next(r for r in hosted if "Sec-Fetch-Site" in r["match"])
check("with ingress.host the rule is grouped after Host()", hosted_block["match"].startswith("Host(`nemesis.example`) && (HeaderRegexp("))

# --- nothing reachable over plain HTTP or outside the cluster except the HTTPS ingress ---
check("no Service is exposed outside the cluster", all(d["spec"].get("type", "ClusterIP") == "ClusterIP" for d in default if d["kind"] == "Service"))
check("IngressRoutes only use the websecure entrypoint", all(d["spec"]["entryPoints"] == ["websecure"] for d in default if d["kind"] == "IngressRoute"))
check("no other ingress kinds", not [d for d in default if d["kind"] in ("Ingress", "IngressRouteTCP", "IngressRouteUDP")])
pod_specs = [d["spec"]["template"]["spec"] for d in default if d["kind"] in ("Deployment", "StatefulSet", "DaemonSet")]
check("no pod uses the host network", not any(ps.get("hostNetwork") for ps in pod_specs))
check(
    "no container binds a host port",
    not any(p.get("hostPort") for ps in pod_specs for c in ps["containers"] for p in c.get("ports", [])),
)
repo = Path(sys.argv[2])
for script in ("setup-cluster-k3d.sh", "setup-cluster-k3s.sh", "setup-cluster-eks.sh"):
    text = (repo / "k8s/scripts" / script).read_text()
    check(f"{script}: Traefik has no plain-HTTP entrypoint", '--set "ports.web=null"' in text)
    check(f"{script}: Traefik dashboard/API disabled", '--set "api.dashboard=false"' in text)
    check(f"{script}: Traefik pinned to v3.8.0", '--set "image.tag=v3.8.0"' in text)
    check(f"{script}: Dapr scheduler serves actor placement", "--set global.scheduler.placement.enabled=true" in text)
    check(f"{script}: Traefik metrics get a ClusterIP Service", '--set "metrics.prometheus.service.enabled=true"' in text)
    check(f"{script}: Traefik metrics port is not exposed on the public Service", "ports.metrics.expose" not in text)
check("setup-cluster-k3s.sh: Traefik keeps client addresses (rate limit, sign-in lockout)",
      '--set "service.spec.externalTrafficPolicy=Local"' in (repo / "k8s/scripts/setup-cluster-k3s.sh").read_text())

# --- pgbouncer: signed CloudNativePG image, config from files, no root ---
pgb = find(default, "Deployment", "pgbouncer")["spec"]["template"]["spec"]
pgb_c = pgb["containers"][0]
check("pgbouncer uses the CloudNativePG image", pgb_c["image"].startswith("ghcr.io/cloudnative-pg/pgbouncer:1.26.1-"))
check("pgbouncer gets no credentials through env", not pgb_c.get("env"))
check("pgbouncer runs as non-root", pgb["securityContext"]["runAsNonRoot"] is True)
check("pgbouncer root filesystem is read-only", pgb_c["securityContext"]["readOnlyRootFilesystem"] is True)
check("pgbouncer userlist comes from a Secret", any(v.get("secret", {}).get("secretName") == "pgbouncer-userlist" for v in pgb["volumes"]))
ini = find(default, "ConfigMap", "pgbouncer-config")["data"]["pgbouncer.ini"]
check("pgbouncer uses SCRAM", "auth_type = scram-sha-256" in ini)
check("pgbouncer handles asyncpg prepared statements in transaction mode", "max_prepared_statements = 200" in ini)
check("pgbouncer config holds no password", "Qwerty" not in ini and "password" not in ini.lower())
check("other roles resolve through auth_user nemesis_pgbouncer and pgbouncer.user_lookup",
      "auth_user=nemesis_pgbouncer" in ini and "auth_query = SELECT * FROM pgbouncer.user_lookup($1)" in ini)
quoted = docs("quoted.yaml")
PG_PW = 'pa"ss w@rd:/#%?&+\\'
RMQ_PW = 'r@bbit:/#%"+ x'
check("userlist escapes double quotes",
      find(quoted, "Secret", "pgbouncer-userlist")["stringData"]["userlist.txt"].strip()
      == '"nemesis_pgbouncer" "' + PG_PW.replace('"', '""') + '"')


def url_password(url):
    return unquote(urlsplit(url).password)


# Every connection URL in the rendered chart decodes back to the real password
urls = []
for d in quoted:
    if d["kind"] == "Secret":
        for k, v in d.get("stringData", {}).items():
            if k == "secrets.json":
                urls += [x for x in json.loads(v).values() if "://" in str(x)]
            elif "://" in str(v):
                urls.append(v)
    if d["kind"] == "ConfigMap":
        for v in d.get("data", {}).values():
            urls += re.findall(r'"((?:postgresql|amqp)://[^"]+)"', v)
    if d["kind"] in ("Deployment", "StatefulSet"):
        for c in d["spec"]["template"]["spec"]["containers"]:
            urls += [e["value"] for e in c.get("env", []) if "://" in str(e.get("value", "")) and "@" in str(e.get("value", ""))]
pg_urls = [u for u in urls if u.startswith("postgresql://")]
amqp_urls = [u for u in urls if u.startswith("amqp://")]
check(f"found postgres URLs with credentials ({len(pg_urls)})", len(pg_urls) >= 5)  # agents holds none since its Phoenix URL went
check("found amqp URLs with credentials", len(amqp_urls) >= 2)
KEDA_PW = 'k3d@:/#%"+ a'
keda_urls = [u for u in pg_urls if urlsplit(u).username == "nemesis_keda"]
check("KEDA's scaler URL decodes to its own login's password", len(keda_urls) == 1 and url_password(keda_urls[0]) == KEDA_PW)
check("every other postgres URL decodes to the password",
      all(url_password(u) == PG_PW for u in pg_urls if u not in keda_urls))
check("every amqp URL decodes to the password", all(url_password(u) == RMQ_PW for u in amqp_urls))
check("no URL is built with $(VAR) expansion", not any("$(" in u for u in urls))

# --- Prometheus pod discovery stays inside the Nemesis namespace ---
prom_pod = find(default, "Deployment", "prometheus")["spec"]["template"]["spec"]
check("prometheus runs as its own ServiceAccount", prom_pod.get("serviceAccountName") == "prometheus")
check("pod discovery uses a namespaced Role, not a ClusterRole", not any(d["kind"] in ("ClusterRole", "ClusterRoleBinding") and "prometheus" in d["metadata"]["name"] for d in default))
check("pod discovery Role only reads pods", find(default, "Role", "prometheus-pod-discovery")["rules"] == [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list", "watch"]}])
prom_cfg = yaml.safe_load(find(default, "ConfigMap", "prometheus-config")["data"]["prometheus.yml"])
jobs = {j["job_name"]: j for j in prom_cfg["scrape_configs"]}
check("dapr-sidecars scrape every sidecar pod", jobs["dapr-sidecars"]["kubernetes_sd_configs"][0]["role"] == "pod")
check("pod discovery is limited to the Nemesis namespace", all(len(sd["namespaces"]["names"]) == 1 for j in jobs.values() for sd in j.get("kubernetes_sd_configs", [])))
check("traefik metrics come from kube-system", jobs["traefik"]["static_configs"][0]["targets"] == ["traefik-metrics.kube-system.svc.cluster.local:9100"])
check("grafana's own metrics are scraped under its sub-path",
      jobs["grafana"]["metrics_path"] == "/grafana/metrics" and jobs["grafana"]["static_configs"][0]["targets"] == ["grafana:3000"])
check("each alloy pod's own metrics are scraped",
      jobs["alloy"]["metrics_path"] == "/metrics" and jobs["alloy"]["kubernetes_sd_configs"][0]["role"] == "pod"
      and {"source_labels": ["__meta_kubernetes_pod_label_app_kubernetes_io_name", "__meta_kubernetes_pod_container_port_name"],
           "regex": "alloy;http-metrics", "action": "keep"} in jobs["alloy"]["relabel_configs"])
# --- the stalled-cleanup alert: the rules (Compose's own copy), housekeeping scraped through its pod annotations ---
prom_data = find(default, "ConfigMap", "prometheus-config")["data"]
check("prometheus loads the alert rules, identical to Compose's",
      prom_cfg.get("rule_files") == ["alerts.yml"]
      and prom_data["alerts.yml"] == (repo / "infra/prometheus/alerts.yml").read_text().rstrip("\n"))
check("the alert rules cover a stalled and an unreadable cleanup",
      {r["alert"] for g in yaml.safe_load(prom_data["alerts.yml"])["groups"] for r in g["rules"]}
      >= {"NemesisCleanupStalled", "NemesisCleanupStatusMissing"})
hk_ann = find(default, "Deployment", "housekeeping")["spec"]["template"]["metadata"]["annotations"]
check("housekeeping is scraped on its app port",
      (hk_ann.get("prometheus.io/scrape"), hk_ann.get("prometheus.io/port"), hk_ann.get("prometheus.io/path"))
      == ("true", "8000", "/metrics"))
hk_policy = find(default, "NetworkPolicy", "allow-housekeeping")
check("only prometheus may reach housekeeping's app port",
      hk_policy is not None and [
          (r["from"][0]["podSelector"]["matchLabels"]["app.kubernetes.io/name"], [p["port"] for p in r["ports"]])
          for r in hk_policy["spec"]["ingress"]] == [("prometheus", [8000])])
# Its cleanup locks are session advisory locks: PgBouncer's transaction pooling would take and release them on
# different server connections, so housekeeping alone connects to PostgreSQL directly
hk_spec = find(default, "Deployment", "housekeeping")["spec"]["template"]["spec"]
hk_env = container_env(find(default, "Deployment", "housekeeping"), "housekeeping")
check("housekeeping connects to PostgreSQL directly, not through PgBouncer",
      (hk_env["POSTGRES_HOST"]["value"], hk_env["POSTGRES_PORT"]["value"]) == ("postgres", "5432")
      and "transaction" in find(default, "ConfigMap", "pgbouncer-config")["data"]["pgbouncer.ini"])
check("housekeeping waits for PostgreSQL itself", "wait-for-postgres" in [c["name"] for c in hk_spec["initContainers"]])


def dapr_db_target(app):
    """Where an app's database coordinates point: common.db reads them from its Dapr secrets file, not its env."""
    data = json.loads(find(default, "Secret", f"nemesis-dapr-secrets-{app}")["stringData"]["secrets.json"])
    return data["POSTGRES_HOST"], data["POSTGRES_PORT"]


check("housekeeping's Dapr secrets point at PostgreSQL itself", dapr_db_target("housekeeping") == ("postgres", "5432"))
check("web-api's Dapr secrets still point at PgBouncer", dapr_db_target("web-api")[0] == "pgbouncer")
check("the other services still go through PgBouncer",
      container_env(find(default, "Deployment", "web-api"), "web-api")["POSTGRES_HOST"]["value"] == "pgbouncer")
check("hasura's auth hook is web-api on its port",
      container_env(find(default, "Deployment", "hasura"), "hasura")["HASURA_GRAPHQL_AUTH_HOOK"]["value"] == "http://web-api:8000/auth/hasura")

litellm_cfg = yaml.safe_load(find(default, "ConfigMap", "litellm-config")["data"]["config.yml"])
check("litellm reads keys from x-litellm-api-key", litellm_cfg["general_settings"]["litellm_key_header_name"] == "x-litellm-api-key")
check("litellm trusts forwarded proto", litellm_env["FORWARDED_ALLOW_IPS"]["value"] == "*")

if failures:
    print(f"{failures} check(s) failed")
    sys.exit(1)
print("All checks passed")
EOF
