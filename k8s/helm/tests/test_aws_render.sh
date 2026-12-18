#!/usr/bin/env bash
# Render-time checks for the EKS modes without static AWS secrets: storage.s3.auth=iam (S3 with each pod's IAM role)
# and postgres.mode=rds (RDS with IAM database authentication). Requires helm and python3 with PyYAML.
# Run: ./k8s/helm/tests/test_aws_render.sh
set -euo pipefail

CHART="$(cd "$(dirname "${BASH_SOURCE[0]}")/../nemesis" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

render() { # render OUTFILE [helm args...]
  local out=$1
  shift
  helm template nemesis "$CHART" "$@" > "$out"
}

# Fixed credentials: renders compared with each other must not differ by their random secrets
cat > "$TMP/fixed.yaml" <<'EOF'
credentials:
  admin: {password: fixedadmin}
  postgres: {password: fixedpg}
  rabbitmq: {password: fixedrmq, uiTokenKey: fixedui}
  s3: {secretKey: fixeds3}
  apiDbPassword: fixedapi
  alertingDbPassword: fixedalert
  webDbPassword: fixedweb
  enrichmentDbPassword: fixedenrich
  conversionDbPassword: fixedconv
  decompilerDbPassword: fixeddecomp
  housekeepingDbPassword: fixedhk
  agentsDbPassword: fixedagents
  hasuraDbPassword: fixedhasuradb
  litellmDbPassword: fixedllmdb
  phoenixDbPassword: fixedphx
  daprDbPassword: fixeddapr
  exporterDbPassword: fixedexp
  pgbouncerDbPassword: fixedpgb
  secretsKey: fixedsk
  daprApiToken: t1
  daprAppApiToken: t2
  agentsAppApiToken: t3
  fileEnrichmentAppApiToken: t4
  documentConversionAppApiToken: t5
  decompilerAppApiToken: t6
  housekeepingAppApiToken: t7
  archiveWorkerAppApiToken: t8
  folderWatcherAppApiToken: t9
  kedaDbPassword: fixedkeda
  hasura: {adminSecret: fixedhasura}
  litellm: {adminPassword: fixedllm, saltKey: fixedsalt}
  egressProxy: {llmPassword: e1, alertingPassword: e2, titusPassword: e3, symbolsPassword: e4, ssoPassword: e5,
                connectorsPassword: e6, storagePassword: e7}
EOF
ROLE=arn:aws:iam::123456789012:role/nemesis
cat > "$TMP/aws.yaml" <<EOF
aws:
  region: us-east-1
  stsEndpointCidrs: ["10.0.1.10/32", "10.0.2.10/32"]
  roleArns:
    web-api: $ROLE-web-api
    file-enrichment: $ROLE-file-enrichment
    document-conversion: $ROLE-document-conversion
    archive-worker: $ROLE-archive-worker
    titus-scanner: $ROLE-titus-scanner
    dotnet-service: $ROLE-dotnet-service
    decompiler-service: $ROLE-decompiler-service
    housekeeping: $ROLE-housekeeping
    alerting: $ROLE-alerting
    agents: $ROLE-agents
    hasura: $ROLE-hasura
    litellm: $ROLE-litellm
    phoenix: $ROLE-phoenix
    db-init: $ROLE-db-init
internalDns:
  upstreamServers: ["10.0.0.2"]
EOF
cat > "$TMP/s3iam.yaml" <<'EOF'
storage:
  backend: s3
  s3:
    endpoint: https://s3.us-east-1.amazonaws.com
    region: us-east-1
    bucket: nemesis-files
    auth: iam
EOF
cat > "$TMP/rds.yaml" <<'EOF'
postgres:
  mode: rds
  rds:
    host: nemesis.abc123.us-east-1.rds.amazonaws.com
    port: "5432"
    cidrs: ["10.0.128.0/20", "10.0.144.0/20"]
    caBundle: |
      -----BEGIN CERTIFICATE-----
      MIIBtest
      -----END CERTIFICATE-----
# KEDA's PostgreSQL scaler needs a password: archive-worker is not scaled on demand with RDS
autoscaling:
  archiveWorker:
    enabled: false
EOF
EKS=(-f "$TMP/fixed.yaml" -f "$TMP/aws.yaml" -f "$TMP/s3iam.yaml" -f "$TMP/rds.yaml")
LLM=(--set llm.enabled=true)
MON=(--set monitoring.enabled=true)

# Defaults, and the explicit static/bundled modes: must render the same
render "$TMP/default.yaml" -f "$TMP/fixed.yaml" "${LLM[@]}" "${MON[@]}"
render "$TMP/explicit.yaml" -f "$TMP/fixed.yaml" "${LLM[@]}" "${MON[@]}" --set storage.s3.auth=static --set postgres.mode=bundled
# The AWS values without the modes change nothing either
render "$TMP/unused.yaml" -f "$TMP/fixed.yaml" -f "$TMP/aws.yaml" "${LLM[@]}" "${MON[@]}"
# Both modes, with and without the optional parts
render "$TMP/eks-base.yaml" "${EKS[@]}"
render "$TMP/eks-llm.yaml" "${EKS[@]}" "${LLM[@]}"
render "$TMP/eks-mon.yaml" "${EKS[@]}" "${MON[@]}"
render "$TMP/eks-all.yaml" "${EKS[@]}" "${LLM[@]}" "${MON[@]}"
# Each mode alone
render "$TMP/s3-only.yaml" -f "$TMP/fixed.yaml" -f "$TMP/aws.yaml" -f "$TMP/s3iam.yaml" "${LLM[@]}" "${MON[@]}"
render "$TMP/rds-only.yaml" -f "$TMP/fixed.yaml" -f "$TMP/aws.yaml" -f "$TMP/rds.yaml" "${LLM[@]}" "${MON[@]}"
# Without network policies or the internal resolver, their values are not needed
render "$TMP/eks-open.yaml" "${EKS[@]}" "${LLM[@]}" --set networkPolicies.enabled=false --set internalDns.enabled=false \
  --set-json 'aws.stsEndpointCidrs=[]' --set-json 'postgres.rds.cidrs=[]' --set-json 'internalDns.upstreamServers=[]'

# Renders that must fail, with their messages
fail_render() { # fail_render NAME [helm args...]
  local name=$1
  shift
  if render "$TMP/fail-$name.yaml" "$@" 2> "$TMP/fail-$name.err"; then echo "rendered" > "$TMP/fail-$name.status"; else echo "failed" > "$TMP/fail-$name.status"; fi
}
fail_render bad-auth "${EKS[@]}" --set storage.s3.auth=keys
fail_render bad-mode "${EKS[@]}" --set postgres.mode=aurora
fail_render iam-seaweedfs -f "$TMP/fixed.yaml" -f "$TMP/aws.yaml" --set storage.s3.auth=iam
fail_render no-region "${EKS[@]}" --set aws.region=
fail_render no-role "${EKS[@]}" --set aws.roleArns.titus-scanner=
fail_render no-db-role -f "$TMP/fixed.yaml" -f "$TMP/aws.yaml" -f "$TMP/rds.yaml" --set aws.roleArns.decompiler-service=
fail_render no-worker-role "${EKS[@]}" --set aws.roleArns.archive-worker=
# Its sidecar loads the state store, so it needs its role with RDS alone too
fail_render no-worker-db-role -f "$TMP/fixed.yaml" -f "$TMP/aws.yaml" -f "$TMP/rds.yaml" --set aws.roleArns.archive-worker=
# folder-watcher (the mounted folder) has no object store or database: both modes render without a role for it
render "$TMP/eks-watcher.yaml" "${EKS[@]}" "${LLM[@]}" "${MON[@]}" --set mountedContainers.enabled=true
# KEDA's PostgreSQL scaler logs in with a password
fail_render worker-autoscaled "${EKS[@]}" --set autoscaling.archiveWorker.enabled=true
# RDS alone: titus-scanner and dotnet-service never log in to the database, so need no role
render "$TMP/rds-no-s3-roles.yaml" -f "$TMP/fixed.yaml" -f "$TMP/aws.yaml" -f "$TMP/rds.yaml" \
  --set aws.roleArns.titus-scanner= --set aws.roleArns.dotnet-service=
fail_render no-llm-role "${EKS[@]}" "${LLM[@]}" --set aws.roleArns.phoenix=
fail_render bad-role "${EKS[@]}" --set aws.roleArns.web-api=nemesis-web-api
fail_render no-sts "${EKS[@]}" --set-json 'aws.stsEndpointCidrs=[]'
fail_render no-upstream "${EKS[@]}" --set-json 'internalDns.upstreamServers=[]'
fail_render bad-upstream "${EKS[@]}" --set-json 'internalDns.upstreamServers=["dns.example"]'
fail_render no-host "${EKS[@]}" --set postgres.rds.host=
fail_render no-ca "${EKS[@]}" --set postgres.rds.caBundle=
fail_render no-cidrs "${EKS[@]}" --set-json 'postgres.rds.cidrs=[]'
fail_render no-bootstrap-user "${EKS[@]}" --set postgres.rds.bootstrap.user=
fail_render bad-refresh "${EKS[@]}" --set-string postgres.rds.tokenRefreshSeconds=900

python3 - "$TMP" "$CHART/../../aws/managed-data.cfn.yaml" <<'EOF'
import json
import sys
from pathlib import Path

import yaml

tmp = Path(sys.argv[1])
failures = 0
REGION = "us-east-1"
STS = "sts.us-east-1.amazonaws.com"
RDS = "nemesis.abc123.us-east-1.rds.amazonaws.com"
STS_CIDRS = ["10.0.1.10/32", "10.0.2.10/32"]
RDS_CIDRS = ["10.0.128.0/20", "10.0.144.0/20"]
CA_DIR = "/etc/nemesis/rds-ca"
PARAMS = f"sslmode=verify-full&sslrootcert={CA_DIR}/bundle.pem"


def check(desc, cond):
    global failures
    print(("ok   - " if cond else "FAIL - ") + desc)
    failures += not cond


def docs(name):
    return [d for d in yaml.safe_load_all((tmp / name).read_text()) if d]


def find(objs, kind, name):
    return next((d for d in objs if d["kind"] == kind and d["metadata"]["name"] == name), None)


def pod_spec(d):
    spec = d["spec"]
    if d["kind"] == "CronJob":
        spec = spec["jobTemplate"]["spec"]
    return spec["template"]["spec"]


def workloads(objs):
    return [d for d in objs if d["kind"] in ("Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob")]


def containers(d):
    spec = pod_spec(d)
    return spec.get("initContainers", []) + spec["containers"]


def container(objs, workload, name=None):
    """A workload's container by name, or its first (app) container"""
    d = next(d for d in workloads(objs) if d["metadata"]["name"] == workload)
    if name is None:
        return pod_spec(d)["containers"][0]
    return next(c for c in containers(d) if c["name"] == name)


def env(objs, workload, name=None):
    out = {}
    for e in container(objs, workload, name).get("env", []):
        ref = e.get("valueFrom", {}).get("secretKeyRef")
        out[e["name"]] = e["value"] if "value" in e else ("secret:" + ref["key"] if ref else "ref")
    return out


def mounts(objs, workload, name=None):
    return {m["name"]: m["mountPath"] for m in container(objs, workload, name).get("volumeMounts", [])}


def failed(name, message):
    status = (tmp / f"fail-{name}.status").read_text().strip()
    err = (tmp / f"fail-{name}.err").read_text()
    return status == "failed" and message in err


# Every NEMESIS_<NAME>_DB_PASSWORD: the "NEMESIS_" prefix with the "_DB_PASSWORD" suffix (checked below)
SECRET_KEYS = ("S3_ACCESS_KEY", "S3_SECRET_KEY", "POSTGRES_PASSWORD", "POSTGRES_USER", "HASURA_DATABASE_URL",
               "DATABASE_URL")
FORBIDDEN_ENV = ("S3_ACCESS_KEY", "S3_SECRET_KEY", "POSTGRES_PASSWORD", "HASURA_GRAPHQL_DATABASE_URL", "DATABASE_URL")


def db_password_key(k):
    return k.startswith("NEMESIS_") and k.endswith("_DB_PASSWORD")
BUNDLED_DB = [("Deployment", "postgres"), ("Service", "postgres"), ("PersistentVolumeClaim", "postgres-data"),
              ("Deployment", "pgbouncer"), ("Service", "pgbouncer"), ("ConfigMap", "pgbouncer-config"),
              ("Secret", "pgbouncer-userlist"), ("NetworkPolicy", "allow-postgres"), ("NetworkPolicy", "allow-pgbouncer")]
EXPORTER = [("Deployment", "postgres-exporter"), ("Service", "postgres-exporter"),
            ("NetworkPolicy", "allow-postgres-exporter")]
# The IAM roles of both modes together: the S3 clients' and the database clients'
BASE_ROLES = ["web-api", "file-enrichment", "document-conversion", "archive-worker", "titus-scanner", "dotnet-service",
              "decompiler-service", "housekeeping", "alerting", "hasura", "db-init"]
LLM_ROLES = ["agents", "litellm", "phoenix"]
# Each app's own database user (docs/database_roles.md); never the owner, nemesis
DB_APPS = {"web-api": "nemesis_web", "file-enrichment": "nemesis_enrichment", "document-conversion": "nemesis_conversion",
           "decompiler-service": "nemesis_decompiler", "housekeeping": "nemesis_housekeeping"}
# The Dapr apps whose sidecars load the state store (as nemesis_dapr), as in Compose
STATE_APPS = {"file-enrichment", "document-conversion", "archive-worker"}


def role_annotations(objs):
    out = {}
    for d in objs:
        if d["kind"] == "ServiceAccount":
            ann = d["metadata"].get("annotations") or {}
            if "eks.amazonaws.com/role-arn" in ann:
                out[d["metadata"]["name"]] = ann["eks.amazonaws.com/role-arn"]
    return out


def egress_cidrs(objs):
    """Every (policy, cidr, ports) of an ipBlock egress rule"""
    out = set()
    for d in objs:
        if d["kind"] != "NetworkPolicy":
            continue
        for rule in d["spec"].get("egress", []):
            ports = tuple(sorted(str(p.get("port")) for p in rule.get("ports", [])))
            for peer in rule.get("to", []):
                if "ipBlock" in peer:
                    out.add((d["metadata"]["name"], peer["ipBlock"]["cidr"], ports))
    return out


# --- defaults are unchanged ---
default = (tmp / "default.yaml").read_text()
check("defaults: static/bundled set explicitly renders the same", default == (tmp / "explicit.yaml").read_text())
check("defaults: the aws values alone change nothing", default == (tmp / "unused.yaml").read_text())
d = docs("default.yaml")
check("defaults: no IAM role, no RDS, no bootstrap Job",
      "eks.amazonaws.com" not in default and "rds-ca" not in default and find(d, "Job", "db-init") is None
      and "- name: AWS_REGION\n" not in default and "S3_AUTH" not in default and "POSTGRES_AUTH" not in default)
check("defaults: the bundled database, pooler and exporter render",
      all(find(d, k, n) is not None for k, n in BUNDLED_DB + EXPORTER))

# --- both modes, every combination of the optional parts ---
for name, llm, mon in (("eks-base", False, False), ("eks-llm", True, False), ("eks-mon", False, True),
                       ("eks-all", True, True)):
    objs = docs(f"{name}.yaml")
    text = (tmp / f"{name}.yaml").read_text()
    roles = BASE_ROLES + (LLM_ROLES if llm else [])
    want = {r: f"arn:aws:iam::123456789012:role/nemesis-{r}" for r in roles}
    check(f"{name}: each IAM workload's ServiceAccount carries its own role", role_annotations(objs) == want)
    sas = [d for d in objs if d["kind"] == "ServiceAccount" and d["metadata"]["name"] in want]
    check(f"{name}: those ServiceAccounts mount no API token and use regional STS",
          all(d.get("automountServiceAccountToken") is False
              and d["metadata"]["annotations"].get("eks.amazonaws.com/sts-regional-endpoints") == "true" for d in sas))
    for r in roles:
        w = next((w for w in workloads(objs) if w["metadata"]["name"] == r), None)
        check(f"{name}: {r} runs as its ServiceAccount, token readable (fsGroup), no API token",
              w is not None and pod_spec(w).get("serviceAccountName") == r
              and pod_spec(w).get("automountServiceAccountToken") is False
              and pod_spec(w).get("securityContext", {}).get("fsGroup") == 1000)
        # Hasura itself never calls AWS: its token writer does (below)
        e = env(objs, r, "rds-token-writer" if r == "hasura" else None)
        check(f"{name}: {r} gets AWS_REGION and regional STS",
              (e.get("AWS_REGION"), e.get("AWS_STS_REGIONAL_ENDPOINTS")) == (REGION, "regional"))
    # No static AWS secret, no database password, anywhere
    for s in (d for d in objs if d["kind"] == "Secret"):
        data = {**(s.get("stringData") or {}), **(s.get("data") or {})}
        bad = [k for k in data if k.startswith(SECRET_KEYS) or db_password_key(k)]
        check(f"{name}: Secret {s['metadata']['name']} holds no S3 key or database password", not bad)
        dapr_file = data.get("secrets.json")
        if dapr_file:
            check(f"{name}: the Dapr secrets file holds no database credentials",
                  not any(k.startswith("POSTGRES") for k in json.loads(dapr_file)))
    for w in workloads(objs):
        for c in containers(w):
            names = {e["name"] for e in c.get("env", [])}
            keys = {e["valueFrom"]["secretKeyRef"]["key"] for e in c.get("env", []) if "secretKeyRef" in e.get("valueFrom", {})}
            bad = sorted(n for n in names | keys if n.startswith(FORBIDDEN_ENV) or db_password_key(n))
            if bad:
                check(f"{name}: {w['metadata']['name']}/{c['name']} has no static AWS key or database password ({bad})", False)
    missing = sorted(f"{w['metadata']['name']}/{c['name']}" for w in workloads(objs) for c in containers(w)
                     if any(e.get("value") in ("iam", "rds-iam") and e["name"] in ("S3_AUTH", "POSTGRES_AUTH")
                            for e in c.get("env", []))
                     and not any(e["name"] == "AWS_REGION" and e.get("value") == REGION for e in c.get("env", [])))
    check(f"{name}: every container with S3_AUTH=iam or POSTGRES_AUTH=rds-iam has AWS_REGION ({missing})", not missing)
    check(f"{name}: db-init and the token writer target the enrichment database",
          env(objs, "db-init").get("POSTGRES_DB") == "enrichment"
          and env(objs, "hasura", "rds-token-writer").get("POSTGRES_DB") == "enrichment")
    check(f"{name}: no container environment holds a static AWS key or database password",
          not any(n.startswith(FORBIDDEN_ENV) or db_password_key(n) for w in workloads(objs) for c in containers(w) for n in
                  [e["name"] for e in c.get("env", [])] + [e["valueFrom"]["secretKeyRef"]["key"] for e in c.get("env", [])
                                                           if "secretKeyRef" in e.get("valueFrom", {})]))
    check(f"{name}: no postgres:// URL with a password", ":fixedpg@" not in text and "fixedpg" not in text)
    check(f"{name}: no bundled database, pooler or exporter",
          all(find(objs, k, n) is None for k, n in BUNDLED_DB + EXPORTER))
    check(f"{name}: prometheus does not scrape a postgres exporter",
          not mon or "postgres-exporter" not in str(find(objs, "ConfigMap", "prometheus-config")))
    ca = find(objs, "ConfigMap", "rds-ca")
    check(f"{name}: the RDS CA ConfigMap holds the bundle", ca is not None and "BEGIN CERTIFICATE" in ca["data"]["bundle.pem"])

    # S3 with pod credentials
    for app in ["web-api", "file-enrichment", "document-conversion", "archive-worker", "titus-scanner", "dotnet-service",
                "decompiler-service", "housekeeping"] + (["agents"] if llm else []):
        e = env(objs, app)
        check(f"{name}: {app} uses S3 with its role",
              (e.get("S3_AUTH"), e.get("S3_ENDPOINT"), e.get("S3_REGION"), e.get("S3_BUCKET"))
              == ("iam", "https://s3.us-east-1.amazonaws.com", REGION, "nemesis-files")
              and "S3_PROXY_URL" in e)
    allow = env(objs, "egress-proxy")["EGRESS_PROXY_STORAGE_ALLOW"]
    check(f"{name}: the proxy allows the regional endpoint and the bucket's virtual host",
          allow == "s3.us-east-1.amazonaws.com,nemesis-files.s3.us-east-1.amazonaws.com")

    # The database with IAM tokens
    for app, user in (DB_APPS | ({"agents": "nemesis_agents"} if llm else {})).items():
        e = env(objs, app)
        check(f"{name}: {app} connects to RDS as {user} with IAM tokens, CA-verified",
              (e.get("POSTGRES_AUTH"), e.get("POSTGRES_HOST"), e.get("POSTGRES_PORT"), e.get("POSTGRES_USER"),
               e.get("POSTGRES_DB"), e.get("POSTGRES_PARAMETERS"))
              == ("rds-iam", RDS, "5432", user, "enrichment", PARAMS)
              and mounts(objs, app).get("rds-ca") == CA_DIR)
    users = {e.get("value") for w in workloads(objs) for c in containers(w) for e in c.get("env", [])
             if e["name"] in ("POSTGRES_USER", "DATABASE_USER")}
    check(f"{name}: no container logs in as the owner (nemesis)", "nemesis" not in users and users)
    check(f"{name}: no URL logs in as the owner", "postgresql://nemesis@" not in text and "user=nemesis " not in text)
    e = env(objs, "alerting")
    check(f"{name}: alerting connects as nemesis_alerting",
          (e.get("POSTGRES_AUTH"), e.get("POSTGRES_USER"), e.get("POSTGRES_HOST"), e.get("POSTGRES_PARAMETERS"))
          == ("rds-iam", "nemesis_alerting", RDS, PARAMS))
    store = find(objs, "Component", "statestore")
    store_scopes = store["scopes"]
    check(f"{name}: only the sidecars that need it load the state store",
          set(store_scopes) == STATE_APPS)
    for w in workloads(objs):
        ann = w["spec"].get("template", {}).get("metadata", {}).get("annotations", {})
        if ann.get("dapr.io/enabled") == "true" and ann.get("dapr.io/app-id") in store_scopes:
            check(f"{name}: {w['metadata']['name']}'s Dapr sidecar mounts the RDS CA",
                  f"rds-ca:{CA_DIR}" in ann.get("dapr.io/volume-mounts", ""))
    store = find(objs, "Component", "statestore")
    meta = {m["name"]: m.get("value") for m in store["spec"]["metadata"]}
    check(f"{name}: the Dapr state store uses IAM as nemesis_dapr, CA-verified, schema dapr",
          meta.get("useAWSIAM") == "true" and meta.get("region") == REGION
          and meta.get("connectionString") == f"host={RDS} port=5432 user=nemesis_dapr dbname=enrichment "
                                              f"sslmode=verify-full sslrootcert={CA_DIR}/bundle.pem"
          and meta.get("tablePrefix") == "dapr.dapr_" and meta.get("metadataTableName") == "dapr.dapr_metadata"
          and not any(m.get("secretKeyRef") for m in store["spec"]["metadata"]))

    # archive-worker (assumed compromised): its sidecar alone logs in to the database, as nemesis_dapr
    worker = find(objs, "Deployment", "archive-worker")
    wann = worker["spec"]["template"]["metadata"]["annotations"]
    check(f"{name}: archive-worker's ServiceAccount carries its role",
          role_annotations(objs).get("archive-worker") == "arn:aws:iam::123456789012:role/nemesis-archive-worker")
    check(f"{name}: archive-worker's sidecar mounts the RDS CA and its (empty) secrets file",
          wann.get("dapr.io/volume-mounts") == f"dapr-secrets:/dapr/secrets,rds-ca:{CA_DIR}"
          and any(v["name"] == "rds-ca" and v.get("configMap", {}).get("name") == "rds-ca"
                  for v in pod_spec(worker)["volumes"]))
    e = env(objs, "archive-worker")
    check(f"{name}: archive-worker's app has no database login and mounts neither the CA nor the secrets file",
          not any(k.startswith(("POSTGRES", "DATABASE")) for k in e)
          and not {"rds-ca", "dapr-secrets"} & set(mounts(objs, "archive-worker")))
    check(f"{name}: archive-worker's Dapr secrets file is empty",
          json.loads(find(objs, "Secret", "nemesis-dapr-secrets-archive-worker")["stringData"]["secrets.json"]) == {})
    wpolicy = find(objs, "NetworkPolicy", "restrict-egress-archive-worker")
    wcidrs = {(c, p) for n, c, p in egress_cidrs(objs) if n == "restrict-egress-archive-worker"}
    wpods = {(peer["podSelector"]["matchLabels"]["app.kubernetes.io/name"], p.get("port"))
             for rule in wpolicy["spec"]["egress"] for peer in rule.get("to", [])
             if peer.get("podSelector", {}).get("matchLabels") and "namespaceSelector" not in peer
             for p in rule.get("ports", [])}
    check(f"{name}: archive-worker's egress adds exactly STS (443) and RDS (5432)",
          wcidrs == {(c, ("443",)) for c in STS_CIDRS} | {(c, ("5432",)) for c in RDS_CIDRS})
    check(f"{name}: archive-worker reaches S3 through the egress proxy's storage listener, and no PgBouncer",
          ("egress-proxy", 3129) in wpods and not any(n in ("pgbouncer", "postgres", "seaweedfs") for n, _ in wpods))

    # Hasura: dynamic secrets from its token writer
    e = env(objs, "hasura")
    check(f"{name}: hasura reads its database URL from the token writer's file",
          e.get("HASURA_GRAPHQL_METADATA_DATABASE_URL") == "dynamic-from-file:///var/run/nemesis/hasura-db/database-url"
          and e.get("HASURA_GRAPHQL_DYNAMIC_SECRETS_ALLOWED_PATH_PREFIX") == "/var/run/nemesis/hasura-db/"
          and "HASURA_GRAPHQL_DATABASE_URL" not in e)
    databases = find(objs, "ConfigMap", "hasura-metadata")["data"]
    check(f"{name}: hasura's source uses dynamic_from_file",
          "dynamic_from_file: /var/run/nemesis/hasura-db/database-url" in str(databases) and "from_env" not in str(databases))
    hasura = find(objs, "Deployment", "hasura")
    spec = pod_spec(hasura)
    init = [c for c in spec.get("initContainers", []) if c["name"] == "rds-token-init"]
    side = [c for c in spec["containers"] if c["name"] == "rds-token-writer"]
    check(f"{name}: hasura has the token writer as init container (--once) and sidecar",
          len(init) == 1 and len(side) == 1
          and init[0]["command"] == ["python", "-m", "common.rds_token_writer", "--once"]
          and side[0]["command"] == ["python", "-m", "common.rds_token_writer"])
    w = env(objs, "hasura", "rds-token-writer")
    check(f"{name}: the token writer gets its file, refresh, database, user (nemesis_hasura) and region",
          (w.get("RDS_TOKEN_URL_FILE"), w.get("RDS_TOKEN_REFRESH_SECONDS"), w.get("POSTGRES_AUTH"), w.get("POSTGRES_HOST"),
           w.get("POSTGRES_USER"), w.get("AWS_REGION"))
          == ("/var/run/nemesis/hasura-db/database-url", "600", "rds-iam", RDS, "nemesis_hasura", REGION)
          and side[0]["securityContext"].get("readOnlyRootFilesystem") is True
          and side[0]["securityContext"].get("allowPrivilegeEscalation") is False)
    check(f"{name}: the token file is in memory",
          any(v["name"] == "database-url" and v.get("emptyDir", {}).get("medium") == "Memory" for v in spec["volumes"]))

    # LLM: LiteLLM and Phoenix with IAM tokens
    if llm:
        e = env(objs, "litellm")
        check(f"{name}: litellm uses IAM_TOKEN_DB_AUTH, no DATABASE_URL",
              (e.get("IAM_TOKEN_DB_AUTH"), e.get("DATABASE_HOST"), e.get("DATABASE_PORT"), e.get("DATABASE_USER"),
               e.get("DATABASE_NAME"), e.get("DATABASE_SSLMODE"))
              == ("True", RDS, "5432", "nemesis_litellm", "litellm", "verify-full")
              and "DATABASE_URL" not in e and not any(k.startswith("AWS_ACCESS_KEY") or k.startswith("AWS_SECRET") for k in e))
        e = env(objs, "phoenix")
        check(f"{name}: phoenix uses IAM auth with a passwordless URL",
              e.get("PHOENIX_POSTGRES_USE_AWS_IAM_AUTH") == "true" and e.get("AWS_DEFAULT_REGION") == REGION
              and e.get("PHOENIX_SQL_DATABASE_URL") == f"postgresql://nemesis_phoenix@{RDS}:5432/phoenix?{PARAMS}")
        check(f"{name}: agents logs in as nemesis_agents with IAM (Phoenix's and LiteLLM's databases too), no URL of its own",
              (env(objs, "agents").get("POSTGRES_AUTH"), env(objs, "agents").get("POSTGRES_USER")) == ("rds-iam", "nemesis_agents")
              and "PHOENIX_SQL_DATABASE_URL" not in env(objs, "agents"))

    # The schema bootstrap Job, before the release's workloads
    job = find(objs, "Job", "db-init")
    ann = job["metadata"]["annotations"]
    e = env(objs, "db-init")
    check(f"{name}: db-init is a pre-install/pre-upgrade hook",
          ann.get("helm.sh/hook") == "pre-install,pre-upgrade" and pod_spec(job)["serviceAccountName"] == "db-init")
    check(f"{name}: db-init's ServiceAccount, SQL and CA exist before it",
          all("helm.sh/hook" in find(objs, k, n)["metadata"].get("annotations", {})
              for k, n in (("ServiceAccount", "db-init"), ("ConfigMap", "postgres-init"), ("ConfigMap", "db-init-rds-ca"))))
    check(f"{name}: db-init runs the bootstrap with the master user's IAM token",
          pod_spec(job)["containers"][0]["command"] == ["python", "-m", "common.db_bootstrap"]
          and (e.get("BOOTSTRAP_USER"), e.get("BOOTSTRAP_LLM_DATABASES"), e.get("POSTGRES_HOST"),
               e.get("POSTGRES_PARAMETERS"), e.get("AWS_REGION"))
          == ("nemesis_admin", "true" if llm else "false", RDS, PARAMS, REGION)
          and e.get("BOOTSTRAP_SQL_DIR") == "/etc/nemesis/db-init"
          and not {"BOOTSTRAP_AUTH", "BOOTSTRAP_SECRET_ARN"} & set(e))
    sql = next(v for v in pod_spec(job)["volumes"] if v["name"] == "sql")
    llm_sql = ["litellm-database.sql.in", "phoenix-database.sql.in"]
    check(f"{name}: db-init mounts the schema, the seed and the LLM databases' SQL only with LLM on",
          [i["key"] for i in sql["configMap"]["items"]] == ["01-schema.sql", "02-seed.sql"] + (llm_sql if llm else []))
    # The Job's first run is before the release's ordinary objects exist: its egress policy must be a hook too,
    # created before it
    policy = find(objs, "NetworkPolicy", "restrict-egress-db-init")
    if policy is not None:
        pann = policy["metadata"].get("annotations", {})
        check(f"{name}: db-init's egress policy exists before the Job runs",
              pann.get("helm.sh/hook") == "pre-install,pre-upgrade"
              and int(pann.get("helm.sh/hook-weight", "0")) < int(ann.get("helm.sh/hook-weight", "0")))

    # Network: only STS and RDS, only for their clients
    if True:
        rules = egress_cidrs(objs)
        added = {r for r in rules if r[1] in STS_CIDRS + RDS_CIDRS or r[1] == "10.0.0.2/32"}
        restricted = {d["metadata"]["name"][len("restrict-egress-"):] for d in objs
                      if d["kind"] == "NetworkPolicy" and d["metadata"]["name"].startswith("restrict-egress-")}
        iam_restricted = sorted(set(roles) & restricted)
        db_restricted = sorted(set(iam_restricted) - {"titus-scanner", "dotnet-service"})
        want = {(f"restrict-egress-{a}", c, ("443",)) for a in iam_restricted for c in STS_CIDRS}
        want |= {(f"restrict-egress-{a}", c, ("5432",)) for a in db_restricted for c in RDS_CIDRS}
        want |= {("allow-nemesis-dns", "10.0.0.2/32", ("53", "53"))}
        check(f"{name}: egress to STS (443) and RDS (5432) exactly for the restricted IAM pods, DNS upstream for the resolver",
              added == want)
        check(f"{name}: titus-scanner and dotnet-service (no database user) don't reach RDS",
              not any(r[0] in ("restrict-egress-titus-scanner", "restrict-egress-dotnet-service") and r[1] in RDS_CIDRS
                      for r in rules))
        check(f"{name}: gotenberg reaches neither", not any(r[0] == "restrict-egress-gotenberg" for r in added))
        check(f"{name}: db-init has its own egress policy", "db-init" in restricted)

    # DNS: the internal resolver forwards exactly the STS and RDS names
    core = find(objs, "ConfigMap", "nemesis-dns")["data"]["Corefile"]
    check(f"{name}: the internal resolver forwards only the STS and RDS names to the VPC resolver",
          f"{STS}:1053 {RDS}:1053 {{\n    errors\n    forward . 10.0.0.2\n    cache 30\n}}" in core
          and core.count("forward") == 1)
    check(f"{name}: STS bypasses the egress proxy",
          all(STS in env(objs, app)["NO_PROXY"] for app in ["alerting", "decompiler-service"] + (["litellm"] if llm else [])))

# --- each mode alone ---
s3 = docs("s3-only.yaml")
check("s3 only: roles only for the S3 clients",
      sorted(role_annotations(s3)) == sorted(["web-api", "file-enrichment", "document-conversion", "archive-worker",
                                              "titus-scanner", "dotnet-service", "decompiler-service", "housekeeping",
                                              "agents"]))
s3_worker = {(c, p) for n, c, p in egress_cidrs(s3) if n == "restrict-egress-archive-worker"}
check("s3 only: archive-worker reaches STS and still PgBouncer, not RDS",
      s3_worker == {(c, ("443",)) for c in STS_CIDRS}
      and "pgbouncer" in str(find(s3, "NetworkPolicy", "restrict-egress-archive-worker"))
      and "rds-ca" not in str(find(s3, "Deployment", "archive-worker")))
check("s3 only: the bundled database stays", all(find(s3, k, n) is not None for k, n in BUNDLED_DB))
check("s3 only: the resolver forwards only STS",
      f"{STS}:1053 {{" in find(s3, "ConfigMap", "nemesis-dns")["data"]["Corefile"])
check("s3 only: no RDS egress", not any(r[1] in RDS_CIDRS for r in egress_cidrs(s3)))
check("s3 only: the database password stays", "POSTGRES_PASSWORD" in find(s3, "Secret", "nemesis-secrets")["stringData"])
rds = docs("rds-only.yaml")
check("rds only: static S3 keys stay",
      env(rds, "web-api").get("S3_ACCESS_KEY") == "secret:S3_ACCESS_KEY_WEB_API" and "S3_AUTH" not in env(rds, "web-api"))
check("rds only: every database client has its role, and nothing else",
      sorted(role_annotations(rds)) == sorted(set(BASE_ROLES + LLM_ROLES) - {"titus-scanner", "dotnet-service"}))
rds_worker = {(c, p) for n, c, p in egress_cidrs(rds) if n == "restrict-egress-archive-worker"}
check("rds only: archive-worker reaches STS and RDS, keeps its static S3 keys and SeaweedFS, no PgBouncer",
      rds_worker == {(c, ("443",)) for c in STS_CIDRS} | {(c, ("5432",)) for c in RDS_CIDRS}
      and env(rds, "archive-worker").get("S3_ACCESS_KEY") == "secret:S3_ACCESS_KEY_ARCHIVE_WORKER"
      and "seaweedfs" in str(find(rds, "NetworkPolicy", "restrict-egress-archive-worker"))
      and "pgbouncer" not in str(find(rds, "NetworkPolicy", "restrict-egress-archive-worker")))
# folder-watcher: no object store, no database, so no IAM role, AWS setting, CA or STS/RDS egress in either mode
watcher_objs = docs("eks-watcher.yaml")
watcher = find(watcher_objs, "Deployment", "folder-watcher")
watcher_sa = find(watcher_objs, "ServiceAccount", "folder-watcher")
check("folder-watcher: renders in both modes with a ServiceAccount that has no IAM role",
      watcher is not None and watcher_sa is not None and "folder-watcher" not in role_annotations(watcher_objs)
      and not (watcher_sa["metadata"].get("annotations") or {}))
check("folder-watcher: no AWS, S3 or database setting, no RDS CA",
      not any(k.startswith(("AWS_", "S3_", "POSTGRES")) for c in containers(watcher) for k in
              [e["name"] for e in c.get("env", [])])
      and "rds-ca" not in str(watcher))
check("folder-watcher: its egress policy reaches neither STS nor RDS",
      find(watcher_objs, "NetworkPolicy", "restrict-egress-folder-watcher") is not None
      and not any(n == "restrict-egress-folder-watcher" for n, _, _ in egress_cidrs(watcher_objs)))
check("eks: db-init has an egress policy", find(docs("eks-base.yaml"), "NetworkPolicy", "restrict-egress-db-init") is not None)
open_ = docs("eks-open.yaml")
check("no policies or resolver: renders without CIDRs or upstream servers",
      find(open_, "Job", "db-init") is not None and find(open_, "ConfigMap", "nemesis-dns") is None)

# --- missing or wrong values fail the render, saying what is needed ---
check("fail: unknown storage.s3.auth", failed("bad-auth", "storage.s3.auth must be static or iam"))
check("fail: unknown postgres.mode", failed("bad-mode", "postgres.mode must be bundled or rds"))
check("fail: iam with the bundled store", failed("iam-seaweedfs", "storage.s3.auth=iam needs storage.backend=s3"))
check("fail: no region", failed("no-region", "aws.region (e.g. us-east-1) is required"))
check("fail: a missing role", failed("no-role", "aws.roleArns.titus-scanner"))
check("fail: a missing database client's role with RDS alone", failed("no-db-role", "aws.roleArns.decompiler-service"))
check("fail: archive-worker's missing role", failed("no-worker-role", "aws.roleArns.archive-worker"))
check("fail: archive-worker's missing role with RDS alone", failed("no-worker-db-role", "aws.roleArns.archive-worker"))
check("fail: archive-worker autoscaling with RDS",
      failed("worker-autoscaled", "autoscaling.archiveWorker.enabled is not supported with postgres.mode=rds"))
check("rds only: titus-scanner and dotnet-service need no role", (tmp / "rds-no-s3-roles.yaml").stat().st_size > 0)
check("fail: a missing LLM role", failed("no-llm-role", "aws.roleArns.phoenix"))
check("fail: a role that is not an ARN", failed("bad-role", "aws.roleArns.web-api"))
check("fail: no STS endpoint CIDRs", failed("no-sts", "aws.stsEndpointCidrs"))
check("fail: no upstream resolver", failed("no-upstream", "internalDns.upstreamServers"))
check("fail: an upstream resolver that is not an address", failed("bad-upstream", "is not an IPv4 address"))
check("fail: no RDS host", failed("no-host", "postgres.rds.host"))
check("fail: no RDS CA bundle", failed("no-ca", "postgres.rds.caBundle"))
check("fail: no RDS CIDRs", failed("no-cidrs", "postgres.rds.cidrs"))
check("fail: no master user", failed("no-bootstrap-user", "postgres.rds.bootstrap.user"))
check("fail: token refresh beyond the token's life", failed("bad-refresh", "postgres.rds.tokenRefreshSeconds must be 30 to 840"))

# --- the IAM roles' database users (k8s/aws/managed-data.cfn.yaml): each its own, never the owner ---


class CfnLoader(yaml.SafeLoader):
    """Reads CloudFormation's short-form tags (!Sub, !Ref, ...) as plain values"""


def _cfn_tag(loader, suffix, node):
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    return loader.construct_mapping(node)


CfnLoader.add_multi_constructor("!", _cfn_tag)
cfn = yaml.load(Path(sys.argv[2]).read_text(), Loader=CfnLoader)  # noqa: S506 (SafeLoader subclass)
DBUSER = "arn:${AWS::Partition}:rds-db:${AWS::Region}:${AWS::AccountId}:dbuser:${Database.DbiResourceId}/"
WANT_DB_USERS = {
    "WebApiRole": {"nemesis_web", "nemesis_api"},
    "FileEnrichmentRole": {"nemesis_enrichment", "nemesis_dapr"},
    "DocumentConversionRole": {"nemesis_conversion", "nemesis_dapr"},
    "ArchiveWorkerRole": {"nemesis_dapr"},
    "TitusScannerRole": set(),
    "DotnetServiceRole": set(),
    "DecompilerServiceRole": {"nemesis_decompiler"},
    "HousekeepingRole": {"nemesis_housekeeping"},
    "AlertingRole": {"nemesis_alerting"},
    "AgentsRole": {"nemesis_agents"},
    "HasuraRole": {"nemesis_hasura"},
    "LitellmRole": {"nemesis_litellm"},
    "PhoenixRole": {"nemesis_phoenix"},
    "BootstrapRole": {"${DbMasterUsername}"},
}


def db_users(resource):
    out = []
    for policy in resource["Properties"].get("Policies", []):
        for stmt in policy["PolicyDocument"]["Statement"]:
            actions = stmt["Action"] if isinstance(stmt["Action"], list) else [stmt["Action"]]
            if not any(a.startswith("rds-db:") or a == "*" for a in actions):
                continue
            resources = stmt["Resource"] if isinstance(stmt["Resource"], list) else [stmt["Resource"]]
            out += [r[len(DBUSER):] if r.startswith(DBUSER) else r for r in resources]
    return out


roles = {name: r for name, r in cfn["Resources"].items() if r["Type"] == "AWS::IAM::Role"}
check("cfn: the template's IAM roles are the expected ones", set(roles) == set(WANT_DB_USERS))
for name, want in WANT_DB_USERS.items():
    got = db_users(roles[name]) if name in roles else None
    check(f"cfn: {name} may connect only as {sorted(want) or 'no database user'}",
          got is not None and set(got) == want and len(got) == len(want))
check("cfn: no role may connect as the owner, nemesis",
      not any("nemesis" in db_users(r) for r in roles.values()))
# The chart gives each database client's pod the user its IAM role allows
CHART_USER = {"WebApiRole": ("web-api", "nemesis_web"), "FileEnrichmentRole": ("file-enrichment", "nemesis_enrichment"),
              "DocumentConversionRole": ("document-conversion", "nemesis_conversion"),
              "DecompilerServiceRole": ("decompiler-service", "nemesis_decompiler"),
              "HousekeepingRole": ("housekeeping", "nemesis_housekeeping"), "AlertingRole": ("alerting", "nemesis_alerting"),
              "AgentsRole": ("agents", "nemesis_agents")}
all_objs = docs("eks-all.yaml")
for role, (app, user) in CHART_USER.items():
    check(f"cfn/chart: {app}'s POSTGRES_USER ({user}) is one its role may connect as",
          env(all_objs, app).get("POSTGRES_USER") == user and user in WANT_DB_USERS[role])
store_ids = set(find(all_objs, "Component", "statestore")["scopes"])
dapr_roles = {r for r, users in WANT_DB_USERS.items() if "nemesis_dapr" in users}
check("cfn/chart: exactly the roles of the state store's sidecars may connect as nemesis_dapr",
      dapr_roles == {"FileEnrichmentRole", "DocumentConversionRole", "ArchiveWorkerRole"}
      and store_ids == {"file-enrichment", "document-conversion", "archive-worker"})


def s3_actions(resource):
    out = set()
    for policy in resource["Properties"].get("Policies", []):
        for stmt in policy["PolicyDocument"]["Statement"]:
            actions = stmt["Action"] if isinstance(stmt["Action"], list) else [stmt["Action"]]
            out |= {a for a in actions if a.startswith("s3:") or a == "*"}
    return out


check("cfn: archive-worker's role reads and writes objects, never deletes them",
      s3_actions(roles.get("ArchiveWorkerRole", {"Properties": {}}))
      == {"s3:GetObject", "s3:PutObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts", "s3:ListBucket"})
check("cfn: archive-worker's role trusts only its ServiceAccount",
      "system:serviceaccount:${Namespace}:archive-worker" in str(roles.get("ArchiveWorkerRole", {}))
      and "ArchiveWorkerRole.Arn" in str(cfn["Outputs"].get("ArchiveWorkerRoleArn")))

if failures:
    print(f"{failures} check(s) failed")
    sys.exit(1)
print("All checks passed")
EOF
