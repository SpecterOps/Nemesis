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
  secretsKey: fixedsk
  daprApiToken: t1
  daprAppApiToken: t2
  agentsAppApiToken: t3
  fileEnrichmentAppApiToken: t4
  documentConversionAppApiToken: t5
  decompilerAppApiToken: t6
  housekeepingAppApiToken: t7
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
# The bootstrap reading the master secret from Secrets Manager
render "$TMP/eks-sm.yaml" "${EKS[@]}" --set postgres.rds.bootstrap.auth=secretsmanager \
  --set postgres.rds.bootstrap.secretArn=arn:aws:secretsmanager:us-east-1:123456789012:secret:rds-master \
  --set-json 'aws.secretsManagerEndpointCidrs=["10.0.3.10/32"]'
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
fail_render no-llm-role "${EKS[@]}" "${LLM[@]}" --set aws.roleArns.phoenix=
fail_render bad-role "${EKS[@]}" --set aws.roleArns.web-api=nemesis-web-api
fail_render no-sts "${EKS[@]}" --set-json 'aws.stsEndpointCidrs=[]'
fail_render no-upstream "${EKS[@]}" --set-json 'internalDns.upstreamServers=[]'
fail_render bad-upstream "${EKS[@]}" --set-json 'internalDns.upstreamServers=["dns.example"]'
fail_render no-host "${EKS[@]}" --set postgres.rds.host=
fail_render no-ca "${EKS[@]}" --set postgres.rds.caBundle=
fail_render no-cidrs "${EKS[@]}" --set-json 'postgres.rds.cidrs=[]'
fail_render bad-bootstrap "${EKS[@]}" --set postgres.rds.bootstrap.auth=password
fail_render bad-refresh "${EKS[@]}" --set-string postgres.rds.tokenRefreshSeconds=900
fail_render no-secret-arn "${EKS[@]}" --set postgres.rds.bootstrap.auth=secretsmanager
fail_render no-sm-cidrs "${EKS[@]}" --set postgres.rds.bootstrap.auth=secretsmanager \
  --set postgres.rds.bootstrap.secretArn=arn:aws:secretsmanager:us-east-1:123456789012:secret:rds-master

python3 - "$TMP" <<'EOF'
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


SECRET_KEYS = ("S3_ACCESS_KEY", "S3_SECRET_KEY", "POSTGRES_PASSWORD", "POSTGRES_USER", "HASURA_DATABASE_URL",
               "NEMESIS_API_DB_PASSWORD", "NEMESIS_ALERTING_DB_PASSWORD", "DATABASE_URL")
FORBIDDEN_ENV = ("S3_ACCESS_KEY", "S3_SECRET_KEY", "POSTGRES_PASSWORD", "NEMESIS_API_DB_PASSWORD",
                 "NEMESIS_ALERTING_DB_PASSWORD", "HASURA_GRAPHQL_DATABASE_URL", "DATABASE_URL")
BUNDLED_DB = [("Deployment", "postgres"), ("Service", "postgres"), ("PersistentVolumeClaim", "postgres-data"),
              ("Deployment", "pgbouncer"), ("Service", "pgbouncer"), ("ConfigMap", "pgbouncer-config"),
              ("Secret", "pgbouncer-userlist"), ("NetworkPolicy", "allow-postgres"), ("NetworkPolicy", "allow-pgbouncer")]
EXPORTER = [("Deployment", "postgres-exporter"), ("Service", "postgres-exporter"),
            ("NetworkPolicy", "allow-postgres-exporter")]
BASE_ROLES = ["web-api", "file-enrichment", "document-conversion", "titus-scanner", "dotnet-service",
              "decompiler-service", "housekeeping", "alerting", "hasura", "db-init"]
LLM_ROLES = ["agents", "litellm", "phoenix"]
DB_APPS = ["web-api", "file-enrichment", "document-conversion", "decompiler-service", "housekeeping"]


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
        bad = [k for k in data if k.startswith(SECRET_KEYS)]
        check(f"{name}: Secret {s['metadata']['name']} holds no S3 key or database password", not bad)
        dapr_file = data.get("secrets.json")
        if dapr_file:
            check(f"{name}: the Dapr secrets file holds no database credentials",
                  not any(k.startswith("POSTGRES") for k in json.loads(dapr_file)))
    for w in workloads(objs):
        for c in containers(w):
            names = {e["name"] for e in c.get("env", [])}
            keys = {e["valueFrom"]["secretKeyRef"]["key"] for e in c.get("env", []) if "secretKeyRef" in e.get("valueFrom", {})}
            bad = sorted(n for n in names | keys if n.startswith(FORBIDDEN_ENV))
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
          not any(n.startswith(FORBIDDEN_ENV) for w in workloads(objs) for c in containers(w) for n in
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
    for app in ["web-api", "file-enrichment", "document-conversion", "titus-scanner", "dotnet-service",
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
    for app in DB_APPS + (["agents"] if llm else []):
        e = env(objs, app)
        check(f"{name}: {app} connects to RDS with IAM tokens, CA-verified",
              (e.get("POSTGRES_AUTH"), e.get("POSTGRES_HOST"), e.get("POSTGRES_PORT"), e.get("POSTGRES_USER"),
               e.get("POSTGRES_DB"), e.get("POSTGRES_PARAMETERS"))
              == ("rds-iam", RDS, "5432", "nemesis", "enrichment", PARAMS)
              and mounts(objs, app).get("rds-ca") == CA_DIR)
    e = env(objs, "alerting")
    check(f"{name}: alerting connects as nemesis_alerting",
          (e.get("POSTGRES_AUTH"), e.get("POSTGRES_USER"), e.get("POSTGRES_HOST"), e.get("POSTGRES_PARAMETERS"))
          == ("rds-iam", "nemesis_alerting", RDS, PARAMS))
    store = find(objs, "Component", "statestore")
    store_scopes = store["scopes"]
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
    check(f"{name}: the token writer gets its file, refresh, database and region",
          (w.get("RDS_TOKEN_URL_FILE"), w.get("RDS_TOKEN_REFRESH_SECONDS"), w.get("POSTGRES_AUTH"), w.get("POSTGRES_HOST"),
           w.get("AWS_REGION")) == ("/var/run/nemesis/hasura-db/database-url", "600", "rds-iam", RDS, REGION)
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
              == ("True", RDS, "5432", "nemesis", "litellm", "verify-full")
              and "DATABASE_URL" not in e and not any(k.startswith("AWS_ACCESS_KEY") or k.startswith("AWS_SECRET") for k in e))
        e = env(objs, "phoenix")
        check(f"{name}: phoenix uses IAM auth with a passwordless URL",
              e.get("PHOENIX_POSTGRES_USE_AWS_IAM_AUTH") == "true" and e.get("AWS_DEFAULT_REGION") == REGION
              and e.get("PHOENIX_SQL_DATABASE_URL") == f"postgresql://nemesis@{RDS}:5432/phoenix?{PARAMS}")
        check(f"{name}: agents reach Phoenix's database without a password",
              env(objs, "agents").get("PHOENIX_SQL_DATABASE_URL") == f"postgresql://nemesis@{RDS}:5432/phoenix?{PARAMS}")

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
          and (e.get("BOOTSTRAP_AUTH"), e.get("BOOTSTRAP_USER"), e.get("BOOTSTRAP_LLM_DATABASES"), e.get("POSTGRES_HOST"),
               e.get("POSTGRES_PARAMETERS"), e.get("AWS_REGION"))
          == ("iam", "nemesis_admin", "true" if llm else "false", RDS, PARAMS, REGION)
          and e.get("BOOTSTRAP_SQL_DIR") == "/etc/nemesis/db-init")

    # Network: only STS and RDS, only for their clients
    if True:
        rules = egress_cidrs(objs)
        added = {r for r in rules if r[1] in STS_CIDRS + RDS_CIDRS or r[1] == "10.0.0.2/32"}
        restricted = {d["metadata"]["name"][len("restrict-egress-"):] for d in objs
                      if d["kind"] == "NetworkPolicy" and d["metadata"]["name"].startswith("restrict-egress-")}
        iam_restricted = sorted(set(roles) & restricted)
        want = {(f"restrict-egress-{a}", c, ("443",)) for a in iam_restricted for c in STS_CIDRS}
        want |= {(f"restrict-egress-{a}", c, ("5432",)) for a in iam_restricted for c in RDS_CIDRS}
        want |= {("allow-nemesis-dns", "10.0.0.2/32", ("53", "53"))}
        check(f"{name}: egress to STS (443) and RDS (5432) exactly for the restricted IAM pods, DNS upstream for the resolver",
              added == want)
        check(f"{name}: titus-scanner and dotnet-service (Dapr state only) reach RDS",
              ("restrict-egress-titus-scanner", RDS_CIDRS[0], ("5432",)) in rules
              and ("restrict-egress-dotnet-service", RDS_CIDRS[0], ("5432",)) in rules)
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
      sorted(role_annotations(s3)) == sorted(["web-api", "file-enrichment", "document-conversion", "titus-scanner",
                                              "dotnet-service", "decompiler-service", "housekeeping", "agents"]))
check("s3 only: the bundled database stays", all(find(s3, k, n) is not None for k, n in BUNDLED_DB))
check("s3 only: the resolver forwards only STS",
      f"{STS}:1053 {{" in find(s3, "ConfigMap", "nemesis-dns")["data"]["Corefile"])
check("s3 only: no RDS egress", not any(r[1] in RDS_CIDRS for r in egress_cidrs(s3)))
check("s3 only: the database password stays", "POSTGRES_PASSWORD" in find(s3, "Secret", "nemesis-secrets")["stringData"])
rds = docs("rds-only.yaml")
check("rds only: static S3 keys stay",
      env(rds, "web-api").get("S3_ACCESS_KEY") == "secret:S3_ACCESS_KEY_WEB_API" and "S3_AUTH" not in env(rds, "web-api"))
check("rds only: every database client has its role",
      sorted(role_annotations(rds)) == sorted(BASE_ROLES + LLM_ROLES))
sm = docs("eks-sm.yaml")
e = env(sm, "db-init")
check("secretsmanager: db-init reads the master secret, and only it reaches Secrets Manager",
      (e["BOOTSTRAP_AUTH"], e["BOOTSTRAP_SECRET_ARN"])
      == ("secretsmanager", "arn:aws:secretsmanager:us-east-1:123456789012:secret:rds-master")
      and {r for r in egress_cidrs(sm) if r[1] == "10.0.3.10/32"} == {("restrict-egress-db-init", "10.0.3.10/32", ("443",))})
open_ = docs("eks-open.yaml")
check("no policies or resolver: renders without CIDRs or upstream servers",
      find(open_, "Job", "db-init") is not None and find(open_, "ConfigMap", "nemesis-dns") is None)

# --- missing or wrong values fail the render, saying what is needed ---
check("fail: unknown storage.s3.auth", failed("bad-auth", "storage.s3.auth must be static or iam"))
check("fail: unknown postgres.mode", failed("bad-mode", "postgres.mode must be bundled or rds"))
check("fail: iam with the bundled store", failed("iam-seaweedfs", "storage.s3.auth=iam needs storage.backend=s3"))
check("fail: no region", failed("no-region", "aws.region (e.g. us-east-1) is required"))
check("fail: a missing role", failed("no-role", "aws.roleArns.titus-scanner"))
check("fail: a missing LLM role", failed("no-llm-role", "aws.roleArns.phoenix"))
check("fail: a role that is not an ARN", failed("bad-role", "aws.roleArns.web-api"))
check("fail: no STS endpoint CIDRs", failed("no-sts", "aws.stsEndpointCidrs"))
check("fail: no upstream resolver", failed("no-upstream", "internalDns.upstreamServers"))
check("fail: an upstream resolver that is not an address", failed("bad-upstream", "is not an IPv4 address"))
check("fail: no RDS host", failed("no-host", "postgres.rds.host"))
check("fail: no RDS CA bundle", failed("no-ca", "postgres.rds.caBundle"))
check("fail: no RDS CIDRs", failed("no-cidrs", "postgres.rds.cidrs"))
check("fail: unknown bootstrap auth", failed("bad-bootstrap", "postgres.rds.bootstrap.auth must be iam or secretsmanager"))
check("fail: token refresh beyond the token's life", failed("bad-refresh", "postgres.rds.tokenRefreshSeconds must be 30 to 840"))
check("fail: secretsmanager without its secret", failed("no-secret-arn", "postgres.rds.bootstrap.secretArn"))
check("fail: secretsmanager without its endpoint", failed("no-sm-cidrs", "aws.secretsManagerEndpointCidrs"))

if failures:
    print(f"{failures} check(s) failed")
    sys.exit(1)
print("All checks passed")
EOF
