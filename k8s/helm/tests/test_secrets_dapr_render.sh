#!/usr/bin/env bash
# Render-time checks for generated credentials and Dapr sidecar hardening (audit 2026-11-24, findings #2 and #3).
# Requires helm and python3 with PyYAML. Run: ./k8s/helm/tests/test_secrets_dapr_render.sh
set -euo pipefail

CHART="$(cd "$(dirname "${BASH_SOURCE[0]}")/../nemesis" && pwd)"
REPO="$(cd "$CHART/../../.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

render() { # render OUTFILE [helm args...]
  local out=$1
  shift
  helm template nemesis "$CHART" "$@" > "$out"
}

# full: every optional component, the mounted folder (folder-watcher) included
render "$TMP/full.yaml" --set llm.enabled=true --set monitoring.enabled=true --set mountedContainers.enabled=true
render "$TMP/minimal.yaml"
render "$TMP/full2.yaml" --set llm.enabled=true
render "$TMP/app-ids.yaml" --set llm.enabled=true --set webApi.dapr.appId=nemesis-web-api --set alerting.dapr.appId=nemesis-alerting
render "$TMP/explicit.yaml" --set llm.enabled=true --set-string credentials.postgres.password=pg-explicit \
  --set-string credentials.rabbitmq.password=rmq-explicit --set-string credentials.s3.secretKey=s3-explicit \
  --set-string credentials.apiDbPassword=api-explicit --set-string credentials.daprApiToken=tok-explicit
# A public default passed explicitly must fail the render
for setting in credentials.postgres.password=Qwerty12345 credentials.rabbitmq.password=Qwerty12345 \
  credentials.s3.secretKey=Qwerty12345; do
  name="${setting%%=*}"
  if render "$TMP/default-$name.yaml" --set-string "$setting" 2> "$TMP/default-$name.err"; then
    echo "rendered" > "$TMP/default-$name.status"
  else
    echo "failed" > "$TMP/default-$name.status"
  fi
done

python3 - "$TMP" "$REPO" <<'EOF'
import json
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

import yaml

tmp, repo = Path(sys.argv[1]), Path(sys.argv[2])
failures = 0


def check(desc, cond):
    global failures
    print(("ok   - " if cond else "FAIL - ") + desc)
    failures += 0 if cond else 1


def docs(name):
    return [d for d in yaml.safe_load_all((tmp / name).read_text()) if d]


def find(objs, kind, name):
    return next(d for d in objs if d["kind"] == kind and d["metadata"]["name"] == name)


def pods(objs):
    return [d for d in objs if d["kind"] in ("Deployment", "StatefulSet", "DaemonSet")]


def annotations(d):
    return d["spec"]["template"]["metadata"].get("annotations") or {}


full = docs("full.yaml")
text = (tmp / "full.yaml").read_text()
secrets = find(full, "Secret", "nemesis-secrets")["stringData"]

# --- #2: no public default credentials; generated ones are long and consistent everywhere ---
for default in ("Qwerty12345", "pass456", "admin123"):
    check(f"no {default} anywhere in the rendered chart", default not in text)
GENERATED = ("POSTGRES_PASSWORD", "RABBITMQ_PASSWORD", "S3_SECRET_KEY", "NEMESIS_API_DB_PASSWORD",
             "NEMESIS_ALERTING_DB_PASSWORD", "NEMESIS_SECRETS_KEY", "RABBITMQ_UI_TOKEN_KEY")
for name in GENERATED:
    check(f"{name} is generated (48 random characters)", len(secrets[name]) == 48 and secrets[name].isalnum())
check("generated credentials differ from each other", len({secrets[n] for n in GENERATED}) == len(GENERATED))
token = find(full, "Secret", "nemesis-dapr-api-token")["stringData"]["token"]
check("Dapr API token is generated", len(token) == 48 and token not in {secrets[n] for n in GENERATED})
app_token = find(full, "Secret", "nemesis-dapr-app-token")["stringData"]["token"]
check("web-api's app token is generated and differs from the API token", len(app_token) == 48 and app_token != token)
app_tokens = [find(full, "Secret", secret)["stringData"]["token"]
              for secret in ("nemesis-dapr-app-token", "nemesis-agents-app-token", "nemesis-file-enrichment-app-token",
                             "nemesis-document-conversion-app-token", "nemesis-decompiler-app-token",
                             "nemesis-housekeeping-app-token", "nemesis-archive-worker-app-token")]
check("every app token is generated, and each differs from the others and from the API token",
      all(len(t) == 48 and t.isalnum() for t in app_tokens) and len(set(app_tokens) | {token}) == len(app_tokens) + 1)
check("no agents app token without the LLM services",
      not [d for d in docs("minimal.yaml") if d["kind"] == "Secret" and d["metadata"]["name"] == "nemesis-agents-app-token"])
full2 = find(docs("full2.yaml"), "Secret", "nemesis-secrets")["stringData"]
check("each render without an installed release generates new values", full2["POSTGRES_PASSWORD"] != secrets["POSTGRES_PASSWORD"])

dapr_file = json.loads(find(full, "Secret", "nemesis-dapr-secrets")["stringData"]["secrets.json"])
check("Dapr secrets file has the same Postgres password", dapr_file["POSTGRES_PASSWORD"] == secrets["POSTGRES_PASSWORD"])
check("Dapr secrets file has the same RabbitMQ password", dapr_file["RABBITMQ_PASSWORD"] == secrets["RABBITMQ_PASSWORD"])
check("Dapr secrets file drops what no app reads through Dapr (the S3 keys are in each app's environment)",
      not {"NEMESIS_API_DB_PASSWORD", "NEMESIS_ALERTING_DB_PASSWORD", "S3_ACCESS_KEY", "S3_SECRET_KEY"} & set(dapr_file)
      and not any(k.startswith("S3_") for k in dapr_file))
check("state store URL carries the generated password",
      unquote(urlsplit(dapr_file["POSTGRES_STATESTORE_URL"]).password) == secrets["POSTGRES_PASSWORD"])
check("RabbitMQ connection string carries the generated password",
      unquote(urlsplit(secrets["RABBITMQ_CONNECTION_STRING"]).password) == secrets["RABBITMQ_PASSWORD"])
aw_file = json.loads(find(full, "Secret", "nemesis-archive-worker-dapr-secrets")["stringData"]["secrets.json"])
check("archive-worker's sidecar gets only the state store URL, never the shared Dapr secrets file",
      set(aw_file) == {"POSTGRES_STATESTORE_URL"} and aw_file["POSTGRES_STATESTORE_URL"] == dapr_file["POSTGRES_STATESTORE_URL"])
aw_vols = {v["name"]: v for v in find(full, "Deployment", "archive-worker")["spec"]["template"]["spec"]["volumes"]}
check("archive-worker mounts its own Dapr secrets file",
      aw_vols["dapr-secrets"]["secret"]["secretName"] == "nemesis-archive-worker-dapr-secrets")
userlist = find(full, "Secret", "pgbouncer-userlist")["stringData"]["userlist.txt"]
check("pgbouncer userlist has the generated password", f'"{secrets["POSTGRES_PASSWORD"]}"' in userlist)


def env_of(objs, kind, name, container):
    c = next(c for c in find(objs, kind, name)["spec"]["template"]["spec"]["containers"] if c["name"] == container)
    return {e["name"]: e for e in c.get("env", [])}


def from_secret(env, name, secret="nemesis-secrets", key=None):
    ref = env.get(name, {}).get("valueFrom", {}).get("secretKeyRef", {})
    return ref.get("name") == secret and ref.get("key") == (key or name)


pg_env = env_of(full, "Deployment", "postgres", "postgres")
check("postgres gets NEMESIS_API_DB_PASSWORD from the secret", from_secret(pg_env, "NEMESIS_API_DB_PASSWORD"))
check("postgres gets NEMESIS_ALERTING_DB_PASSWORD from the secret", from_secret(pg_env, "NEMESIS_ALERTING_DB_PASSWORD"))
alerting_env = env_of(full, "Deployment", "alerting", "alerting")
check("alerting gets NEMESIS_ALERTING_DB_PASSWORD from the secret, and not the owner's credentials",
      from_secret(alerting_env, "NEMESIS_ALERTING_DB_PASSWORD")
      and not {"POSTGRES_USER", "POSTGRES_PASSWORD", "HASURA_ADMIN_SECRET"} & set(alerting_env))
agents_env = env_of(full, "Deployment", "agents", "agents")
check("agents (the chatbot's data tools) gets NEMESIS_API_DB_PASSWORD from the secret (not a literal)",
      from_secret(agents_env, "NEMESIS_API_DB_PASSWORD"))
init = find(full, "ConfigMap", "postgres-init")["data"]
check("postgres init sets nemesis_api's password from the environment",
      init["04-api-password.sh"] == (repo / "infra/postgres/04-api-password.sh").read_text().rstrip("\n"))
check("no chatbot database role any more", "chatbot_readonly" not in text and "03-chatbot-password.sh" not in init)

explicit = docs("explicit.yaml")
ex = find(explicit, "Secret", "nemesis-secrets")["stringData"]
check("explicit credentials are used as-is",
      (ex["POSTGRES_PASSWORD"], ex["RABBITMQ_PASSWORD"], ex["S3_SECRET_KEY"], ex["NEMESIS_API_DB_PASSWORD"])
      == ("pg-explicit", "rmq-explicit", "s3-explicit", "api-explicit"))
check("explicit Dapr API token is used", find(explicit, "Secret", "nemesis-dapr-api-token")["stringData"]["token"] == "tok-explicit")
for name in ("credentials.postgres.password", "credentials.rabbitmq.password", "credentials.s3.secretKey"):
    check(f"explicit public default for {name} fails the render",
          (tmp / f"default-{name}.status").read_text().strip() == "failed"
          and "public default" in (tmp / f"default-{name}.err").read_text())

# --- #3: every sidecar requires the API token, listens on loopback, and has a scoped secrets API ---
PG = {"POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_HOST", "POSTGRES_PORT", "POSTGRES_DB", "POSTGRES_PARAMETERS"}
ALLOWED = {
    "web-api": PG | {"RABBITMQ_USER", "RABBITMQ_PASSWORD"},
    "file-enrichment": PG,
    "document-conversion": PG,
    "housekeeping": PG | {"RABBITMQ_USER", "RABBITMQ_PASSWORD"},
    "alerting": set(),  # it logs in to the database as nemesis_alerting, with its own password
    "agents": PG | {"LITELLM_ADMIN_KEY"},
    "titus-scanner": set(),
    "dotnet-service": set(),
    "decompiler-service": PG,
    "gotenberg": set(),
    "archive-worker": set(),  # untrusted parsing: its sidecar resolves the state store, the app reads no secret
    "folder-watcher": set(),  # no component at all
}
# Who may invoke each app through Dapr (grep /v1.0/invoke/ in projects/); compose's configurations list the same.
# A caller maps to the one route it may call, or to None when it may call every route. A route is called with POST,
# unless it names its verbs ("GET,POST /imports": Dapr matches the name as a path prefix, so GET /imports/{id} too).
EXPUNGE, KEYS = "/internal/projects/expunge", "/internal/object-keys"
ZIP = ("/internal/zip/list", "/internal/zip/read")
IMPORTS = "GET,POST /imports"
CALLERS = {
    "web-api": {"housekeeping": EXPUNGE}
    | dict.fromkeys(("agents", "decompiler-service", "document-conversion", "dotnet-service", "file-enrichment",
                     "titus-scanner", "archive-worker"), KEYS),
    "document-conversion": {"housekeeping": EXPUNGE}, "titus-scanner": {}, "dotnet-service": {},
    "file-enrichment": {"web-api": None, "housekeeping": EXPUNGE, "folder-watcher": IMPORTS},
    "decompiler-service": {"web-api": None, "housekeeping": EXPUNGE},
    "alerting": {"web-api": None}, "housekeeping": {"web-api": None},
    "agents": {"web-api": None, "alerting": None, "housekeeping": EXPUNGE},
    "gotenberg": dict.fromkeys(("web-api", "file-enrichment", "document-conversion")),
    "archive-worker": {"web-api": ZIP},
    "folder-watcher": {"housekeeping": EXPUNGE},
}
# The apps that check the token their sidecar presents, each with its own Secret
APP_TOKENS = {
    "web-api": "nemesis-dapr-app-token", "agents": "nemesis-agents-app-token",
    "file-enrichment": "nemesis-file-enrichment-app-token",
    "document-conversion": "nemesis-document-conversion-app-token",
    "decompiler-service": "nemesis-decompiler-app-token",
    "housekeeping": "nemesis-housekeeping-app-token",
    "archive-worker": "nemesis-archive-worker-app-token",
    "folder-watcher": "nemesis-folder-watcher-app-token",
}


def policy_rule(policy):
    """(appId, the route it allows, a sorted tuple of routes, or None for every route), or None for any other shape."""
    scope = (policy["trustDomain"], policy["namespace"])
    ops = policy.get("operations") or []
    if scope != ("public", "nemesis"):
        return None
    if policy["defaultAction"] == "allow" and not ops:
        return policy["appId"], None
    if policy["defaultAction"] == "deny" and ops and all(o["action"] == "allow" for o in ops):
        names = tuple(sorted(o["name"] if o["httpVerb"] == ["POST"] else f"{','.join(o['httpVerb'])} {o['name']}"
                             for o in ops))
        return policy["appId"], names[0] if len(names) == 1 else names
    return None
for name, objs in (("full", full), ("minimal", docs("minimal.yaml"))):
    dapr_pods = [d for d in pods(objs) if annotations(d).get("dapr.io/enabled") == "true"]
    app_ids = {annotations(d)["dapr.io/app-id"] for d in dapr_pods}
    check(f"{name}: found the Dapr-enabled pods",
          app_ids >= set(ALLOWED) - {"agents", "folder-watcher"} and (name == "full") == ("folder-watcher" in app_ids))
    configs = {d["metadata"]["name"]: d for d in objs if d["kind"] == "Configuration"}
    for d in dapr_pods:
        ann, app = annotations(d), annotations(d)["dapr.io/app-id"]
        check(f"{name}/{app}: sidecar requires the API token", ann.get("dapr.io/api-token-secret") == "nemesis-dapr-api-token")
        check(f"{name}/{app}: sidecar API on loopback only", ann.get("dapr.io/sidecar-listen-addresses") == "[::1],127.0.0.1")
        # Only the apps in APP_TOKENS check the token their sidecar presents, each from its own Secret
        check(f"{name}/{app}: sidecar presents an app token only to the apps in APP_TOKENS, each its own",
              ann.get("dapr.io/app-token-secret") == APP_TOKENS.get(app))
        containers = d["spec"]["template"]["spec"]["containers"]
        token_env = [c["name"] for c in containers
                     if from_secret({e["name"]: e for e in c.get("env", [])}, "DAPR_API_TOKEN", "nemesis-dapr-api-token", "token")]
        app_token_env = [c["name"] for c in containers for secret in APP_TOKENS.values()
                         if from_secret({e["name"]: e for e in c.get("env", [])}, "APP_API_TOKEN", secret, "token")]
        own_token_env = [c["name"] for c in containers if app in APP_TOKENS
                         and from_secret({e["name"]: e for e in c.get("env", [])}, "APP_API_TOKEN", APP_TOKENS[app], "token")]
        check(f"{name}/{app}: only the apps in APP_TOKENS read an app token, their own",
              len(app_token_env) == len(own_token_env) == (app in APP_TOKENS))
        if app == "gotenberg":
            check(f"{name}/gotenberg: the renderer gets no Dapr API token", not token_env)
        else:
            check(f"{name}/{app}: app container sends the API token (DAPR_API_TOKEN)", len(token_env) == 1)
        config = configs.get(ann["dapr.io/config"])
        check(f"{name}/{app}: its Dapr Configuration exists", config is not None)
        if config is None:
            continue
        scopes = {s["storeName"]: s for s in config["spec"].get("secrets", {}).get("scopes", [])}
        store = scopes.get("nemesis-secret-store", {})
        check(f"{name}/{app}: secrets API denies by default", store.get("defaultAccess") == "deny")
        check(f"{name}/{app}: secrets API allows only what the app reads",
              set(store.get("allowedSecrets") or []) == ALLOWED[app])
        check(f"{name}/{app}: built-in Kubernetes secret store denied",
              scopes.get("kubernetes", {}).get("defaultAccess") == "deny")
        acl = config["spec"].get("accessControl") or {}
        policies = acl.get("policies") or []
        shared = {a for a, c in (("titus-scanner", "dapr-config"), ("dotnet-service", "dapr-config")) if c == ann["dapr.io/config"]}
        expected_callers = {}
        for a in shared | {app}:
            expected_callers |= CALLERS[a]
        check(f"{name}/{app}: service invocation denied by default", (acl.get("defaultAction"), acl.get("trustDomain")) == ("deny", "public"))
        check(f"{name}/{app}: only its callers may invoke it",
              all(policy_rule(p) for p in policies) and len(policies) == len(expected_callers)
              and dict(policy_rule(p) for p in policies if policy_rule(p)) == expected_callers)
    readers = {
        annotations(d)["dapr.io/app-id"] for d in dapr_pods
        if "HASURA_ADMIN_SECRET" in (configs[annotations(d)["dapr.io/config"]]["spec"]["secrets"]["scopes"][0].get("allowedSecrets") or [])
    }
    check(f"{name}: no app may read the Hasura admin secret", readers == set())
    holders = {
        d["metadata"]["name"] for d in pods(objs)
        for c in d["spec"]["template"]["spec"]["containers"] + d["spec"]["template"]["spec"].get("initContainers", [])
        for e in c.get("env", [])
        if e.get("valueFrom", {}).get("secretKeyRef", {}).get("key") == "HASURA_ADMIN_SECRET"
    }
    check(f"{name}: only Hasura holds its admin secret", holders <= {"hasura"})
    check(f"{name}: no Service exposes a Dapr API port",
          not any(p.get("port") in (3500, 50001) for d in objs if d["kind"] == "Service" for p in d["spec"].get("ports", [])))
    # No app may operate on another app's workflows: one policy whose rules allow nothing, for the
    # same apps as Compose's infra/dapr/components/workflow_access.yaml. archive-worker has its own:
    # only file-enrichment may schedule its two activities, as in workflow_access_archive_worker.yaml.
    policies = {d["metadata"]["name"]: d for d in objs if d["kind"] == "WorkflowAccessPolicy"}
    compose_policy = yaml.safe_load((repo / "infra/dapr/components/workflow_access.yaml").read_text())
    compose_archive = yaml.safe_load((repo / "infra/dapr/components/workflow_access_archive_worker.yaml").read_text())
    expected_scopes = set(compose_policy["scopes"]) & app_ids
    main = policies.get(compose_policy["metadata"]["name"])
    check(f"{name}: two workflow access policies", set(policies) == {compose_policy["metadata"]["name"], "archive-worker-activities"})
    check(f"{name}: the shared workflow access policy allows nothing", main is not None and not main["spec"].get("rules"))
    check(f"{name}: the shared workflow access policy covers the same apps as Compose's",
          main is not None and set(main["scopes"]) == expected_scopes)
    archive = policies.get("archive-worker-activities")
    check(f"{name}: archive-worker's policy matches Compose's (file-enrichment schedules its two activities only)",
          archive is not None and archive["scopes"] == compose_archive["scopes"] == ["archive-worker"]
          and archive["spec"] == compose_archive["spec"]
          and archive["spec"]["rules"] == [{"callers": [{"appID": "file-enrichment"}],
                                            "activities": [{"name": "worker_extract_archive_batch"},
                                                           {"name": "worker_list_archive"}]}])

# folder-watcher: only with the mounted folder, one replica that is never overlapped by another, and a sidecar that
# loads no component (no secrets file, in no component's scopes)
watcher = find(full, "Deployment", "folder-watcher")
check("folder-watcher: one replica, replaced with Recreate (two would claim the same files)",
      watcher["spec"]["replicas"] == 1 and watcher["spec"]["strategy"] == {"type": "Recreate"}
      and not [d for d in full if d["kind"] in ("ScaledObject", "HorizontalPodAutoscaler")
               and d["spec"]["scaleTargetRef"]["name"] == "folder-watcher"])
check("folder-watcher: its sidecar mounts no secrets file", "dapr.io/volume-mounts" not in annotations(watcher))
check("folder-watcher: no Dapr component is scoped to it",
      not [d for d in full if d["kind"] == "Component" and "folder-watcher" in (d.get("scopes") or [])])
for app in ("archive-worker", "folder-watcher"):
    spec = find(full, "Deployment", app)["spec"]["template"]["spec"]
    container = next(c for c in spec["containers"] if c["name"] == app)
    sc, psc = container["securityContext"], spec["securityContext"]
    check(f"{app}: non-root, RuntimeDefault seccomp, no service account token",
          psc["runAsNonRoot"] is True and psc["runAsUser"] == 1000 and psc["seccompProfile"]["type"] == "RuntimeDefault"
          and spec["automountServiceAccountToken"] is False)
    check(f"{app}: read-only root filesystem, no capabilities, no privilege gain, limits",
          sc["readOnlyRootFilesystem"] is True and sc["allowPrivilegeEscalation"] is False
          and sc["capabilities"]["drop"] == ["ALL"] and {"cpu", "memory"} <= set(container["resources"]["limits"]))
    names = {e["name"] for e in container["env"]}
    check(f"{app}: no database, broker or Hasura credentials",
          not [n for n in names if n.startswith(("POSTGRES", "RABBITMQ", "HASURA"))])
    mounts = {m["name"]: m for m in container["volumeMounts"]}
    check(f"{app}: the mounted folder {'read-only' if app == 'archive-worker' else 'read-write'}",
          mounts["mounted-containers"].get("readOnly", False) == (app == "archive-worker"))
fw_env = {e["name"] for e in next(c for c in watcher["spec"]["template"]["spec"]["containers"])["env"]}
check("folder-watcher: no object store keys either", not [n for n in fw_env if n.startswith("S3_")])
check("folder-watcher: not rendered without the mounted folder",
      not [d for d in docs("minimal.yaml") if "folder-watcher" in d["metadata"]["name"]])

# The Configurations name the callers by the app IDs the values give them
app_ids_render = docs("app-ids.yaml")


def callers(config_name):
    return {p["appId"] for p in find(app_ids_render, "Configuration", config_name)["spec"]["accessControl"].get("policies") or []}


agents_config = annotations(find(app_ids_render, "Deployment", "agents"))["dapr.io/config"]
check("Configurations name callers by their values' dapr.appId",
      callers(agents_config) == {"nemesis-web-api", "nemesis-alerting", "housekeeping"})

if failures:
    print(f"{failures} check(s) failed")
    sys.exit(1)
print("All checks passed")
EOF
