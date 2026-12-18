"""Static checks of compose.yaml, the Dapr configurations and env.example (audit 2026-11-24, findings #2 and #3).

- No public default credentials: compose requires every password (${NAME:?}) and nemesis-ctl generates them.
- Every Dapr sidecar requires the API token, listens on loopback only, and its secrets API serves only the
  secrets its app reads.
- The sidecars call each other over mTLS, each with a certificate Sentry signs for its own app ID only (its own token
  from infra/dapr/pki), and no app but its owner may operate on a workflow.
"""

import re
from pathlib import Path

import pytest
import yaml
from nemesis_cli.ctl import daprpki, envfile, registry

REPO = Path(__file__).resolve().parents[3]
COMPOSE = REPO / "compose.yaml"

pytestmark = pytest.mark.skipif(not COMPOSE.is_file(), reason="not in a Nemesis checkout")

PUBLIC_DEFAULTS = ("Qwerty12345", "pass456", "admin123")
TOKEN_REF = re.compile(r"^\$\{DAPR_API_TOKEN:\?[^}]*\}$")

PG = {"POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_HOST", "POSTGRES_PORT", "POSTGRES_DB", "POSTGRES_PARAMETERS"}
S3 = {"S3_ACCESS_KEY", "S3_SECRET_KEY"}
# What each app reads through its sidecar's secrets API (grep get_secret in libs/ and projects/)
ALLOWED_SECRETS = {
    "web-api": PG | {"RABBITMQ_USER", "RABBITMQ_PASSWORD"},
    "file-enrichment": PG,
    "document-conversion": PG,
    "housekeeping": PG | {"RABBITMQ_USER", "RABBITMQ_PASSWORD"},
    "alerting": set(),  # it logs in to the database as nemesis_alerting, with its own password
    # Its own login, nemesis_agents, in the database and in Phoenix's and LiteLLM's: never the owner's
    "agents": PG,
    "titus-scanner": set(),
    "dotnet-service": set(),
    "decompiler-service": PG,
    "gotenberg": set(),
    "archive-worker": set(),  # untrusted parsing: its sidecar resolves the state store, the app reads no secret
    "folder-watcher": set(),  # its sidecar loads no component at all
}
# The app containers that use the object store, with their identity in the bundled store (S3_SERVICES)
S3_APPS = {
    "web-api": "web-api",
    "file-enrichment": "file-enrichment",
    "document-conversion": "document-conversion",
    "agents": "agents",
    "decompiler-service": "decompiler",
    "dotnet-service": "dotnet",
    "titus-scanner": "titus",
    "housekeeping": "housekeeping",
    "archive-worker": "archive-worker",
}
# Apps whose container calls its sidecar (gotenberg never does: it gets no token)
TOKEN_APPS = set(ALLOWED_SECRETS) - {"gotenberg"}


def _services():
    return yaml.safe_load(COMPOSE.read_text())["services"]


def _env(service) -> dict[str, str]:
    env = service.get("environment") or {}
    if isinstance(env, list):
        return dict(item.split("=", 1) for item in env)
    return {k: str(v) for k, v in env.items()}


def _sidecars():
    return {
        name: svc
        for name, svc in _services().items()
        if isinstance(svc.get("command"), list) and svc["command"][:1] == ["./daprd"]
    }


def _flag(command, flag):
    return command[command.index(flag) + 1] if flag in command else None


def _config_files(svc) -> list[Path]:
    """The host files mounted as the sidecar's --config, for both NEMESIS_MONITORING values."""
    config = _flag(svc["command"], "--config")
    files = []
    for monitoring in ("disabled", "enabled"):
        target = config.replace("${NEMESIS_MONITORING:-disabled}", monitoring)
        for volume in svc.get("volumes", []):
            host, _, rest = volume.replace("${NEMESIS_MONITORING:-disabled}", monitoring).partition(":")
            container = rest.split(":")[0]
            if container == target:
                files.append(REPO / host)
            elif target.startswith(container.rstrip("/") + "/") and host.endswith("/"):
                files.append(REPO / host / target[len(container.rstrip("/")) + 1 :])
    return files


def test_every_dapr_app_has_a_sidecar():
    assert {_flag(svc["command"], "--app-id") for svc in _sidecars().values()} == set(ALLOWED_SECRETS)


@pytest.mark.parametrize("name", sorted(_sidecars()) if COMPOSE.is_file() else [])
def test_sidecar_listens_on_loopback_and_requires_the_token(name):
    svc = _sidecars()[name]
    assert _flag(svc["command"], "--dapr-listen-addresses") == "127.0.0.1"
    assert TOKEN_REF.match(_env(svc).get("DAPR_API_TOKEN", "")), "DAPR_API_TOKEN must be required (${...:?})"
    # Only reachable from its own app: it shares the app's network namespace and publishes nothing
    assert svc["network_mode"].startswith("service:")
    assert "ports" not in svc


@pytest.mark.parametrize("name", sorted(_sidecars()) if COMPOSE.is_file() else [])
def test_sidecar_secrets_api_is_scoped(name):
    svc = _sidecars()[name]
    app_id = _flag(svc["command"], "--app-id")
    files = _config_files(svc)
    assert len(files) == 2, files
    for f in files:
        scopes = yaml.safe_load(f.read_text())["spec"]["secrets"]["scopes"]
        store = next(s for s in scopes if s["storeName"] == "nemesis-secret-store")
        assert store["defaultAccess"] == "deny", f
        assert set(store.get("allowedSecrets") or []) == ALLOWED_SECRETS[app_id], f
    # The store reads the sidecar's environment: a secret the app may read but the sidecar lacks comes back empty
    missing = ALLOWED_SECRETS[app_id] - set(_env(svc))
    assert not missing, missing


@pytest.mark.parametrize("name", sorted(_sidecars()) if COMPOSE.is_file() else [])
def test_app_knows_its_sidecars_http_port(name):
    """An app that calls its sidecar (the object key service, secrets) is told the port the sidecar listens on."""
    svc = _sidecars()[name]
    app = _services()[svc["network_mode"].removeprefix("service:")]
    if name == "gotenberg-dapr":  # the renderer never calls its sidecar
        return
    assert _env(app).get("DAPR_HTTP_PORT") == _flag(svc["command"], "--dapr-http-port")


# Who may invoke each app through Dapr (its sidecar refuses every other caller's certificate)
INVOKE_CALLERS = {
    "web-api": {"file-enrichment", "document-conversion", "titus-scanner", "dotnet-service", "decompiler-service",
                "agents", "housekeeping", "archive-worker"},
    "file-enrichment": {"web-api", "housekeeping", "folder-watcher"},
    "document-conversion": {"housekeeping"},
    "titus-scanner": set(),
    "dotnet-service": set(),
    "decompiler-service": {"web-api", "housekeeping"},
    "alerting": set(),
    "housekeeping": {"web-api"},
    "gotenberg": {"web-api", "file-enrichment", "document-conversion"},
    "agents": {"web-api", "alerting", "housekeeping"},
    "archive-worker": {"web-api"},
    "folder-watcher": {"housekeeping"},
}  # fmt: skip
KEY_ROUTE = "/internal/object-keys"
EXPUNGE_ROUTE = "/internal/projects/expunge"
ZIP_ROUTES = ("/internal/zip/list", "/internal/zip/read")  # web-api's interactive archive reads
IMPORTS_ROUTE = "/imports"  # folder-watcher's imports on file-enrichment (POST /imports, GET /imports/...)
# The verbs a limited route admits; the others admit POST alone. Dapr matches an operation's name as a path prefix:
# the /imports rule covers GET /imports/{id} and GET /imports/project-state/{id} too
ROUTE_VERBS = {IMPORTS_ROUTE: ["GET", "POST"]}
# Callers that may invoke only some routes of the callee: callee -> caller -> route (or a tuple of routes)
INVOKE_OPERATIONS = {
    "web-api": {"file-enrichment": KEY_ROUTE, "document-conversion": KEY_ROUTE, "titus-scanner": KEY_ROUTE,
                "dotnet-service": KEY_ROUTE, "decompiler-service": KEY_ROUTE, "agents": KEY_ROUTE,
                "housekeeping": EXPUNGE_ROUTE, "archive-worker": KEY_ROUTE},
    "file-enrichment": {"housekeeping": EXPUNGE_ROUTE, "folder-watcher": IMPORTS_ROUTE},
    "document-conversion": {"housekeeping": EXPUNGE_ROUTE},
    "decompiler-service": {"housekeeping": EXPUNGE_ROUTE},
    "agents": {"housekeeping": EXPUNGE_ROUTE},
    "archive-worker": {"web-api": ZIP_ROUTES},
    "folder-watcher": {"housekeeping": EXPUNGE_ROUTE},
}  # fmt: skip
# The services that read stored files fetch their projects' keys from web-api (common/object_keys.py DaprKeyring,
# used by common.storage; Go and C# have their own)
KEY_CLIENTS = {"file-enrichment", "document-conversion", "agents", "decompiler-service", "titus-scanner",
               "dotnet-service", "archive-worker"}  # fmt: skip


@pytest.mark.parametrize("name", sorted(_sidecars()) if COMPOSE.is_file() else [])
def test_sidecar_admits_only_its_callers(name):
    """Service invocation is denied unless the caller's certificate names one of the app's callers, and a caller
    limited to some routes may call only those."""
    svc = _sidecars()[name]
    app_id = _flag(svc["command"], "--app-id")
    limited = INVOKE_OPERATIONS.get(app_id, {})
    for f in _config_files(svc):
        acl = yaml.safe_load(f.read_text())["spec"]["accessControl"]
        assert (acl["defaultAction"], acl["trustDomain"]) == ("deny", "public"), f
        policies = acl.get("policies") or []
        assert {p["appId"] for p in policies} == INVOKE_CALLERS[app_id], f
        for policy in policies:
            assert (policy["trustDomain"], policy["namespace"]) == ("public", "default"), f
            route = limited.get(policy["appId"])
            if route is None:
                assert policy["defaultAction"] == "allow" and "operations" not in policy, (f, policy["appId"])
            else:
                assert policy["defaultAction"] == "deny", (f, policy["appId"])
                routes = route if isinstance(route, tuple) else (route,)
                assert policy["operations"] == [
                    {"name": r, "httpVerb": ROUTE_VERBS.get(r, ["POST"]), "action": "allow"} for r in routes
                ], f


def _helm_define(name: str) -> str:
    helpers = (REPO / "k8s/helm/nemesis/templates/_helpers.tpl").read_text()
    body = helpers[helpers.index(f'define "{name}"') :]
    return body[: body.index("{{- end }}")]


def test_the_invoke_callers_match_the_code_and_helm():
    """Every /v1.0/invoke/<app>/ call in a service's code is allowed, and Helm lists the same callers (its
    Configurations and NetworkPolicies use nemesis.daprInvokeCallers) and the same limited routes."""
    projects = {"web_api": "web-api", "file_enrichment": "file-enrichment", "document_conversion": "document-conversion",
                "agents": "agents", "alerting": "alerting", "housekeeping": "housekeeping",
                "decompiler_service": "decompiler-service", "titus_scanner": "titus-scanner",
                "dotnet_service": "dotnet-service", "archive_worker": "archive-worker",
                "folder_watcher": "folder-watcher"}  # fmt: skip
    app_ids = _app_id_constants()
    calls = set()
    for project, caller in projects.items():
        for path in (REPO / "projects" / project).rglob("*"):
            if path.suffix not in (".py", ".go", ".cs") or {"tests", ".venv", "bin", "obj"} & set(path.parts):
                continue
            if path.name.endswith("_test.go"):
                continue
            text = path.read_text()
            for callee in re.findall(r"/v1\.0/invoke/([a-z-]+)/", text):
                calls.add((caller, callee))
            # The app ID from a constant: f".../v1.0/invoke/{COORDINATOR_APP_ID}/method/..."
            for constant in re.findall(r"/v1\.0/invoke/\{(\w+)\}/", text):
                assert constant in app_ids, (path, constant)
                calls.add((caller, app_ids[constant]))
            if path.suffix == ".py" and re.search(
                r"^from common\.storage import|^from common import .*storage", text, re.M
            ):
                calls.add((caller, "web-api"))  # object keys, through common.object_keys.DaprKeyring
    calls.discard(("web-api", "web-api"))  # web-api holds the keys itself (DatabaseKeyring)
    calls.discard(("archive-worker", "archive-worker"))  # it serves the zip routes
    # housekeeping asks every service holding project data to drop an expunged project's (common.project_expunge)
    housekeeping = (REPO / "projects/housekeeping/housekeeping/main.py").read_text()
    services = re.search(r"^EXPUNGE_SERVICES = \(([^)]*)\)", housekeeping, re.M)
    llm_services = re.search(r"^LLM_EXPUNGE_SERVICES = \(([^)]*)\)", housekeeping, re.M)
    mounted_services = re.search(r"^MOUNTED_EXPUNGE_SERVICES = \(([^)]*)\)", housekeeping, re.M)
    assert services and llm_services and mounted_services
    calls |= {
        ("housekeeping", app) for app in re.findall(r'"([a-z-]+)"', services[1] + llm_services[1] + mounted_services[1])
    }
    allowed = {(caller, callee) for callee, callers in INVOKE_CALLERS.items() for caller in callers}
    assert {(c, "web-api") for c in KEY_CLIENTS} <= calls, "a key client never fetches a key"
    assert calls and calls <= allowed, calls - allowed
    assert calls == allowed, f"allowed but never called: {allowed - calls}"
    body = _helm_define("nemesis.daprInvokeCallers")
    helm = {m[0]: set(re.findall(r'"([a-z-]+)"', m[1])) for m in re.findall(r'"([a-z-]+)" \(list([^)]*)\)', body)}
    assert helm == INVOKE_CALLERS
    body = _helm_define("nemesis.daprInvokeOperations")
    routes = {"$keys": KEY_ROUTE, "$expunge": EXPUNGE_ROUTE, "$imports": IMPORTS_ROUTE, "$zip": ZIP_ROUTES}
    assert re.findall(r'\{\{- \$(\w+) := "([^"]+)" -\}\}', body) == [
        ("keys", KEY_ROUTE), ("expunge", EXPUNGE_ROUTE), ("imports", IMPORTS_ROUTE)
    ]  # fmt: skip
    assert re.findall(r'\{\{- \$zip := list ((?:"[^"]+" ?)+)-\}\}', body) == [
        " ".join(f'"{r}"' for r in ZIP_ROUTES) + " "
    ]
    helm_ops = {
        m[0]: {caller: routes[var] for caller, var in re.findall(r'"([a-z-]+)" (\$\w+)', m[1])}
        for m in re.findall(r'"([a-z-]+)" \(dict([^)]*)\)', body)
    }
    assert helm_ops == INVOKE_OPERATIONS
    verbs = _helm_define("nemesis.daprInvokeVerbs")
    helm_verbs = {m[0]: re.findall(r'"([A-Z]+)"', m[1]) for m in re.findall(r'"(/[^"]+)" \(list([^)]*)\)', verbs)}
    assert helm_verbs == ROUTE_VERBS


def _app_id_constants() -> dict[str, str]:
    """common.worker_contracts.identity's app ID constants (NAME_APP_ID = "app-id")."""
    identity = (REPO / "libs/common/common/worker_contracts/identity.py").read_text()
    return dict(re.findall(r'^(\w+_APP_ID) = "([a-z-]+)"$', identity, re.M))


def _admits(route: str, verbs: list[str], method: str, path: str) -> bool:
    """Whether a limited caller's rule for ROUTE admits METHOD on PATH: Dapr matches the rule's name as a path prefix
    (the first rule on a path ends the search), then the verb."""
    path = "/" + path.lstrip("/")
    return (path == route or path.startswith(route + "/")) and method in verbs


def test_the_limited_callers_call_only_what_they_are_admitted_to():
    """Each route a limited caller's code calls is admitted by the callee's rule, with its verb, and each admitted
    route is called: folder-watcher's imports on file-enrichment, web-api's ZIP reads on archive-worker."""
    coordinator = (REPO / "projects/folder_watcher/folder_watcher/coordinator.py").read_text()
    watcher_calls = {
        (m, p.split("{")[0].rstrip("/")) for m, p in re.findall(r'_request\("([A-Z]+)", f?"([^"]+)"', coordinator)
    }
    assert watcher_calls == {("POST", "imports"), ("GET", "imports"), ("GET", "imports/project-state")}
    route = INVOKE_OPERATIONS["file-enrichment"]["folder-watcher"]
    for method, path in watcher_calls:
        assert _admits(route, ROUTE_VERBS.get(route, ["POST"]), method, path), (method, path)
    # The routes it is admitted to are file-enrichment's import routes (and nothing else is under /imports)
    imports = (REPO / "projects/file_enrichment/file_enrichment/routes/imports.py").read_text()
    assert 'APIRouter(prefix="/imports"' in imports
    served = set(re.findall(r'@router\.(get|post|put|patch|delete)\("([^"]*)"', imports))
    assert served == {("post", ""), ("get", "/{import_id}"), ("get", "/project-state/{project_id}")}
    # web-api's ZIP reads: the two methods common.worker_contracts names, both admitted, nothing more
    identity = (REPO / "libs/common/common/worker_contracts/identity.py").read_text()
    methods = set(re.findall(r'^ZIP_(?:LIST|READ)_METHOD = "([^"]+)"$', identity, re.M))
    assert {"/" + m for m in methods} == set(INVOKE_OPERATIONS["archive-worker"]["web-api"])


def test_only_hasura_holds_its_admin_secret():
    """No service reads it (they use the database); it works on the public GraphQL endpoint and never expires."""
    assert not any("HASURA_ADMIN_SECRET" in allowed for allowed in ALLOWED_SECRETS.values())
    holders = {
        name
        for name, svc in _services().items()
        if any("HASURA_ADMIN_SECRET" in f"{key}={value}" for key, value in _env(svc).items())
    }
    assert holders == {"hasura"}


def test_every_app_sends_the_token_and_gotenberg_gets_none():
    services = _services()
    apps = {
        svc["network_mode"].removeprefix("service:"): _flag(svc["command"], "--app-id") for svc in _sidecars().values()
    }
    for service_name, app_id in apps.items():
        env = _env(services[service_name])
        if app_id in TOKEN_APPS:
            assert TOKEN_REF.match(env.get("DAPR_API_TOKEN", "")), service_name
        else:
            assert "DAPR_API_TOKEN" not in env, service_name


TOKEN_FILE = "/dapr/sentry-token"
# Settings only the start scripts set: a plain `docker compose up` fails without them instead of running on empty ones
START_SCRIPTS = "start Nemesis with tools/nemesis-ctl.sh or the nemesis CLI"


def _token_mounts(svc) -> list[str]:
    return [v.split(":")[0] for v in svc.get("volumes", []) if "/infra/dapr/pki/" in "/" + v.split(":")[0]]


@pytest.mark.parametrize("name", sorted(_sidecars()) if COMPOSE.is_file() else [])
def test_sidecar_uses_mtls_with_its_own_identity_only(name):
    svc = _sidecars()[name]
    command, env = svc["command"], _env(svc)
    app_id = _flag(command, "--app-id")
    assert "--enable-mtls" in command
    assert _flag(command, "--sentry-address") == "sentry:50001"
    # Set by nemesis-ctl from infra/dapr/pki/ca.crt (generated, so not in env.example)
    assert env.get("DAPR_TRUST_ANCHORS") == f"${{DAPR_TRUST_ANCHORS:?{START_SCRIPTS}}}"
    assert env.get("DAPR_SENTRY_TOKEN_FILE") == TOKEN_FILE
    # Its own token, and no other
    assert _token_mounts(svc) == [f"./infra/dapr/pki/{app_id}.token"]
    assert f"./infra/dapr/pki/{app_id}.token:{TOKEN_FILE}:ro" in svc["volumes"]


def test_the_pki_has_a_token_for_every_sidecar():
    assert {_flag(svc["command"], "--app-id") for svc in _sidecars().values()} == set(daprpki.APP_IDS)


def test_sentry_signs_only_for_a_valid_token_and_the_scheduler_uses_mtls():
    services = _services()
    sentry = services["sentry"]
    config = yaml.safe_load((REPO / "infra/dapr/sentry/config.yaml").read_text())
    # A configured validator replaces the self-hosted default (insecure: any app ID for anyone who asks)
    assert [v["name"] for v in config["spec"]["mtls"]["tokenValidators"]] == ["jwks"]
    assert "./infra/dapr/sentry/config.yaml:/dapr/config.yaml:ro" in sentry["volumes"]
    assert not [m for m in _token_mounts(sentry) if m.endswith(".token")]
    scheduler = services["scheduler"]
    assert "--tls-enabled" in scheduler["command"]
    assert _flag(scheduler["command"], "--sentry-address") == "sentry:50001"
    assert _token_mounts(scheduler) == ["./infra/dapr/pki/ca.crt", "./infra/dapr/pki/dapr-scheduler.token"]
    # Nothing else holds a token
    holders = {n for n, svc in services.items() if any(m.endswith(".token") for m in _token_mounts(svc))}
    assert holders == set(_sidecars()) | {"scheduler"}


# The apps that check the token their sidecar presents, each with its own secret
APP_TOKENS = {
    "DAPR_APP_API_TOKEN": "web-api",
    "AGENTS_APP_API_TOKEN": "agents",
    "FILE_ENRICHMENT_APP_API_TOKEN": "file-enrichment",
    "DOCUMENT_CONVERSION_APP_API_TOKEN": "document-conversion",
    "DECOMPILER_APP_API_TOKEN": "decompiler-service",
    "HOUSEKEEPING_APP_API_TOKEN": "housekeeping",
    "ARCHIVE_WORKER_APP_API_TOKEN": "archive-worker",
    "FOLDER_WATCHER_APP_API_TOKEN": "folder-watcher",
}


@pytest.mark.parametrize(("secret", "app"), APP_TOKENS.items())
def test_only_the_app_and_its_sidecar_hold_its_app_token(secret, app):
    services = _services()
    holders = {n for n, svc in services.items() if f"${{{secret}:" in str(svc.get("environment"))}
    assert holders == {app, f"{app}-dapr"}
    for name in holders:
        assert _env(services[name])["APP_API_TOKEN"].startswith(f"${{{secret}:?")


def test_only_the_apps_that_check_it_get_an_app_token():
    holders = {n for n, svc in _services().items() if "APP_API_TOKEN" in _env(svc)}
    assert holders == {name for app in APP_TOKENS.values() for name in (app, f"{app}-dapr")}


def test_no_app_may_operate_on_another_apps_workflows():
    policy = yaml.safe_load((REPO / "infra/dapr/components/workflow_access.yaml").read_text())
    assert policy["kind"] == "WorkflowAccessPolicy"
    # Rules allow; none here, so only an app's own calls (always allowed) reach its workflows
    assert not policy["spec"].get("rules")
    mount = "./infra/dapr/components/workflow_access.yaml:/dapr/components/workflow_access.yaml:ro"
    # Every sidecar that runs workflows (has the workflow state store) loads the policy, and the policy names it;
    # archive-worker loads its own policy
    hosts = {
        _flag(svc["command"], "--app-id")
        for svc in _sidecars().values()
        if any("workflowstate.yaml" in v for v in svc.get("volumes", []))
    } - {"archive-worker"}
    loaders = {_flag(svc["command"], "--app-id") for svc in _sidecars().values() if mount in svc.get("volumes", [])}
    assert hosts == loaders == set(policy["scopes"])


def test_only_file_enrichment_may_schedule_the_archive_workers_two_activities():
    """The worker runs activities only; its policy names the coordinator and the two activity names, no globs."""
    policy = yaml.safe_load((REPO / "infra/dapr/components/workflow_access_archive_worker.yaml").read_text())
    assert policy["kind"] == "WorkflowAccessPolicy"
    assert policy["scopes"] == ["archive-worker"]
    assert policy["spec"]["rules"] == [
        {
            "callers": [{"appID": "file-enrichment"}],
            "activities": [{"name": "worker_extract_archive_batch"}, {"name": "worker_list_archive"}],
        }
    ]
    assert "*" not in str(policy["spec"])
    sidecar = _sidecars()["archive-worker-dapr"]
    # Only the workflow state store (and the secret store it resolves its URL from) and this policy
    components = sorted(v.split(":")[1] for v in sidecar["volumes"] if ":/dapr/components/" in v)
    assert components == [
        "/dapr/components/secretstore.yaml", "/dapr/components/workflow_access.yaml",
        "/dapr/components/workflowstate.yaml",
    ]  # fmt: skip
    assert (
        "./infra/dapr/components/workflow_access_archive_worker.yaml:/dapr/components/workflow_access.yaml:ro"
        in sidecar["volumes"]
    )


@pytest.mark.parametrize("monitoring", ["disabled", "enabled"])
def test_the_archive_workers_sidecar_serves_only_what_it_needs(monitoring):
    """healthz, invoke (object keys from web-api) and lock; never the workflow API (no app may start or read a
    workflow through it)."""
    spec = yaml.safe_load((REPO / f"infra/dapr/configuration/archive_worker_monitoring_{monitoring}.yaml").read_text())[
        "spec"
    ]
    allowed = {(a["name"], a["version"], a["protocol"]) for a in spec["api"]["allowed"]}
    assert allowed == {("healthz", "v1.0", "http"), ("invoke", "v1.0", "http"), ("lock", "v1alpha1", "grpc")}
    assert {"name": "WorkflowsFastPath", "enabled": True} in spec["features"]
    enrichment = yaml.safe_load(
        (REPO / f"infra/dapr/configuration/file_enrichment_monitoring_{monitoring}.yaml").read_text()
    )["spec"]
    assert spec["workflow"]["stateRetentionPolicy"] == enrichment["workflow"]["stateRetentionPolicy"]
    assert spec["nameResolution"] == enrichment["nameResolution"]


@pytest.mark.parametrize("monitoring", ["disabled", "enabled"])
def test_the_folder_watchers_sidecar_serves_only_what_it_needs(monitoring):
    """healthz, invoke (file-enrichment's import routes) and lock (to turn gRPC filtering on); no secret, no
    workflows."""
    spec = yaml.safe_load((REPO / f"infra/dapr/configuration/folder_watcher_monitoring_{monitoring}.yaml").read_text())[
        "spec"
    ]
    allowed = {(a["name"], a["version"], a["protocol"]) for a in spec["api"]["allowed"]}
    assert allowed == {("healthz", "v1.0", "http"), ("invoke", "v1.0", "http"), ("lock", "v1alpha1", "grpc")}
    assert "workflow" not in spec and "features" not in spec
    assert ("tracing" in spec) == (monitoring == "enabled")


def test_dotnet_uses_the_ipv4_loopback_sidecar():
    env = _env(_services()["dotnet-service"])
    assert env["DAPR_HTTP_ENDPOINT"].startswith("http://127.0.0.1:")
    assert env["DAPR_GRPC_ENDPOINT"].startswith("http://127.0.0.1:")


def test_no_public_default_credentials():
    for path in (COMPOSE, REPO / "env.example", REPO / "infra/postgres/01-schema.sql"):
        text = path.read_text()
        for default in PUBLIC_DEFAULTS:
            assert default not in text, f"{default} in {path.name}"


SECRETS = (
    "NEMESIS_PASSWORD", "POSTGRES_PASSWORD", "RABBITMQ_PASSWORD", "S3_SECRET_KEY",
    "DAPR_API_TOKEN", *APP_TOKENS, "HASURA_ADMIN_SECRET", "LITELLM_ADMIN_PASSWORD", "LITELLM_SALT_KEY",
    "EGRESS_PROXY_LLM_PASSWORD", "EGRESS_PROXY_ALERTING_PASSWORD", "EGRESS_PROXY_TITUS_PASSWORD",
    "EGRESS_PROXY_SYMBOLS_PASSWORD", "EGRESS_PROXY_SSO_PASSWORD",
    "EGRESS_PROXY_CONNECTORS_PASSWORD", "NEMESIS_API_DB_PASSWORD", "NEMESIS_ALERTING_DB_PASSWORD",
    "NEMESIS_AGENTS_DB_PASSWORD", "NEMESIS_SECRETS_KEY", "RABBITMQ_UI_TOKEN_KEY",
)  # fmt: skip


def test_env_example_ships_no_secret_only_placeholders():
    """Every secret in env.example is a <N_CHAR_RANDOM_STRING> placeholder, so each deployment gets its own."""
    example = REPO / "env.example"
    for name in SECRETS:
        value = envfile.env_file_value(example, name)
        assert re.fullmatch(r"(sk-)?<(\d+)_CHAR_RANDOM_STRING>", value), (name, value)
        assert int(re.search(r"\d+", value).group()) >= 32, name


def test_every_required_setting_has_a_value_in_env_example():
    """compose refuses to start without a ${NAME:?} value, and the start scripts check them all first: env.example
    must list each one."""
    assert envfile.missing_settings(REPO / "env.example", COMPOSE, {}) == []
    required = envfile.required_compose_settings(COMPOSE)
    assert {"LOG_LEVEL", "ENRICHMENT_MAX_PARALLEL_WORKFLOWS", "DOCUMENTCONVERSION_MAX_PARALLEL_WORKFLOWS"} <= set(
        required
    )
    assert required["PROJECT_ALERT_PROVIDERS"] is False  # may be empty


def test_the_chatbot_has_no_database_role_and_no_nemesis_api_password():
    """It reads through web-api's MCP server as the asking user: no database role reads every project for it, and
    the agents service holds no password of nemesis_api."""
    for schema in (REPO / "infra/postgres/01-schema.sql", REPO / "k8s/helm/nemesis/files/01-schema.sql"):
        assert "chatbot_readonly" not in schema.read_text()
    assert not (REPO / "infra/postgres/03-chatbot-password.sh").exists()
    services = _services()
    assert "NEMESIS_API_DB_PASSWORD" not in _env(services["agents"])
    assert "CHATBOT_DB_PASSWORD" not in _env(services["postgres"])


def test_the_agents_service_logs_in_as_its_own_role():
    """agents reads its login, nemesis_agents, through its sidecar (the store reads the sidecar's environment), and
    Postgres's init script sets its password. The app's own environment has no POSTGRES_* login."""
    services = _services()
    required = "${NEMESIS_AGENTS_DB_PASSWORD:?"
    sidecar = _env(services["agents-dapr"])
    assert sidecar["POSTGRES_USER"] == "nemesis_agents"
    assert sidecar["POSTGRES_PASSWORD"].startswith(required)
    assert _env(services["postgres"])["NEMESIS_AGENTS_DB_PASSWORD"].startswith(required)
    app = _env(services["agents"])
    assert not {"NEMESIS_AGENTS_DB_PASSWORD", "POSTGRES_PASSWORD", "POSTGRES_USER"} & set(app)
    assert (
        "NEMESIS_AGENTS_DB_PASSWORD" in registry.SECRETS
        and "NEMESIS_AGENTS_DB_PASSWORD" not in registry.OPTIONAL_SECRETS
    )
    script = (REPO / "infra/postgres/04-api-password.sh").read_text()
    assert (REPO / "k8s/helm/nemesis/files/04-api-password.sh").read_text() == script


OWNER_LOGIN = ("${POSTGRES_USER", "${POSTGRES_PASSWORD", "POSTGRES_STATESTORE_URL", "HASURA_ADMIN_SECRET")


@pytest.mark.parametrize("name", ["agents", "agents-dapr"])
def test_the_owners_login_never_reaches_agents_or_its_sidecar(name):
    """Neither the agents container nor its sidecar (whose environment is the app's secret store) gets the owner's
    Postgres login, or a URL built from it (Phoenix's database, the Dapr state store): agents logs in as
    nemesis_agents everywhere, Phoenix's and LiteLLM's databases included (one function each)."""
    env = _env(_services()[name])
    assert env.get("POSTGRES_USER", "nemesis_agents") == "nemesis_agents"
    assert not {"PHOENIX_SQL_DATABASE_URL", "POSTGRES_STATESTORE_URL"} & set(env)
    assert not [k for k, v in env.items() if any(marker in v for marker in OWNER_LOGIN)]


def test_agents_secret_scope_excludes_the_owners_password():
    for monitoring in ("disabled", "enabled"):
        config = yaml.safe_load((REPO / f"infra/dapr/configuration/agents_monitoring_{monitoring}.yaml").read_text())
        store = next(s for s in config["spec"]["secrets"]["scopes"] if s["storeName"] == "nemesis-secret-store")
        assert store["defaultAccess"] == "deny"
        # POSTGRES_USER and POSTGRES_PASSWORD are nemesis_agents' (its sidecar's environment is its secret store)
        assert set(store["allowedSecrets"]) == PG


def test_agents_sidecar_loads_no_state_store():
    """agents runs no workflows and keeps its LiteLLM keys in its own table: no component that logs in as the owner."""
    volumes = _services()["agents-dapr"]["volumes"]
    assert not [v for v in volumes if "workflowstate.yaml" in v or "workflow_access.yaml" in v]


# What agents may do on each pub/sub component it loads: (subscribe, publish), as the components' topic scopes say
AGENTS_TOPICS = {
    "agents": ({"finding_alert", "workflow_completed"}, set()),
    "mcp": ({"mcp_action_decided"}, set()),
    "alerting": (set(), {"finding_triage_cancelled"}),
}


def _metadata(component: dict) -> dict[str, str]:
    return {m["name"]: str(m["value"]) for m in component["spec"]["metadata"] if "value" in m}


def _topic_scope(component: dict, name: str, app: str) -> set[str] | None:
    """The topics APP may use under the scope NAME (subscriptionScopes, publishingScopes); None: not limited."""
    for entry in _metadata(component).get(name, "").replace(" ", "").split(";"):
        key, _, topics = entry.partition("=")
        if key == app:
            return {t for t in topics.split(",") if t}
    return None


@pytest.mark.parametrize("component", sorted(AGENTS_TOPICS))
def test_agents_pubsub_topics_are_scoped(component):
    """agents' sidecar loads these three pub/sub components, and each limits agents to the topics it uses (Dapr topic
    scopes: "agents=" allows none). No other app is named, so none is limited. The agents service's own test
    (test_pubsub_scopes.py) checks these against its subscriptions and what it publishes."""
    volumes = _services()["agents-dapr"]["volumes"]
    assert {Path(v.split(":")[0]).stem for v in volumes if "/pubsub/" in v} == set(AGENTS_TOPICS)
    spec = yaml.safe_load((REPO / f"infra/dapr/components/pubsub/{component}.yaml").read_text())
    subscribe, publish = AGENTS_TOPICS[component]
    assert _topic_scope(spec, "subscriptionScopes", "agents") == subscribe
    assert _topic_scope(spec, "publishingScopes", "agents") == publish
    meta = _metadata(spec)
    for name in ("subscriptionScopes", "publishingScopes"):
        assert {e.partition("=")[0] for e in meta[name].split(";")} == {"agents"}
    assert not {"allowedTopics", "protectedTopics"} & set(meta)


def test_rabbitmq_ui_requires_the_operations_sign_in_then_its_own_login():
    """The proxy checks the operations cookie only (the UI's Authorization header carries RabbitMQ's token, which
    web-api must not see) and holds no RabbitMQ credentials: the user logs in to RabbitMQ."""
    config = yaml.safe_load((REPO / "infra/traefik/config/rabbitmq.yml").read_text())["http"]
    assert config["routers"]["rabbitmq-ui"]["middlewares"] == ["rabbitmq-operations-auth"]
    check = config["middlewares"]["rabbitmq-operations-auth"]["forwardAuth"]
    # auth.yml's Go template expressions ({{ env ... }}) aren't YAML
    auth_text = re.sub(r"\{\{.*?\}\}", "0", (REPO / "infra/traefik/config/auth.yml").read_text())
    auth = yaml.safe_load(auth_text)["http"]["middlewares"]
    assert check["address"] == auth["operations-auth"]["forwardAuth"]["address"]
    assert check["authRequestHeaders"] == ["Cookie", "Accept", "Sec-Fetch-Mode"]
    assert "authResponseHeaders" not in check
    assert not {"RABBITMQ_USER", "RABBITMQ_PASSWORD"} & set(_env(_services()["traefik"]))


def test_rabbitmq_ui_token_is_encrypted():
    """The UI keeps an encrypted token in localStorage, not base64(user:password)."""
    conf = (REPO / "infra/rabbitmq/rabbitmq.conf").read_text()
    assert "management.credential_encryption_secret = $(RABBITMQ_UI_TOKEN_KEY)" in conf
    assert _env(_services()["rabbitmq"])["RABBITMQ_UI_TOKEN_KEY"].startswith("${RABBITMQ_UI_TOKEN_KEY:?")
    assert (REPO / "k8s/helm/nemesis/files/rabbitmq.conf").read_text() == conf


def test_grafana_has_no_accounts():
    """Anonymous Editors only: Grafana's default admin/admin would make anyone past the operations sign-in an admin."""
    env = _env(_services()["grafana"])
    assert env["GF_SECURITY_DISABLE_INITIAL_ADMIN_CREATION"] == "true"
    assert env["GF_AUTH_DISABLE_LOGIN_FORM"] == "true"
    assert env["GF_AUTH_BASIC_ENABLED"] == "false"
    assert env["GF_AUTH_ANONYMOUS_ORG_ROLE"] == "Editor"


# --- the object store's identities ---


def test_each_app_gets_only_its_own_s3_keys():
    """No sidecar holds S3 keys (the apps read them from their own environment), no app holds the admin keys, and
    each app's keys are its own identity's."""
    services = _services()
    assert set(S3_APPS.values()) == set(envfile.S3_SERVICES)
    for name, svc in services.items():
        env = _env(svc)
        if name in S3_APPS:
            suffix = S3_APPS[name].upper().replace("-", "_")
            assert env["S3_ACCESS_KEY"] == f"${{S3_ACCESS_KEY_{suffix}:?{START_SCRIPTS}}}", name
            assert env["S3_SECRET_KEY"] == f"${{S3_SECRET_KEY_{suffix}:?{START_SCRIPTS}}}", name
        elif name not in ("seaweedfs", "seaweedfs-init"):
            assert not S3 & set(env), f"{name} gets S3 keys"
            assert not any("S3_SECRET_KEY" in value or "S3_ACCESS_KEY" in value for value in env.values()), name


def _entrypoint_identities(tmp_path: Path, script: Path, access: str, secret: str, bucket: str) -> dict:
    import contextlib
    import json
    import os
    import shutil
    import signal
    import subprocess

    path = "/usr/bin:/bin"  # what the script runs with (macOS has no sha256sum there)
    if not shutil.which("sh", path=path) or not shutil.which("sha256sum", path=path):
        pytest.skip("needs sh and sha256sum")
    config = tmp_path / "s3.json"
    text = script.read_text().replace("/etc/seaweedfs/s3.json", str(config)).replace('exec weed "$@"', "exit 0")
    run = tmp_path / "entrypoint.sh"
    run.write_text(text)
    env = {"PATH": path, "S3_ACCESS_KEY": access, "S3_SECRET_KEY": secret, "S3_BUCKET": bucket}
    # In its own process group, ended afterwards: the script leaves a background loop waiting for SeaweedFS
    process = subprocess.Popen(["sh", str(run)], env=env, start_new_session=True)
    try:
        assert process.wait(timeout=30) == 0
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
    return {i["name"]: i for i in json.loads(config.read_text())["identities"]}


def test_seaweedfs_gives_each_service_its_least_privilege_identity(tmp_path):
    """The entrypoint (and Helm's copy) derives each service's keys as the start scripts do, and scopes its actions
    to the bucket: no identity may do more."""
    script = REPO / "infra/seaweedfs/entrypoint.sh"
    assert script.read_bytes() == (REPO / "k8s/helm/nemesis/files/seaweedfs-entrypoint.sh").read_bytes()
    identities = _entrypoint_identities(tmp_path, script, "nemesis", 'k"3\\y', "files")
    assert "admin" not in identities  # the bucket is created through the master on loopback, not S3
    keys = envfile.s3_service_keys("seaweedfs", "nemesis", 'k"3\\y')
    assert set(identities) == set(envfile.S3_SERVICES)
    for service, identity in identities.items():
        suffix = service.upper().replace("-", "_")
        assert identity["credentials"] == [
            {"accessKey": keys[f"S3_ACCESS_KEY_{suffix}"], "secretKey": keys[f"S3_SECRET_KEY_{suffix}"]}
        ]
        assert all(a.endswith(":files") for a in identity["actions"]), service
    actions = {service: {a.split(":")[0] for a in identity["actions"]} for service, identity in identities.items()}
    assert actions["titus"] == {"Read"}
    assert actions["housekeeping"] == {"List", "Write"}
    assert actions["web-api"] == {"Read", "Write", "List"}
    for service in ("file-enrichment", "document-conversion", "agents", "decompiler", "dotnet", "archive-worker"):
        assert actions[service] == {"Read", "Write"}, service


def test_only_seaweedfs_gets_the_s3_keys_its_identities_derive_from():
    services = _services()
    assert "seaweedfs-init" not in services
    assert _env(services["seaweedfs"])["S3_BUCKET"].startswith("${S3_BUCKET:?")
