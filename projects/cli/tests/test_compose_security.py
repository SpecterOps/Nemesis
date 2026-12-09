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
from nemesis_cli.ctl import daprpki, envfile

REPO = Path(__file__).resolve().parents[3]
COMPOSE = REPO / "compose.yaml"

pytestmark = pytest.mark.skipif(not COMPOSE.is_file(), reason="not in a Nemesis checkout")

PUBLIC_DEFAULTS = ("Qwerty12345", "chatbot_pass_change_me", "pass456", "admin123")
TOKEN_REF = re.compile(r"^\$\{DAPR_API_TOKEN:\?[^}]*\}$")

PG = {"POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_HOST", "POSTGRES_PORT", "POSTGRES_DB", "POSTGRES_PARAMETERS"}
S3 = {"S3_ACCESS_KEY", "S3_SECRET_KEY"}
# What each app reads through its sidecar's secrets API (grep get_secret in libs/ and projects/)
ALLOWED_SECRETS = {
    "web-api": PG | {"RABBITMQ_USER", "RABBITMQ_PASSWORD"},
    "file-enrichment": PG,
    "document-conversion": PG,
    "housekeeping": PG,
    "alerting": {"HASURA_ADMIN_SECRET"},
    "agents": PG | {"HASURA_ADMIN_SECRET", "LITELLM_ADMIN_KEY"},
    "titus-scanner": set(),
    "dotnet-service": set(),
    "decompiler-service": PG,
    "gotenberg": set(),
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


# Who may invoke each app through Dapr (its sidecar refuses every other caller's certificate)
INVOKE_CALLERS = {
    "web-api": set(),
    "file-enrichment": {"web-api"},
    "document-conversion": set(),
    "titus-scanner": set(),
    "dotnet-service": set(),
    "decompiler-service": {"web-api"},
    "alerting": {"web-api"},
    "housekeeping": {"web-api"},
    "gotenberg": {"web-api", "file-enrichment", "document-conversion"},
    "agents": {"web-api", "alerting"},
}


@pytest.mark.parametrize("name", sorted(_sidecars()) if COMPOSE.is_file() else [])
def test_sidecar_admits_only_its_callers(name):
    """Service invocation is denied unless the caller's certificate names one of the app's callers."""
    svc = _sidecars()[name]
    app_id = _flag(svc["command"], "--app-id")
    for f in _config_files(svc):
        acl = yaml.safe_load(f.read_text())["spec"]["accessControl"]
        assert (acl["defaultAction"], acl["trustDomain"]) == ("deny", "public"), f
        policies = acl.get("policies") or []
        assert {p["appId"] for p in policies} == INVOKE_CALLERS[app_id], f
        for policy in policies:
            assert (policy["defaultAction"], policy["trustDomain"], policy["namespace"]) == (
                "allow",
                "public",
                "default",
            )


def test_the_invoke_callers_match_the_code_and_helm():
    """Every /v1.0/invoke/<app>/ call in a service's code is allowed, and Helm lists the same callers (its
    Configurations and NetworkPolicies use nemesis.daprInvokeCallers)."""
    projects = {"web_api": "web-api", "file_enrichment": "file-enrichment", "document_conversion": "document-conversion",
                "agents": "agents", "alerting": "alerting", "housekeeping": "housekeeping",
                "decompiler_service": "decompiler-service"}  # fmt: skip
    calls = set()
    for project, caller in projects.items():
        for path in (REPO / "projects" / project / project).rglob("*.py"):
            for callee in re.findall(r"/v1\.0/invoke/([a-z-]+)/", path.read_text()):
                calls.add((caller, callee))
    allowed = {(caller, callee) for callee, callers in INVOKE_CALLERS.items() for caller in callers}
    assert calls and calls <= allowed, calls - allowed
    assert calls == allowed, f"allowed but never called: {allowed - calls}"
    helpers = (REPO / "k8s/helm/nemesis/templates/_helpers.tpl").read_text()
    body = helpers[helpers.index('define "nemesis.daprInvokeCallers"') :]
    body = body[: body.index("{{- end }}")]
    helm = {m[0]: set(re.findall(r'"([a-z-]+)"', m[1])) for m in re.findall(r'"([a-z-]+)" \(list([^)]*)\)', body)}
    assert helm == INVOKE_CALLERS


def test_only_alerting_and_agents_may_read_the_hasura_admin_secret():
    readers = {app for app, allowed in ALLOWED_SECRETS.items() if "HASURA_ADMIN_SECRET" in allowed}
    assert readers == {"alerting", "agents"}
    sidecars_with_it = {
        _flag(svc["command"], "--app-id") for svc in _sidecars().values() if "HASURA_ADMIN_SECRET" in _env(svc)
    }
    assert sidecars_with_it <= readers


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


# Each app that checks the token its sidecar presents has its own: (app and its sidecar) -> the .env variable
APP_TOKENS = {
    ("web-api", "web-api-dapr"): "DAPR_APP_API_TOKEN",
    ("agents", "agents-dapr"): "DAPR_AGENTS_APP_API_TOKEN",
}


@pytest.mark.parametrize(("pair", "variable"), APP_TOKENS.items())
def test_only_an_app_and_its_sidecar_hold_its_app_token(pair, variable):
    services = _services()
    holders = {n for n, svc in services.items() if f"${{{variable}:" in str(svc.get("environment"))}
    assert holders == set(pair)
    for name in holders:
        assert _env(services[name])["APP_API_TOKEN"].startswith(f"${{{variable}:?")


def test_no_other_service_gets_an_app_token():
    holders = {name for pair in APP_TOKENS for name in pair}
    assert not [n for n, svc in _services().items() if "APP_API_TOKEN" in _env(svc) and n not in holders]


STATE_STORE_ONLY = {"agents"}  # the Dapr state store without workflows


def test_no_app_may_operate_on_another_apps_workflows():
    policy = yaml.safe_load((REPO / "infra/dapr/components/workflow_access.yaml").read_text())
    assert policy["kind"] == "WorkflowAccessPolicy"
    # Rules allow; none here, so only an app's own calls (always allowed) reach its workflows
    assert not policy["spec"].get("rules")
    mount = "./infra/dapr/components/workflow_access.yaml:/dapr/components/workflow_access.yaml:ro"
    # Every sidecar that runs workflows (has the workflow state store) loads the policy, and the policy names it.
    # agents has the state store for its LiteLLM keys but runs no workflows
    hosts = {
        _flag(svc["command"], "--app-id")
        for svc in _sidecars().values()
        if any("workflowstate.yaml" in v for v in svc.get("volumes", []))
    } - STATE_STORE_ONLY
    loaders = {_flag(svc["command"], "--app-id") for svc in _sidecars().values() if mount in svc.get("volumes", [])}
    assert hosts == loaders == set(policy["scopes"])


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
    "NEMESIS_PASSWORD", "POSTGRES_PASSWORD", "RABBITMQ_PASSWORD", "S3_SECRET_KEY", "CHATBOT_DB_PASSWORD",
    "DAPR_API_TOKEN", "DAPR_APP_API_TOKEN", "DAPR_AGENTS_APP_API_TOKEN", "HASURA_ADMIN_SECRET", "LITELLM_ADMIN_PASSWORD", "LITELLM_SALT_KEY",
    "EGRESS_PROXY_LLM_PASSWORD", "EGRESS_PROXY_ALERTING_PASSWORD", "EGRESS_PROXY_TITUS_PASSWORD",
    "EGRESS_PROXY_SYMBOLS_PASSWORD", "EGRESS_PROXY_SSO_PASSWORD",
    "EGRESS_PROXY_CONNECTORS_PASSWORD", "NEMESIS_API_DB_PASSWORD", "NEMESIS_SECRETS_KEY", "RABBITMQ_UI_TOKEN_KEY",
    "MCP_DB_PASSWORD",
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
    assert required["APPRISE_URLS"] is False  # may be empty


def test_chatbot_password_is_set_from_the_environment_not_the_schema():
    for schema in (REPO / "infra/postgres/01-schema.sql", REPO / "k8s/helm/nemesis/files/01-schema.sql"):
        text = schema.read_text()
        assert "CREATE USER chatbot_readonly;" in text
        assert "chatbot_readonly WITH PASSWORD" not in text
    script = REPO / "infra/postgres/03-chatbot-password.sh"
    assert script.read_text() == (REPO / "k8s/helm/nemesis/files/03-chatbot-password.sh").read_text()
    assert "ALTER ROLE chatbot_readonly WITH PASSWORD :'chatbot_password'" in script.read_text()
    code = [line for line in script.read_text().splitlines() if not line.lstrip().startswith("#")]
    assert not any(re.search(r"\bexit\b", line) for line in code)  # the postgres entrypoint may source it
    postgres = _env(_services()["postgres"])
    assert postgres["CHATBOT_DB_PASSWORD"].startswith("${CHATBOT_DB_PASSWORD:?")


def test_mcp_sql_role_password_is_set_from_the_environment_not_the_schema():
    for schema in (REPO / "infra/postgres/01-schema.sql", REPO / "k8s/helm/nemesis/files/01-schema.sql"):
        text = schema.read_text()
        assert "CREATE ROLE mcp_readonly LOGIN" in text
        assert "PASSWORD" not in text[text.index("CREATE ROLE mcp_readonly") :].split(";")[0]
        assert "mcp_readonly WITH PASSWORD" not in text
    script = REPO / "infra/postgres/05-mcp-password.sh"
    assert script.read_text() == (REPO / "k8s/helm/nemesis/files/05-mcp-password.sh").read_text()
    assert "ALTER ROLE mcp_readonly WITH PASSWORD :'mcp_password'" in script.read_text()
    code = [line for line in script.read_text().splitlines() if not line.lstrip().startswith("#")]
    assert not any(re.search(r"\bexit\b", line) for line in code)  # the postgres entrypoint may source it
    services = _services()
    assert _env(services["postgres"])["MCP_DB_PASSWORD"].startswith("${MCP_DB_PASSWORD:?")
    assert _env(services["web-api"])["MCP_DB_PASSWORD"].startswith("${MCP_DB_PASSWORD:?")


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
    import json
    import shutil
    import subprocess

    if not shutil.which("sh") or not shutil.which("sha256sum"):
        pytest.skip("needs sh and sha256sum")
    config = tmp_path / "s3.json"
    text = script.read_text().replace("/etc/seaweedfs/s3.json", str(config)).replace('exec weed "$@"', "exit 0")
    run = tmp_path / "entrypoint.sh"
    run.write_text(text)
    env = {"PATH": "/usr/bin:/bin", "S3_ACCESS_KEY": access, "S3_SECRET_KEY": secret, "S3_BUCKET": bucket}
    subprocess.run(["sh", str(run)], env=env, check=True)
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
    for service in ("file-enrichment", "document-conversion", "agents", "decompiler", "dotnet"):
        assert actions[service] == {"Read", "Write"}, service


def test_only_seaweedfs_gets_the_s3_keys_its_identities_derive_from():
    services = _services()
    assert "seaweedfs-init" not in services
    assert _env(services["seaweedfs"])["S3_BUCKET"].startswith("${S3_BUCKET:?")
