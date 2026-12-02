"""Static checks of compose.yaml, the Dapr configurations and env.example (audit 2026-11-24, findings #2 and #3).

- No public default credentials: compose requires every password (${NAME:?}) and nemesis-ctl generates them.
- Every Dapr sidecar requires the API token, listens on loopback only, and its secrets API serves only the
  secrets its app reads.
"""

import re
from pathlib import Path

import pytest
import yaml
from nemesis_cli.ctl.compose import GENERATED_SECRETS

REPO = Path(__file__).resolve().parents[3]
COMPOSE = REPO / "compose.yaml"

pytestmark = pytest.mark.skipif(not COMPOSE.is_file(), reason="not in a Nemesis checkout")

PUBLIC_DEFAULTS = ("Qwerty12345", "chatbot_pass_change_me", "pass456", "admin123")
TOKEN_REF = re.compile(r"^\$\{DAPR_API_TOKEN:\?[^}]*\}$")

PG = {"POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_HOST", "POSTGRES_PORT", "POSTGRES_DB", "POSTGRES_PARAMETERS"}
S3 = {"S3_ACCESS_KEY", "S3_SECRET_KEY"}
# What each app reads through its sidecar's secrets API (grep get_secret in libs/ and projects/)
ALLOWED_SECRETS = {
    "web-api": PG | S3 | {"RABBITMQ_USER", "RABBITMQ_PASSWORD"},
    "file-enrichment": PG | S3,
    "document-conversion": PG | S3,
    "housekeeping": PG | S3,
    "alerting": {"HASURA_ADMIN_SECRET"},
    "agents": PG | S3 | {"HASURA_ADMIN_SECRET", "LITELLM_ADMIN_KEY"},
    "titus-scanner": set(),
    "dotnet-service": set(),
    "decompiler-service": PG | S3,
    "gotenberg": set(),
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


def test_dotnet_uses_the_ipv4_loopback_sidecar():
    env = _env(_services()["dotnet-service"])
    assert env["DAPR_HTTP_ENDPOINT"].startswith("http://127.0.0.1:")
    assert env["DAPR_GRPC_ENDPOINT"].startswith("http://127.0.0.1:")


def test_no_public_default_credentials():
    for path in (COMPOSE, REPO / "env.example", REPO / "infra/postgres/01-schema.sql"):
        text = path.read_text()
        for default in PUBLIC_DEFAULTS:
            assert default not in text, f"{default} in {path.name}"


def test_env_example_leaves_generated_secrets_empty():
    values = dict(re.findall(r'^([A-Z0-9_]+)="?([^"\n]*)"?$', (REPO / "env.example").read_text(), re.M))
    for name in ("POSTGRES_PASSWORD", "RABBITMQ_PASSWORD", "S3_SECRET_KEY", "CHATBOT_DB_PASSWORD", "DAPR_API_TOKEN"):
        assert values.get(name) == "", name


def test_every_required_secret_is_generated_or_has_a_value_in_env_example():
    """compose refuses to start without a ${NAME:?} value: nemesis-ctl must generate each one env.example leaves
    empty (and stop/clean must supply a placeholder for it)."""
    code = "\n".join(line for line in COMPOSE.read_text().splitlines() if not line.lstrip().startswith("#"))
    required = set(re.findall(r"\$\{([A-Z0-9_]+):\?", code))
    values = dict(re.findall(r'^([A-Z0-9_]+)="?([^"\n]*)"?$', (REPO / "env.example").read_text(), re.M))
    missing = {n for n in required if not values.get(n)} - set(GENERATED_SECRETS) - {"NEMESIS_LOGIN_HTPASSWD"}
    assert not missing


def test_bash_and_python_generate_the_same_secrets():
    text = (REPO / "tools/nemesis-ctl.sh").read_text()
    bash = re.search(r"GENERATED_SECRETS=\(([^)]*)\)", text).group(1).split()
    assert set(bash) == set(GENERATED_SECRETS)
    ensured = set(re.findall(r"ensure_random_env_secret \.env ([A-Z0-9_]+)", text)) | {"LITELLM_SALT_KEY"}
    assert set(GENERATED_SECRETS) <= ensured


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


def test_rabbitmq_account_alone_never_passes_the_nemesis_login():
    text = (REPO / "infra/traefik/config/rabbitmq.yml").read_text()
    rabbit_htpasswd = '{{ htpasswd (env "RABBITMQ_USER") (env "RABBITMQ_PASSWORD") | quote }}'
    auth = text[text.index("    rabbitmq-auth:") : text.index("    rabbitmq-session-auth:")]
    assert rabbit_htpasswd not in auth
    session = text[text.index("    rabbitmq-session-auth:") : text.index("    rabbitmq-credentials:")]
    assert rabbit_htpasswd in session
    # The session route (the only one using it) requires the gate cookie, which doesn't derive from the
    # RabbitMQ password alone
    assert text.count("[rabbitmq-session-auth,") == 1
    assert "rule: PathPrefix(`/rabbitmq`) && {{ $gateCookie }}" in text
    assert '(env "NEMESIS_LOGIN_HTPASSWD") (env "RABBITMQ_PASSWORD")' in text
