"""Static checks of compose.yaml, the Dapr configurations and env.example (audit 2026-11-24, findings #2 and #3).

- No public default credentials: compose requires every password (${NAME:?}) and nemesis-ctl generates them.
- Every Dapr sidecar requires the API token, listens on loopback only, and its secrets API serves only the
  secrets its app reads.
"""

import re
from pathlib import Path

import pytest
import yaml
from nemesis_cli.ctl import envfile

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


SECRETS = (
    "NEMESIS_PASSWORD", "POSTGRES_PASSWORD", "RABBITMQ_PASSWORD", "S3_SECRET_KEY", "CHATBOT_DB_PASSWORD",
    "DAPR_API_TOKEN", "HASURA_ADMIN_SECRET", "LITELLM_ADMIN_PASSWORD", "LITELLM_SALT_KEY",
    "EGRESS_PROXY_LLM_PASSWORD", "EGRESS_PROXY_ALERTING_PASSWORD", "EGRESS_PROXY_TITUS_PASSWORD",
    "EGRESS_PROXY_SYMBOLS_PASSWORD", "EGRESS_PROXY_SSO_PASSWORD",
    "EGRESS_PROXY_CONNECTORS_PASSWORD", "NEMESIS_API_DB_PASSWORD", "NEMESIS_SECRETS_KEY", "RABBITMQ_UI_TOKEN_KEY",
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
