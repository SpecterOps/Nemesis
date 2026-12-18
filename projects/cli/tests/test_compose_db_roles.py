"""Static checks of compose.yaml's database logins: every component logs in as its own role (docs/database_roles.md)
and holds only its own role's password; only the postgres container gets the owner's (POSTGRES_USER, POSTGRES_PASSWORD)
and all of the roles' passwords."""

import re
from pathlib import Path

import pytest
import yaml
from nemesis_cli.ctl import envfile, registry
from nemesis_cli.ctl.compose import DB_URL_PASSWORDS, URL_CREDENTIALS

REPO = Path(__file__).resolve().parents[3]
COMPOSE = REPO / "compose.yaml"

pytestmark = pytest.mark.skipif(not COMPOSE.is_file(), reason="not in a Nemesis checkout")

# The NAME of NEMESIS_<NAME>_DB_PASSWORD -> its role
ROLES = {
    "WEB": "nemesis_web",
    "API": "nemesis_api",
    "ENRICHMENT": "nemesis_enrichment",
    "CONVERSION": "nemesis_conversion",
    "DECOMPILER": "nemesis_decompiler",
    "HOUSEKEEPING": "nemesis_housekeeping",
    "AGENTS": "nemesis_agents",
    "ALERTING": "nemesis_alerting",
    "HASURA": "nemesis_hasura",
    "LITELLM": "nemesis_litellm",
    "PHOENIX": "nemesis_phoenix",
    "DAPR": "nemesis_dapr",
    "EXPORTER": "nemesis_exporter",
    "PGBOUNCER": "nemesis_pgbouncer",
}
DB_PASSWORDS = {f"NEMESIS_{name}_DB_PASSWORD" for name in ROLES}
# Each Dapr sidecar's own login (what its app reads through the secret store): role, password setting
SIDECAR_LOGINS = {
    "web-api-dapr": ("nemesis_web", "NEMESIS_WEB_DB_PASSWORD"),
    "file-enrichment-dapr": ("nemesis_enrichment", "NEMESIS_ENRICHMENT_DB_PASSWORD"),
    "document-conversion-dapr": ("nemesis_conversion", "NEMESIS_CONVERSION_DB_PASSWORD"),
    "decompiler-service-dapr": ("nemesis_decompiler", "NEMESIS_DECOMPILER_DB_PASSWORD"),
    "housekeeping-dapr": ("nemesis_housekeeping", "NEMESIS_HOUSEKEEPING_DB_PASSWORD"),
    "agents-dapr": ("nemesis_agents", "NEMESIS_AGENTS_DB_PASSWORD"),
}
# The sidecars that load the state store (as nemesis_dapr)
STATE_SIDECARS = {"file-enrichment-dapr", "document-conversion-dapr", "agents-dapr", "archive-worker-dapr"}
# The database passwords each service may hold, every other service none
ALLOWED_PASSWORDS = {
    "postgres": DB_PASSWORDS | {"POSTGRES_PASSWORD"},
    "web-api": {"NEMESIS_API_DB_PASSWORD"},
    "agents": {"NEMESIS_API_DB_PASSWORD", "NEMESIS_AGENTS_DB_PASSWORD"},
    "alerting": {"NEMESIS_ALERTING_DB_PASSWORD"},
    "hasura": {"NEMESIS_HASURA_DB_PASSWORD"},
    "litellm": {"NEMESIS_LITELLM_DB_PASSWORD"},
    "phoenix": {"NEMESIS_PHOENIX_DB_PASSWORD"},
    "postgres-exporter": {"NEMESIS_EXPORTER_DB_PASSWORD"},
    # archive-worker runs file-enrichment's workflow activities: its sidecar holds the state store's login alone
    "archive-worker-dapr": {"NEMESIS_DAPR_DB_PASSWORD"},
    **{
        name: {password} | ({"NEMESIS_DAPR_DB_PASSWORD"} if name in STATE_SIDECARS else set())
        for name, (_, password) in SIDECAR_LOGINS.items()
    },
}
# Each postgresql:// URL: service, variable -> its user and password setting
URLS = {
    ("hasura", "HASURA_GRAPHQL_DATABASE_URL"): ("nemesis_hasura", "NEMESIS_HASURA_DB_PASSWORD"),
    ("hasura", "HASURA_GRAPHQL_METADATA_DATABASE_URL"): ("nemesis_hasura", "NEMESIS_HASURA_DB_PASSWORD"),
    ("litellm", "DATABASE_URL"): ("nemesis_litellm", "NEMESIS_LITELLM_DB_PASSWORD"),
    ("phoenix", "PHOENIX_SQL_DATABASE_URL"): ("nemesis_phoenix", "NEMESIS_PHOENIX_DB_PASSWORD"),
    ("agents", "PHOENIX_SQL_DATABASE_URL"): ("nemesis_agents", "NEMESIS_AGENTS_DB_PASSWORD"),
    ("postgres-exporter", "DATA_SOURCE_NAME"): ("nemesis_exporter", "NEMESIS_EXPORTER_DB_PASSWORD"),
    **{(name, "POSTGRES_STATESTORE_URL"): ("nemesis_dapr", "NEMESIS_DAPR_DB_PASSWORD") for name in STATE_SIDECARS},
}
SETTING = re.compile(r"\$\{([A-Z][A-Z0-9_]*)")


def _services():
    return yaml.safe_load(COMPOSE.read_text())["services"]


def _env(service) -> dict[str, str]:
    env = service.get("environment") or {}
    if isinstance(env, list):
        return dict(item.split("=", 1) for item in env)
    return {k: str(v) for k, v in env.items()}


def _settings(value: str) -> set[str]:
    """The settings a value takes from the environment (a URL-encoded copy counts as its setting)."""
    return {name.removesuffix("_URLENC") for name in SETTING.findall(value)}


def test_every_role_password_is_a_generated_secret():
    example = REPO / "env.example"
    for name in DB_PASSWORDS:
        assert re.fullmatch(r"<(\d+)_CHAR_RANDOM_STRING>", envfile.env_file_value(example, name)), name
        assert name in registry.SECRETS, name


def test_the_passwords_compose_puts_in_urls_are_url_encoded():
    services = _services()
    in_urls = {
        name
        for service in services.values()
        for value in _env(service).values()
        if "postgresql://" in value
        for name in _settings(value)
        if name.endswith("_DB_PASSWORD")
    }
    assert in_urls == set(DB_URL_PASSWORDS)
    assert set(DB_URL_PASSWORDS) <= set(URL_CREDENTIALS)
    script = (REPO / "tools/nemesis-ctl.sh").read_text()
    for name in DB_URL_PASSWORDS:
        assert name in script, f"tools/nemesis-ctl.sh does not URL-encode {name}"


def test_only_postgres_gets_the_owner_and_every_role_password():
    postgres = _env(_services()["postgres"])
    assert postgres["POSTGRES_USER"].startswith("${POSTGRES_USER:?")
    assert postgres["POSTGRES_PASSWORD"].startswith("${POSTGRES_PASSWORD:?")
    for name in DB_PASSWORDS:
        assert postgres[name] == f"${{{name}:?{name} must be set}}"


@pytest.mark.parametrize("name", sorted(_services()) if COMPOSE.is_file() else [])
def test_each_service_holds_only_its_own_database_password(name):
    service = _services()[name]
    held = set()
    for value in _env(service).values():
        held |= _settings(value) & (DB_PASSWORDS | {"POSTGRES_PASSWORD"})
    assert held <= ALLOWED_PASSWORDS.get(name, set()), (name, sorted(held))
    if name != "postgres":
        assert "POSTGRES_PASSWORD" not in held, f"{name} holds the owner's password"


@pytest.mark.parametrize("name", sorted(SIDECAR_LOGINS))
def test_each_sidecar_serves_its_apps_own_role(name):
    role, password = SIDECAR_LOGINS[name]
    env = _env(_services()[name])
    assert env["POSTGRES_USER"] == role
    assert env["POSTGRES_PASSWORD"] == f"${{{password}:?{password} must be set}}"


@pytest.mark.parametrize(("service", "variable"), sorted(URLS))
def test_each_url_logs_in_as_its_own_role(service, variable):
    user, password = URLS[(service, variable)]
    value = _env(_services()[service])[variable]
    # (urlsplit can't read the user: the ${NAME:?...} references hold a "?")
    assert value.split("://", 1)[1].split(":", 1)[0] == user
    assert _settings(value.split("@", 1)[0]) == {password}


def test_no_service_logs_in_as_the_owner():
    for name, service in _services().items():
        if name == "postgres":
            continue
        for variable, value in _env(service).items():
            assert "POSTGRES_USER" not in _settings(value), (name, variable)


def test_the_state_store_keeps_its_tables_in_schema_dapr():
    component = yaml.safe_load((REPO / "infra/dapr/components/workflowstate.yaml").read_text())
    meta = {m["name"]: m.get("value") for m in component["spec"]["metadata"]}
    assert (meta["tablePrefix"], meta["metadataTableName"]) == ("dapr.dapr_", "dapr.dapr_metadata")
    loaders = {
        name
        for name, service in _services().items()
        if any("workflowstate.yaml" in str(v) for v in service.get("volumes") or [])
    }
    assert loaders == STATE_SIDECARS


def test_the_helm_chart_lists_the_same_roles():
    helpers = (REPO / "k8s/helm/nemesis/templates/_helpers.tpl").read_text()
    block = helpers[helpers.index('define "nemesis.dbRoles"') :]
    block = block[: block.index("{{- end }}")]
    assert dict(re.findall(r'"([A-Z]+)" "(nemesis_[a-z]+)"', block)) == ROLES
