"""web-api's settings (web_api/settings.py)."""

import pytest
from common.env_hints import service_env_hints
from common.settings import SettingsError, load_settings
from web_api.settings import DiskSpaceSettings, Settings

NAMES = ("DEFAULT_RAW_RETENTION_DAYS", "DEFAULT_RETAINED_RETENTION_DAYS", "MOUNTED_CONTAINER_PATH",
         "CLEANUP_CONTAINERS_AFTER_PROCESSING", "DISK_SPACE_ALERTS_ENABLED", "DISK_SPACE_ALERT_THRESHOLD_PERCENT")  # fmt: skip


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    for name in NAMES:
        monkeypatch.delenv(name, raising=False)


def test_defaults():
    s = load_settings(Settings)
    assert (s.mounted_container_path, s.cleanup_containers_after_processing) == ("/mounted-containers", True)
    assert (s.default_raw_retention_days, s.default_retained_retention_days) == (90, 365)
    assert s.temp_container_path == "/tmp/containers"


@pytest.mark.parametrize(("value", "expected"), [("/mnt/c/", "/mnt/c"), ("/mnt/c", "/mnt/c"), ("/", "/")])
def test_one_mounted_container_path_without_a_trailing_slash(monkeypatch, value, expected):
    monkeypatch.setenv("MOUNTED_CONTAINER_PATH", value)
    assert load_settings(Settings).mounted_container_path == expected


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("DEFAULT_RAW_RETENTION_DAYS", "soon"),
        ("DEFAULT_RETAINED_RETENTION_DAYS", "0"),
        ("CLEANUP_CONTAINERS_AFTER_PROCESSING", "perhaps"),
    ],
)
def test_a_bad_value_names_its_variable(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(SettingsError, match=f"{name}='{value}'"):
        load_settings(Settings)


def test_disk_space_values_stay_text_so_invalid_ones_disable_alerts(monkeypatch):
    monkeypatch.setenv("DISK_SPACE_ALERT_THRESHOLD_PERCENT", "lots")
    assert load_settings(DiskSpaceSettings).disk_space_alert_threshold_percent == "lots"  # no startup failure


def test_mistyped_names():
    assert service_env_hints(Settings, {"DEFAULT_RAW_RETENTION_DAY": "3"}) == [
        "DEFAULT_RAW_RETENTION_DAY is not read: did you mean DEFAULT_RAW_RETENTION_DAYS?"
    ]


# --- signing in ----------------------------------------------------------------------------------------------

SSO_NAMES = ("NEMESIS_URL", "OIDC_ISSUER_URL", "OIDC_CLIENT_ID", "OIDC_GROUP_ROLE_MAP", "OIDC_AUTO_PROVISION")


@pytest.fixture
def sso_env(monkeypatch):
    for name in SSO_NAMES:
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


def test_single_sign_on_is_off_by_default(sso_env):
    s = load_settings(Settings)
    assert not s.sso_enabled and s.group_roles == {} and s.oidc_auto_provision is True
    assert s.oidc_scopes == "openid profile email" and s.oidc_groups_claim == "groups" and s.oidc_proxy_url == ""


def test_an_issuer_switches_single_sign_on_on_and_needs_a_client_id(sso_env):
    sso_env.setenv("OIDC_ISSUER_URL", "https://idp.example.test/realms/dev")
    with pytest.raises(SettingsError, match="OIDC_CLIENT_ID is required"):
        load_settings(Settings)
    sso_env.setenv("OIDC_CLIENT_ID", "nemesis")
    assert load_settings(Settings).sso_enabled


def test_the_group_role_map_keeps_its_order(sso_env):
    sso_env.setenv("OIDC_GROUP_ROLE_MAP", '{"nemesis-admins": "Admin", "nemesis-operators": "Operator"}')
    assert list(load_settings(Settings).group_roles.items()) == [
        ("nemesis-admins", "Admin"),
        ("nemesis-operators", "Operator"),
    ]


@pytest.mark.parametrize("value", ["admins=Admin", '["Admin"]', '{"admins": 1}', '{"admins": ""}'])
def test_a_malformed_group_role_map_stops_the_service(sso_env, value):
    sso_env.setenv("OIDC_GROUP_ROLE_MAP", value)
    with pytest.raises(SettingsError, match="OIDC_GROUP_ROLE_MAP"):
        load_settings(Settings)


@pytest.mark.parametrize("value", ["https://nemesis.example.test", "https://nemesis.example.test//"])
def test_the_public_url_ends_with_one_slash(sso_env, value):
    sso_env.setenv("NEMESIS_URL", value)
    assert load_settings(Settings).nemesis_url == "https://nemesis.example.test/"


# --- access tokens from the identity provider ----------------------------------------------------------------


def test_provider_access_tokens_are_refused_by_default(monkeypatch):
    for name in ("OIDC_ACCEPT_ACCESS_TOKENS", "OIDC_API_AUDIENCE"):
        monkeypatch.delenv(name, raising=False)
    s = load_settings(Settings)
    assert s.oidc_accept_access_tokens is False and s.oidc_api_audience == "nemesis-api"


def test_accepting_access_tokens_needs_a_provider(monkeypatch):
    monkeypatch.setenv("OIDC_ACCEPT_ACCESS_TOKENS", "true")
    monkeypatch.setenv("OIDC_ISSUER_URL", "")
    with pytest.raises(SettingsError, match="OIDC_ISSUER_URL"):
        load_settings(Settings)


@pytest.mark.parametrize("audience", ["  ", "nemesis"])  # an empty value means the default
def test_the_api_audience_must_differ_from_the_client_id(monkeypatch, audience):
    monkeypatch.setenv("OIDC_ACCEPT_ACCESS_TOKENS", "true")
    monkeypatch.setenv("OIDC_ISSUER_URL", "https://idp.example.test/realms/dev")
    monkeypatch.setenv("OIDC_CLIENT_ID", "nemesis")
    monkeypatch.setenv("OIDC_API_AUDIENCE", audience)
    with pytest.raises(SettingsError, match="OIDC_API_AUDIENCE"):
        load_settings(Settings)


def test_the_audience_is_not_checked_while_access_tokens_are_off(monkeypatch):
    monkeypatch.setenv("OIDC_ACCEPT_ACCESS_TOKENS", "false")
    monkeypatch.setenv("OIDC_ISSUER_URL", "https://idp.example.test/realms/dev")
    monkeypatch.setenv("OIDC_CLIENT_ID", "nemesis")
    monkeypatch.setenv("OIDC_API_AUDIENCE", "nemesis")
    assert load_settings(Settings).oidc_accept_access_tokens is False


def test_an_http_identity_provider_is_refused_unless_allowed_for_development(monkeypatch):
    monkeypatch.setenv("OIDC_ISSUER_URL", "http://idp.example.test/realms/x")
    monkeypatch.setenv("OIDC_CLIENT_ID", "nemesis")
    with pytest.raises(SettingsError, match="https"):
        load_settings(Settings)
    monkeypatch.setenv("NEMESIS_ALLOW_HTTP_AUTH", "true")
    assert load_settings(Settings).oidc_issuer_url.startswith("http://")
