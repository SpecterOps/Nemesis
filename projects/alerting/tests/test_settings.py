"""alerting's settings (alerting/settings.py)."""

import pytest
from alerting.settings import AppriseSettings, Settings
from common.env_hints import service_env_hints
from common.settings import SettingsError, load_settings


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    for name in ("MAX_CONCURRENT_ALERTS", "NEMESIS_URL", "APPRISE_URLS", "RETRY_DELAY_SECONDS"):
        monkeypatch.delenv(name, raising=False)


def test_defaults():
    s = load_settings(Settings)
    assert (s.alert_settings_wait_seconds, s.max_concurrent_alerts, s.max_alert_retries, s.retry_delay_seconds) == (
        120,
        10,
        5,
        30,
    )
    assert s.nemesis_url == "http://localhost/" and s.apprise_urls == ""


def test_apprise_urls_are_read_when_used(monkeypatch):
    monkeypatch.setenv("APPRISE_URLS", "slack://a/b/c")
    assert load_settings(AppriseSettings).apprise_urls == "slack://a/b/c"


@pytest.mark.parametrize(("name", "value"), [("MAX_CONCURRENT_ALERTS", "0"), ("RETRY_DELAY_SECONDS", "soon")])
def test_a_bad_value_names_its_variable(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(SettingsError, match=f"{name}='{value}'"):
        load_settings(Settings)


def test_mistyped_names():
    assert service_env_hints(Settings, {"APPRISE_URL": "x"}) == ["APPRISE_URL is not read: did you mean APPRISE_URLS?"]
