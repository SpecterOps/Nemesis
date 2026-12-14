"""alerting's settings (alerting/settings.py)."""

import pytest
from alerting.settings import Settings
from common.env_hints import service_env_hints
from common.settings import SettingsError, load_settings


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    for name in ("MAX_CONCURRENT_ALERTS", "NEMESIS_URL", "RETRY_DELAY_SECONDS"):
        monkeypatch.delenv(name, raising=False)


def test_defaults():
    s = load_settings(Settings)
    assert (s.max_concurrent_alerts, s.max_alert_retries, s.retry_delay_seconds) == (10, 5, 30)
    assert s.nemesis_url == "http://localhost/"


@pytest.mark.parametrize(("name", "value"), [("MAX_CONCURRENT_ALERTS", "0"), ("RETRY_DELAY_SECONDS", "soon")])
def test_a_bad_value_names_its_variable(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(SettingsError, match=f"{name}='{value}'"):
        load_settings(Settings)


def test_mistyped_names():
    assert service_env_hints(Settings, {"MAX_ALERT_RETRY": "x"}) == [
        "MAX_ALERT_RETRY is not read: did you mean MAX_ALERT_RETRIES?"
    ]
