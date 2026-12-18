"""housekeeping's settings (housekeeping/settings.py)."""

import re

import pytest
from common.env_hints import service_env_hints
from common.settings import SettingsError, load_settings
from housekeeping.settings import Settings


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    monkeypatch.delenv("CLEANUP_SCHEDULE", raising=False)
    monkeypatch.delenv("DEFAULT_EXPIRATION_DAYS", raising=False)
    monkeypatch.delenv("ENABLE_MOUNTED_CONTAINERS", raising=False)
    monkeypatch.delenv("CHAT_RETENTION_DAYS", raising=False)


def test_defaults():
    s = load_settings(Settings)
    assert s.cleanup_schedule == "*/5 * * * *"  # as compose and Helm set it
    assert s.default_expiration_days == 100  # as env.example sets it
    assert s.enable_mounted_containers is False  # as env.example and Helm set it: no folder-watcher to ask
    assert s.chat_retention_days == 90  # as env.example sets it


def test_chat_retention_zero_is_allowed(monkeypatch):
    monkeypatch.setenv("CHAT_RETENTION_DAYS", "0")
    assert load_settings(Settings).chat_retention_days == 0


@pytest.mark.parametrize("schedule", ["0 0 * * *", "*/3 * * * *", "15 2 * * mon"])
def test_valid_schedules(monkeypatch, schedule):
    monkeypatch.setenv("CLEANUP_SCHEDULE", schedule)
    assert load_settings(Settings).cleanup_schedule == schedule


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("CLEANUP_SCHEDULE", "every night"),
        ("CLEANUP_SCHEDULE", "61 * * * *"),
        ("DEFAULT_EXPIRATION_DAYS", "0"),
        ("DEFAULT_EXPIRATION_DAYS", "soon"),
        ("CHAT_RETENTION_DAYS", "-1"),
        ("CHAT_RETENTION_DAYS", "never"),
    ],
)
def test_a_bad_value_stops_the_service_naming_it(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(SettingsError, match=re.escape(f"{name}='{value}'")):
        load_settings(Settings)


def test_mistyped_names():
    assert service_env_hints(Settings, {"CLEANUP_SCHEDULES": "x"}) == [
        "CLEANUP_SCHEDULES is not read: did you mean CLEANUP_SCHEDULE?"
    ]
