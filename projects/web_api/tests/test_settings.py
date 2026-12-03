"""web-api's settings (web_api/settings.py)."""

import pytest
from common.env_hints import service_env_hints
from common.settings import SettingsError, load_settings
from web_api.settings import DiskSpaceSettings, Settings

NAMES = ("DEFAULT_EXPIRATION_DAYS", "MOUNTED_CONTAINER_PATH", "CLEANUP_CONTAINERS_AFTER_PROCESSING",
         "DISK_SPACE_ALERTS_ENABLED", "DISK_SPACE_ALERT_THRESHOLD_PERCENT")  # fmt: skip


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    for name in NAMES:
        monkeypatch.delenv(name, raising=False)


def test_defaults():
    s = load_settings(Settings)
    assert (s.default_expiration_days, s.mounted_container_path, s.cleanup_containers_after_processing) == (
        100, "/mounted-containers", True,
    )  # fmt: skip
    assert s.temp_container_path == "/tmp/containers"


@pytest.mark.parametrize(("value", "expected"), [("/mnt/c/", "/mnt/c"), ("/mnt/c", "/mnt/c"), ("/", "/")])
def test_one_mounted_container_path_without_a_trailing_slash(monkeypatch, value, expected):
    monkeypatch.setenv("MOUNTED_CONTAINER_PATH", value)
    assert load_settings(Settings).mounted_container_path == expected


@pytest.mark.parametrize(
    ("name", "value"), [("DEFAULT_EXPIRATION_DAYS", "soon"), ("CLEANUP_CONTAINERS_AFTER_PROCESSING", "perhaps")]
)
def test_a_bad_value_names_its_variable(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(SettingsError, match=f"{name}='{value}'"):
        load_settings(Settings)


def test_disk_space_values_stay_text_so_invalid_ones_disable_alerts(monkeypatch):
    monkeypatch.setenv("DISK_SPACE_ALERT_THRESHOLD_PERCENT", "lots")
    assert load_settings(DiskSpaceSettings).disk_space_alert_threshold_percent == "lots"  # no startup failure


def test_mistyped_names():
    assert service_env_hints(Settings, {"DEFAULT_EXPIRATION_DAY": "3"}) == [
        "DEFAULT_EXPIRATION_DAY is not read: did you mean DEFAULT_EXPIRATION_DAYS?"
    ]
