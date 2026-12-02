"""file-enrichment's settings (file_enrichment/settings.py)."""

import logging

import pytest
from common.env_hints import service_env_hints, warn_unknown_env
from common.settings import SettingsError, env_names, load_settings
from file_enrichment.settings import Settings

OWN = ("MAX_PARALLEL_WORKFLOWS", "NEMESIS_URL", "ENRICHMENT_MODULE_TIMEOUT_SECONDS", "WORKFLOW_SLOT_WAIT_SECONDS")


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    for name in OWN:
        monkeypatch.delenv(name, raising=False)


def test_defaults():
    s = load_settings(Settings)
    assert (s.max_parallel_workflows, s.max_workflow_execution_time) == (5, 300)
    assert (s.enrichment_module_timeout_seconds, s.enrichment_module_workers) == (180, 8)
    assert s.nemesis_url == "http://localhost/"


def test_values_from_the_environment(monkeypatch):
    monkeypatch.setenv("MAX_PARALLEL_WORKFLOWS", "3")
    monkeypatch.setenv("NEMESIS_URL", "https://nemesis.example:7443")
    s = load_settings(Settings)
    assert s.max_parallel_workflows == 3
    assert s.nemesis_url == "https://nemesis.example:7443/"  # always ends with "/"


@pytest.mark.parametrize(
    ("name", "value"),
    [("MAX_PARALLEL_WORKFLOWS", "abc"), ("MAX_PARALLEL_WORKFLOWS", "0"), ("ENRICHMENT_MODULE_TIMEOUT_SECONDS", "-1")],
)
def test_a_bad_value_stops_the_service_naming_it(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(SettingsError, match=f"{name}='{value}'"):
        load_settings(Settings)


def test_the_modules_and_dpapi_settings_are_part_of_it():
    assert {"ENABLE_PII_DETECTION", "LSASS_PARSE_TIMEOUT_SECONDS", "DPAPI_DECRYPT_WORKERS", "LOG_LEVEL"} <= env_names(
        Settings
    )


def test_mistyped_names_are_logged(caplog):
    environ = {"MAX_PARALEL_WORKFLOWS": "3", "ENRICHMENT_MODULE_WORKER": "4", "MAX_PARALLEL_WORKFLOWS": "5"}
    assert service_env_hints(Settings, environ) == [
        "ENRICHMENT_MODULE_WORKER is not read: did you mean ENRICHMENT_MODULE_WORKERS?",
        "MAX_PARALEL_WORKFLOWS is not read: did you mean MAX_PARALLEL_WORKFLOWS?",
    ]
    with caplog.at_level(logging.WARNING):
        warn_unknown_env(Settings, logging.getLogger("t"), environ)
    assert "MAX_PARALEL_WORKFLOWS is not read" in caplog.text
