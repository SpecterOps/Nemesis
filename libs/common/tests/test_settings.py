"""common.settings (service settings from the environment) and common.env_hints (warnings for mistyped names)."""

import logging

import pytest
from common.env_hints import canonical, service_env_hints, suggest, warn_unknown_env
from common.settings import (
    CONTAINER_ONLY,
    DaprSettings,
    DbPoolSettings,
    LlmSettings,
    LoggingSettings,
    SettingsError,
    TracingSettings,
    WorkflowConcurrencySettings,
    cached_settings,
    env_names,
    load_settings,
)
from pydantic import Field

SECTION_VARS = (
    "LOG_LEVEL", "WORKFLOW_RUNTIME_LOG_LEVEL", "WORKFLOW_CLIENT_LOG_LEVEL", "NEMESIS_MONITORING", "NEMESIS_LLM",
    "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT_INSECURE", "DAPR_HTTP_PORT",
    "DB_POOL_MIN_SIZE", "DB_POOL_MAX_SIZE", "MAX_PARALLEL_WORKFLOWS", "MAX_WORKFLOW_EXECUTION_TIME",
)  # fmt: skip


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    for name in SECTION_VARS:
        monkeypatch.delenv(name, raising=False)
    cached_settings.cache_clear()
    yield
    cached_settings.cache_clear()


def test_defaults():
    assert load_settings(LoggingSettings).log_level == "INFO"
    assert load_settings(TracingSettings).monitoring_enabled is False
    assert load_settings(LlmSettings).llm_enabled is False  # unset: nothing calls the agents
    assert load_settings(DaprSettings).dapr_http_port == 3500
    pool = load_settings(DbPoolSettings)
    assert (pool.db_pool_min_size, pool.db_pool_max_size) == (2, 20)


def test_values_come_from_the_environment(monkeypatch):
    monkeypatch.setenv("LOG_LEVEL", "debug")
    monkeypatch.setenv("NEMESIS_MONITORING", "Enabled")
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT_INSECURE", "false")
    monkeypatch.setenv("DAPR_HTTP_PORT", "3503")
    assert load_settings(LoggingSettings).log_level == "DEBUG"
    assert load_settings(LoggingSettings).numeric_log_level == logging.DEBUG
    tracing = load_settings(TracingSettings)
    assert tracing.monitoring_enabled and tracing.otel_exporter_otlp_traces_endpoint_insecure is False
    assert load_settings(DaprSettings).dapr_http_port == 3503


@pytest.mark.parametrize(
    ("value", "enabled"), [("enabled", True), ("Enabled ", True), ("disabled", False), ("", False)]
)
def test_llm_setting(monkeypatch, value, enabled):
    monkeypatch.setenv("NEMESIS_LLM", value)
    assert load_settings(LlmSettings).llm_enabled is enabled


def test_llm_setting_rejects_other_values(monkeypatch):
    monkeypatch.setenv("NEMESIS_LLM", "true")
    with pytest.raises(SettingsError, match="NEMESIS_LLM"):
        load_settings(LlmSettings)


def test_an_empty_variable_is_unset(monkeypatch):
    monkeypatch.setenv("DAPR_HTTP_PORT", "")
    monkeypatch.setenv("LOG_LEVEL", "")
    assert load_settings(DaprSettings).dapr_http_port == 3500
    assert load_settings(LoggingSettings).log_level == "INFO"


@pytest.mark.parametrize(
    ("settings_cls", "name", "value", "message"),
    [
        (LoggingSettings, "LOG_LEVEL", "LOUD", "LOG_LEVEL='LOUD': Value error, must be one of"),
        (TracingSettings, "NEMESIS_MONITORING", "maybe", "NEMESIS_MONITORING='maybe': Value error, must be enabled"),
        (
            TracingSettings,
            "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT_INSECURE",
            "sure",
            "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT_INSECURE='sure'",
        ),
        (DaprSettings, "DAPR_HTTP_PORT", "http", "DAPR_HTTP_PORT='http': Input should be a valid integer"),
        (DbPoolSettings, "DB_POOL_MAX_SIZE", "0", "DB_POOL_MAX_SIZE='0': Input should be greater than or equal to 1"),
    ],
)
def test_a_bad_value_names_its_variable(monkeypatch, settings_cls, name, value, message):
    monkeypatch.setenv(name, value)
    with pytest.raises(SettingsError, match="Invalid setting") as info:
        load_settings(settings_cls)
    assert message in str(info.value)
    assert isinstance(info.value, ValueError)


def test_pool_bounds_are_checked_together(monkeypatch):
    monkeypatch.setenv("DB_POOL_MIN_SIZE", "30")
    with pytest.raises(SettingsError, match="DB_POOL_MIN_SIZE must not exceed DB_POOL_MAX_SIZE"):
        load_settings(DbPoolSettings)


class EnrichmentLike(WorkflowConcurrencySettings):
    max_parallel_workflows: int = Field(5, ge=1)


class ConversionLike(WorkflowConcurrencySettings):
    max_parallel_workflows: int = Field(3, ge=1)


def test_each_service_sets_its_own_parallel_workflows(monkeypatch):
    assert (
        load_settings(EnrichmentLike).max_parallel_workflows,
        load_settings(ConversionLike).max_parallel_workflows,
    ) == (5, 3)
    monkeypatch.setenv("MAX_PARALLEL_WORKFLOWS", "7")  # each service's own container variable
    assert load_settings(ConversionLike).max_parallel_workflows == 7


def test_the_shared_section_has_no_default_for_parallel_workflows():
    with pytest.raises(SettingsError, match="MAX_PARALLEL_WORKFLOWS: Field required"):
        load_settings(WorkflowConcurrencySettings)


def test_cached_settings_reads_once(monkeypatch):
    monkeypatch.setenv("DAPR_HTTP_PORT", "1")
    first = cached_settings(DaprSettings)
    monkeypatch.setenv("DAPR_HTTP_PORT", "2")
    assert cached_settings(DaprSettings) is first and first.dapr_http_port == 1


def test_env_names():
    assert env_names(DaprSettings) == {"DAPR_HTTP_PORT", "DAPR_GRPC_PORT", "APP_ID"}


# --- env hints ---


def test_suggest():
    known = {"MAX_PARALLEL_WORKFLOWS", "NEMESIS_MYTHIC__DB__PATH", "LOG_LEVEL"}
    assert (
        suggest("MAX_PARALEL_WORKFLOWS", known)
        == "MAX_PARALEL_WORKFLOWS is not read: did you mean MAX_PARALLEL_WORKFLOWS?"
    )
    assert "double underscore" in (suggest("NEMESIS_MYTHIC_DB__PATH", known) or "")
    assert suggest("log_level", known) == "log_level is not read: did you mean LOG_LEVEL?"
    assert suggest("LOG_LEVEL", known) is None
    assert suggest("SOMETHING_ELSE", known) is None
    assert canonical("a__b_") == "A_B"


class ServiceLike(LoggingSettings, DaprSettings, EnrichmentLike):
    pass


def test_service_hints():
    environ = {
        "MAX_PARALEL_WORKFLOWS": "3",  # typo
        "Log_Level": "DEBUG",  # case
        "MAX_PARALLEL_WORKFLOWS": "5",  # fine
        "HTTPS_PROXY": "http://p",  # a container variable
        "PATH": "/bin",
        "HOSTNAME": "pod",
        "WEB_API_SERVICE_HOST": "10.0.0.1",  # Kubernetes service links
        "MAX_PARALLEL_PORT_8000_TCP": "tcp://10.0.0.1:8000",
        "OLD_WORKERS": "3",
        "DECOMPILER_PORT": "tcp://10.0.0.2:8000",  # a service link
        "DAPR_HTP_PORT": "3500",  # a typo, not a service link
    }
    messages = service_env_hints(ServiceLike, environ, renamed={"OLD_WORKERS": "MAX_PARALLEL_WORKFLOWS"})
    assert messages == [
        "DAPR_HTP_PORT is not read: did you mean DAPR_HTTP_PORT?",
        "Log_Level is not read: did you mean LOG_LEVEL?",
        "MAX_PARALEL_WORKFLOWS is not read: did you mean MAX_PARALLEL_WORKFLOWS?",
        "OLD_WORKERS is no longer read: it was renamed; set MAX_PARALLEL_WORKFLOWS instead.",
    ]


def test_warn_unknown_env_logs_each_hint(caplog):
    logger = logging.getLogger("test-hints")
    with caplog.at_level(logging.WARNING):
        warn_unknown_env(ServiceLike, logger, {"MAX_PARALEL_WORKFLOWS": "3"})
    assert "did you mean MAX_PARALLEL_WORKFLOWS" in caplog.text


def test_container_only_names_never_warn():
    assert service_env_hints(ServiceLike, dict.fromkeys(CONTAINER_ONLY, "x")) == []
