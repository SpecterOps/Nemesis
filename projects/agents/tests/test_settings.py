"""agents' settings (agents/settings.py): defaults, values from the environment, bad values and startup hints."""

import logging

import pytest
from agents.settings import ChatbotSettings, LlmSettings, PhoenixSettings, RuntimeSettings, Settings, TaskSettings
from common.env_hints import warn_unknown_env
from common.settings import SettingsError, cached_settings, env_names, load_settings

VARS = env_names(Settings)


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    for name in VARS:
        monkeypatch.delenv(name, raising=False)
    cached_settings.cache_clear()
    yield
    cached_settings.cache_clear()


def test_defaults():
    s = load_settings(Settings)
    assert s.llm_email == "nemesis@local" and s.max_budget == 100 and s.budget_duration == "30d"
    assert s.litellm_api_url == "http://litellm:4000" and s.litellm_admin_key is None
    assert s.phoenix_enabled is False and s.phoenix_sql_database_url is None
    assert (s.mcp_startup_timeout, s.mcp_max_results) == (30, 100)
    assert (s.postgres_host, s.postgres_port, s.postgres_db) == ("postgres", 5432, "enrichment")
    assert s.triage_consensus_threshold == 3


def test_values_come_from_the_environment(monkeypatch):
    monkeypatch.setenv("MAX_BUDGET", "12.5")
    monkeypatch.setenv("PHOENIX_ENABLED", "true")
    monkeypatch.setenv("MCP_MAX_RESULTS", "250")
    monkeypatch.setenv("TRIAGE_CONSENSUS_THRESHOLD", "5")
    monkeypatch.setenv("LITELLM_ADMIN_KEY", "sk-x")
    assert load_settings(LlmSettings).max_budget == 12.5
    assert load_settings(LlmSettings).litellm_admin_key == "sk-x"
    assert load_settings(PhoenixSettings).phoenix_enabled is True
    assert load_settings(ChatbotSettings).mcp_max_results == 250
    assert load_settings(TaskSettings).triage_consensus_threshold == 5


@pytest.mark.parametrize(
    ("settings_cls", "name", "value"),
    [
        (LlmSettings, "MAX_BUDGET", "lots"),
        (LlmSettings, "MAX_BUDGET", "-1"),
        (PhoenixSettings, "PHOENIX_ENABLED", "perhaps"),
        (ChatbotSettings, "MCP_MAX_RESULTS", "0"),
        (ChatbotSettings, "MCP_STARTUP_TIMEOUT", "0"),
        (ChatbotSettings, "POSTGRES_PORT", "pg"),
        (TaskSettings, "TRIAGE_CONSENSUS_THRESHOLD", "three"),
    ],
)
def test_a_bad_value_names_its_variable(monkeypatch, settings_cls, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(SettingsError, match=f"{name}="):
        load_settings(settings_cls)


def test_startup_hints(caplog):
    logger = logging.getLogger("test-agents-hints")
    environ = {"MCP_MAX_RESULT": "5", "PHOENIX_ENABLED": "true", "HTTPS_PROXY": "http://p", "PHOENIX_MODEL_NAME": "m"}
    with caplog.at_level(logging.WARNING):
        messages = warn_unknown_env(Settings, logger, environ)
    assert messages == ["MCP_MAX_RESULT is not read: did you mean MCP_MAX_RESULTS?"]


def test_agents_read_at_most_agent_max_text_bytes(monkeypatch):
    """A large text file is read with a ranged request, never whole."""
    import asyncio
    from unittest.mock import AsyncMock, MagicMock

    from agents import task_io

    monkeypatch.setenv("AGENT_MAX_TEXT_BYTES", "1234")
    assert load_settings(TaskSettings).agent_max_text_bytes == 1234
    storage = MagicMock()
    storage.download_bytes = AsyncMock(return_value=b"text")
    monkeypatch.setattr(task_io, "get_file_enriched", lambda _id: MagicMock(is_plaintext=True))
    object_id = __import__("uuid").uuid4()
    assert asyncio.run(task_io.read_text_content(storage, "postgresql://unused", object_id)) == "text"
    storage.download_bytes.assert_awaited_once_with(object_id, length=1234)
    monkeypatch.setenv("AGENT_MAX_TEXT_BYTES", "0")
    with pytest.raises(SettingsError, match="AGENT_MAX_TEXT_BYTES="):
        load_settings(TaskSettings)


def test_runtime_defaults():
    """The agent runtime's defaults (plan §15 Q3, and the ones this step picked)."""
    s = load_settings(RuntimeSettings)
    assert (s.agents_paused, s.agents_max_concurrent_runs, s.agent_max_depth, s.agent_max_batch_size) == (
        False,
        4,
        2,
        1000,
    )
    assert (s.agent_single_shot_max_requests, s.agent_single_shot_timeout_seconds) == (3, 60)
    assert (s.agent_tool_loop_max_requests, s.agent_tool_loop_max_tool_calls, s.agent_tool_loop_timeout_seconds) == (
        30,
        50,
        600,
    )
    assert (s.agent_max_attempts, s.agent_max_total_tokens) == (2, 1_000_000)
    assert (s.agent_max_concurrent_runs, s.agent_max_runs_per_hour) == (2, 500)
    assert (s.agent_max_budget, s.agent_budget_duration) == (10, "30d")
    assert (s.agent_breaker_threshold, s.agent_lease_seconds, s.agent_shutdown_grace_seconds) == (5, 120, 8)
    assert s.agent_litellm_key_mode == "auto" and s.litellm_api_key is None
    host, _, pid = s.agent_worker_id.rpartition("-")
    assert host and pid == str(__import__("os").getpid())


def test_runtime_values_come_from_the_environment(monkeypatch):
    for name, value in {
        "AGENTS_PAUSED": "true",
        "AGENTS_MAX_CONCURRENT_RUNS": "9",
        "AGENT_MAX_DEPTH": "0",
        "AGENT_MAX_BUDGET": "2.5",
        "AGENT_BUDGET_DURATION": "12h",
        "AGENT_LEASE_SECONDS": "300",
        "AGENT_WORKER_ID": "agents-7",
        "AGENT_LITELLM_KEY_MODE": "single",
    }.items():
        monkeypatch.setenv(name, value)
    s = load_settings(RuntimeSettings)
    assert (s.agents_paused, s.agents_max_concurrent_runs, s.agent_max_depth) == (True, 9, 0)
    assert (s.agent_max_budget, s.agent_budget_duration, s.agent_lease_seconds) == (2.5, "12h", 300)
    assert (s.agent_worker_id, s.agent_litellm_key_mode) == ("agents-7", "single")


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("AGENTS_PAUSED", "maybe"),
        ("AGENTS_MAX_CONCURRENT_RUNS", "0"),
        ("AGENT_MAX_DEPTH", "-1"),
        ("AGENT_MAX_BATCH_SIZE", "0"),
        ("AGENT_MAX_ATTEMPTS", "0"),
        ("AGENT_SINGLE_SHOT_TIMEOUT_SECONDS", "0"),
        ("AGENT_TOOL_LOOP_MAX_TOOL_CALLS", "many"),
        ("AGENT_MAX_BUDGET", "-1"),
        ("AGENT_BUDGET_DURATION", "1 month"),
        ("AGENT_BUDGET_DURATION", "0d"),
        ("AGENT_BREAKER_THRESHOLD", "0"),
        ("AGENT_LEASE_SECONDS", "30"),  # shorter than two renewals
        ("AGENT_SHUTDOWN_GRACE_SECONDS", "-1"),
        ("AGENT_LITELLM_KEY_MODE", "both"),
    ],
)
def test_a_bad_runtime_value_names_its_variable(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(SettingsError, match=f"{name}="):
        load_settings(RuntimeSettings)
