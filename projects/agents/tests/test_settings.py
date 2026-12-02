"""agents' settings (agents/settings.py): defaults, values from the environment, bad values and startup hints."""

import logging

import pytest
from agents.settings import ChatbotSettings, LlmSettings, PhoenixSettings, Settings, TaskSettings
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
    assert (s.triage_consensus_threshold, s.dotnet_analysis_run_request_limit) == (3, 25)
    assert s.dotnet_analysis_run_tokens_limit == 1_000_000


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
        (TaskSettings, "DOTNET_ANALYSIS_RUN_TOKENS_LIMIT", "-5"),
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
    from unittest.mock import MagicMock

    from agents.tasks import summarizer

    monkeypatch.setenv("AGENT_MAX_TEXT_BYTES", "1234")
    assert load_settings(TaskSettings).agent_max_text_bytes == 1234
    task = summarizer.TextSummarizer.__new__(summarizer.TextSummarizer)
    task.storage = MagicMock()
    task.storage.download_bytes.return_value = b"text"
    monkeypatch.setattr(summarizer, "get_file_enriched", lambda _id: MagicMock(is_plaintext=True))
    object_id = __import__("uuid").uuid4()
    assert task._get_text_content(object_id) == "text"
    task.storage.download_bytes.assert_called_once_with(object_id, length=1234)
    monkeypatch.setenv("AGENT_MAX_TEXT_BYTES", "0")
    with pytest.raises(SettingsError, match="AGENT_MAX_TEXT_BYTES="):
        load_settings(TaskSettings)
