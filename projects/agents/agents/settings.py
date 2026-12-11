"""agents' settings (environment variables). The LiteLLM ones are read once at import (a bad value stops the service,
naming the variable); logging, Phoenix, chatbot and task limits when used. The lifespan logs hints for mistyped
names.

Not settings: PHOENIX_MODEL_NAME, PHOENIX_MODEL_PROVIDER, PHOENIX_INPUT_COST_PER_TOKEN and
PHOENIX_OUTPUT_COST_PER_TOKEN, which phoenix_cost_sync writes into its own environment as runtime state."""

from typing import Annotated

from common.change_signal import ChangeSignalSettings
from common.settings import (
    DaprSettings,
    DbPoolSettings,
    LoggingSettings,
    PositiveInt,
    ServiceSettings,
    StorageSettings,
    TracingSettings,
    cached_settings,
)
from pydantic import Field


class LlmSettings(ServiceSettings):
    llm_email: str = "nemesis@local"  # the LiteLLM user the agents act as
    max_budget: Annotated[float, Field(ge=0)] = 100  # USD per budget_duration
    budget_duration: str = "30d"
    litellm_api_url: str = "http://litellm:4000"
    litellm_admin_key: str | None = None  # required to set up LiteLLM (compose: sk-$LITELLM_ADMIN_PASSWORD)
    dapr_state_store: str = "statestore"


class PhoenixSettings(ServiceSettings):
    phoenix_enabled: bool = False  # trace LLM calls to Phoenix
    phoenix_endpoint: str = "http://phoenix:6006/v1/traces"
    phoenix_sql_database_url: str | None = None


class ChatbotSettings(ServiceSettings):
    mcp_max_results: PositiveInt = 100
    # Of nemesis_api, the database role the chatbot's data tools read as (only what the asking user may read).
    # Required by the chatbot.
    nemesis_api_db_password: str = ""


class ConnectorSettings(ServiceSettings):
    # The proxy the chatbot reaches users' connectors through (the egress proxy's connectors role). Empty: directly.
    connectors_proxy_url: str = ""


class TaskSettings(ServiceSettings):
    triage_consensus_threshold: PositiveInt = 3
    dotnet_analysis_run_request_limit: PositiveInt = 25
    dotnet_analysis_run_tokens_limit: PositiveInt = 1_000_000
    # The most text an agent reads from a file (a ranged read: never the whole object of a large file); more than a
    # model's context can use
    agent_max_text_bytes: PositiveInt = 2_000_000


class Settings(
    LoggingSettings,
    TracingSettings,
    DaprSettings,
    DbPoolSettings,
    ChangeSignalSettings,
    StorageSettings,
    LlmSettings,
    PhoenixSettings,
    ChatbotSettings,
    ConnectorSettings,
    TaskSettings,
):
    """Every agents setting (checked at startup)."""


def get_settings() -> Settings:
    return cached_settings(Settings)
