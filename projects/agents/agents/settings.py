"""agents' settings (environment variables). The LiteLLM ones are read once at import (a bad value stops the service,
naming the variable); logging, Phoenix, chatbot and task limits when used. The lifespan logs hints for mistyped
names.

Not settings: PHOENIX_MODEL_NAME, PHOENIX_MODEL_PROVIDER, PHOENIX_INPUT_COST_PER_TOKEN and
PHOENIX_OUTPUT_COST_PER_TOKEN, which phoenix_cost_sync writes into its own environment as runtime state."""

import os
import socket
from typing import Annotated, Literal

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


# The context window a chat's limit may be (the chatbot definition's limits.max_context_tokens has the same bounds)
MIN_CONTEXT_TOKENS, MAX_CONTEXT_TOKENS = 1_000, 10_000_000
DEFAULT_CHAT_CONTEXT_TOKENS = 250_000


class ChatbotSettings(ServiceSettings):
    mcp_max_results: PositiveInt = 100
    # A chat's context limit when the chatbot's definition sets none and the gateway reports no input limit for its model
    chat_default_context_tokens: Annotated[int, Field(ge=MIN_CONTEXT_TOKENS, le=MAX_CONTEXT_TOKENS)] = (
        DEFAULT_CHAT_CONTEXT_TOKENS
    )
    # Of nemesis_api, the database role the chatbot's data tools read as (only what the asking user may read).
    # Required by the chatbot.
    nemesis_api_db_password: str = ""


class ConnectorSettings(ServiceSettings):
    # The proxy the chatbot reaches users' connectors through (the egress proxy's connectors role). Empty: directly.
    connectors_proxy_url: str = ""


class TaskSettings(ServiceSettings):
    triage_consensus_threshold: PositiveInt = 3
    # The most text an agent reads from a file (a ranged read: never the whole object of a large file); more than a
    # model's context can use
    agent_max_text_bytes: PositiveInt = 2_000_000


def _default_worker_id() -> str:
    return f"{socket.gethostname()}-{os.getpid()}"


# A LiteLLM budget period: a number and a unit (seconds, minutes, hours, days), as LiteLLM's budget_duration takes it
BUDGET_DURATION_PATTERN = r"^[1-9][0-9]{0,5}[smhd]$"


class RuntimeSettings(ServiceSettings):
    """The agent runtime: the run queue, its safeguards and the defaults of an agent definition's limits and budget
    (agents/definitions.py, worker.py, limits.py, keys.py)."""

    agents_paused: bool = False  # the global pause: no run is claimed or started
    agents_max_concurrent_runs: PositiveInt = 4  # runs in flight across every agent and replica
    agent_max_depth: Annotated[int, Field(ge=0)] = 2  # a run this deep can't launch another
    agent_max_batch_size: PositiveInt = 1000
    # Defaults for what a definition's `limits` leaves out. Single-shot: no tools; tool loop: an MCP allowlist
    agent_max_attempts: PositiveInt = 2  # the first try and one retry (transient errors only)
    agent_single_shot_max_requests: PositiveInt = 3
    agent_single_shot_timeout_seconds: PositiveInt = 60
    agent_tool_loop_max_requests: PositiveInt = 30
    agent_tool_loop_max_tool_calls: PositiveInt = 50
    agent_tool_loop_timeout_seconds: PositiveInt = 600
    agent_max_total_tokens: PositiveInt = 300_000  # input and output tokens of one attempt
    agent_max_concurrent_runs: PositiveInt = 2  # runs of one agent in flight
    agent_max_runs_per_hour: PositiveInt = 500  # runs one agent's triggers may create in an hour (batches exempt)
    # Defaults for a definition's `budget`: USD per period
    agent_max_budget: Annotated[float, Field(ge=0)] = 10
    agent_budget_duration: Annotated[str, Field(pattern=BUDGET_DURATION_PATTERN)] = "30d"
    agent_breaker_threshold: PositiveInt = 5  # consecutive failed runs that pause an agent
    agent_lease_seconds: Annotated[int, Field(ge=60)] = 120  # renewed every 30 s, so at least twice that
    agent_shutdown_grace_seconds: Annotated[int, Field(ge=0)] = 8  # within compose's 10 s stop timeout
    agent_worker_id: str = Field(default_factory=_default_worker_id)  # this replica's name on the runs it holds
    # web-api's MCP server (the `nemesis` server of a definition's toolsets): an agent run's tool calls go there,
    # directly (no proxy), with a delegated token minted for each attempt
    nemesis_mcp_url: str = "http://web-api:8000/mcp"
    # web-api's MCP_INLINE_TEXT_CHARS: an output handler sends a longer document to add_transform by upload (a PUT to
    # web-api's /transform-uploads/ route, beside NEMESIS_MCP_URL), and cuts a longer finding summary to it
    mcp_inline_text_chars: Annotated[int, Field(ge=100, le=1_000_000)] = 16_000
    # per_agent: a LiteLLM key per agent, created with LITELLM_ADMIN_KEY; single: one key for every agent, budgets
    # enforced from the spend ledger; auto: per_agent when LITELLM_ADMIN_KEY is set, else single
    agent_litellm_key_mode: Literal["auto", "per_agent", "single"] = "auto"
    # The one key of single mode (a remote LiteLLM). Unset: the key the runtime provisions with LITELLM_ADMIN_KEY
    litellm_api_key: str | None = None


class Settings(
    LoggingSettings,
    TracingSettings,
    DaprSettings,
    DbPoolSettings,
    StorageSettings,
    LlmSettings,
    PhoenixSettings,
    ChatbotSettings,
    ConnectorSettings,
    TaskSettings,
    RuntimeSettings,
):
    """Every agents setting (checked at startup)."""


def get_settings() -> Settings:
    return cached_settings(Settings)
