"""The LiteLLM models: the chatbot's shared one (initialize/get_model) and one per agent run (build_model)."""

import structlog
from agents.helpers import CostMeter, create_rate_limit_client
from agents.litellm_startup import litellm_auth_headers
from agents.logger import setup_phoenix_llm_tracing
from agents.settings import LlmSettings
from common.settings import load_settings
from pydantic_ai.capabilities import Instrumentation
from pydantic_ai.models.instrumented import InstrumentationSettings
from pydantic_ai.models.openai import OpenAIChatModel
from pydantic_ai.providers.openai import OpenAIProvider

logger = structlog.get_logger(__name__)


class ModelManager:
    """Singleton manager for LLM model instances used across all activities."""

    _model: OpenAIChatModel | None = None
    _token: str | None = None
    _model_name: str | None = None
    _instrumentation_enabled: bool = False

    @classmethod
    def base_url(cls) -> str:
        """LiteLLM's address: LITELLM_API_URL (the bundled `http://litellm:4000`, or a remote instance)."""
        return load_settings(LlmSettings).litellm_api_url.rstrip("/") + "/"

    @classmethod
    def initialize(cls, token: str, model_name: str = "default") -> None:
        """
        Initialize the model manager with LiteLLM credentials.
        Called once during application startup in lifespan().

        Args:
            token: LiteLLM API token
            model_name: Name of the model to use (default: "default")
        """
        cls._token = token
        cls._model_name = model_name
        cls._model = None  # Reset model to force recreation with new config

        # Setup Phoenix tracing for LLM calls if enabled
        cls._instrumentation_enabled = setup_phoenix_llm_tracing()

        logger.info(f"ModelManager initialized with model: {model_name}", phoenix_enabled=cls._instrumentation_enabled)

    @classmethod
    def setup_tracing(cls) -> None:
        """Turn on Phoenix tracing of LLM calls (PHOENIX_ENABLED) without a shared token: the agent runs use their own
        keys (keys.py), and initialize() does this too."""
        cls._instrumentation_enabled = setup_phoenix_llm_tracing()

    @classmethod
    def get_model(cls) -> OpenAIChatModel | None:
        """
        Get the shared model instance, creating it if necessary.

        Returns:
            OpenAIChatModel instance or None if not initialized
        """
        if not cls._token or not cls._model_name:
            logger.warning("ModelManager not initialized - no token available")
            return None

        if not cls._model:
            try:
                cls._model = OpenAIChatModel(
                    model_name=cls._model_name,
                    provider=OpenAIProvider(
                        base_url=cls.base_url(),
                        api_key=cls._token,
                        http_client=create_rate_limit_client(headers=litellm_auth_headers(cls._token)),
                    ),
                )
                logger.info(f"Created model instance: {cls._model_name}")
            except Exception as e:
                logger.exception(f"Failed to create model: {type(e).__name__}")
                return None

        return cls._model

    @classmethod
    def build_model(
        cls, api_key: str, model_name: str = "default", *, cost_meter: CostMeter | None = None
    ) -> OpenAIChatModel:
        """A model calling LiteLLM with API_KEY (an agent's own key, or the one key of single-key mode: keys.py),
        with the same Retry-After transport as the shared model (a spent budget is never retried). Not cached: the
        runner builds one per run attempt. COST_METER adds up what LiteLLM reports each call cost."""
        return OpenAIChatModel(
            model_name=model_name,
            provider=OpenAIProvider(
                base_url=cls.base_url(),
                api_key=api_key,
                http_client=create_rate_limit_client(headers=litellm_auth_headers(api_key), cost_meter=cost_meter),
            ),
        )

    @classmethod
    def is_available(cls) -> bool:
        """Check if a model is available for use."""
        return cls._token is not None

    @classmethod
    def is_instrumentation_enabled(cls) -> bool:
        """Check if Phoenix LLM instrumentation is enabled."""
        return cls._instrumentation_enabled

    @classmethod
    def instrumentation_capabilities(cls) -> list[Instrumentation]:
        """Agent capabilities enabling OpenTelemetry instrumentation when Phoenix tracing is on. Spans record models,
        timings, token counts and ids, never what was sent or received: no prompts, completions, tool arguments or
        results (include_content), no files or images (include_binary_content)."""
        if not cls._instrumentation_enabled:
            return []
        return [Instrumentation(settings=InstrumentationSettings(include_content=False, include_binary_content=False))]
