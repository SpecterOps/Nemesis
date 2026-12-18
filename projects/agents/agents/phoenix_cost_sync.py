"""Sync LiteLLM model pricing to Phoenix for cost tracking."""

import os

import httpx
import structlog
from agents.litellm_startup import litellm_auth_headers
from agents.settings import LlmSettings, PhoenixSettings
from common.db import asyncpg_connect
from common.settings import load_settings
from dapr.aio.clients import DaprClient

logger = structlog.get_logger(__name__)


async def fetch_litellm_model_info(admin_key: str) -> dict | None:
    """
    Fetch model information including pricing from LiteLLM.

    Args:
        admin_key: LiteLLM admin API key

    Returns:
        Dictionary containing model info or None if request fails
    """
    try:
        async with httpx.AsyncClient() as client:
            response = await client.get(
                load_settings(LlmSettings).litellm_api_url.rstrip("/") + "/model/info",
                headers=litellm_auth_headers(admin_key),
                timeout=10.0,
            )
            response.raise_for_status()
            return response.json()
    except Exception as e:
        logger.exception(f"Failed to fetch LiteLLM model info: {type(e).__name__}")
        return None


def extract_model_pricing(model_info: dict, model_name: str = "default") -> dict | None:
    """
    Extract pricing information for a specific model from LiteLLM response.

    Args:
        model_info: Full response from LiteLLM /model/info endpoint
        model_name: Name of the model to extract pricing for

    Returns:
        Dictionary with pricing info or None if model not found
    """
    for model in model_info.get("data", []):
        if model.get("model_name") == model_name:
            info = model.get("model_info", {})

            # Both LiteLLM and Phoenix use cost per token (not per million)
            # For example: $3/million tokens = 0.000003 per token
            input_cost_per_token = info.get("input_cost_per_token", 0)
            output_cost_per_token = info.get("output_cost_per_token", 0)

            # Special token costs if available
            cache_creation_cost = info.get("cache_creation_input_token_cost", 0)
            cache_read_cost = info.get("cache_read_input_token_cost", 0)

            return {
                "model_name": model_name,
                "provider": "litellm",
                # Cost per token (same format for both LiteLLM and Phoenix)
                "input_cost_per_token": input_cost_per_token,
                "output_cost_per_token": output_cost_per_token,
                # Additional token type costs
                "cache_creation_cost_per_token": cache_creation_cost,
                "cache_read_cost_per_token": cache_read_cost,
                # Original model backend info
                "backend_model": model.get("litellm_params", {}).get("model", "unknown"),
                "backend_provider": info.get("litellm_provider", "unknown"),
            }

    logger.warning(f"Model '{model_name}' not found in LiteLLM response")
    return None


async def insert_phoenix_model_pricing(database_url: str, model_name: str, pricing: dict) -> bool:
    """Record MODEL_NAME's prices per prompt and completion token in Phoenix's database at DATABASE_URL (the model is
    created when missing, its prices replaced). The service's role may only call nemesis.set_model_pricing there,
    which writes Phoenix's generative_models and token_prices as their owner (infra/postgres/phoenix-database.sql.in).
    True when it was recorded."""
    conn = None
    try:
        # With RDS IAM authentication the URL names no password: the token is made for the user it names
        conn = await asyncpg_connect(database_url)
        model_id = await conn.fetchval(
            "SELECT nemesis.set_model_pricing($1, $2, $3)",
            model_name,
            float(pricing["input_cost_per_token"]),
            float(pricing["output_cost_per_token"]),
        )
        logger.info("Recorded the model's token prices in Phoenix", model_name=model_name, model_id=model_id)
        return True
    except Exception:
        logger.exception(message="Failed to insert model pricing into Phoenix database")
        return False
    finally:
        if conn:
            await conn.close()


async def sync_pricing_to_phoenix(model_name: str = "default") -> bool:
    """
    Sync model pricing from LiteLLM to Phoenix database.

    This function:
    1. Fetches the LITELLM_ADMIN_KEY from environment or Dapr secret store
    2. Gets model pricing from LiteLLM
    3. Inserts/updates the model and pricing in Phoenix PostgreSQL database

    Args:
        model_name: Name of the model to sync pricing for

    Returns:
        True if sync was successful, False otherwise
    """
    try:
        # Get Phoenix database URL from environment
        phoenix_db_url = load_settings(PhoenixSettings).phoenix_sql_database_url
        if not phoenix_db_url:
            logger.error("PHOENIX_SQL_DATABASE_URL not set in environment")
            return False

        # Get LiteLLM admin key - try environment first, then Dapr
        admin_key = load_settings(LlmSettings).litellm_admin_key
        if not admin_key:
            try:
                async with DaprClient() as client:
                    secret = await client.get_secret(store_name="nemesis-secret-store", key="LITELLM_ADMIN_KEY")
                admin_key = secret.secret.get("LITELLM_ADMIN_KEY")
            except Exception as e:
                logger.warning(f"Could not get LITELLM_ADMIN_KEY from Dapr: {type(e).__name__}")

        if not admin_key:
            logger.error("LITELLM_ADMIN_KEY not found in environment or secret store")
            return False

        # Fetch model info from LiteLLM
        model_info = await fetch_litellm_model_info(admin_key)
        if not model_info:
            return False

        # Extract pricing for our model
        pricing = extract_model_pricing(model_info, model_name)
        if not pricing:
            return False

        logger.info(
            "Extracted model pricing from LiteLLM",
            model_name=model_name,
            backend_model=pricing["backend_model"],
        )

        # Insert pricing into Phoenix database
        success = await insert_phoenix_model_pricing(phoenix_db_url, model_name, pricing)

        if success:
            # Also store in environment for reference
            os.environ["PHOENIX_MODEL_NAME"] = model_name
            os.environ["PHOENIX_MODEL_PROVIDER"] = "litellm"
            os.environ["PHOENIX_INPUT_COST_PER_TOKEN"] = str(pricing["input_cost_per_token"])
            os.environ["PHOENIX_OUTPUT_COST_PER_TOKEN"] = str(pricing["output_cost_per_token"])

            logger.info(
                "Model pricing successfully synced to Phoenix database",
                model_name=model_name,
            )

        return success

    except Exception:
        logger.exception(message="Failed to sync pricing to Phoenix")
        return False


def get_synced_pricing() -> dict | None:
    """
    Get the synced pricing information from environment variables.

    Returns:
        Dictionary with pricing info or None if not set
    """
    model_name = os.getenv("PHOENIX_MODEL_NAME")
    if not model_name:
        return None

    return {
        "model_name": model_name,
        "provider": os.getenv("PHOENIX_MODEL_PROVIDER", "litellm"),
        "input_cost_per_token": float(os.getenv("PHOENIX_INPUT_COST_PER_TOKEN", "0")),
        "output_cost_per_token": float(os.getenv("PHOENIX_OUTPUT_COST_PER_TOKEN", "0")),
    }
