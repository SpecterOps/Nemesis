"""Sync LiteLLM model pricing to Phoenix for cost tracking: the price per token of the model alias, so that Phoenix
shows what each traced call cost. Written as nemesis_agents through nemesis.set_model_pricing in Phoenix's database
(database.py), never with the owner's login."""

import os

import httpx
import structlog
from agents.database import phoenix_connection_str
from agents.litellm_startup import litellm_auth_headers
from agents.settings import LlmSettings
from common.db import asyncpg_connect
from common.settings import load_settings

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
    """
    Set MODEL_NAME's input and output price per token in Phoenix's database, through the one function nemesis_agents
    may call there (nemesis.set_model_pricing, infra/postgres/phoenix-database.sql.in): it reads and writes no table
    of Phoenix's itself.

    Args:
        database_url: nemesis_agents' login to Phoenix's database (database.phoenix_connection_str)
        model_name: Name of the model
        pricing: Dictionary containing pricing information

    Returns:
        True if successful, False otherwise
    """
    conn = None
    try:
        # With RDS IAM authentication the URL names no password: the token is made for the user it names
        conn = await asyncpg_connect(database_url)
        model_id = await conn.fetchval(
            "SELECT nemesis.set_model_pricing($1, $2, $3)",
            model_name,
            float(pricing["input_cost_per_token"] or 0),
            float(pricing["output_cost_per_token"] or 0),
        )
        logger.info("Set the model's prices in Phoenix", model_name=model_name, model_id=model_id)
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
    1. Gets model pricing from LiteLLM, with LITELLM_ADMIN_KEY (from the environment)
    2. Sets the model's prices in Phoenix's database, as nemesis_agents (database.phoenix_connection_str)

    Args:
        model_name: Name of the model to sync pricing for

    Returns:
        True if sync was successful, False otherwise
    """
    try:
        admin_key = load_settings(LlmSettings).litellm_admin_key
        if not admin_key:
            logger.error("LITELLM_ADMIN_KEY not set: can't read the model's prices from LiteLLM")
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
        success = await insert_phoenix_model_pricing(phoenix_connection_str(), model_name, pricing)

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
