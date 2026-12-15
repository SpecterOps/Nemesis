"""The agents' calls into LiteLLM's and Phoenix's databases: as the service's own role, through the one function each
database has for it (infra/postgres/litellm-database.sql.in, phoenix-database.sql.in)."""

from unittest.mock import AsyncMock, MagicMock

import agents.main as agents_main
import pytest
from agents import phoenix_cost_sync

SERVICE_URL = "postgresql://nemesis_agents:pw@postgres:5432/enrichment?sslmode=disable"


def _connecting(monkeypatch, module, conn):
    """module.asyncpg_connect answering CONN; the URLs it was called with."""
    urls: list[str] = []

    async def connect(url):
        urls.append(url)
        return conn

    monkeypatch.setattr(module, "asyncpg_connect", connect)
    return urls


@pytest.mark.asyncio
async def test_the_spend_totals_are_read_in_litellms_database_as_the_service(monkeypatch):
    conn = MagicMock(close=AsyncMock())
    conn.fetchrow = AsyncMock(
        return_value={
            "total_spend": 1.25,
            "total_tokens": 300,
            "total_prompt_tokens": 200,
            "total_completion_tokens": 100,
            "total_requests": 4,
        }
    )
    monkeypatch.setattr(agents_main, "get_postgres_connection_str", lambda: SERVICE_URL)
    urls = _connecting(monkeypatch, agents_main, conn)

    data = await agents_main.get_llm_spend_data()

    assert urls == ["postgresql://nemesis_agents:pw@postgres:5432/litellm?sslmode=disable"]
    conn.fetchrow.assert_awaited_once_with("SELECT * FROM nemesis.spend_totals()")
    assert {k: v for k, v in data.items() if k != "timestamp"} == {
        "total_spend": 1.25,
        "total_tokens": 300,
        "total_prompt_tokens": 200,
        "total_completion_tokens": 100,
        "total_requests": 4,
    }
    conn.close.assert_awaited_once()


@pytest.mark.asyncio
async def test_spend_totals_that_cannot_be_read_are_zero_with_the_error(monkeypatch):
    conn = MagicMock(close=AsyncMock())
    conn.fetchrow = AsyncMock(side_effect=RuntimeError("permission denied for function spend_totals"))
    monkeypatch.setattr(agents_main, "get_postgres_connection_str", lambda: SERVICE_URL)
    _connecting(monkeypatch, agents_main, conn)

    data = await agents_main.get_llm_spend_data()

    assert data["total_spend"] == 0.0 and data["total_requests"] == 0
    assert data["error"] == "permission denied for function spend_totals"
    conn.close.assert_awaited_once()


PRICING = {"input_cost_per_token": "0.000004", "output_cost_per_token": 0.000016}


@pytest.mark.asyncio
async def test_a_models_prices_are_set_through_phoenixs_function(monkeypatch):
    conn = MagicMock(close=AsyncMock(), fetchval=AsyncMock(return_value=665))
    url = "postgresql://nemesis_agents:pw@postgres:5432/phoenix"
    urls = _connecting(monkeypatch, phoenix_cost_sync, conn)

    assert await phoenix_cost_sync.insert_phoenix_model_pricing(url, "default", PRICING) is True

    assert urls == [url]
    conn.fetchval.assert_awaited_once_with(
        "SELECT nemesis.set_model_pricing($1, $2, $3)", "default", 0.000004, 0.000016
    )
    conn.close.assert_awaited_once()


@pytest.mark.asyncio
async def test_prices_phoenix_refuses_are_reported_as_not_recorded(monkeypatch):
    conn = MagicMock(close=AsyncMock(), fetchval=AsyncMock(side_effect=RuntimeError("permission denied")))
    _connecting(monkeypatch, phoenix_cost_sync, conn)

    assert await phoenix_cost_sync.insert_phoenix_model_pricing("postgresql://x@y/phoenix", "m", PRICING) is False
    conn.close.assert_awaited_once()


@pytest.mark.asyncio
async def test_pricing_without_a_rate_is_not_recorded(monkeypatch):
    conn = MagicMock(close=AsyncMock(), fetchval=AsyncMock())
    _connecting(monkeypatch, phoenix_cost_sync, conn)

    pricing = {"input_cost_per_token": 0.1}
    assert await phoenix_cost_sync.insert_phoenix_model_pricing("postgresql://x@y/phoenix", "m", pricing) is False
    conn.fetchval.assert_not_awaited()
    conn.close.assert_awaited_once()
