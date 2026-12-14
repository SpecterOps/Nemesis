"""Alerting must subscribe right away on startup: until the app listens, its Dapr sidecar has not subscribed it, and
RabbitMQ discards what is published to its topics (on a fresh deploy the queues don't exist yet). So the lifespan waits
on nothing; LLM detection starts in the background."""

import asyncio
from unittest.mock import AsyncMock

import alerting.main as alerting_main
import pytest


@pytest.fixture
def fresh(monkeypatch):
    """A new background task set; the pollers and the agents watch replaced by fakes."""
    monkeypatch.setattr(alerting_main, "background_tasks", set())

    async def never():
        await asyncio.sleep(3600)

    monkeypatch.setattr(alerting_main, "poll_feedback", never)
    monkeypatch.setattr(alerting_main, "watch_llm_availability", AsyncMock())
    yield
    for task in list(alerting_main.background_tasks):
        task.cancel()


@pytest.mark.asyncio
async def test_lifespan_does_not_wait_for_the_database_or_agents(fresh):
    """Nothing answers here: startup must still complete at once."""
    async with asyncio.timeout(1):
        async with alerting_main.lifespan(alerting_main.app):
            pass
    for task in list(alerting_main.background_tasks):
        task.cancel()


@pytest.mark.asyncio
async def test_llm_watch_starts_triage_once_agents_appears(monkeypatch):
    """The old startup probe gave up after ~30s; an agents service that started later was never used for triage."""
    states = iter([False, False, True, True, True])
    monkeypatch.setattr(alerting_main, "is_llm_enabled", AsyncMock(side_effect=lambda: next(states)))
    monkeypatch.setattr(alerting_main, "LLM_STATUS_TTL_SECONDS", 0)
    monkeypatch.setattr(alerting_main, "background_tasks", set())
    triage = AsyncMock()
    monkeypatch.setattr(alerting_main, "poll_triaged_findings", triage)
    monkeypatch.setattr(alerting_main, "llm_enabled", False)

    watch = asyncio.create_task(alerting_main.watch_llm_availability())
    for _ in range(20):
        await asyncio.sleep(0)
    watch.cancel()
    await asyncio.gather(watch, return_exceptions=True)
    await asyncio.sleep(0)

    assert triage.await_count == 1  # started once, when agents appeared
    assert alerting_main.llm_enabled is True


@pytest.mark.asyncio
@pytest.mark.parametrize(("value", "watched"), [("enabled", True), ("disabled", False), ("", False)])
async def test_llm_watch_only_with_the_llm_services(fresh, monkeypatch, value, watched):
    """Without the LLM services (no --llm) alerting neither probes the agents nor looks for their triage results."""
    monkeypatch.setenv("NEMESIS_LLM", value)
    await alerting_main.start_background_services()
    assert alerting_main.watch_llm_availability.call_count == (1 if watched else 0)
    for task in list(alerting_main.background_tasks):
        task.cancel()
