"""Alerting must subscribe right away on startup: until the app listens, its Dapr sidecar has not subscribed it, and
RabbitMQ discards what is published to its topics (on a fresh deploy the queues don't exist yet). So the lifespan waits
on nothing; settings and LLM detection load in the background, and alerts wait for the settings instead."""

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from common.models import Alert, CloudEvent

_mock_secret = MagicMock()
_mock_secret.secret = {"HASURA_ADMIN_SECRET": "test-secret"}
_mock_dapr = MagicMock()
_mock_dapr.get_secret.return_value = _mock_secret
_mock_dapr.__enter__ = MagicMock(return_value=_mock_dapr)
_mock_dapr.__exit__ = MagicMock(return_value=False)

with patch("dapr.clients.DaprClient", return_value=_mock_dapr):
    import alerting.main as alerting_main


@pytest.fixture
def fresh(monkeypatch):
    """New settings event and background task set; Hasura and agents calls replaced by controllable fakes."""
    monkeypatch.setattr(alerting_main, "settings_loaded", asyncio.Event())
    monkeypatch.setattr(alerting_main, "background_tasks", set())
    gate = asyncio.Event()

    async def slow_settings():
        await gate.wait()

    async def never():
        await asyncio.sleep(3600)

    monkeypatch.setattr(alerting_main, "load_alert_settings", slow_settings)
    monkeypatch.setattr(alerting_main, "handle_alert_settings_subscription", never)
    monkeypatch.setattr(alerting_main, "handle_feedback_subscription", never)
    monkeypatch.setattr(alerting_main, "watch_llm_availability", AsyncMock())
    yield gate
    for task in list(alerting_main.background_tasks):
        task.cancel()


@pytest.mark.asyncio
async def test_lifespan_does_not_wait_for_settings_or_agents(fresh):
    """Hasura (settings) never answers here: startup must still complete at once."""
    async with asyncio.timeout(1):
        async with alerting_main.lifespan(alerting_main.app):
            assert not alerting_main.settings_loaded.is_set()
    for task in list(alerting_main.background_tasks):
        task.cancel()


@pytest.mark.asyncio
async def test_alert_waits_for_settings_then_is_sent(fresh, monkeypatch):
    send = AsyncMock(return_value="sent")
    monkeypatch.setattr(alerting_main, "send_alert_with_retries", send)
    event = CloudEvent[Alert](
        data=Alert(title="t", body="b", severity=9),
        datacontenttype="application/json",
        id="1",
        pubsubname="alerting",
        source="s",
        specversion="1.0",
        topic="new_alert",
        traceid="t",
        traceparent="t",
        tracestate="",
        type="com.dapr.event.sent",
    )
    async with alerting_main.lifespan(alerting_main.app):
        handling = asyncio.create_task(alerting_main.handle_alert(event))
        await asyncio.sleep(0.05)
        send.assert_not_awaited()  # held until the settings are loaded, not filtered with unloaded ones
        fresh.set()  # settings load completes
        await asyncio.wait_for(handling, 1)
    send.assert_awaited_once()


@pytest.mark.asyncio
async def test_settings_wait_is_bounded(monkeypatch):
    monkeypatch.setattr(alerting_main, "settings_loaded", asyncio.Event())
    monkeypatch.setattr(alerting_main, "SETTINGS_WAIT_SECONDS", 0.05)
    async with asyncio.timeout(1):
        await alerting_main.wait_for_settings()  # falls back to the defaults, as a failed load always did


@pytest.mark.asyncio
async def test_failed_settings_load_still_releases_alerts(monkeypatch):
    monkeypatch.setattr(alerting_main, "settings_loaded", asyncio.Event())
    monkeypatch.setattr(alerting_main, "background_tasks", set())
    monkeypatch.setattr(alerting_main, "load_alert_settings", AsyncMock(side_effect=RuntimeError("hasura down")))
    with pytest.raises(RuntimeError):
        await alerting_main.start_background_services()
    assert alerting_main.settings_loaded.is_set()


@pytest.mark.asyncio
async def test_llm_watch_starts_triage_once_agents_appears(monkeypatch):
    """The old startup probe gave up after ~30s; an agents service that started later was never used for triage."""
    states = iter([False, False, True, True, True])
    monkeypatch.setattr(alerting_main, "is_llm_enabled", AsyncMock(side_effect=lambda: next(states)))
    monkeypatch.setattr(alerting_main, "LLM_STATUS_TTL_SECONDS", 0)
    monkeypatch.setattr(alerting_main, "background_tasks", set())
    triage = AsyncMock()
    monkeypatch.setattr(alerting_main, "handle_findings_triage_subscription", triage)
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
    """Without the LLM services (no --llm) alerting neither probes the agents nor subscribes to their triage."""
    monkeypatch.setenv("NEMESIS_LLM", value)
    fresh.set()  # the settings load at once
    await alerting_main.start_background_services()
    assert alerting_main.watch_llm_availability.call_count == (1 if watched else 0)
    for task in list(alerting_main.background_tasks):
        task.cancel()
