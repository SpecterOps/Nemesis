"""Tests for the cached LLM (agents service) availability check that gates finding alerts (moved from file_enrichment)."""

import asyncio

import alerting.finding_alerts as finding_alerts
import pytest

_LlmStatus = finding_alerts.LlmStatus


class FakeProbe:
    """Stands in for probe_agents: returns queued results and counts calls."""

    def __init__(self, *results: bool, delay: float = 0.0, error: Exception | None = None):
        self.results = list(results)
        self.delay = delay
        self.error = error
        self.calls = 0

    async def __call__(self) -> bool:
        self.calls += 1
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.error:
            raise self.error
        return self.results.pop(0) if len(self.results) > 1 else self.results[0]


@pytest.fixture
def probe(monkeypatch):
    def install(*results, **kwargs):
        fake = FakeProbe(*results, **kwargs)
        monkeypatch.setattr(finding_alerts, "probe_agents", fake)
        return fake

    return install


@pytest.fixture
def clock():
    return {"t": 1000.0}


def make_status(clock) -> _LlmStatus:
    return _LlmStatus(clock=lambda: clock["t"])


@pytest.mark.asyncio
async def test_first_call_waits_for_one_probe(probe, clock):
    fake = probe(True)
    status = make_status(clock)
    assert await status.get() is True
    assert fake.calls == 1


@pytest.mark.asyncio
async def test_disabled_result_is_cached_within_ttl(probe, clock):
    fake = probe(False)
    status = make_status(clock)
    assert await status.get() is False
    clock["t"] += finding_alerts.LLM_STATUS_TTL_SECONDS - 1
    assert await status.get() is False
    assert fake.calls == 1


@pytest.mark.asyncio
async def test_concurrent_first_callers_share_one_probe(probe, clock):
    fake = probe(False, delay=0.05)
    status = make_status(clock)
    results = await asyncio.gather(*(status.get() for _ in range(10)))
    assert results == [False] * 10
    assert fake.calls == 1


@pytest.mark.asyncio
async def test_stale_value_is_served_immediately_and_refreshed_in_background(probe, clock):
    """An agents service that starts after file-enrichment is picked up without any caller waiting."""
    fake = probe(False, True, delay=0.05)
    status = make_status(clock)
    assert await status.get() is False

    clock["t"] += finding_alerts.LLM_STATUS_TTL_SECONDS
    # Returns the cached value at once, even though the refresh probe takes 50ms
    assert await asyncio.wait_for(status.get(), timeout=0.01) is False
    await status._probe
    assert await status.get() is True
    assert fake.calls == 2


@pytest.mark.asyncio
async def test_agents_going_away_is_detected(probe, clock):
    probe(True, False)
    status = make_status(clock)
    assert await status.get() is True
    clock["t"] += finding_alerts.LLM_STATUS_TTL_SECONDS
    await status.get()
    await status._probe
    assert await status.get() is False


@pytest.mark.asyncio
async def test_only_one_background_refresh_at_a_time(probe, clock):
    fake = probe(False, delay=0.05)
    status = make_status(clock)
    await status.get()
    clock["t"] += finding_alerts.LLM_STATUS_TTL_SECONDS
    await asyncio.gather(*(status.get() for _ in range(5)))
    await status._probe
    assert fake.calls == 2


@pytest.mark.asyncio
async def test_cancelled_first_caller_does_not_cancel_the_shared_probe(probe, clock):
    fake = probe(True, delay=0.05)
    status = make_status(clock)
    first = asyncio.create_task(status.get())
    await asyncio.sleep(0)
    first.cancel()
    assert await status.get() is True
    assert fake.calls == 1


@pytest.mark.asyncio
async def test_check_reports_disabled_when_agents_unreachable(monkeypatch):
    monkeypatch.setenv("DAPR_HTTP_PORT", "1")  # nothing listens on port 1
    assert await finding_alerts.probe_agents() is False


@pytest.mark.asyncio
async def test_check_reports_status_of_health_endpoint(monkeypatch):
    class Response:
        def __init__(self, status):
            self.status = status

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

    class Session:
        status = 200

        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        def get(self, url, headers, timeout):
            assert url.endswith("/v1.0/invoke/agents/method/healthz")
            return Response(Session.status)

    monkeypatch.setattr(finding_alerts.aiohttp, "ClientSession", Session)
    assert await finding_alerts.probe_agents() is True
    Session.status = 500
    assert await finding_alerts.probe_agents() is False


class _FakeResponse:
    def __init__(self, status):
        self.status = status

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class _FakeSession:
    """aiohttp.ClientSession stand-in: records GET headers; answers 401 without the expected token, like daprd."""

    def __init__(self, expected_token, seen):
        self.expected_token = expected_token
        self.seen = seen

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    def get(self, url, headers=None, timeout=None):
        self.seen.append((url, dict(headers or {})))
        ok = (headers or {}).get("dapr-api-token") == self.expected_token
        return _FakeResponse(200 if ok else 401)


@pytest.mark.asyncio
async def test_probe_sends_the_dapr_api_token(monkeypatch):
    seen = []
    monkeypatch.setenv("DAPR_API_TOKEN", "tok-123")
    monkeypatch.setattr(finding_alerts.aiohttp, "ClientSession", lambda: _FakeSession("tok-123", seen))
    assert await finding_alerts.probe_agents() is True
    assert seen[0][0].endswith("/v1.0/invoke/agents/method/healthz")
    assert seen[0][1]["dapr-api-token"] == "tok-123"


@pytest.mark.asyncio
async def test_probe_without_token_is_refused(monkeypatch):
    seen = []
    monkeypatch.delenv("DAPR_API_TOKEN", raising=False)
    monkeypatch.setattr(finding_alerts.aiohttp, "ClientSession", lambda: _FakeSession("tok-123", seen))
    assert await finding_alerts.probe_agents() is False
    assert "dapr-api-token" not in seen[0][1]


@pytest.mark.asyncio
@pytest.mark.parametrize("value", ["disabled", ""])
async def test_without_the_llm_services_the_agents_are_never_probed(probe, monkeypatch, value):
    """No --llm (NEMESIS_LLM disabled or unset): LLM triage is off and nothing is sent to the agents service."""
    fake = probe(True)
    monkeypatch.setenv("NEMESIS_LLM", value)
    assert await finding_alerts.is_llm_enabled() is False
    assert fake.calls == 0


@pytest.mark.asyncio
async def test_with_the_llm_services_the_agents_are_probed(probe, monkeypatch):
    fake = probe(True)
    monkeypatch.setenv("NEMESIS_LLM", "enabled")
    monkeypatch.setattr(finding_alerts, "_llm_status", _LlmStatus())
    assert await finding_alerts.is_llm_enabled() is True
    assert fake.calls == 1
