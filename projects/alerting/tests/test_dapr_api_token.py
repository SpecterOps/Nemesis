"""alerting's direct HTTP call to its Dapr sidecar (the agents health probe) must send the Dapr API token."""

from unittest.mock import MagicMock, patch

import pytest

_mock_secret = MagicMock()
_mock_secret.secret = {"HASURA_ADMIN_SECRET": "test-secret"}
_mock_dapr = MagicMock()
_mock_dapr.get_secret.return_value = _mock_secret
_mock_dapr.__enter__ = MagicMock(return_value=_mock_dapr)
_mock_dapr.__exit__ = MagicMock(return_value=False)

with patch("dapr.clients.DaprClient", return_value=_mock_dapr):
    import alerting.main as alerting_main  # noqa: E402


class _Response:
    def __init__(self, status):
        self.status = status

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


def _session_factory(expected_token, seen):
    class Session:
        """aiohttp.ClientSession stand-in that answers 401 without the expected token, like daprd."""

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        def get(self, url, headers=None, timeout=None):
            seen.append(dict(headers or {}))
            return _Response(200 if (headers or {}).get("dapr-api-token") == expected_token else 401)

    return Session


@pytest.mark.asyncio
async def test_agents_probe_sends_the_token(monkeypatch):
    seen = []
    monkeypatch.setenv("DAPR_API_TOKEN", "tok-123")
    monkeypatch.setattr(alerting_main.aiohttp, "ClientSession", _session_factory("tok-123", seen))
    assert await alerting_main.check_llm_enabled() is True
    assert seen == [{"dapr-api-token": "tok-123"}]


@pytest.mark.asyncio
async def test_agents_probe_without_token_is_refused(monkeypatch):
    seen = []
    monkeypatch.delenv("DAPR_API_TOKEN", raising=False)
    monkeypatch.setattr(alerting_main.aiohttp, "ClientSession", _session_factory("tok-123", seen))

    async def no_sleep(_):
        return None

    monkeypatch.setattr(alerting_main.asyncio, "sleep", no_sleep)
    assert await alerting_main.check_llm_enabled() is False
    assert seen and all("dapr-api-token" not in h for h in seen)
