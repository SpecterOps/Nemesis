"""The service's lifespan: it builds the agent runtime, starts it, and stops it within the shutdown grace."""

from unittest.mock import AsyncMock, MagicMock

import agents.main as agents_main
import agents.tasks.chatbot as chatbot
import pytest
from fastapi.testclient import TestClient


class FakeRuntime:
    def __init__(self):
        self.seeds = []
        self.start = AsyncMock()
        self.stop = AsyncMock()
        self.settings = None


@pytest.fixture
def started(monkeypatch):
    rt = FakeRuntime()
    built = MagicMock(return_value=rt)
    monkeypatch.setattr(agents_main, "build_runtime", built)
    monkeypatch.setattr(agents_main, "get_litellm_token", AsyncMock(return_value=None))
    monkeypatch.setattr(agents_main, "get_storage", MagicMock(return_value="storage"))
    monkeypatch.setattr(agents_main, "get_postgres_connection_str", lambda: "postgresql://agents-test")
    monkeypatch.setattr(agents_main.PromptManager, "initialize", MagicMock())
    monkeypatch.setattr(agents_main.ModelManager, "setup_tracing", MagicMock())
    monkeypatch.setattr(
        chatbot,
        "get_chatbot_agent",
        MagicMock(return_value=MagicMock(start_mcp_server=AsyncMock(), stop_mcp_server=AsyncMock())),
    )
    monkeypatch.setattr(agents_main, "runtime", None)
    return rt, built


def test_the_lifespan_starts_the_runtime_and_stops_it_within_the_grace(monkeypatch, started):
    rt, built = started
    monkeypatch.setenv("AGENT_SHUTDOWN_GRACE_SECONDS", "5")
    with TestClient(agents_main.app):
        rt.start.assert_awaited_once()
        rt.stop.assert_not_awaited()
        assert agents_main.runtime is rt
    rt.stop.assert_awaited_once_with(5)
    (_settings, conninfo, storage, keys), kwargs = built.call_args
    assert (conninfo, storage) == ("postgresql://agents-test", "storage")
    assert keys.mode.value == "single" and kwargs["enforce_budget"] is True  # no admin key: single mode


def test_a_supplied_litellm_key_is_used_and_nothing_is_provisioned(monkeypatch, started):
    _rt, built = started
    monkeypatch.setenv("LITELLM_API_KEY", "sk-remote")
    with TestClient(agents_main.app):
        pass
    agents_main.get_litellm_token.assert_not_awaited()
    keys = built.call_args.args[3]
    assert keys.single_key == "sk-remote"


def test_a_runtime_that_can_not_start_stops_the_service(started):
    rt, _ = started
    rt.start.side_effect = OSError("postgres down")
    with pytest.raises(OSError, match="postgres down"), TestClient(agents_main.app):
        pass
