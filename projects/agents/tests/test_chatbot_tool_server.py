"""The chatbot's database tool server listens on loopback only: its tools read every project with no caller check."""

import asyncio
from types import SimpleNamespace

from agents.tasks import chatbot
from agents.tasks.chatbot import ChatbotAgent


def test_the_tool_server_listens_on_loopback_only(monkeypatch):
    agent = ChatbotAgent.__new__(ChatbotAgent)  # skip __init__ (it sets up the LLM client)
    agent._mcp_process = None
    agent._mcp_ready = asyncio.Event()
    launched = []

    async def no_server_yet():
        return False

    async def ready():
        return True

    async def fake_exec(*args, **kwargs):
        launched.append(args)
        return SimpleNamespace(stdout=None, stderr=None, pid=1, returncode=None)

    monkeypatch.setattr(agent, "_check_mcp_health", no_server_yet, raising=False)
    monkeypatch.setattr(agent, "_wait_for_mcp_ready", ready, raising=False)
    monkeypatch.setattr(agent, "_get_chatbot_connection_string", lambda: "postgresql://x", raising=False)
    monkeypatch.setattr(chatbot.asyncio, "create_subprocess_exec", fake_exec)

    asyncio.run(agent.start_mcp_server())

    (args,) = launched
    assert args[args.index("--address") + 1] == "127.0.0.1"
    assert "0.0.0.0" not in args
    assert chatbot.MCP_SERVER_URL.startswith("http://127.0.0.1:")
