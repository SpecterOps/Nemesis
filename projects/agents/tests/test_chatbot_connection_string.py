"""The chatbot's read-only connection string must survive any characters in its password."""

import pytest
from agents.tasks.chatbot import ChatbotAgent
from psycopg.conninfo import conninfo_to_dict


def _conn(monkeypatch, password):
    monkeypatch.setenv("CHATBOT_DB_PASSWORD", password)
    monkeypatch.setenv("POSTGRES_HOST", "pgbouncer")
    # The method reads only env vars, so skip __init__ (it sets up the LLM client)
    agent = ChatbotAgent.__new__(ChatbotAgent)
    return conninfo_to_dict(agent._get_chatbot_connection_string())


@pytest.mark.parametrize("password", ["0123abcd", "p@ss:w/rd", "with space", "h#sh?x=1", "per%cent"])
def test_password_round_trips(monkeypatch, password):
    parsed = _conn(monkeypatch, password)
    assert parsed["password"] == password
    assert parsed["user"] == "chatbot_readonly"
    assert parsed["host"] == "pgbouncer"


@pytest.mark.parametrize("value", [None, ""])
def test_no_default_password(monkeypatch, value):
    if value is None:
        monkeypatch.delenv("CHATBOT_DB_PASSWORD", raising=False)
    else:
        monkeypatch.setenv("CHATBOT_DB_PASSWORD", value)
    agent = ChatbotAgent.__new__(ChatbotAgent)
    with pytest.raises(RuntimeError, match="CHATBOT_DB_PASSWORD is not set"):
        agent._get_chatbot_connection_string()
