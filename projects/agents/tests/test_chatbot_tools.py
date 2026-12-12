"""The chatbot's Nemesis data tools (agents.tasks.chatbot_tools) run as the asking user, read-only, in the active
project. What the database then shows them is row-level security's (web_api tests/test_rls_integration.py)."""

import asyncio
from contextlib import contextmanager
from types import SimpleNamespace
from uuid import UUID

import pytest
from agents.tasks import chatbot_tools
from agents.tasks.chatbot_tools import ACTIVE_PROJECT_ARG, DataTool, load_tools, nemesis_data_toolset, to_psycopg
from common.auth.principal import Principal
from common.auth.tokens import TokenKind
from pydantic_ai import Agent, ModelRetry
from pydantic_ai.models.test import TestModel

ALPHA, BETA = UUID(int=0xA), UUID(int=0xB)
ALICE = Principal(
    UUID(int=1), "alice", "user", "Operator", frozenset(), TokenKind.DELEGATED, "c", token_project_ids=(ALPHA,)
)


class FakeConn:
    """Records what ran; the tool's query answers ROWS."""

    def __init__(self, rows):
        self.rows = rows
        self.executed: list[tuple[str, object]] = []
        self.description = None

    def execute(self, sql, params=None):
        self.executed.append((sql, params))

    def cursor(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def fetchmany(self, n):
        self.fetched = n
        return self.rows[:n]


def connect_to(conn):
    @contextmanager
    def connect():
        yield conn

    return connect


COUNT = DataTool(
    "count-files",
    "Count files",
    (
        {"name": "source", "type": "string", "required": False, "description": "a host"},
        {"name": "active_project_id", "type": "string", "required": False, "description": "set by Nemesis"},
    ),
    to_psycopg("SELECT count(*) AS n FROM files_enriched WHERE ($1::text IS NULL OR source LIKE '%' || $1 || '%')"),
)


def test_statements_become_psycopg_statements():
    assert to_psycopg("WHERE a = $1 AND b LIKE '%' || $2 || '%' AND c = $1") == (
        "WHERE a = %(p1)s AND b LIKE '%%' || %(p2)s || '%%' AND c = %(p1)s"
    )
    assert to_psycopg("$10 $1") == "%(p10)s %(p1)s"


def test_every_tool_in_the_catalogue_loads_and_takes_the_active_project():
    tools = load_tools()
    assert len(tools) >= 19
    for tool in tools:
        assert ACTIVE_PROJECT_ARG in tool.parameter_names, tool.name
        assert "$" not in tool.statement, tool.name
        assert ACTIVE_PROJECT_ARG not in tool.json_schema()["properties"]
        # Run as the caller: nothing in a statement names a role or a caller of its own
        assert "set_config" not in tool.statement and "current_projects" not in tool.statement


def test_the_catalogue_names_no_database_login():
    import yaml

    catalogue = yaml.safe_load(chatbot_tools.TOOLS_FILE.read_text())
    assert set(catalogue) == {"tools"}
    assert all(set(spec) == {"description", "parameters", "statement"} for spec in catalogue["tools"].values())


def test_a_statement_using_an_undeclared_parameter_is_refused(tmp_path):
    path = tmp_path / "tools.yaml"
    path.write_text("tools:\n  t:\n    description: d\n    parameters: []\n    statement: SELECT $1\n")
    with pytest.raises(ValueError, match="isn't declared"):
        load_tools(path)


def test_the_active_project_is_set_here_whatever_the_model_sends():
    assert COUNT.bind({"source": "h", "active_project_id": str(BETA)}, ALPHA) == {"p1": "h", "p2": ALPHA}
    assert COUNT.bind({"active_project_id": str(BETA)}, None) == {"p1": None, "p2": None}


def test_an_argument_the_tool_does_not_take_is_sent_back_to_the_model():
    with pytest.raises(ModelRetry, match="nope"):
        COUNT.bind({"nope": 1}, None)


def test_a_call_names_the_caller_in_a_read_only_transaction_before_the_query():
    conn = FakeConn([(3,)])
    conn.description = [SimpleNamespace(name="n")]

    rows = chatbot_tools.run_statement(connect_to(conn), ALICE, COUNT.statement, {"p1": None, "p2": ALPHA})

    assert rows == [{"n": 3}]
    (read_only, _), (timeout, _), (named, named_params), (query, params) = conn.executed
    assert read_only == "SET TRANSACTION READ ONLY"
    assert timeout.startswith("SET LOCAL statement_timeout")
    assert "set_config('nemesis.user_id'" in named and named_params == (str(ALICE.user_id), f'["{ALPHA}"]')
    assert query == COUNT.statement and params == {"p1": None, "p2": ALPHA}


def test_a_call_returns_at_most_the_row_cap():
    conn = FakeConn([(i,) for i in range(chatbot_tools.MAX_TOOL_ROWS + 5)])
    conn.description = [SimpleNamespace(name="i")]
    rows = chatbot_tools.run_statement(connect_to(conn), ALICE, "SELECT i", {})
    assert len(rows) == chatbot_tools.MAX_TOOL_ROWS and conn.fetched == chatbot_tools.MAX_TOOL_ROWS


def test_values_come_back_ready_for_json():
    conn = FakeConn([(UUID(int=5),)])
    conn.description = [SimpleNamespace(name="object_id")]
    assert chatbot_tools.run_statement(connect_to(conn), ALICE, "SELECT 1", {}) == [{"object_id": str(UUID(int=5))}]


def test_without_the_password_the_tools_cannot_connect():
    with pytest.raises(RuntimeError, match="NEMESIS_API_DB_PASSWORD"):
        chatbot_tools.scoped_connect("")


def test_the_model_never_sees_the_active_project_and_the_tool_reads_as_the_caller(monkeypatch):
    seen = {}

    def fake_run(connect, principal, statement, params):
        seen.update(principal=principal, params=params)
        return [{"n": 1}]

    monkeypatch.setattr(chatbot_tools, "run_statement", fake_run)
    toolset = nemesis_data_toolset(ALICE, ALPHA, connect_to(FakeConn([])), tools=(COUNT,))
    model = TestModel(call_tools=["count-files"])

    def pinned(tool_def):
        seen["schema"] = tool_def.parameters_json_schema
        return {"source": "host1"}

    model.gen_tool_args = pinned
    asyncio.run(Agent(model, toolsets=[toolset]).run("how many files?"))

    assert ACTIVE_PROJECT_ARG not in seen["schema"]["properties"]
    assert seen["principal"] is ALICE
    assert seen["params"] == {"p1": "host1", "p2": ALPHA}
