"""The chatbot's Nemesis data tools: SQL statements (agents/mcp/tools.yaml) run as the asking user.

Each call runs on its own connection as `nemesis_api` (common.auth.scoped), named for the caller, in a read-only
transaction with a statement timeout. Row-level security then decides what the statement sees: only the caller's
projects within their token's limit, each table by its own tool permission (files:List, findings:List,
credentials:ViewDpapi, ...) and only while that tool is switched on. The statements filter nothing by caller
themselves, so a tool can't read past what the caller may read anywhere else.

The ID of the project the user works in is passed as every tool's `active_project_id` argument, set here and never offered to the
model: a question can't reach past the active project.
"""

import asyncio
import re
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import UUID

import structlog
import yaml
from common.auth.principal import Principal
from common.auth.scoped import scoped_connection_str, set_caller
from common.db import connect as pg_connect
from common.db import get_postgres_connection_str
from common.db_auth import rds_iam_enabled
from common.helpers import jsonable
from pydantic_ai import FunctionToolset, ModelRetry, Tool

logger = structlog.get_logger(__name__)

TOOLS_FILE = Path(__file__).parent.parent / "mcp" / "tools.yaml"

# Every tool takes this argument and keeps to that project when it is given (None: all of the caller's projects)
ACTIVE_PROJECT_ARG = "active_project_id"

# The most rows a tool call returns, whatever its own limit says; and how long one statement may run
MAX_TOOL_ROWS = 1000
STATEMENT_TIMEOUT = "30s"

_JSON_TYPES = {"string": "string", "integer": "integer", "boolean": "boolean"}
_PLACEHOLDER = re.compile(r"\$(\d+)")

Connect = Callable[[], AbstractContextManager[Any]]


@dataclass(frozen=True)
class DataTool:
    name: str
    description: str
    parameters: tuple[dict[str, Any], ...]
    statement: str  # psycopg form: %(pN)s placeholders, literal % doubled

    @property
    def parameter_names(self) -> tuple[str, ...]:
        return tuple(p["name"] for p in self.parameters)

    def json_schema(self) -> dict[str, Any]:
        """The arguments as the model sees them: without ACTIVE_PROJECT_ARG, which is never the model's to set."""
        offered = [p for p in self.parameters if p["name"] != ACTIVE_PROJECT_ARG]
        return {
            "type": "object",
            "properties": {
                p["name"]: {"type": _JSON_TYPES[p["type"]], "description": p.get("description", "")} for p in offered
            },
            "required": [p["name"] for p in offered if p.get("required")],
            "additionalProperties": False,
        }

    def bind(self, args: dict[str, Any], project_id: UUID | None) -> dict[str, Any]:
        """The statement's parameters for the model's ARGS, ACTIVE_PROJECT_ARG set to PROJECT_ID whatever was sent.
        ModelRetry for an argument the tool doesn't take, so the model tries again without it."""
        unknown = sorted(set(args) - set(self.parameter_names) - {ACTIVE_PROJECT_ARG})
        if unknown:
            raise ModelRetry(f"{self.name} takes no argument {', '.join(unknown)}")
        values = {name: args.get(name) for name in self.parameter_names}
        if ACTIVE_PROJECT_ARG in values:
            values[ACTIVE_PROJECT_ARG] = project_id
        return {f"p{i}": value for i, value in enumerate(values.values(), start=1)}


def to_psycopg(statement: str) -> str:
    """A $1-style statement in psycopg's form: literal % doubled (LIKE patterns), $N as the named parameter pN."""
    return _PLACEHOLDER.sub(lambda m: f"%(p{m.group(1)})s", statement.replace("%", "%%"))


def load_tools(path: Path = TOOLS_FILE) -> tuple[DataTool, ...]:
    catalogue = yaml.safe_load(path.read_text())
    tools = []
    for name, spec in catalogue["tools"].items():
        parameters = tuple(spec.get("parameters") or ())
        for parameter in parameters:
            if parameter["type"] not in _JSON_TYPES:
                raise ValueError(f"{name}: unsupported parameter type {parameter['type']}")
        statement = spec["statement"]
        used = {int(n) for n in _PLACEHOLDER.findall(statement)}
        if used - set(range(1, len(parameters) + 1)):
            raise ValueError(f"{name}: the statement uses a parameter that isn't declared")
        tools.append(DataTool(name, spec["description"], parameters, to_psycopg(statement)))
    return tuple(tools)


def run_statement(connect: Connect, principal: Principal, statement: str, params: dict[str, Any]) -> list[dict]:
    """(blocking) STATEMENT with PARAMS as PRINCIPAL, read-only: at most MAX_TOOL_ROWS rows, as JSON-ready dicts."""
    with connect() as conn:
        conn.execute("SET TRANSACTION READ ONLY")
        conn.execute(f"SET LOCAL statement_timeout = '{STATEMENT_TIMEOUT}'")
        set_caller(conn, principal)
        with conn.cursor() as cur:
            cur.execute(statement, params)
            if cur.description is None:
                return []
            columns = [column.name for column in cur.description]
            return [dict(zip(columns, jsonable(row), strict=True)) for row in cur.fetchmany(MAX_TOOL_ROWS)]


def scoped_connect(password: str) -> Connect:
    """Connections as nemesis_api (one transaction each, committed or rolled back when the block ends). PASSWORD is
    nemesis_api's; with RDS IAM authentication there is none and each connection logs in with a token."""
    if rds_iam_enabled():
        conninfo = scoped_connection_str(get_postgres_connection_str(), None)
        return lambda: pg_connect(conninfo)
    if not password:
        raise RuntimeError("NEMESIS_API_DB_PASSWORD is not set: the chatbot can't read data for its callers")
    conninfo = scoped_connection_str(get_postgres_connection_str(), password)
    return lambda: pg_connect(conninfo)


def nemesis_data_toolset(
    principal: Principal, project_id: UUID | None, connect: Connect, tools: tuple[DataTool, ...] | None = None
) -> FunctionToolset:
    """The Nemesis data tools, reading as PRINCIPAL from project PROJECT_ID only (all of their projects when None)."""

    def make(tool: DataTool) -> Tool:
        async def call(**args: Any) -> list[dict]:
            params = tool.bind(args, project_id)
            return await asyncio.to_thread(run_statement, connect, principal, tool.statement, params)

        return Tool.from_schema(call, name=tool.name, description=tool.description, json_schema=tool.json_schema())

    return FunctionToolset([make(tool) for tool in (tools if tools is not None else load_tools())], id="nemesis")
