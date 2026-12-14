"""Fixtures shared by the runner's Postgres tests: two projects with their users, files and findings; a spy on the file
text a builder reads; and a spy on what the transform handler stores. And the stand-in for web-api's MCP server the
tool-loop tests call (`server`, mcp_support.py)."""

from dataclasses import dataclass
from uuid import UUID

import pytest
import pytest_asyncio
from agents import task_io
from mcp_support import serve
from pg_support import PROJECT_A, PROJECT_B, add_account, add_file, add_finding, add_user, connect, reset


@dataclass
class World:
    conn: object
    alice: UUID  # every tool permission in project A
    bob: UUID  # in A and B
    carol: UUID  # in every project (a global access grant)
    dave: UUID  # in A, disabled
    file_a: UUID
    file_b: UUID
    finding_a: int
    finding_b: int


@pytest_asyncio.fixture
async def world():
    async with connect() as conn:
        await reset(conn)
        alice = await add_user(conn, "alice", projects=(PROJECT_A,))
        bob = await add_user(conn, "bob", projects=(PROJECT_A, PROJECT_B))
        carol = await add_user(conn, "carol", everywhere=True)
        dave = await add_account(conn, "dave", kind="user", projects=(PROJECT_A,), disabled=True)
        file_a = await add_file(conn, PROJECT_A, "/a/secret.txt")
        file_b = await add_file(conn, PROJECT_B, "/b/secret.txt")
        yield World(
            conn,
            alice,
            bob,
            carol,
            dave,
            file_a,
            file_b,
            await add_finding(conn, file_a),
            await add_finding(conn, file_b),
        )


@pytest.fixture
def reads(monkeypatch):
    """task_io.read_text_content, spied: the paths of the files a builder read."""
    seen: list[UUID] = []

    async def read(_storage, _conninfo, object_id):
        seen.append(object_id)
        return "the file text"

    monkeypatch.setattr(task_io, "read_text_content", read)
    return seen


class StoredCalls(list):
    """The transforms stored: (object_id, transform_type, text, metadata) each, and their module names in order."""

    def __init__(self):
        super().__init__()
        self.module_names: list[str | None] = []


@pytest.fixture
def stored(monkeypatch):
    calls = StoredCalls()

    async def store(storage, conninfo, object_id, transform_type, text, metadata, *, module_name=None):
        calls.append((object_id, transform_type, text, metadata))
        calls.module_names.append(module_name)
        return UUID(int=7)

    monkeypatch.setattr(task_io, "store_markdown_transform", store)
    return calls


@pytest.fixture(scope="module")
def mcp_server_state():
    """The stand-in for web-api's MCP server (mcp_support.py), one per test module."""
    with serve() as state:
        yield state


@pytest.fixture
def server(mcp_server_state):
    """The stand-in MCP server, as it answers by default (each test changes what it needs)."""
    mcp_server_state.reset()
    yield mcp_server_state
    mcp_server_state.reset()
