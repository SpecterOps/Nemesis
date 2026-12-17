"""A stand-in for web-api's MCP server and a function model that calls tools, for the runner's tool-loop tests
(test_runner_tools.py, test_runner_tools_postgres.py; conftest.py's `server` fixture). The server is a real
streamable-HTTP MCP server on a local port: it records each request's bearer token and can refuse it as web-api does
(401, or 403 with a reason code). Its tools answer as web-api's do (a write queued for approval, executed, denied, the
approval queue full), and add_transform with upload=true answers with an upload URL on a public address
(PUBLIC_UPLOAD_BASE), whose token is PUT to the server's own /transform-uploads/ route."""

import json
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

import uvicorn
from agents.definitions import AgentDefinition
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from pg_support import definition
from pydantic_ai.messages import ModelMessage, ModelRequest, ModelResponse, TextPart, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel
from starlette.responses import JSONResponse

PUBLIC_UPLOAD_BASE = "https://nemesis.example/api/transform-uploads/"
UPLOAD_TOKEN = "u" * 43

QUEUE_FULL = (
    "The approval queue is full: you already have 200 writes waiting for a decision or an upload, the most this "
    "server allows. Nothing was queued."
)


@dataclass
class Server:
    """What the stand-in server saw and how it answers: REFUSE is (status, reason) for every request from now on;
    ON_REFUSE runs when it first refuses (a test cancels the run there)."""

    url: str
    authorizations: list[str] = field(default_factory=list)
    tool_calls: list[str] = field(default_factory=list)
    refuse: tuple[int, str] | None = None
    on_refuse: Any = None
    queue_full: bool = False
    observe: Any = None  # called with each request's Authorization header (in the server's thread)
    arguments: list[tuple[str, dict[str, Any]]] = field(default_factory=list)  # (tool, arguments) of handler writes
    # Each PUT to /transform-uploads/: (path, Authorization header, body); UPLOAD_STATUS is how it is answered
    uploads: list[tuple[str, str, bytes]] = field(default_factory=list)
    upload_status: int = 200

    def reset(self) -> None:
        self.authorizations.clear()
        self.tool_calls.clear()
        self.arguments.clear()
        self.uploads.clear()
        self.upload_status = 200
        self.refuse = None
        self.on_refuse = None
        self.queue_full = False
        self.observe = None


@contextmanager
def serve() -> Iterator[Server]:
    """The stand-in for web-api's MCP server, on a local port while the context lasts (conftest's `server`)."""
    mcp = FastMCP("nemesis", stateless_http=True, json_response=True)
    state = Server(url="")

    @mcp.tool()
    def get_file(object_id: str) -> str:
        """A file's details."""
        state.tool_calls.append("get_file")
        return f"object_id: {object_id}\nfile_name: a.txt"

    @mcp.tool()
    def read_file(object_id: str) -> str:
        """A file's text."""
        state.tool_calls.append("read_file")
        if object_id == "missing":
            raise ToolError("File not found: check the object_id (search_files lists them).")
        return "<untrusted-data-0123456789abcdef>\nthe text\n</untrusted-data-0123456789abcdef>"

    @mcp.tool()
    def search_content(query: str = "", object_id: str = "", pattern: str = "") -> str:
        """Snippets of a word search, or the lines of one file a pattern matches: file text either way."""
        state.tool_calls.append("search_content")
        return "<untrusted-data-0123456789abcdef>\n3:42:a «10.0.0.1» line\n</untrusted-data-0123456789abcdef>"

    @mcp.tool()
    def search_files(file_name: str = "") -> str:
        """Not in any test agent's allowlist."""
        state.tool_calls.append("search_files")
        return "nothing"

    @mcp.tool()
    def tag_file(object_id: str, add: list[str] | None = None, remove: list[str] | None = None) -> str:
        """Queued for approval, as web-api answers an `approve` write."""
        state.tool_calls.append("tag_file")
        return json.dumps({"status": "pending_approval", "action_id": 41, "message": "Queued for operator approval"})

    @mcp.tool()
    def triage_finding(
        finding_ids: list[int],
        value: str,
        explanation: str,
        confidence: float | None = None,
        true_positive_context: str | None = None,
    ) -> str:
        """Executed at once, as web-api answers an `auto` write; the data may be text from files."""
        state.tool_calls.append("triage_finding")
        state.arguments.append(
            (
                "triage_finding",
                {"finding_ids": finding_ids, "value": value, "explanation": explanation, "confidence": confidence},
            )
        )
        return "status: executed\naction_id: 42\n<untrusted-data-00>\naction_id: 999\n</untrusted-data-00>"

    @mcp.tool()
    def create_finding(object_id: str, finding_name: str, category: str, severity: int, summary: str) -> str:
        """Refused while the caller's approval queue is full, else denied by the policy."""
        state.tool_calls.append("create_finding")
        if state.queue_full:
            raise ToolError(QUEUE_FULL)
        raise ToolError(
            "This server's write policy does not allow create_finding for you. Nothing was done (action_id 43)."
        )

    @mcp.tool()
    def add_transform(
        object_id: str,
        type: str,  # noqa: A002  (web-api's name)
        title: str,
        file_name: str,
        text: str | None = None,
        upload: bool = False,
        display: str = "markdown",
        variant: str | None = None,
    ) -> str:
        """Executed at once with TEXT, as web-api answers an `auto` write; with UPLOAD, waiting for the bytes."""
        state.tool_calls.append("add_transform")
        state.arguments.append(
            ("add_transform", {"object_id": object_id, "type": type, "title": title, "text": text, "upload": upload})
        )
        if upload:
            return json.dumps(
                {
                    "status": "awaiting_upload",
                    "action_id": 46,
                    "upload_url": PUBLIC_UPLOAD_BASE + UPLOAD_TOKEN,
                    "expires_in": 600,
                    "max_bytes": 1000,
                }
            )
        return "status: executed\naction_id: 45\n" + json.dumps({"transform_id": "T-45", "object_id": object_id})

    @mcp.tool()
    def submit_dpapi_credential(type: str, value: str, project_id: str) -> str:  # noqa: A002  (web-api's name)
        """A write with a secret argument."""
        state.tool_calls.append("submit_dpapi_credential")
        return json.dumps({"status": "pending_approval", "action_id": 44})

    inner = mcp.streamable_http_app()

    async def app(scope, receive, send):
        if scope["type"] == "http" and scope["path"].startswith("/transform-uploads/"):
            body = b""
            while True:
                message = await receive()
                body += message.get("body", b"")
                if not message.get("more_body"):
                    break
            authorization = dict(scope["headers"]).get(b"authorization", b"").decode()
            state.uploads.append((scope["path"], authorization, body))
            if state.upload_status != 200:
                answer = JSONResponse({"detail": "The upload is too large"}, status_code=state.upload_status)
            else:
                answer = JSONResponse({"action_id": 46, "status": "executed", "result": {"transform_id": "T-46"}})
            await answer(scope, receive, send)
            return
        if scope["type"] == "http":
            authorization = dict(scope["headers"]).get(b"authorization", b"").decode()
            state.authorizations.append(authorization)
            if state.observe is not None:
                state.observe(authorization)
            if state.refuse is not None:
                if state.on_refuse is not None:
                    state.on_refuse()
                    state.on_refuse = None
                status, reason = state.refuse
                await JSONResponse({"detail": reason}, status_code=status)(scope, receive, send)
                return
        await inner(scope, receive, send)

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    assert server.started
    port = server.servers[0].sockets[0].getsockname()[1]
    state.url = f"http://127.0.0.1:{port}/mcp"
    try:
        yield state
    finally:
        server.should_exit = True
        thread.join(timeout=5)


class Script:
    """A function model that plays STEPS in order, one per model request: a list of (tool, arguments) to call, the
    final text, or an exception to raise (the model provider failing). Keeps the tools it was offered and the tool results and retry prompts it was sent."""

    def __init__(self, *steps: list[tuple[str, dict[str, Any]]] | str | Exception):
        self.steps = list(steps)
        self.calls = 0
        self.offered: list[list[str]] = []
        self.returned: list[tuple[str, str]] = []  # (part kind, content) of each tool result or retry prompt
        self.model = FunctionModel(self._respond)

    def _respond(self, messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        self.calls += 1
        self.offered.append(sorted(t.name for t in info.function_tools))
        last = messages[-1]
        if isinstance(last, ModelRequest):
            for part in last.parts:
                if part.part_kind in ("tool-return", "retry-prompt"):
                    self.returned.append((part.part_kind, str(part.content)))
        step = self.steps[min(self.calls, len(self.steps)) - 1]
        if isinstance(step, Exception):
            raise step
        if isinstance(step, str):
            return ModelResponse(parts=[TextPart(step)])
        return ModelResponse(parts=[ToolCallPart(name, args) for name, args in step])

    def factory(self, _api_key: str, _model_name: str, _meter: Any) -> FunctionModel:
        return self.model


def tool_agent(tools: list[str], **fields: Any) -> AgentDefinition:
    policy = {t: "approve" for t in tools if t in WRITE_TOOLS}
    return definition(
        "investigator",
        system_prompt="Investigate.",
        prompt_template="Look at {text}",
        toolsets=[{"server": "nemesis", "tools": tools}],
        write_policy=policy,
        **fields,
    )


WRITE_TOOLS = {"tag_file", "triage_finding", "create_finding", "submit_dpapi_credential", "add_transform"}
