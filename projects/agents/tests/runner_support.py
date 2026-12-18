"""Fakes for the runner's tests: Pydantic AI function models (no real model, no LiteLLM), a fake key source, a run
without a database, and LiteLLM's answers over a mock transport."""

import json
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any
from uuid import UUID, uuid4

import httpx
from agents.definitions import AgentDefinition
from agents.helpers import CostMeter, create_rate_limit_client
from agents.hooks import ToolResult
from agents.toolsets import call_record
from agents.worker import ClaimedRun
from pydantic_ai.messages import ModelMessage, ModelResponse, TextPart, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel
from pydantic_ai.models.openai import OpenAIChatModel
from pydantic_ai.providers.openai import OpenAIProvider
from tenacity.wait import wait_none

# The project a run without a database works in
PROJECT_ID = UUID(int=0xA6E0A)


class FakeKeys:
    async def key_for(self, defn: AgentDefinition) -> str:
        return "sk-test"


class Model:
    """A function model that counts its calls and keeps the messages it was sent. REPLY(call_number, info) returns
    the text or the structured output (a dict) to answer with, or raises."""

    def __init__(self, reply: Callable[[int, AgentInfo], Any | Awaitable[Any]] = lambda n, info: "ok"):
        self.reply = reply
        self.calls = 0
        self.messages: list[list[ModelMessage]] = []
        self.model = FunctionModel(self._respond)

    async def _respond(self, messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        self.calls += 1
        self.messages.append(messages)
        value = self.reply(self.calls, info)
        if hasattr(value, "__await__"):
            value = await value
        if isinstance(value, dict) and info.output_tools:
            return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, value)])
        return ModelResponse(parts=[TextPart(value if isinstance(value, str) else json.dumps(value))])

    def factory(self, _api_key: str, _model_name: str, _meter: Any) -> FunctionModel:
        return self.model

    def prompts(self) -> list[str]:
        """The user prompt of each call."""
        out = []
        for messages in self.messages:
            parts = [p for m in messages for p in m.parts if p.part_kind == "user-prompt"]
            out.append(str(parts[-1].content))
        return out

    def system_prompt(self, call: int = 0) -> str:
        parts = [p for m in self.messages[call] for p in m.parts if p.part_kind == "system-prompt"]
        return "\n".join(p.content for p in parts)


@asynccontextmanager
async def no_database():
    yield None


def claimed(defn: AgentDefinition, **fields: Any) -> ClaimedRun:
    """A run as the worker hands it to the runner, without a queue behind it."""
    values: dict[str, Any] = {
        "id": uuid4(),
        "agent_name": defn.name,
        "definition": defn,
        "input": {},
        "attempt": 1,
        "max_attempts": 2,
        "priority": 0,
        "trigger_type": "manual",
        "trigger_key": None,
        "started_by": "agents-test-starter",
        "principal_user_id": uuid4(),
        "token_project_ids": None,
        "project_id": PROJECT_ID,
        "object_id": None,
        "finding_id": None,
        "parent_run_id": None,
        "depth": 0,
        "batch_id": None,
        "worker_id": "worker-test",
        **fields,
    }
    return ClaimedRun(**values)


def completion(text: str = "hello", *, cost: float | None = None) -> httpx.Response:
    """What LiteLLM answers a chat completion with."""
    body = {
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "created": 1,
        "model": "default",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5},
    }
    headers = {"x-litellm-response-cost": str(cost)} if cost is not None else {}
    return httpx.Response(200, json=body, headers=headers)


BUDGET_BODY = {
    "error": {
        "message": "Budget has been exceeded! Current cost: 10.2, Max budget: 10.0",
        "type": "budget_exceeded",
        "param": None,
        "code": "429",
    }
}
RATE_LIMIT_BODY = {"error": {"message": "Rate limit reached", "type": "rate_limit_error", "param": None, "code": "429"}}


def litellm_model(handler, *, meter: CostMeter | None = None) -> tuple[OpenAIChatModel, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(len(seen))

    client = create_rate_limit_client(
        headers={"x-litellm-api-key": "Bearer sk-test"},
        cost_meter=meter,
        wrapped=httpx.MockTransport(respond),
        wait=wait_none(),
    )
    provider = OpenAIProvider(base_url="http://litellm.test/", api_key="sk-test", http_client=client)
    return OpenAIChatModel("default", provider=provider), seen


class FakeWrites:
    """A stand-in for toolsets.HandlerTools (what an output handler writes with), answering as web-api does for an
    `auto` write: each call is kept in CALLS as (tool, arguments) and recorded in the attempt's tool_calls as the real
    one records it (`"by": "handler"`, status and action_id). PENDING: answer `pending_approval` instead. FAIL: raise
    it from every call (only from calls of FAIL_ON when given). An add_transform with upload=true answers `awaiting_upload`, and its bytes are kept in
    UPLOADS. Install it with `install(monkeypatch)` (the runner then uses it for every handler with tools)."""

    def __init__(self, *, pending: bool = False, fail: BaseException | None = None, fail_on: str | None = None):
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.uploads: list[bytes] = []
        self.checked = 0
        self.pending = pending
        self.fail = fail
        self.fail_on = fail_on
        self.refusal = None
        self.records: list[dict[str, Any]] = []
        self.runs: list[ClaimedRun] = []
        self._action = 100

    def install(self, monkeypatch: Any) -> "FakeWrites":
        from agents import runner  # noqa: PLC0415
        from common.agent_policy import handler_tools  # noqa: PLC0415

        fake = self

        async def handler_tools_for(_self, run, attempt, _timeout):
            if not handler_tools(run.definition.output_handler):
                return None
            fake.records = attempt.tool_calls
            fake.runs.append(run)
            return fake

        monkeypatch.setattr(runner.Runner, "_handler_tools", handler_tools_for)
        return self

    async def check(self) -> None:
        self.checked += 1

    def of(self, tool: str) -> list[dict[str, Any]]:
        """The arguments of each call of TOOL, in order."""
        return [arguments for name, arguments in self.calls if name == tool]

    async def call(self, tool: str, arguments: dict[str, Any]) -> ToolResult:
        self.calls.append((tool, arguments))
        record = {**call_record(tool, arguments), "by": "handler"}
        self.records.append(record)
        if self.fail is not None and self.fail_on in (None, tool):
            record["error"] = str(self.fail)
            raise self.fail
        self._action += 1
        record["action_id"] = self._action
        if tool == "add_transform" and arguments.get("upload"):
            record["status"] = "awaiting_upload"
            url = f"https://nemesis.test/api/transform-uploads/{'t' * 43}"
            return ToolResult("awaiting_upload", self._action, {"status": "awaiting_upload", "upload_url": url})
        if self.pending:
            record["status"] = "pending_approval"
            return ToolResult("pending_approval", self._action, {"status": "pending_approval"})
        record["status"] = "executed"
        data: dict[str, Any] = {
            "add_transform": {"transform_id": self._action, "object_id": arguments.get("object_id")},
            "create_finding": {"finding_id": self._action, "created": True},
            "triage_finding": {
                "triaged": 1,
                "value": arguments.get("value"),
                "finding_ids": arguments.get("finding_ids"),
            },
        }.get(tool, {})
        return ToolResult("executed", self._action, data)

    async def upload(self, answer: ToolResult, data: bytes) -> ToolResult:
        self.uploads.append(data)
        return ToolResult("executed", answer.action_id, {"transform_id": answer.action_id})
