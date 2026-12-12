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
