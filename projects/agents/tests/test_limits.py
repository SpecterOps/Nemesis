"""Safeguards without a database (agents/limits.py): error classes from the real exception types of the locked
pydantic-ai, openai and httpx, the usage limits Pydantic AI is given, the timeout and the retry backoff. The breaker
and budgets against Postgres are in test_limits_postgres.py."""

import asyncio

import httpx
import openai
import pytest
from agents import limits
from agents.definitions import EffectiveLimits
from pydantic_ai import Agent
from pydantic_ai.exceptions import (
    ContentFilterError,
    IncompleteToolCall,
    ModelAPIError,
    ModelHTTPError,
    UnexpectedModelBehavior,
    UsageLimitExceeded,
    UserError,
)
from pydantic_ai.models.test import TestModel
from pydantic_ai.usage import UsageLimits

REQUEST = httpx.Request("POST", "http://litellm:4000/chat/completions")


def http_status_error(status: int, body: str = "") -> httpx.HTTPStatusError:
    response = httpx.Response(status, request=REQUEST, text=body)
    return httpx.HTTPStatusError(f"HTTP {status}", request=REQUEST, response=response)


def openai_status_error(status: int, body: object = None) -> openai.APIStatusError:
    response = httpx.Response(status, request=REQUEST)
    return openai.APIStatusError("refused", response=response, body=body)


def chained(outer: BaseException, cause: BaseException) -> BaseException:
    outer.__cause__ = cause
    return outer


LITELLM_BUDGET_BODY = {
    "error": {
        "message": "Budget has been exceeded! Current cost: 10.2, Max budget: 10.0",
        "type": "budget_exceeded",
        "param": None,
        "code": "400",
    }
}


@pytest.mark.parametrize(
    ("error", "kind"),
    [
        # Transient: connection errors, timeouts, 5xx, rate limits
        (ModelAPIError("default", "Connection error."), limits.TRANSIENT),
        (openai.APIConnectionError(request=REQUEST), limits.TRANSIENT),
        (openai.APITimeoutError(request=REQUEST), limits.TRANSIENT),
        (httpx.ConnectError("refused"), limits.TRANSIENT),
        (httpx.ReadTimeout("slow"), limits.TRANSIENT),
        (TimeoutError(), limits.TRANSIENT),
        (ModelHTTPError(502, "default", "bad gateway"), limits.TRANSIENT),
        (ModelHTTPError(503, "default"), limits.TRANSIENT),
        (ModelHTTPError(429, "default", {"error": {"type": "rate_limit"}}), limits.TRANSIENT),
        (openai_status_error(500), limits.TRANSIENT),
        # Our transport raises httpx's error; openai wraps it as a connection error, pydantic-ai as ModelAPIError
        (
            chained(
                ModelAPIError("default", "Connection error."),
                chained(openai.APIConnectionError(request=REQUEST), http_status_error(503)),
            ),
            limits.TRANSIENT,
        ),
        (
            chained(
                ModelAPIError("default", "Connection error."),
                chained(openai.APIConnectionError(request=REQUEST), http_status_error(401)),
            ),
            limits.INTERNAL,
        ),
        # Limits: Pydantic AI's usage limits and the run's own timeout
        (UsageLimitExceeded("The next request would exceed the request_limit of 3"), limits.LIMIT),
        (limits.RunTimedOut("too slow"), limits.LIMIT),
        # The model: bad output after the framework's retries, content filters, a cut-off tool call, a refused request
        (UnexpectedModelBehavior("Exceeded maximum output retries (1)"), limits.MODEL),
        (ContentFilterError("filtered"), limits.MODEL),
        (IncompleteToolCall("cut off"), limits.MODEL),
        (ModelHTTPError(400, "default", {"error": {"message": "context length exceeded"}}), limits.MODEL),
        # Configuration: a bad key or a missing model alias
        (ModelHTTPError(401, "default"), limits.INTERNAL),
        (ModelHTTPError(404, "default"), limits.INTERNAL),
        (limits.ToolFailed("add_transform: upload expired"), limits.TOOL),
        (UserError("bad agent setup"), limits.INTERNAL),
        (RuntimeError("bug"), limits.INTERNAL),
        (KeyError("x"), limits.INTERNAL),
    ],
)
def test_classify(error, kind):
    failure = limits.classify(error)
    assert failure.kind == kind
    assert failure.retryable is (kind == limits.TRANSIENT)
    assert type(error).__name__ in failure.message


@pytest.mark.parametrize(
    "error",
    [
        ModelHTTPError(400, "default", LITELLM_BUDGET_BODY),
        # The same refusal as a 429 (a user's or team's budget): not a rate limit to wait out
        ModelHTTPError(
            429,
            "default",
            {"error": {"message": "ExceededBudget: User=nemesis@local over budget.", "type": "budget_exceeded"}},
        ),
        ModelHTTPError(
            400, "default", '{"detail": "Authentication Error, ExceededTokenBudget: Current spend for token: 10"}'
        ),
        openai_status_error(400, LITELLM_BUDGET_BODY),
        chained(
            ModelAPIError("default", "Connection error."),
            http_status_error(400, '{"error": {"type": "budget_exceeded"}}'),
        ),
    ],
)
def test_a_litellm_budget_refusal_is_its_own_result(error):
    assert limits.classify(error).kind == limits.BUDGET_EXCEEDED
    assert not limits.classify(error).retryable


def test_a_cause_cycle_ends():
    a, b = RuntimeError("a"), RuntimeError("b")
    a.__cause__, b.__cause__ = b, a
    assert limits.classify(a).kind == limits.INTERNAL


def test_errors_inside_an_exception_group_are_read():
    """The MCP client's task groups raise a lost connection inside an exception group."""
    lost = ExceptionGroup("unhandled errors in a TaskGroup", [httpx.ConnectError("refused", request=REQUEST)])
    assert limits.classify(lost).kind == limits.TRANSIENT
    wrapped = RuntimeError("Client failed to connect")
    wrapped.__cause__ = ExceptionGroup("tg", [ValueError("x"), ExceptionGroup("inner", [httpx.ReadTimeout("t")])])
    assert limits.classify(wrapped).kind == limits.TRANSIENT
    assert limits.classify(ExceptionGroup("tg", [ValueError("x")])).kind == limits.INTERNAL


def test_retry_backoff_doubles_up_to_a_cap():
    assert [limits.retry_delay(n) for n in (1, 2, 3, 4, 5, 6)] == [30, 60, 120, 240, 480, 600]
    assert limits.retry_delay(50) == limits.RETRY_MAX_SECONDS


def effective(**overrides) -> EffectiveLimits:
    values = {
        "max_attempts": 2,
        "max_requests": 3,
        "max_total_tokens": 1000,
        "max_tool_calls": None,
        "timeout_seconds": 60,
        "max_concurrent_runs": 2,
        "max_runs_per_hour": 10,
    }
    return EffectiveLimits(**{**values, **overrides})


def test_usage_limits_map_to_pydantic_ais_fields():
    usage = limits.usage_limits(effective(max_requests=30, max_tool_calls=50, max_total_tokens=1_000_000))
    assert isinstance(usage, UsageLimits)
    assert (usage.request_limit, usage.tool_calls_limit, usage.total_tokens_limit) == (30, 50, 1_000_000)
    assert (usage.input_tokens_limit, usage.output_tokens_limit) == (None, None)
    assert limits.usage_limits(effective()).tool_calls_limit is None


@pytest.mark.asyncio
async def test_usage_limits_stop_a_looping_tool_caller():
    agent = Agent(TestModel(call_tools="all"))

    @agent.tool_plain
    def ping() -> str:
        return "pong"

    with pytest.raises(UsageLimitExceeded) as e:
        await agent.run("loop", usage_limits=limits.usage_limits(effective(max_requests=1, max_tool_calls=1)))
    assert limits.classify(e.value).kind == limits.LIMIT


@pytest.mark.asyncio
async def test_the_timeout_stops_a_hung_run_as_a_limit():
    with pytest.raises(limits.RunTimedOut) as e:
        await limits.run_with_timeout(asyncio.sleep(10), 0.05)
    assert limits.classify(e.value).kind == limits.LIMIT
    assert await limits.run_with_timeout(asyncio.sleep(0, result="done"), 1) == "done"


def test_global_pause_is_the_setting():
    from agents.settings import RuntimeSettings  # noqa: PLC0415

    assert limits.globally_paused(RuntimeSettings(agents_paused=True))
    assert not limits.globally_paused(RuntimeSettings(agents_paused=False))


@pytest.mark.parametrize(
    ("status", "retried"),
    [(401, False), (403, False), (400, False), (404, False), (429, True), (408, True), (500, True), (503, True)],
)
def test_the_llm_client_retries_only_what_waiting_can_fix(status, retried):
    from agents.helpers import _is_retryable

    request = httpx.Request("POST", "http://litellm:4000/chat/completions")
    error = httpx.HTTPStatusError("x", request=request, response=httpx.Response(status, request=request))
    assert _is_retryable(error) is retried
    assert _is_retryable(RuntimeError("not an HTTP error")) is False
