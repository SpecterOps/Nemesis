"""A file's AI job runs: how a failure is put into words, and the record left for the file page."""

import asyncio
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
from agents import agent_runs
from pydantic_ai.exceptions import ModelAPIError, ModelHTTPError, UsageLimitExceeded


@pytest.mark.parametrize(
    ("error", "says"),
    [
        (ModelHTTPError(401, "default", {"error": "invalid api key"}), "refused the request's credentials"),
        (ModelHTTPError(429, "default"), "rate limiting requests or out of quota"),
        (ModelHTTPError(503, "default"), "the LLM provider had an error (HTTP 503)"),
        (ModelHTTPError(400, "default"), "rejected the request (HTTP 400)"),
        (ModelAPIError("default", "connection refused"), "couldn't be reached"),
        (httpx.ConnectError("refused"), "couldn't be reached"),
        (
            httpx.HTTPStatusError(
                "401 Unauthorized",
                request=httpx.Request("POST", "http://litellm:4000/chat/completions"),
                response=httpx.Response(401, request=httpx.Request("POST", "http://litellm:4000/chat/completions")),
            ),
            "refused the request's credentials",
        ),
        (UsageLimitExceeded("total_tokens_limit"), "used up its token limit"),
        (RuntimeError("s3 down"), "The summarization failed."),
    ],
)
def test_a_failure_is_put_into_words_with_the_exception_as_details(error, says):
    result = agent_runs.failure_result("text_summarizer", error)
    assert result["success"] is False
    assert says in result["error"] and result["error"].startswith("The summarization")
    assert result["details"] == f"{type(error).__name__}: {error}"


def test_the_cause_of_a_wrapping_exception_is_what_counts():
    wrapped = RuntimeError("agent run failed")
    wrapped.__cause__ = ModelHTTPError(401, "default")
    assert "credentials" in agent_runs.failure_result("translate", wrapped)["error"]


def test_a_run_has_one_record_per_file_and_agent():
    a, b = uuid4(), uuid4()
    assert agent_runs.agent_run_id(a, "translate") == agent_runs.agent_run_id(a, "translate")
    assert agent_runs.agent_run_id(a, "translate") != agent_runs.agent_run_id(a, "text_summarizer")
    assert agent_runs.agent_run_id(a, "translate") != agent_runs.agent_run_id(b, "translate")


@pytest.fixture
def records(monkeypatch):
    record, clear = AsyncMock(), AsyncMock()
    monkeypatch.setattr(agent_runs, "record_run", record)
    monkeypatch.setattr(agent_runs, "clear_run", clear)
    return record, clear


async def _result(value):
    return value


def test_a_job_that_succeeds_clears_its_record(records):
    record, clear = records
    oid = uuid4()
    asyncio.run(agent_runs.run_agent_job("translate", oid, "r1", _result({"success": True, "transform_id": "t"})))
    clear.assert_awaited_once_with(oid, "translate")
    record.assert_not_awaited()


def test_a_job_that_fails_records_why(records):
    record, clear = records
    oid = uuid4()
    failed = agent_runs.failure_result("translate", ModelHTTPError(401, "default"))
    asyncio.run(agent_runs.run_agent_job("translate", oid, "r1", _result(failed)))
    record.assert_awaited_once_with(
        oid,
        "translate",
        "r1",
        "failed",
        message=failed["error"],
        details="ModelHTTPError: " + str(ModelHTTPError(401, "default")),
    )
    clear.assert_not_awaited()


def test_a_job_that_raises_is_recorded_as_failed(records):
    record, _ = records

    async def boom():
        raise httpx.ConnectError("refused")

    asyncio.run(agent_runs.run_agent_job("text_summarizer", uuid4(), "r1", boom()))
    assert record.await_args.args[3] == "failed"
    assert "couldn't be reached" in record.await_args.kwargs["message"]
    assert record.await_args.kwargs["details"] == "ConnectError: refused"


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
