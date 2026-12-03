"""Direct HTTP calls to the Dapr sidecar must carry the Dapr API token (#3 in the 2026-11-24 audit)."""

import pytest
from common import dapr_auth
from common.dapr_auth import DAPR_API_TOKEN_HEADER, dapr_api_headers


def test_adds_token_when_set(monkeypatch):
    monkeypatch.setenv("DAPR_API_TOKEN", "tok-123")
    assert dapr_api_headers() == {"dapr-api-token": "tok-123"}
    assert DAPR_API_TOKEN_HEADER == "dapr-api-token"


def test_keeps_other_headers_and_does_not_modify_the_input(monkeypatch):
    monkeypatch.setenv("DAPR_API_TOKEN", "tok-123")
    base = {"Content-Type": "application/json"}
    assert dapr_api_headers(base) == {"Content-Type": "application/json", "dapr-api-token": "tok-123"}
    assert base == {"Content-Type": "application/json"}


@pytest.mark.parametrize("value", [None, ""])
def test_no_token_no_header(monkeypatch, value):
    if value is None:
        monkeypatch.delenv("DAPR_API_TOKEN", raising=False)
    else:
        monkeypatch.setenv("DAPR_API_TOKEN", value)
    assert dapr_api_headers({"a": "b"}) == {"a": "b"}


def test_read_at_call_time(monkeypatch):
    monkeypatch.setenv("DAPR_API_TOKEN", "first")
    assert dapr_api_headers()["dapr-api-token"] == "first"
    monkeypatch.setenv("DAPR_API_TOKEN", "second")
    assert dapr_api_headers()["dapr-api-token"] == "second"


# --- streaming calls (the SDK's token interceptor only reaches unary calls) ---


def test_no_stream_interceptor_without_a_token(monkeypatch):
    monkeypatch.delenv("DAPR_API_TOKEN", raising=False)
    assert dapr_auth.dapr_stream_interceptors() == []


def test_stream_interceptor_adds_the_token(monkeypatch):
    import asyncio

    import grpc.aio

    monkeypatch.setenv("DAPR_API_TOKEN", "s3cret")
    (interceptor,) = dapr_auth.dapr_stream_interceptors()
    assert isinstance(interceptor, grpc.aio.StreamStreamClientInterceptor)
    assert not isinstance(interceptor, grpc.aio.UnaryUnaryClientInterceptor)  # grpc.aio files it as stream-stream

    seen = {}

    async def continuation(details, request_iterator):
        seen["metadata"] = list(details.metadata)
        seen["method"] = details.method
        return "call"

    details = grpc.aio.ClientCallDetails(
        "/dapr.proto.runtime.v1.Dapr/SubscribeTopicEventsAlpha1", None, [("a", "b")], None, None
    )
    result = asyncio.run(interceptor.intercept_stream_stream(continuation, details, iter(())))
    assert result == "call"
    assert seen["metadata"] == [("a", "b"), ("dapr-api-token", "s3cret")]
    assert seen["method"].endswith("SubscribeTopicEventsAlpha1")


def test_stream_interceptor_handles_calls_without_metadata(monkeypatch):
    import asyncio

    import grpc.aio

    monkeypatch.setenv("DAPR_API_TOKEN", "t")
    (interceptor,) = dapr_auth.dapr_stream_interceptors()

    async def continuation(details, request_iterator):
        return list(details.metadata)

    details = grpc.aio.ClientCallDetails("/m", None, None, None, None)
    assert asyncio.run(interceptor.intercept_stream_stream(continuation, details, iter(()))) == [
        ("dapr-api-token", "t")
    ]
