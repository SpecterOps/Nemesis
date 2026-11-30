"""Authenticate plain HTTP calls to the local Dapr sidecar.

The sidecars require the Dapr API token (DAPR_API_TOKEN) on every call to their API. The Dapr SDKs (DaprClient,
workflows) send it themselves; code that calls the sidecar's HTTP API directly (http://localhost:<port>/v1.0/...)
adds these headers.
"""

import os
from collections.abc import Mapping

DAPR_API_TOKEN_ENV = "DAPR_API_TOKEN"
DAPR_API_TOKEN_HEADER = "dapr-api-token"


def dapr_api_headers(headers: Mapping[str, str] | None = None) -> dict[str, str]:
    """HEADERS (if any) plus the dapr-api-token header when DAPR_API_TOKEN is set.

    Read at call time, so the token never ends up in a module-level constant. Only send these to the local
    sidecar, never to another host.
    """
    result = dict(headers or {})
    token = os.environ.get(DAPR_API_TOKEN_ENV, "")
    if token:
        result[DAPR_API_TOKEN_HEADER] = token
    return result


def dapr_stream_interceptors() -> list:
    """gRPC interceptors to pass to an aio DaprClient (`DaprClient(interceptors=...)`) whose streaming calls must
    authenticate, e.g. `subscribe_with_handler`.

    The Dapr SDK's own token interceptor implements both unary and stream-stream, but grpc.aio files each interceptor
    under the first call type it matches, so it is only ever applied to unary calls and streaming subscriptions reach
    the sidecar without the token (UNAUTHENTICATED). This one is stream-stream only. Empty when DAPR_API_TOKEN is unset.
    """
    token = os.environ.get(DAPR_API_TOKEN_ENV, "")
    if not token:
        return []

    import grpc.aio

    class _StreamTokenInterceptor(grpc.aio.StreamStreamClientInterceptor):
        async def intercept_stream_stream(self, continuation, client_call_details, request_iterator):
            metadata = list(client_call_details.metadata or [])
            metadata.append((DAPR_API_TOKEN_HEADER, token))
            details = grpc.aio.ClientCallDetails(
                client_call_details.method,
                client_call_details.timeout,
                metadata,
                client_call_details.credentials,
                client_call_details.wait_for_ready,
            )
            return await continuation(details, request_iterator)

    return [_StreamTokenInterceptor()]
