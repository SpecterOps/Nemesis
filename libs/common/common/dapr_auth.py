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
