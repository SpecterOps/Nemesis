"""Turn failed Nemesis API requests into one-line messages an operator can act on."""

import ssl

import httpx

# How much of a response body that isn't a Nemesis JSON error (a proxy's HTML page, say) to show
BODY_EXCERPT_CHARS = 200

# How to trust a self-signed Nemesis certificate, per kind of command
SUBMIT_TLS_FIX = (
    "pass the server certificate with --ca-file (or NEMESIS_CA_FILE), or skip verification with -k / "
    "--ignore-cert-errors (or NEMESIS_IGNORE_CERT_ERRORS=1; insecure)"
)
CONNECTOR_TLS_FIX = (
    "set nemesis.ca_file in the connector config to the server certificate, or skip verification with -k / "
    "--ignore-cert-errors (or NEMESIS_IGNORE_CERT_ERRORS=1; insecure)"
)


def error_detail(response: httpx.Response) -> str | None:
    """The reason Nemesis gave for a failed request: the `detail` of its JSON answer, if it gave one.

    FastAPI's validation errors carry a list of problems; their messages are joined.
    """
    try:
        detail = response.json().get("detail")
    except (ValueError, AttributeError):
        return None
    if isinstance(detail, str):
        return detail or None
    if isinstance(detail, list):
        messages = [str(item.get("msg")) for item in detail if isinstance(item, dict) and item.get("msg")]
        return "; ".join(messages) or None
    return None


def response_reason(response: httpx.Response) -> str | None:
    """``error_detail``; for a body that isn't JSON (a proxy's error page, say), a short single-line excerpt."""
    detail = error_detail(response)
    if detail:
        return detail
    try:
        response.json()
    except ValueError:
        pass
    else:
        return None  # JSON without a reason: nothing worth showing
    text = " ".join(response.text.split())
    if len(text) > BODY_EXCERPT_CHARS:
        text = text[:BODY_EXCERPT_CHARS] + "..."
    return text or None


def describe_status(response: httpx.Response) -> str:
    """``HTTP 403: <reason>``, or just ``HTTP 403`` when the server said nothing."""
    reason = response_reason(response)
    return f"HTTP {response.status_code}: {reason}" if reason else f"HTTP {response.status_code}"


def is_tls_error(exc: BaseException) -> bool:
    """True if ``exc`` (or an exception it was raised from) is a TLS/certificate error."""
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        if isinstance(current, ssl.SSLError):
            return True
        seen.add(id(current))
        current = current.__cause__ or current.__context__
    return "CERTIFICATE_VERIFY_FAILED" in str(exc)


def tls_error_message(target: str, exc: BaseException, fix: str = SUBMIT_TLS_FIX) -> str:
    """Say that the certificate of ``target`` wasn't trusted and how to fix it."""
    return (
        f"HTTPS certificate verification failed for {target} ({exc}). If Nemesis uses a self-signed certificate, {fix}."
    )


def connection_error_message(target: str, exc: BaseException, fix: str = SUBMIT_TLS_FIX) -> str:
    """One line for a request that never reached Nemesis: a certificate problem, or no connection at all."""
    if is_tls_error(exc):
        return tls_error_message(target, exc, fix)
    return f"Could not connect to Nemesis at {target} ({type(exc).__name__}: {exc}). Check the host and port."
