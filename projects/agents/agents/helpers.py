"""Rate limit handling for HTTP clients with Retry-After support."""

import json
import re
from typing import TYPE_CHECKING

import openai
from agents import limits
from agents.litellm_startup import litellm_auth_headers, litellm_startup
from agents.settings import LlmSettings
from common.logger import get_logger
from common.settings import load_settings
from httpx import AsyncBaseTransport, AsyncClient, AsyncHTTPTransport, HTTPStatusError, Request, Response
from pydantic_ai.retries import AsyncTenacityTransport, wait_retry_after
from tenacity import retry_if_exception, stop_after_attempt, wait_exponential
from tenacity.wait import wait_base

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

logger = get_logger(__name__)

# What LiteLLM says a response cost, in US dollars (when it knows the model's price)
COST_HEADER = "x-litellm-response-cost"

# HTTP statuses worth retrying: timeouts, conflicts, rate limits and server errors
_RETRYABLE_STATUSES = {408, 409, 425, 429}


class BudgetRefused(HTTPStatusError):
    """LiteLLM refused a request because a budget is spent. Never retried, at any status: a 429 for a spent budget
    is not a rate limit, and waiting does not refill it. The run ends as `budget_exceeded` (limits.classify)."""


class CostMeter:
    """The sum of what LiteLLM reports each response cost (None: it reported nothing, so the cost is not known)."""

    def __init__(self) -> None:
        self.total: float | None = None

    async def on_response(self, response: Response) -> None:
        raw = response.headers.get(COST_HEADER)
        try:
            cost = float(raw) if raw is not None else None
        except ValueError:
            cost = None
        if cost is not None and cost >= 0:
            self.total = (self.total or 0.0) + cost


class _ErrorBodyTransport(AsyncBaseTransport):
    """Reads the body of an error response and turns a budget refusal into BudgetRefused, before the retrying
    transport around it sees the status. (Left unread, the body is lost when the retrying transport closes the
    response to raise, and a spent budget could not be told from a rate limit.)"""

    def __init__(self, wrapped: AsyncBaseTransport):
        self.wrapped = wrapped

    async def handle_async_request(self, request: Request) -> Response:
        response = await self.wrapped.handle_async_request(request)
        if response.status_code >= 400:
            response.request = request
            await response.aread()
            if limits.is_budget_text(response.text):
                await response.aclose()
                raise BudgetRefused(
                    f"LiteLLM refused the request: its budget is spent ({response.status_code})",
                    request=request,
                    response=response,
                )
        return response

    async def aclose(self) -> None:
        await self.wrapped.aclose()


# How much of LiteLLM's error message a run keeps, and what in it looks like a key (masked before it is kept)
_ERROR_DETAIL_CHARS = 500
_KEY_LIKE = re.compile(r"sk-[A-Za-z0-9_-]{8,}")


def error_detail(response: Response) -> str:
    """What LiteLLM said about an error response (its JSON `error.message`, else the body's text), on one line, cut to
    _ERROR_DETAIL_CHARS, with anything that looks like a key masked; "" without a readable body."""
    try:
        text = response.text
    except Exception:  # the body was never read (a stream): nothing to say
        return ""
    try:
        body = json.loads(text)
    except ValueError:
        body = None
    if isinstance(body, dict):
        error = body.get("error", body.get("detail"))
        if isinstance(error, dict):
            error = error.get("message", error)
        if error is not None:
            text = str(error)
    text = _KEY_LIKE.sub("sk-[redacted]", " ".join(text.split()))
    return text[:_ERROR_DETAIL_CHARS] + ("…" if len(text) > _ERROR_DETAIL_CHARS else "")


def _is_retryable(error: BaseException) -> bool:
    if isinstance(error, BudgetRefused) or not isinstance(error, HTTPStatusError):
        return False
    status = error.response.status_code
    return status in _RETRYABLE_STATUSES or status >= 500


def create_rate_limit_client(
    headers: dict[str, str] | None = None,
    *,
    cost_meter: CostMeter | None = None,
    wrapped: AsyncBaseTransport | None = None,
    wait: wait_base | None = None,
):
    """Create a client that respects Retry-After headers from rate limiting responses. A rate limit or a server error
    is retried (up to 10 attempts); a budget refusal from LiteLLM never is.

    Args:
        headers: Default headers sent with every request (e.g. LiteLLM auth).
        cost_meter: Adds up the cost LiteLLM reports for each response.
        wrapped: The transport underneath (tests pass a mock); default: a real one.
        wait: The wait between attempts (tests pass none); default: Retry-After, else exponential up to 60 s.
    """

    def validator(response):
        """Safely validate response."""
        try:
            # Check if response has a status_code attribute
            if hasattr(response, "status_code"):
                if response.status_code >= 400:
                    # raise_for_status's message names only the status: keep what LiteLLM said (an unsupported
                    # parameter, an unknown model, a bad key), so the run's error says why
                    detail = error_detail(response)
                    raise HTTPStatusError(
                        f"LiteLLM answered {response.status_code}" + (f": {detail}" if detail else ""),
                        request=response.request,
                        response=response,
                    )
            else:
                logger.warning("Response object has no status_code", response_type=type(response).__name__)
        except Exception as e:
            logger.warning("Response validator raised", error_type=type(e).__name__)
            # Only re-raise HTTP errors, not other exceptions
            if isinstance(e, HTTPStatusError):
                raise

    inner = _ErrorBodyTransport(wrapped or AsyncHTTPTransport())
    transport = AsyncTenacityTransport(
        config={
            # Only what waiting can fix: a refusal (bad key, no provider, bad request, spent budget) fails at once
            # instead of being retried for many minutes
            "retry": retry_if_exception(_is_retryable),
            "wait": wait
            or wait_retry_after(
                fallback_strategy=wait_exponential(multiplier=1, max=60),
                max_wait=300,  # Don't wait more than 5 minutes
            ),
            "stop": stop_after_attempt(10),
            "reraise": True,
        },
        wrapped=inner,
        validate_response=validator,
    )

    hooks: list[Callable[[Response], Awaitable[None] | None]] = [cost_meter.on_response] if cost_meter else []
    return AsyncClient(transport=transport, headers=headers, event_hooks={"response": hooks})


async def get_litellm_token():
    """Sets up the LiteLLM token."""

    litellm_token = None

    try:
        try:
            litellm_token = await litellm_startup()
        except RuntimeError as e:
            # Handle LiteLLM not being available gracefully
            if "LiteLLM API not available" in str(e):
                logger.warning("LiteLLM service is not available")
            else:
                logger.warning("LiteLLM initialization failed", error=type(e).__name__)
            return None
        except Exception as e:
            logger.warning("Unexpected error initializing LiteLLM", error=type(e).__name__)
            return None

        # Check available models if we have a token
        models = []
        if litellm_token:
            try:
                client = openai.OpenAI(
                    base_url=load_settings(LlmSettings).litellm_api_url,
                    api_key=litellm_token,
                    default_headers=litellm_auth_headers(litellm_token),
                )
                models = [model.id for model in client.models.list().data]
            except Exception as e:
                logger.exception("Error initializing OpenAI client for LiteLLM", error=type(e).__name__)
                return None

            if models:
                return litellm_token
            else:
                logger.warning("No models available: LLM finding triage disabled", available_models=models)
                return None
        else:
            logger.warning("No LiteLLM token available - LLM-based triage disabled")
            return None

    except Exception as e:
        logger.exception("Error initializing LiteLLM connection", error=type(e).__name__)
        return None
