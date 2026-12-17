"""OpenTelemetry tracing for Nemesis services.

Call setup_tracing(app, "<service>") once when the FastAPI app is created. With NEMESIS_MONITORING=enabled, spans
are exported over OTLP to OTEL_EXPORTER_OTLP_TRACES_ENDPOINT (default: the otel-collector service) and the app and
its clients are instrumented:
- FastAPI: each request continues the caller's trace (e.g. the Dapr sidecar's pub/sub delivery span)
- gRPC: trace context reaches the Dapr sidecar on every call, so scheduling a workflow or publishing an event joins
  the caller's trace
- asyncpg, psycopg, urllib3 (S3), aiohttp and httpx: database, object storage and HTTP calls get spans of their own
Otherwise spans are not recorded at all.

Spans carry no sensitive data (common.log_safety): every exporter is wrapped in SafeSpanExporter, which drops the
attributes that can hold it (URLs and query strings, SQL text, exception messages and stack traces, prompts and
responses, headers) and the status descriptions, so a trace keeps timings, routes, models, token counts and ids.
"""

import importlib.util
import os
from collections.abc import Mapping, Sequence
from importlib.metadata import PackageNotFoundError, version
from typing import Any
from uuid import UUID

from common.log_safety import is_sensitive_field
from common.settings import TracingSettings, load_settings
from fastapi import FastAPI
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import Event, ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SpanExporter, SpanExportResult
from opentelemetry.sdk.trace.sampling import ALWAYS_OFF
from opentelemetry.semconv._incubating.attributes import service_attributes

DEFAULT_OTLP_ENDPOINT = "http://otel-collector:4317"  # the collector's name in docker compose and in the Helm chart

# Polled endpoints that would only add noise traces
UNTRACED_URLS = "healthz,metrics,system/pool-stats"

# Span attributes that can carry data, whatever else they say: URLs (paths and query strings name files and
# projects), SQL text, exception text, headers, and an LLM call's messages, prompts, tool arguments and results
_DROPPED_ATTRIBUTES = frozenset(
    {
        "http.target",
        "http.url",
        "url.full",
        "url.path",
        "url.query",
        "http.user_agent",
        "user_agent.original",
        "db.statement",
        "db.query.text",
        "db.query.parameter",
        "exception.message",
        "error.message",
        "exception.stacktrace",
        "input.value",
        "output.value",
        "session.id",
        "user.id",
        "final_result",
        "tool_arguments",
        "tool_response",
        "pydantic_ai.all_messages",
        "all_messages_events",
        "logfire.json_schema",
    }
)
_DROPPED_PREFIXES = (
    "http.request.header.",
    "http.response.header.",
    "rpc.request.metadata.",
    "rpc.response.metadata.",
    "db.query.parameter.",
    "llm.input_messages",
    "llm.output_messages",
    "llm.prompts",
    "llm.prompt_template",
    "llm.tools",
    "gen_ai.input.",
    "gen_ai.output.",
    "gen_ai.prompt",
    "gen_ai.completion",
    "gen_ai.system_instructions",
    "gen_ai.tool.call.",
    "gen_ai.tool.definitions",
    "message.content",
    "tool.parameters",
)
# Counts whose names mention what they count ("llm.token_count.prompt", "gen_ai.usage.input_tokens")
_COUNT_MARKERS = ("token_count", "usage", "tokens")
# A longer string is content, whatever its attribute is called
MAX_ATTRIBUTE_TEXT = 256


def safe_span_attributes(attributes: Mapping[str, Any] | None) -> dict[str, Any]:
    """The attributes of a span or span event that may be exported: ids, counts, timings, routes, kinds."""
    kept: dict[str, Any] = {}
    for key, value in (attributes or {}).items():
        if key in _DROPPED_ATTRIBUTES or key.startswith(_DROPPED_PREFIXES):
            continue
        if not any(marker in key for marker in _COUNT_MARKERS) and is_sensitive_field(key):
            continue
        if isinstance(value, str) and len(value) > MAX_ATTRIBUTE_TEXT:
            continue
        kept[key] = value
    return kept


def safe_span(span: ReadableSpan) -> ReadableSpan:
    """A copy of SPAN with only the attributes safe_span_attributes keeps, on the span and its events, and no
    status description (an exception's text)."""
    status = span.status
    if status.description:
        status = trace.Status(status.status_code)
    return ReadableSpan(
        name=span.name,
        context=span.context,
        parent=span.parent,
        resource=span.resource,
        attributes=safe_span_attributes(span.attributes),
        events=[Event(event.name, safe_span_attributes(event.attributes), event.timestamp) for event in span.events],
        links=span.links,
        kind=span.kind,
        status=status,
        start_time=span.start_time,
        end_time=span.end_time,
        instrumentation_scope=span.instrumentation_scope,
    )


class SafeSpanExporter(SpanExporter):
    """Exports through EXPORTER the spans as safe_span leaves them."""

    def __init__(self, exporter: SpanExporter) -> None:
        self._exporter = exporter

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        return self._exporter.export([safe_span(span) for span in spans])

    def shutdown(self) -> None:
        self._exporter.shutdown()

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return self._exporter.force_flush(timeout_millis)


_tracer: trace.Tracer | None = None
_instrumented = False


def monitoring_enabled() -> bool:
    return load_settings(TracingSettings).monitoring_enabled


def get_instance_id() -> str:
    return f"{load_settings(TracingSettings).hostname}-{os.getpid()}"


def _service_version(service_name: str) -> str:
    try:
        return version(service_name)
    except PackageNotFoundError:
        return "unknown"


def _create_provider(service_name: str) -> TracerProvider:
    resource = Resource.create(
        {
            service_attributes.SERVICE_NAME: service_name,
            service_attributes.SERVICE_NAMESPACE: "nemesis",
            service_attributes.SERVICE_VERSION: _service_version(service_name),
            service_attributes.SERVICE_INSTANCE_ID: get_instance_id(),
        }
    )
    if not monitoring_enabled():
        # Nothing would be exported, so don't record spans (non-recording spans are nearly free)
        return TracerProvider(resource=resource, sampler=ALWAYS_OFF)

    provider = TracerProvider(resource=resource)
    settings = load_settings(TracingSettings)
    exporter = OTLPSpanExporter(
        endpoint=settings.otel_exporter_otlp_traces_endpoint,
        insecure=settings.otel_exporter_otlp_traces_endpoint_insecure,
    )
    provider.add_span_processor(BatchSpanProcessor(SafeSpanExporter(exporter)))
    return provider


def get_tracer() -> trace.Tracer:
    """The service tracer (non-recording until setup_tracing has run)."""
    return _tracer or trace.get_tracer("nemesis")


def setup_tracing(app: FastAPI, service_name: str, *, databases: bool = True) -> None:
    """Install the tracer provider and, with monitoring enabled, instrument the app and client libraries (once).

    Call when the app is created: before any gRPC channel is opened (Dapr and workflow clients), since the gRPC
    instrumentation only covers channels created after it. ``databases=False`` leaves the PostgreSQL drivers alone: a
    service without database access (the archive worker) never imports them, as instrumenting them would.
    """
    global _tracer, _instrumented

    if _tracer is None:
        provider = _create_provider(service_name)
        trace.set_tracer_provider(provider)
        _tracer = provider.get_tracer(service_name)
    if _instrumented or not monitoring_enabled():
        return

    from opentelemetry.instrumentation.aiohttp_client import AioHttpClientInstrumentor
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
    from opentelemetry.instrumentation.grpc import GrpcAioInstrumentorClient, GrpcInstrumentorClient
    from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor
    from opentelemetry.instrumentation.urllib3 import URLLib3Instrumentor

    FastAPIInstrumentor.instrument_app(app, excluded_urls=UNTRACED_URLS, exclude_spans=["receive", "send"])
    instrumentors: list[Any] = [
        GrpcInstrumentorClient(),
        GrpcAioInstrumentorClient(),
        URLLib3Instrumentor(),  # S3 (minio)
        AioHttpClientInstrumentor(),
    ]
    # Not every service ships httpx (the archive worker doesn't); its instrumentor logs an error when it is missing
    if importlib.util.find_spec("httpx") is not None:
        instrumentors.append(HTTPXClientInstrumentor())
    if databases:
        # Importing these instrumentations imports asyncpg and psycopg
        from opentelemetry.instrumentation.asyncpg import AsyncPGInstrumentor
        from opentelemetry.instrumentation.psycopg import PsycopgInstrumentor

        instrumentors += [AsyncPGInstrumentor(), PsycopgInstrumentor()]
    for instrumentor in instrumentors:
        if not instrumentor.is_instrumented_by_opentelemetry:  # the Dapr workflow SDK instruments sync gRPC itself
            instrumentor.instrument()
    _instrumented = True


def set_object_id_attribute(span: trace.Span, object_id: UUID, key: str = "object_id") -> None:
    """Record an object ID on a span (OpenTelemetry attributes must be primitive types)."""
    span.set_attribute(key, str(object_id))
