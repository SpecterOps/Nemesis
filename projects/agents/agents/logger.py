import logging
import os
from importlib.metadata import version

import colorlog
import structlog
from agents.settings import PhoenixSettings
from common.logger import format_exc_info_safely, redact_sensitive_fields
from common.settings import LoggingSettings, TracingSettings, cached_settings, load_settings
from common.tracing import SafeSpanExporter
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter as HTTPOTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor
from opentelemetry.semconv._incubating.attributes import service_attributes

WORKFLOW_RUNTIME_LOG_LEVEL = cached_settings(LoggingSettings).workflow_runtime_log_level
WORKFLOW_CLIENT_LOG_LEVEL = cached_settings(LoggingSettings).workflow_client_log_level


# Create a processor to add worker ID
def add_worker_id(logger, method_name, event_dict):
    try:
        import multiprocessing

        event_dict["worker_id"] = multiprocessing.current_process().name
    except (ImportError, AttributeError):
        event_dict["worker_id"] = "unknown"
    return event_dict


def configure_logging():
    logging_settings = load_settings(LoggingSettings)  # LOG_LEVEL, validated
    numeric_level = logging_settings.numeric_log_level

    # Set up colorlog handler
    handler = colorlog.StreamHandler()

    # Create a ProcessorFormatter for structlog that includes color formatting
    formatter = structlog.stdlib.ProcessorFormatter(
        # The exception arrives rendered without messages (format_exc_info_safely): print it as it is
        processor=structlog.dev.ConsoleRenderer(colors=True, exception_formatter=structlog.dev.plain_traceback),
        foreign_pre_chain=[
            structlog.stdlib.add_log_level,
            structlog.stdlib.add_logger_name,
            redact_sensitive_fields,
            format_exc_info_safely,
        ],
    )

    # Set the formatter once
    handler.setFormatter(formatter)

    # Configure root logger
    root_logger = logging.getLogger()
    # root_logger.setLevel(logging.DEBUG)
    root_logger.setLevel(numeric_level)

    # Clear any existing handlers to prevent double logging
    root_logger.handlers = []
    root_logger.addHandler(handler)

    # Configure specific loggers
    logging.getLogger("urllib3.connectionpool").setLevel(logging.WARN)
    logging.getLogger("asyncio").setLevel(logging.WARN)
    logging.getLogger("opentelemetry.sdk.trace").setLevel(logging.ERROR)
    logging.getLogger("httpx").setLevel(logging.WARN)
    logging.getLogger("httpcore").setLevel(logging.WARN)
    logging.getLogger("httpcore.connection").setLevel(logging.WARN)
    logging.getLogger("httpcore.http11").setLevel(logging.WARN)
    logging.getLogger("openai").setLevel(logging.WARN)
    logging.getLogger("openai._base_client").setLevel(logging.WARN)
    logging.getLogger("anthropic").setLevel(logging.WARN)
    logging.getLogger("websockets").setLevel(logging.WARN)
    logging.getLogger("websockets.client").setLevel(logging.WARN)
    logging.getLogger("gql").setLevel(logging.WARN)
    logging.getLogger("gql.transport").setLevel(logging.WARN)
    logging.getLogger("gql.transport.websockets").setLevel(logging.WARN)
    logging.getLogger("gql.dsl").setLevel(logging.WARN)

    # Configure structlog to use the same handler
    structlog.configure(
        processors=[
            structlog.stdlib.filter_by_level,
            # add_worker_id,
            structlog.stdlib.add_log_level,
            structlog.stdlib.PositionalArgumentsFormatter(),
            redact_sensitive_fields,
            format_exc_info_safely,
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=False,
    )

    return handler, formatter


def get_instance_id():
    hostname = load_settings(TracingSettings).hostname  # Docker: container ID, K8s: pod name
    pid = os.getpid()  # Uvicorn/Gunicorn worker PID
    return f"{hostname}-{pid}"


def get_tracer(tracer_name: str, otel_exporter_enabled: bool = True):
    """
    Initialize and return an OpenTelemetry tracer with the specified name.

    This function creates a TracerProvider with service metadata and configures
    trace export based on the NEMESIS_MONITORING environment variable. When monitoring
    is enabled, spans are exported to an OTLP endpoint (e.g., the collector). Otherwise,
    tracing is still active but spans are not exported.

    Args:
        tracer_name: The name to identify this tracer instance. This typically
                    corresponds to the module or service name.
        otel_exporter_enabled: Currently unused parameter. Export behavior is
                             controlled by the NEMESIS_MONITORING env var instead.

    Returns:
        A configured OpenTelemetry Tracer instance that can be used to create spans.

    Environment Variables:
        NEMESIS_MONITORING: Set to "enabled" to export traces to OTLP endpoint
        OTEL_EXPORTER_OTLP_TRACES_ENDPOINT_INSECURE: Set to "true" for insecure
                                                      connections (default: "true")
        HOSTNAME: Used to construct the service instance ID
    """

    resource = Resource.create(
        {
            service_attributes.SERVICE_NAME: "agents",
            service_attributes.SERVICE_NAMESPACE: "nemesis",
            service_attributes.SERVICE_VERSION: version("agents"),
            service_attributes.SERVICE_INSTANCE_ID: get_instance_id(),
        }
    )

    # Only setup OTLP exporter if monitoring is enabled
    tracing = load_settings(TracingSettings)
    if tracing.monitoring_enabled:
        otlp_exporter = OTLPSpanExporter(
            insecure=tracing.otel_exporter_otlp_traces_endpoint_insecure,
        )

        trace_provider = TracerProvider(resource=resource)
        span_processor = BatchSpanProcessor(SafeSpanExporter(otlp_exporter))
        trace_provider.add_span_processor(span_processor)
        trace.set_tracer_provider(trace_provider)
    else:
        trace_provider = TracerProvider(resource=resource)
        trace.set_tracer_provider(trace_provider)

    return trace_provider.get_tracer(tracer_name)


# Global storage for agent metadata
_agent_metadata = {}


def set_agent_metadata(agent_name: str, **kwargs):
    """Set metadata that will be added to the next agent span"""
    global _agent_metadata
    _agent_metadata = {"agent_name": agent_name, **kwargs}


def setup_phoenix_llm_tracing():
    """
    Setup Phoenix tracing ONLY for LLM calls - adds Phoenix exporter to existing tracer.
    """
    logger = structlog.get_logger(__name__)
    if load_settings(PhoenixSettings).phoenix_enabled:
        logger.info("Phoenix enabled, setting up LLM tracing")

        try:
            # Import Phoenix/OpenInference components
            import json

            from openinference.instrumentation.pydantic_ai import OpenInferenceSpanProcessor, is_openinference_span
            from openinference.semconv.trace import SpanAttributes
            from opentelemetry.trace import Span

            # Custom processor that enhances Pydantic AI spans with our metadata
            class CustomPydanticAIProcessor(OpenInferenceSpanProcessor):
                def on_start(self, span: Span, parent_context=None):
                    """Modify span when it starts"""
                    super().on_start(span, parent_context)

                    # Check if this is a Pydantic AI span
                    span_name = getattr(span, "name", None)
                    if isinstance(span_name, str) and "agent" in span_name.lower():
                        global _agent_metadata
                        if _agent_metadata:
                            # Update span name if agent_name provided
                            if "agent_name" in _agent_metadata:
                                span.update_name(_agent_metadata["agent_name"])
                                # Also set the AGENT_NAME attribute using OpenInference convention
                                span.set_attribute(SpanAttributes.AGENT_NAME, _agent_metadata["agent_name"])

                            # Ids only: the object, workflow or run the agent works on (never a path or name)
                            metadata = {
                                k: str(v) for k, v in _agent_metadata.items() if k.endswith("_id") and v is not None
                            }
                            if metadata:
                                span.set_attribute(SpanAttributes.METADATA, json.dumps(metadata))

            # Get the existing tracer provider (already set up for OTLP export)
            existing_provider = trace.get_tracer_provider()

            if not isinstance(existing_provider, TracerProvider):
                logger.warning("No existing TracerProvider found, Phoenix tracing not enabled")
                return False

            # Phoenix exporter using HTTP OTLP
            phoenix_endpoint = load_settings(PhoenixSettings).phoenix_endpoint
            # Phoenix gets models, timings, token counts and ids: no prompt, response or tool data (the agents
            # instrument with include_content=False, and SafeSpanExporter drops whatever else could carry it)
            phoenix_exporter = SafeSpanExporter(HTTPOTLPSpanExporter(endpoint=phoenix_endpoint))

            # Add our custom processor to enhance spans
            existing_provider.add_span_processor(CustomPydanticAIProcessor(span_filter=is_openinference_span))

            # Create a filtering processor that ONLY sends Pydantic AI spans to Phoenix
            class PhoenixLLMOnlyProcessor(SimpleSpanProcessor):
                """Only send Pydantic AI LLM spans to Phoenix, not healthchecks"""

                def on_end(self, span):
                    # Only export if this is a Pydantic AI span (has OpenInference attributes)
                    if is_openinference_span(span):
                        super().on_end(span)

            # Add Phoenix exporter with strict LLM-only filtering
            existing_provider.add_span_processor(PhoenixLLMOnlyProcessor(phoenix_exporter))

            logger.info("Phoenix LLM tracing with custom processor added", endpoint=phoenix_endpoint)

            logger.info("Phoenix LLM tracing successfully initialized")
            return True

        except ImportError as e:
            logger.exception(f"Failed to import Phoenix instrumentation: {type(e).__name__}")
            logger.exception("Make sure openinference-instrumentation-pydantic-ai is installed")
            return False
        except Exception as e:
            logger.exception("Failed to setup Phoenix tracing", error=type(e).__name__)
            return False

    else:
        logger.debug("Phoenix tracing disabled (PHOENIX_ENABLED not set to 'true')")
        return False
