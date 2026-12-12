"""What the log setup and the span exporter leave out (common.log_safety, common.logger, common.tracing)."""

import io
import logging
from unittest.mock import MagicMock

import structlog
from common import logger as common_logger
from common.log_safety import format_exception_safely, is_sensitive_field, safe_url_path
from common.logger import AccessLogFilter, format_exc_info_safely, redact_sensitive_fields
from common.tracing import SafeSpanExporter, safe_span, safe_span_attributes
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExportResult
from opentelemetry.trace import Status, StatusCode

# Built at run time: a traceback shows the source lines it passes through, which must not hold the values themselves
SECRET_PATH = "/".join(("", "home", "victim", "Desktop", "passwords.kdbx"))
SECRET = "".join(("hun", "ter2"))


class TestSensitiveFields:
    def test_names_that_hold_data(self):
        for name in ("file_name", "path", "originating_path", "project", "username", "file.name", "url.full", "body"):
            assert is_sensitive_field(name), name

    def test_ids_counts_and_kinds_are_not(self):
        for name in ("object_id", "project_id", "workflow_id", "file_count", "error", "status", "module", "id"):
            assert not is_sensitive_field(name), name


class TestRedaction:
    def test_sensitive_fields_are_redacted_and_ids_kept(self):
        event = redact_sensitive_fields(
            None, "info", {"event": "opened", "file_path": SECRET_PATH, "project": "acme", "object_id": "1"}
        )
        assert event == {"event": "opened", "file_path": "[redacted]", "project": "[redacted]", "object_id": "1"}

    def test_debug_events_are_not_redacted(self):
        event = {"event": "opened", "level": "debug", "file_path": SECRET_PATH}
        assert redact_sensitive_fields(None, "debug", dict(event)) == event
        assert redact_sensitive_fields(None, "info", {**event, "level": "info"})["file_path"] == "[redacted]"

    def test_the_event_and_bookkeeping_fields_are_left_alone(self):
        event = {"event": "x", "logger": "a.b", "level": "info", "exc_info": True}
        assert redact_sensitive_fields(None, "info", dict(event)) == event


def _raise_with_cause():
    try:
        open(SECRET_PATH)  # noqa: SIM115, PTH123  # the message carries the path
    except OSError as e:
        raise ValueError(f"could not read {SECRET_PATH}: secret={SECRET}") from e


class TestTracebacks:
    def test_messages_are_left_out_of_every_exception_in_the_chain(self):
        try:
            _raise_with_cause()
        except ValueError as e:
            text = format_exception_safely(e)
        assert SECRET_PATH not in text and SECRET not in text
        assert "FileNotFoundError (message not logged)" in text
        assert "ValueError (message not logged)" in text
        assert "direct cause" in text
        assert "_raise_with_cause" in text  # where it happened is kept

    def test_exception_groups_name_their_members(self):
        try:
            raise ExceptionGroup(SECRET_PATH, [KeyError(SECRET_PATH), OSError(SECRET_PATH)])
        except ExceptionGroup as e:
            text = format_exception_safely(e)
        assert SECRET_PATH not in text and "(KeyError, OSError)" in text

    def test_logger_exception_renders_without_the_message(self):
        try:
            _raise_with_cause()
        except ValueError:
            event = format_exc_info_safely(None, "error", {"event": "failed", "exc_info": True})
        assert SECRET_PATH not in event["exception"] and SECRET not in event["exception"]

    def test_a_structlog_logger_writes_no_message(self):
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.setFormatter(
            structlog.stdlib.ProcessorFormatter(
                processor=structlog.dev.ConsoleRenderer(colors=False),
                foreign_pre_chain=[redact_sensitive_fields, format_exc_info_safely],
            )
        )
        stdlib = logging.getLogger("test_log_safety.foreign")
        stdlib.handlers[:] = [handler]
        stdlib.propagate = False
        try:
            _raise_with_cause()
        except ValueError:
            stdlib.exception("library failure")
        assert SECRET_PATH not in stream.getvalue() and "library failure" in stream.getvalue()

    def test_the_services_formatter_prints_the_safe_traceback_without_warning(self, recwarn):
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.setFormatter(common_logger.formatter)
        stdlib = logging.getLogger("test_log_safety.services")
        stdlib.handlers[:] = [handler]
        stdlib.propagate = False
        try:
            _raise_with_cause()
        except ValueError:
            stdlib.exception("library failure")
        assert SECRET_PATH not in stream.getvalue() and "ValueError (message not logged)" in stream.getvalue()
        assert not [w for w in recwarn if "format_exc_info" in str(w.message)]


class TestAccessLog:
    def test_query_strings_and_project_names_leave_paths(self):
        assert safe_url_path("/api/files/1?name=passwords.kdbx") == "/api/files/1"
        assert safe_url_path("/api/projects/acme-corp/grants/2") == "/api/projects/{project}/grants/2"
        assert safe_url_path("/api/projects/acme") == "/api/projects/{project}"
        pid = "0f6c1a2e-3b4d-4e5f-8a9b-0c1d2e3f4a5b"
        assert safe_url_path(f"/api/projects/{pid}/grants/2?x=1") == f"/api/projects/{pid}/grants/2"
        assert safe_url_path(f"/api/projects/{pid}x/grants") == "/api/projects/{project}/grants"

    def test_uvicorn_records_are_rewritten(self):
        record = logging.LogRecord(
            "uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d',
            ("10.0.0.1:5", "GET", "/api/projects/acme/files?name=secret.txt", "1.1", 200), None,
        )  # fmt: skip
        assert AccessLogFilter().filter(record)
        assert record.getMessage() == '10.0.0.1:5 - "GET /api/projects/{project}/files HTTP/1.1" 200'


class TestSpans:
    def test_attributes_keep_ids_counts_and_routes(self):
        kept = safe_span_attributes(
            {
                "nemesis.object_id": "1",
                "http.route": "/projects/{project_id}/grants",
                "http.method": "GET",
                "llm.token_count.prompt": 12,
                "gen_ai.usage.input_tokens": 12,
                "llm.model_name": "default",
            }
        )
        assert set(kept) == {
            "nemesis.object_id",
            "http.route",
            "http.method",
            "llm.token_count.prompt",
            "gen_ai.usage.input_tokens",
            "llm.model_name",
        }

    def test_attributes_that_carry_data_are_dropped(self):
        assert (
            safe_span_attributes(
                {
                    "http.target": "/api/files/1?name=x",
                    "url.full": "https://n/api/projects/acme",
                    "db.statement": "SELECT 'secret'",
                    "exception.message": SECRET_PATH,
                    "exception.stacktrace": SECRET_PATH,
                    "input.value": "prompt",
                    "output.value": "answer",
                    "llm.input_messages.0.message.content": "prompt",
                    "gen_ai.input.messages": "[]",
                    "pydantic_ai.all_messages": "[]",
                    "file.name": "x",
                    "nemesis.note": "x" * 300,
                }
            )
            == {}
        )

    def test_exported_spans_lose_data_on_events_and_status(self):
        exported = []
        exporter = MagicMock()
        exporter.export.side_effect = lambda spans: exported.extend(spans) or SpanExportResult.SUCCESS
        provider = TracerProvider()
        provider.add_span_processor(SimpleSpanProcessor(SafeSpanExporter(exporter)))
        with provider.get_tracer("t").start_as_current_span("work") as span:
            span.set_attribute("nemesis.object_id", "1")
            span.set_attribute("http.url", "https://n/x?name=secret")
            span.record_exception(ValueError(SECRET_PATH))
            span.set_status(Status(StatusCode.ERROR, f"ValueError: {SECRET_PATH}"))
        (out,) = exported
        assert dict(out.attributes) == {"nemesis.object_id": "1"}
        (event,) = out.events
        assert dict(event.attributes) == {"exception.type": "ValueError", "exception.escaped": "False"}
        assert out.status.status_code is StatusCode.ERROR and not out.status.description
        assert out.name == "work" and out.context == span.get_span_context()

    def test_safe_span_keeps_a_span_without_data_as_it_is(self):
        provider = TracerProvider()
        with provider.get_tracer("t").start_as_current_span("idle") as span:
            span.set_attribute("count", 2)
        copy = safe_span(span)  # ty: ignore[invalid-argument-type]
        assert dict(copy.attributes) == {"count": 2} and copy.start_time == span.start_time
