import logging
import sys
import warnings

import structlog
from common.log_safety import REDACTED, format_exception_safely, is_sensitive_field, safe_url_path
from common.settings import LoggingSettings, cached_settings
from structlog.stdlib import ProcessorFormatter
from structlog.typing import EventDict, Processor

# Ignore DeprecationWarnings from third-party packages (site-packages)
warnings.filterwarnings("ignore", category=DeprecationWarning, module=r".*site-packages.*")

# LOG_LEVEL, WORKFLOW_RUNTIME_LOG_LEVEL, WORKFLOW_CLIENT_LOG_LEVEL (common.settings.LoggingSettings): a bad value
# stops the service at startup, naming the variable
_logging_settings = cached_settings(LoggingSettings)
LOG_LEVEL = _logging_settings.log_level
NUMERIC_LEVEL = _logging_settings.numeric_log_level

WORKFLOW_RUNTIME_LOG_LEVEL = _logging_settings.workflow_runtime_log_level
WORKFLOW_CLIENT_LOG_LEVEL = _logging_settings.workflow_client_log_level


def add_callsite_from_record(_logger: logging.Logger, _method_name: str, event_dict: EventDict) -> EventDict:
    record = event_dict.get("_record")
    if record is not None:
        event_dict.setdefault("logger", record.name)
        event_dict.setdefault("module", record.module)
        event_dict.setdefault("func", record.funcName)
        event_dict.setdefault("line", record.lineno)
    return event_dict


# Fields every event keeps, whatever their name
_EVENT_FIELDS = frozenset({"event", "level", "logger", "module", "func", "line", "exc_info", "stack_info", "_record"})
_EVENT_FIELDS |= {"_from_structlog", "timestamp", "exception", "stack"}


def redact_sensitive_fields(_logger: object, _method_name: str, event_dict: EventDict) -> EventDict:
    """Replace the value of every field whose name says it holds sensitive data (common.log_safety): a log call
    that passes path=, file_name=, project= ... writes "[redacted]" instead. The build also refuses such calls
    (libs/common/tests/test_log_call_sites.py); this catches the ones it can't see.

    Debug events are left as they are: LOG_LEVEL=DEBUG is for development only and may show sensitive data."""
    if event_dict.get("level") == "debug":
        return event_dict
    for key in list(event_dict):
        if key not in _EVENT_FIELDS and is_sensitive_field(key):
            event_dict[key] = REDACTED
    return event_dict


def _render_exception_safely(exc_info: tuple) -> str:
    """Tracebacks without exception messages, which can carry a path or file content (common.log_safety)."""
    return format_exception_safely(exc_info[1])


# exc_info / logger.exception(): the traceback is rendered without exception messages
format_exc_info_safely = structlog.processors.ExceptionRenderer(_render_exception_safely)


class AccessLogFilter(logging.Filter):
    """uvicorn's access log (on in development) without query strings or project names in request paths."""

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) >= 3 and isinstance(args[2], str):
            record.args = (*args[:2], safe_url_path(args[2]), *args[3:])
        return True


logging.getLogger("uvicorn.access").addFilter(AccessLogFilter())

foreign_pre_chain: list[Processor] = [
    add_callsite_from_record,
    structlog.stdlib.add_log_level,
    redact_sensitive_fields,
    structlog.processors.StackInfoRenderer(),
    format_exc_info_safely,
]

formatter = ProcessorFormatter(
    # The exception arrives rendered without messages (format_exc_info_safely): print it as it is
    processor=structlog.dev.ConsoleRenderer(colors=True, exception_formatter=structlog.dev.plain_traceback),
    foreign_pre_chain=foreign_pre_chain,
)

handler = logging.StreamHandler(stream=sys.stdout)
handler.setFormatter(formatter)

root = logging.getLogger()
root.handlers[:] = [handler]
root.setLevel("WARNING")
logging.captureWarnings(True)

# structlog -> hand off to ProcessorFormatter (no direct rendering here)
structlog.configure(
    processors=[
        structlog.stdlib.filter_by_level,
        structlog.stdlib.add_logger_name,  # adds "logger" for your own logs
        structlog.stdlib.add_log_level,
        structlog.stdlib.PositionalArgumentsFormatter(),
        redact_sensitive_fields,
        # structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.StackInfoRenderer(),
        format_exc_info_safely,
        structlog.processors.UnicodeDecoder(),
        ProcessorFormatter.wrap_for_formatter,  # defer final render
    ],
    context_class=dict,
    logger_factory=structlog.stdlib.LoggerFactory(),
    wrapper_class=structlog.stdlib.BoundLogger,
    cache_logger_on_first_use=True,
)


def get_logger(name: str | None = None) -> structlog.stdlib.BoundLogger:
    logging.getLogger(name).setLevel(LOG_LEVEL)
    return structlog.get_logger(name)
