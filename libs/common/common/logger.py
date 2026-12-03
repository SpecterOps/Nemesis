import logging
import sys
import warnings

import structlog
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


foreign_pre_chain: list[Processor] = [
    add_callsite_from_record,
    structlog.stdlib.add_log_level,
    structlog.processors.StackInfoRenderer(),
    structlog.processors.format_exc_info,
]

formatter = ProcessorFormatter(
    processor=structlog.dev.ConsoleRenderer(colors=True),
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
        # structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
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
