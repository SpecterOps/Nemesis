"""Keeping sensitive data out of logs and traces (dependency-free).

Logs, traces and metrics may be kept as long as operators like, so they must not hold file names, paths, host, user
or domain names, project names, file content, extracted text, findings, secrets or credentials. UUIDs (object,
project, workflow, user ids) are not sensitive and are what gets logged; a project is named by its id.

The exception is the debug level: LOG_LEVEL=DEBUG is for development only, so a debug log call may hold sensitive
data and is neither redacted nor checked.

- ``is_sensitive_field``: whether a field name (a log keyword, a span attribute) holds such data. The log setup
  (common.logger) redacts these fields from every event, and libs/common/tests/test_log_call_sites.py fails the build
  when a log or span call passes one.
- ``format_exception_safely``: a traceback without exception messages (which can carry a path or content): where
  the error was raised and its class, nothing else.
- ``safe_url_path``: a request path without its query string, and with a project segment that isn't an id replaced,
  for access logs.
- ``mask``: the first two characters of a value, for the rare log line that must tell two values apart.
"""

import re
import traceback

REDACTED = "[redacted]"

# Field names that hold sensitive data, matched case-insensitively against a whole name or its last part
SENSITIVE_NAMES = frozenset(
    {
        # files and where they came from
        "filename",
        "file_name",
        "filenames",
        "file_names",
        "basename",
        "path",
        "paths",
        "filepath",
        "file_path",
        "file_paths",
        "dirname",
        "directory",
        "originating_path",
        "source",
        "url",
        "uri",
        # projects are named by id
        "project",
        "project_name",
        "projects",
        "project_names",
        # people and machines from collected data
        "username",
        "user_name",
        "usernames",
        "hostname",
        "host_name",
        "computer_name",
        "machine_name",
        "domain",
        "domain_name",
        "sid",
        "email",
        "display_name",
        # content
        "content",
        "contents",
        "text",
        "plaintext",
        "extracted_text",
        "body",
        "data",
        "raw",
        "line",
        "lines",
        "snippet",
        "match",
        "matches",
        "finding",
        "findings",
        "finding_name",
        "summary",
        "prompt",
        "prompts",
        "response",
        "completion",
        "question",
        "answer",
        "messages",
        "query",
        "sql",
        "file_enriched",
        "enrichment",
        "results",
        "result",
        "workflow_input",
        "payload",
        # secrets
        "secret",
        "secrets",
        "password",
        "passwords",
        "passwd",
        "token",
        "tokens",
        "api_key",
        "apikey",
        "credential",
        "credentials",
        "cookie",
        "cookies",
        "masterkey",
        "master_key",
        "private_key",
        "plaintext_password",
        "hash",
    }
)
SENSITIVE_SUFFIXES = (
    "_path",
    "_paths",
    "_filename",
    "_file_name",
    "_dir",
    "_content",
    "_text",
    "_password",
    "_secret",
    "_token",
    "_prompt",
    "_username",
    "_hostname",
    "_url",
)
# Names that end like this are ids, counts or kinds, whatever they start with
_SAFE_SUFFIXES = ("_id", "_ids", "_count", "_type", "_kind", "_len", "_size", "_class")


def is_sensitive_field(name: str) -> bool:
    """Whether a field called NAME (a log keyword, a variable, a span attribute such as ``file.name``) holds data
    that must not be logged."""
    lowered = name.lower().lstrip("_")
    if "." in lowered:  # span attributes: file.name, url.full, db.statement
        parts = [part for part in lowered.split(".") if part]
        pairs = [f"{a}_{b}" for a, b in zip(parts, parts[1:], strict=False)]
        return any(is_sensitive_field(part) for part in parts + pairs)
    if lowered.endswith(_SAFE_SUFFIXES) or lowered in {"id", "ids"}:
        return False
    return lowered in SENSITIVE_NAMES or lowered.endswith(SENSITIVE_SUFFIXES)


def exception_class(error: BaseException) -> str:
    """The exception's class, the part of an error that is always safe to log."""
    return type(error).__name__


def format_exception_safely(error: BaseException) -> str:
    """ERROR's traceback, causes included, with every exception message left out: the frames (code locations and
    the code on those lines) and the exception classes only."""
    parts: list[str] = []
    seen: set[int] = set()

    def walk(exc: BaseException) -> None:
        seen.add(id(exc))
        cause = exc.__cause__
        context = None if exc.__suppress_context__ else exc.__context__
        if cause is not None and id(cause) not in seen:
            walk(cause)
            parts.append("\nThe above exception was the direct cause of the following exception:\n\n")
        elif context is not None and id(context) not in seen:
            walk(context)
            parts.append("\nDuring handling of the above exception, another exception occurred:\n\n")
        if exc.__traceback__ is not None:
            parts.append("Traceback (most recent call last):\n")
            parts.extend(traceback.format_list(traceback.extract_tb(exc.__traceback__)))
        kind = type(exc)
        name = (
            kind.__qualname__
            if kind.__module__ in {"builtins", "__main__"}
            else f"{kind.__module__}.{kind.__qualname__}"
        )
        if isinstance(exc, BaseExceptionGroup):
            name += f" ({', '.join(type(e).__name__ for e in exc.exceptions)})"
        parts.append(f"{name} (message not logged)\n")

    walk(error)
    return "".join(parts).rstrip("\n")


# A /projects/ segment that isn't a project id (a UUID) may be a project's name
_PROJECT_SEGMENT = re.compile(
    r"(/projects/)(?![0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?:[/?#]|$))[^/?#]+"
)


def safe_url_path(path: str) -> str:
    """A request path fit for an access log: no query string (it can carry a file name) and no project name
    (``/projects/<id>/...`` stays; any other ``/projects/<segment>/...`` becomes ``/projects/{project}/...``)."""
    return _PROJECT_SEGMENT.sub(r"\1{project}", path.split("?", 1)[0].split("#", 1)[0])


def mask(value: object) -> str:
    """Show only the first two characters followed by a fixed ten-character mask.

    Structured payloads are masked as a whole so nested secrets stay hidden.
    Only use the returned value for logging; retain the original for processing.
    """
    return str(value)[:2].ljust(2, "*") + "*" * 10
