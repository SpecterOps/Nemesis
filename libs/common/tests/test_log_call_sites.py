"""Logs and traces carry no sensitive data: every log call and span attribute in the Python services names ids only.

Logs, traces and metrics may be kept as long as operators like, so they must not hold file names, paths, host, user
or domain names, project names, file content, extracted text, findings, secrets or credentials. UUIDs (object,
project, workflow, user ids) are not sensitive and are what gets logged; a project is named by its id.

This test reads the source of every service and shared library (not their tests) and fails on a log call
(logger.info(...), logging.error(...), print(...) in a service) or a span call (set_attribute, set_attributes,
add_event, start_as_current_span / start_span attributes) that:
- passes a keyword whose name is a sensitive field (file_name=, path=, project=, username=, ...);
- formats a value whose name is one (f"{file_path}", "%s" % filename, file_enriched["path"], obj.file_name);
- formats a caught exception (f"{e}", str(e), error=e): its message may carry a path or content. Log
  type(e).__name__ and the ids instead; a traceback (logger.exception, exc_info=True) is fine, since common.logger
  drops exception messages from it;
- dumps a whole object (model_dump(), json.dumps(...), vars(...), __dict__).

Debug calls (logger.debug(...)) are not checked: LOG_LEVEL=DEBUG is for development only and may show sensitive data.

Run this file as a script to list every offending call site:
    cd libs/common && uv run python tests/test_log_call_sites.py
"""

import ast
import re
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from common.log_safety import is_sensitive_field

REPO = Path(__file__).resolve().parents[3]
ROOTS = ("libs", "projects")
SKIP_PARTS = {"tests", "test", ".venv", "node_modules", "__pycache__", "build", "dist", "frontend"}

# Not "debug": the debug level is for development only and may show sensitive data
LOG_METHODS = {"info", "warning", "warn", "error", "exception", "critical", "fatal", "log", "msg"}
# The receiver of a log call: logger, log, self.logger, logging, structlog's bound loggers
LOGGER_NAME = re.compile(r"(?i)^_?(log|logger|logging|structlog|bound_logger|bound_log|.*_logger|.*_log)$")
SPAN_METHODS = {"set_attribute", "set_attributes", "add_event", "start_as_current_span", "start_span"}

DUMP_CALLS = {"model_dump", "model_dump_json", "dict", "json", "dumps", "vars", "pformat", "to_dict", "asdict"}

# Reviewed exceptions: "<path relative to the repo>:<function>" -> why it may log what it logs
ALLOWLIST: dict[str, str] = {
    "libs/common/common/data_issues.py:log_data_issue": "passes on its caller's detail after dropping every field "
    "is_sensitive_field names (tests/test_data_issues.py)",
    "libs/file_enrichment_modules/file_enrichment_modules/yara/clean_yara_rules.py:clean_yara_rules": "a command-line "
    "tool for rule sets, never run by a service: prints rule file paths to the person running it",
    "libs/file_enrichment_modules/file_enrichment_modules/yara/clean_yara_rules.py:main": "the same tool's entry point",
    "projects/agents/agents/logger.py:on_start": "the agent run's metadata, filtered to *_id keys just before",
}

# Services print to their logs; the CLI and its tools print to the person running them
PRINT_ALLOWED_UNDER = ("projects/cli/",)


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    function: str
    reason: str

    def __str__(self) -> str:
        return f"{self.path}:{self.line} in {self.function}(): {self.reason}"


def _sensitive(name: str) -> bool:
    return "." not in name and is_sensitive_field(name)


def _receiver_name(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Call):  # structlog.get_logger().info(...), logger.bind(...).info(...)
        return _receiver_name(node.func)
    return None


def _is_log_call(node: ast.Call) -> bool:
    func = node.func
    if not isinstance(func, ast.Attribute) or func.attr not in LOG_METHODS:
        return False
    receiver = func.value
    if isinstance(receiver, ast.Call) and isinstance(receiver.func, ast.Attribute):
        if receiver.func.attr in {"bind", "new", "opt"}:  # logger.bind(...).info(...)
            receiver = receiver.func.value
        elif receiver.func.attr in {"get_logger", "getLogger"}:
            return True
    name = _receiver_name(receiver)
    return name is not None and bool(LOGGER_NAME.match(name))


def _is_bind_call(node: ast.Call) -> bool:
    return isinstance(node.func, ast.Attribute) and node.func.attr in {"bind", "new"} and _is_log_receiver(node.func)


def _is_log_receiver(func: ast.Attribute) -> bool:
    name = _receiver_name(func.value)
    return name is not None and bool(LOGGER_NAME.match(name))


def _is_span_call(node: ast.Call) -> bool:
    return isinstance(node.func, ast.Attribute) and node.func.attr in SPAN_METHODS


def _is_print(node: ast.Call) -> bool:
    return isinstance(node.func, ast.Name) and node.func.id == "print"


class _Scanner(ast.NodeVisitor):
    def __init__(self, path: str) -> None:
        self.path = path
        self.findings: list[Finding] = []
        self._functions: list[str] = ["<module>"]
        self._exceptions: list[set[str]] = [set()]

    # scopes -------------------------------------------------------------------------------------------------

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self._functions.append(node.name)
        self._exceptions.append(set())
        self.generic_visit(node)
        self._exceptions.pop()
        self._functions.pop()

    visit_FunctionDef = _visit_function
    visit_AsyncFunctionDef = _visit_function

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.name:
            self._exceptions[-1].add(node.name)
        self.generic_visit(node)

    # calls --------------------------------------------------------------------------------------------------

    def visit_Call(self, node: ast.Call) -> None:
        if _is_log_call(node) or _is_bind_call(node):
            self._check_arguments(node, "log call")
        elif _is_span_call(node):
            self._check_span(node)
        elif _is_print(node) and not self.path.startswith(PRINT_ALLOWED_UNDER):
            self._check_arguments(node, "print")
        self.generic_visit(node)

    def _report(self, node: ast.AST, reason: str) -> None:
        function = self._functions[-1]
        if f"{self.path}:{function}" in ALLOWLIST:
            return
        self.findings.append(Finding(self.path, getattr(node, "lineno", 0), function, reason))

    def _check_arguments(self, node: ast.Call, what: str) -> None:
        for keyword in node.keywords:
            if keyword.arg is None:
                self._report(node, f"{what} passes **{ast.unparse(keyword.value)}")
                continue
            if keyword.arg in {"exc_info", "stack_info", "stacklevel", "extra"}:
                continue
            if _sensitive(keyword.arg):
                self._report(node, f"{what} keyword {keyword.arg}=")
            self._check_value(keyword.value, node, what)
        for arg in node.args:
            self._check_value(arg, node, what)

    def _check_span(self, node: ast.Call) -> None:
        method = node.func.attr  # ty: ignore[unresolved-attribute]
        if method == "set_attribute" and node.args:
            key = node.args[0]
            if isinstance(key, ast.Constant) and isinstance(key.value, str) and _attribute_sensitive(key.value):
                self._report(node, f"span attribute {key.value!r}")
            for arg in node.args[1:]:
                self._check_value(arg, node, "span attribute")
            return
        attributes: list[ast.expr] = []
        if method == "set_attributes" and node.args:
            attributes.append(node.args[0])
        attributes += [k.value for k in node.keywords if k.arg == "attributes"]
        if method == "add_event" and len(node.args) > 1:
            attributes.append(node.args[1])
        for value in attributes:
            if isinstance(value, ast.Dict):
                for key, item in zip(value.keys, value.values, strict=True):
                    if isinstance(key, ast.Constant) and isinstance(key.value, str) and _attribute_sensitive(key.value):
                        self._report(node, f"span attribute {key.value!r}")
                    self._check_value(item, node, "span attribute")
            else:
                self._check_value(value, node, "span attributes")
        if method in {"start_as_current_span", "start_span"} and node.args:
            self._check_value(node.args[0], node, "span name")

    def _check_value(self, value: ast.expr, node: ast.Call, what: str) -> None:
        for sub in _formatted_values(value):
            reason = self._value_problem(sub)
            if reason:
                self._report(node, f"{what} formats {reason}")

    def _value_problem(self, value: ast.expr) -> str | None:
        exceptions = set().union(*self._exceptions)
        if isinstance(value, ast.Name):
            if value.id in exceptions:
                return f"exception text ({value.id})"
            if _sensitive(value.id):
                return value.id
        elif isinstance(value, ast.Attribute):
            if value.attr in {"__name__", "__qualname__"}:
                return None
            if value.attr == "__dict__":
                return "a whole object (__dict__)"
            if isinstance(value.value, ast.Name) and value.value.id in exceptions and value.attr in {"args", "message"}:
                return f"exception text ({ast.unparse(value)})"
            if _sensitive(value.attr):
                return ast.unparse(value)
        elif isinstance(value, ast.Subscript):
            key = value.slice
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                return ast.unparse(value) if _sensitive(key.value) else None
            return self._value_problem(value.value)  # str(e)[:200], path[-40:]
        elif isinstance(value, ast.Call):
            func = value.func
            name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ""
            if name in DUMP_CALLS:
                return f"a whole object ({ast.unparse(value)[:60]})"
            if name in {"str", "repr", "format"} and value.args:
                return self._value_problem(value.args[0])
            if name == "get" and value.args:  # d.get("path")
                key = value.args[0]
                if isinstance(key, ast.Constant) and isinstance(key.value, str) and _sensitive(key.value):
                    return ast.unparse(value)
        return None

    def report(self) -> list[Finding]:
        return self.findings


def _attribute_sensitive(key: str) -> bool:
    """A span attribute key: dotted (OpenTelemetry style) or plain."""
    return is_sensitive_field(key)


def _formatted_values(value: ast.expr) -> Iterator[ast.expr]:
    """The values that end up in the text: f-string parts, %-format and .format() arguments, concatenations,
    containers; the value itself otherwise."""
    if isinstance(value, ast.JoinedStr):
        for part in value.values:
            if isinstance(part, ast.FormattedValue):
                yield from _formatted_values(part.value)
    elif isinstance(value, ast.BinOp):
        yield from _formatted_values(value.left)
        yield from _formatted_values(value.right)
    elif isinstance(value, ast.Tuple | ast.List | ast.Set):
        for item in value.elts:
            yield from _formatted_values(item)
    elif isinstance(value, ast.Dict):
        for item in value.values:
            yield from _formatted_values(item)
    elif isinstance(value, ast.IfExp):
        yield from _formatted_values(value.body)
        yield from _formatted_values(value.orelse)
    elif isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.func.attr == "format":
        for arg in value.args:
            yield from _formatted_values(arg)
        for keyword in value.keywords:
            yield from _formatted_values(keyword.value)
    elif isinstance(value, ast.Constant):
        return
    else:
        yield value


def source_files() -> Iterator[Path]:
    for root in ROOTS:
        for path in sorted((REPO / root).rglob("*.py")):
            if SKIP_PARTS.isdisjoint(path.relative_to(REPO).parts):
                yield path


def scan_source(source: str, path: str) -> list[Finding]:
    scanner = _Scanner(path)
    scanner.visit(ast.parse(source, filename=path))
    return scanner.report()


def scan() -> list[Finding]:
    findings: list[Finding] = []
    for path in source_files():
        findings += scan_source(path.read_text(encoding="utf-8"), str(path.relative_to(REPO)))
    return findings


# --- tests --------------------------------------------------------------------------------------------------


def test_no_log_or_span_call_names_sensitive_data():
    findings = scan()
    assert not findings, (
        f"{len(findings)} log/span call(s) may write sensitive data (log ids and type(e).__name__ instead; a "
        "reviewed exception goes in ALLOWLIST):\n" + "\n".join(map(str, findings))
    )


def test_the_allowlist_has_no_stale_entries():
    functions = set()
    for path in source_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        rel = str(path.relative_to(REPO))
        functions |= {
            f"{rel}:{n.name}" for n in ast.walk(tree) if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)
        }
    assert set(ALLOWLIST) <= functions


def test_the_scanner_finds_what_it_must():
    source = """
import logging
logger = logging.getLogger(__name__)
def f(file_path, project, obj, d, span):
    logger.info("x", path=file_path)
    logger.info(f"opened {file_path}")
    logger.warning("%s", obj.file_name)
    logger.error("in %s", project)
    logger.info(f"input {d.model_dump()}")
    logger.info("x", **d)
    print(f"saved {d['path']}")
    span.set_attribute("file.name", "x")
    span.set_attribute("nemesis.object_id", obj.file_name)
    try:
        pass
    except Exception as e:
        logger.error(f"failed: {e}")
        logger.error("failed", error=str(e))
"""
    findings = scan_source(source, "projects/x/x.py")
    assert len(findings) == 12, "\n".join(map(str, findings))


def test_the_scanner_lets_ids_and_exception_classes_through():
    source = """
import logging
logger = logging.getLogger(__name__)
def f(object_id, project_id, workflow_id, span, count):
    logger.info("x", object_id=object_id, project_id=project_id, count=count)
    logger.info(f"done {workflow_id} in {count}s")
    span.set_attribute("nemesis.object_id", str(object_id))
    try:
        pass
    except Exception as e:
        logger.exception("failed", object_id=object_id, error=type(e).__name__)
        logger.error(f"failed: {e.__class__.__name__}")
"""
    assert scan_source(source, "projects/x/x.py") == []


def test_debug_calls_are_not_checked():
    source = """
import logging
logger = logging.getLogger(__name__)
def f(file_path, d):
    logger.debug("opened", path=file_path)
    logger.debug(f"input {d.model_dump()}")
"""
    assert scan_source(source, "projects/x/x.py") == []
    assert scan_source(source.replace(".debug(", ".info("), "projects/x/x.py") != []


def test_cli_prints_to_its_user():
    assert scan_source("def f(path):\n    print(path)\n", "projects/cli/nemesis_cli/x.py") == []
    assert scan_source("def f(path):\n    print(path)\n", "projects/web_api/x.py") != []


if __name__ == "__main__":
    found = scan()
    for finding in found:
        print(finding)
    print(f"{len(found)} finding(s)", file=sys.stderr)
