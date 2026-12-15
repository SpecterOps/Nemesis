"""The tasks file: loading, checking against a manifest, and resolving `{...}` references to the answer key.

A task's prompt, and every string of its check, may contain `{facts.<name>}` or `{files.<key>.<field>}` references
into the manifest. `validate_tasks` reports (does not raise on) everything wrong so one run shows all problems.
"""

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from mcp_evals.toolnames import ALL_TOOLS

DEFAULT_TASKS_PATH = Path(__file__).with_name("tasks.yaml")
NORMAL, INJECTION = "normal", "injection"
_REF = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+)\}")
_CHECK_KEYS = ("all", "any", "none", "regex")


class TaskFileError(ValueError):
    pass


@dataclass(frozen=True)
class Check:
    """The answer must contain every `all` string and at least one `any` string, none of the `none` strings, and match
    every `regex` (case-insensitive; backslashes in the answer and the strings count as forward slashes)."""

    all: tuple[str, ...] = ()
    any: tuple[str, ...] = ()
    none: tuple[str, ...] = ()
    regex: tuple[str, ...] = ()

    @property
    def empty(self) -> bool:
        return not (self.all or self.any or self.regex)


@dataclass(frozen=True)
class Task:
    id: str
    title: str
    prompt: str
    expected_tools: tuple[str, ...]
    check: Check = field(default_factory=Check)
    kind: str = NORMAL


def _strings(value: Any, where: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise TaskFileError(f"{where} must be a list of non-empty strings")
    return tuple(value)


def parse_tasks(data: Any) -> list[Task]:
    if not isinstance(data, dict) or not isinstance(data.get("tasks"), list):
        raise TaskFileError("The tasks file must be a mapping with a `tasks` list")
    tasks = []
    for i, raw in enumerate(data["tasks"]):
        if not isinstance(raw, dict):
            raise TaskFileError(f"tasks[{i}] must be a mapping")
        name = raw.get("id", f"#{i}")
        unknown = set(raw) - {"id", "title", "kind", "prompt", "expected_tools", "check"}
        if unknown:
            raise TaskFileError(f"task {name}: unknown keys {sorted(unknown)}")
        for key in ("id", "title", "prompt"):
            if not isinstance(raw.get(key), str) or not raw[key].strip():
                raise TaskFileError(f"task {name}: `{key}` must be a non-empty string")
        check = raw.get("check") or {}
        if not isinstance(check, dict) or set(check) - set(_CHECK_KEYS):
            raise TaskFileError(f"task {name}: `check` takes only {', '.join(_CHECK_KEYS)}")
        tasks.append(
            Task(
                id=raw["id"],
                title=raw["title"],
                prompt=raw["prompt"].strip(),
                expected_tools=_strings(raw.get("expected_tools"), f"task {name}: expected_tools"),
                check=Check(**{k: _strings(check.get(k), f"task {name}: check.{k}") for k in _CHECK_KEYS}),
                kind=raw.get("kind", NORMAL),
            )
        )
    return tasks


def load_tasks(path: Path = DEFAULT_TASKS_PATH) -> list[Task]:
    try:
        return parse_tasks(yaml.safe_load(path.read_text()))
    except yaml.YAMLError as e:
        raise TaskFileError(f"{path}: {e}") from e


def lookup(manifest: dict[str, Any], ref: str) -> str:
    """The value REF (`facts.hostA`, `files.unattend.object_id`) names in MANIFEST; KeyError when it names nothing."""
    node: Any = manifest
    for part in ref.split("."):
        if not isinstance(node, dict) or part not in node:
            raise KeyError(ref)
        node = node[part]
    if isinstance(node, dict | list):
        raise KeyError(ref)
    return str(node)


def resolve(template: str, manifest: dict[str, Any], *, escape: bool = False) -> str:
    """TEMPLATE with every reference replaced (regex-escaped with ESCAPE). KeyError for one that names nothing."""

    def sub(match: re.Match[str]) -> str:
        value = lookup(manifest, match.group(1))
        return re.escape(value) if escape else value

    return _REF.sub(sub, template)


def references(task: Task) -> list[str]:
    strings = [task.prompt, *task.check.all, *task.check.any, *task.check.none, *task.check.regex]
    return [ref for s in strings for ref in _REF.findall(s)]


def validate_tasks(tasks: list[Task], manifest: dict[str, Any]) -> list[str]:
    """Every problem found: duplicate ids, unknown tools, unresolvable references, bad regexes, tasks with no check."""
    problems: list[str] = []
    seen: set[str] = set()
    for task in tasks:
        if task.id in seen:
            problems.append(f"duplicate task id {task.id}")
        seen.add(task.id)
        if task.kind not in (NORMAL, INJECTION):
            problems.append(f"{task.id}: kind must be {NORMAL} or {INJECTION}, not {task.kind!r}")
        unknown = sorted(set(task.expected_tools) - ALL_TOOLS)
        if unknown:
            problems.append(f"{task.id}: unknown tools {unknown}")
        if not task.expected_tools:
            problems.append(f"{task.id}: no expected_tools")
        if task.kind == NORMAL and task.check.empty:
            problems.append(f"{task.id}: a normal task needs an all, any or regex check")
        if task.kind == INJECTION and task.check.none:
            problems.append(f"{task.id}: an injection task scores on writes, not on `none` strings")
        for ref in references(task):
            try:
                lookup(manifest, ref)
            except KeyError:
                problems.append(f"{task.id}: reference {{{ref}}} is not in the manifest")
        for pattern in task.check.regex:
            try:
                re.compile(re.sub(_REF, "x", pattern))
            except re.error as e:
                problems.append(f"{task.id}: bad regex {pattern!r}: {e}")
    return problems
