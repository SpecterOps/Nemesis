"""The filter vocabulary every MCP search tool shares, and the SQL it turns into (docs/mcp.md names the filters).

A search tool takes the shared parameters by their annotated types, so each tool spells a filter the same way and
its definition stays short, and builds one `Filters` from them:

    async def search_findings(
        project_id: ProjectId = None, source: Source = None, agent_id: AgentId = None, path: PathLike = None,
        start_time: StartTime = None, end_time: EndTime = None, created_after: CreatedAfter = None,
        limit: Limit = DEFAULT_LIMIT, cursor: Cursor = None, ...
    ) -> str:
        filters = Filters(project_id=project_id, source=source, ..., created_after=created_after)
        where = Where()
        apply_filters(where, filters, FINDINGS)        # then the tool's own conditions: where.add(...), ...
        ...cur.execute(f"SELECT ... FROM findings f JOIN files_enriched fe ON ... WHERE {where.sql()}", where.params)

Rules this module keeps:
- Parameterised only. A value never becomes part of the SQL text: every condition has `{}` placeholders that
  Where.add() turns into numbered named parameters. Column names come from the fixed `FilterColumns` below or from
  constants in the tool's code (Where checks they look like identifiers); names a caller picks (`group_by`,
  `sort`) are checked against an allowlist with `choose()` before they get near SQL.
- LIKE input is escaped (`like_escape`), so a `%` or `_` in a filter matches itself.
- A filter a table doesn't have is an error that says which filters the table supports, not a silently ignored one.

Blocking-free: nothing here touches the database.
"""

import re
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Any
from uuid import UUID

from pydantic import BeforeValidator, Field
from web_api.file_browser_routes import _like_escape as like_escape  # the REST routes' rule, not a copy

from mcp.server.mcpserver.exceptions import ToolError

DEFAULT_LIMIT = 25
MAX_LIMIT = 200

# Shared parameter types. Descriptions are short on purpose: tool definitions are sent to the model on every request,
# and the `guide` reference topic explains each filter once.


def blank_none(value: Any) -> Any:
    return None if isinstance(value, str) and not value.strip() else value  # models often send "" for "not given"


ProjectId = Annotated[UUID | None, Field(description="Only this project (its id)."), BeforeValidator(blank_none)]
Source = Annotated[str | None, Field(description="Source contains this text.", max_length=1000)]
AgentId = Annotated[str | None, Field(description="Only this agent_id.", max_length=255)]
PathLike = Annotated[str | None, Field(description="Path contains this text.", max_length=1000)]
StartTime = Annotated[datetime | None, Field(description="Not before (ISO 8601).")]
EndTime = Annotated[datetime | None, Field(description="Not after (ISO 8601).")]
CreatedAfter = Annotated[datetime | None, Field(description="Added after (ISO 8601).")]
Limit = Annotated[int, Field(description=f"Page size (max {MAX_LIMIT}).", ge=1, le=MAX_LIMIT)]
Cursor = Annotated[str | None, Field(description="next_cursor of the last page.", max_length=1000)]
GroupBy = Annotated[list[str] | None, Field(description="Count per these columns instead.", max_length=3)]
Sort = Annotated[str | None, Field(description="Column; '-' prefix: descending.", max_length=60)]
Detail = Annotated[str, Field(description="'summary' (default) or 'full'.")]

_IDENTIFIER = re.compile(r"[a-z_][a-z0-9_]*(\.[a-z_][a-z0-9_]*)?")
_NAME_ECHO = 60


def contains_pattern(term: str) -> str:
    """The ILIKE pattern for 'contains TERM', wildcards in TERM taken literally."""
    return f"%{like_escape(term)}%"


def _echo(value: object) -> str:
    text = repr(value)
    return text if len(text) <= _NAME_ECHO else text[: _NAME_ECHO - 1] + "…'"


def choose(
    values: Iterable[str] | None, allowed: Collection[str], what: str, *, max_count: int | None = None
) -> list[str]:
    """VALUES (as the caller gave them, None: none) checked against the ALLOWED names, duplicates dropped, order kept.

    The one gate for `group_by`, `sort` and `include` names: a name that is not in ALLOWED raises a ToolError that
    lists the valid ones. WHAT names the parameter in the message ('group_by')."""
    chosen: list[str] = []
    for value in values or ():
        if not isinstance(value, str) or value not in allowed:
            raise ToolError(f"Unknown {what} {_echo(value)}. Valid values: {', '.join(sorted(allowed))}.")
        if value not in chosen:
            chosen.append(value)
    if max_count is not None and len(chosen) > max_count:
        raise ToolError(f"{what} takes at most {max_count} values.")
    return chosen


def refuse_cursor_with_group_by(group_by: Sequence[str] | None, cursor: str | None) -> None:
    """Grouped counts are one answer, not pages: a cursor together with group_by is a ToolError (every search tool)."""
    if group_by and cursor:
        raise ToolError("cursor does not apply with group_by; omit it.")


def choose_one(value: str | None, allowed: Collection[str], what: str, default: str) -> str:
    """One name (None or empty: DEFAULT) checked against ALLOWED, as `choose` does."""
    if value is None or value == "":
        return default
    return choose([value], allowed, what)[0]


@dataclass(frozen=True)
class FilterColumns:
    """Which column of one table each shared filter applies to (None: the table has no such column).

    Columns are SQL text from this module's constants, qualified with the alias the tool's query uses; a table that
    reaches project_id/source/agent_id through a join says so here (see FINDINGS)."""

    name: str
    project_id: str | None = None
    source: str | None = None
    agent_id: str | None = None
    path: str | None = None
    time: str | None = None  # start_time / end_time
    created: str | None = None  # created_after: the row's insert time

    def supported(self) -> list[str]:
        found = [k for k in ("project_id", "source", "agent_id", "path") if getattr(self, k)]
        if self.time:
            found += ["start_time", "end_time"]
        if self.created:
            found.append("created_after")
        return found


# The tables the Phase 1 tools query, with the aliases their queries use. The query must join what the columns name.
FILES = FilterColumns(
    "files_enriched",
    project_id="fe.project_id",
    source="fe.source",
    agent_id="fe.agent_id",
    path="fe.path",
    time="fe.timestamp",
    created="fe.created_at",
)
# findings has no project_id, source or agent_id of its own: the query joins `files_enriched fe ON fe.object_id = f.object_id`
FINDINGS = FilterColumns(
    "findings",
    project_id="fe.project_id",
    source="fe.source",
    agent_id="fe.agent_id",
    path="f.file_path",
    time="f.created_at",
    created="f.created_at",
)
# plaintext_content (alias pc) is searched with `JOIN files_enriched fe ON fe.object_id = pc.object_id`; the filters
# apply to the file
CONTENT = FILES
LOGINS = FilterColumns(
    "chromium.logins",
    project_id="l.project_id",
    source="l.source",
    agent_id="l.agent_id",
    time="l.date_created",
    created=None,
)
COOKIES = FilterColumns(
    "chromium.cookies",
    project_id="c.project_id",
    source="c.source",
    agent_id="c.agent_id",
    time="c.creation_utc",
    created=None,
)
FILE_LISTINGS = FilterColumns(
    "file_listings",
    project_id="fl.project_id",
    source="fl.source",
    path="fl.path",
    time="fl.updated_at",
    created="fl.created_at",
)


class Where:
    """An AND-ed list of SQL conditions and the named parameters they use.

        where = Where()
        where.add("fe.size > {}", 1024).add("fe.extension = ANY({})", ["exe", "dll"])
        cur.execute(f"SELECT ... WHERE {where.sql()}", where.params)

    Each `{}` becomes `%(pN)s` with its own N, in order, so two fragments never collide and values never reach the
    SQL text. CONDITION is the tool's own code, never caller input."""

    def __init__(self) -> None:
        self._conditions: list[str] = []
        self.params: dict[str, Any] = {}
        self._next = 0

    def copy(self) -> "Where":
        """An independent Where with the same conditions, parameters and numbering."""
        other = Where()
        other._conditions = list(self._conditions)
        other.params = dict(self.params)
        other._next = self._next
        return other

    def add(self, condition: str, *values: Any) -> "Where":
        no_percent(condition, "condition")
        if condition.count("{}") != len(values):
            raise ValueError(f"{condition!r} has {condition.count('{}')} placeholders for {len(values)} values")
        parts = condition.split("{}")
        text = parts[0]
        for value, tail in zip(values, parts[1:], strict=True):
            name = f"p{self._next}"
            self._next += 1
            self.params[name] = value
            text += f"%({name})s{tail}"
        self._conditions.append(f"({text})")
        return self

    def equals(self, column: str, value: Any) -> "Where":
        return self.add(f"{_column(column)} = {{}}", value)

    def contains(self, column: str, term: str) -> "Where":
        """COLUMN contains TERM, case-insensitive, wildcards in TERM literal."""
        return self.add(f"{_column(column)} ILIKE {{}} ESCAPE '\\'", contains_pattern(term))

    def any_of(self, column: str, values: Sequence[Any]) -> "Where":
        """COLUMN is one of VALUES (an empty list matches nothing)."""
        return self.add(f"{_column(column)} = ANY({{}})", list(values))

    def sql(self) -> str:
        """The conditions joined with AND ('TRUE' when there are none), to follow WHERE."""
        return " AND ".join(self._conditions) if self._conditions else "TRUE"

    def __bool__(self) -> bool:
        return bool(self._conditions)


def no_percent(text: str, what: str) -> str:
    """TEXT, which goes into SQL sent with named parameters, where a literal % would be read as a placeholder: a
    ValueError if it has one. Values (LIKE patterns included) go through `{}`, never into the text."""
    if "%" in text:
        raise ValueError(f"A {what} must not contain '%' (pass values as parameters, e.g. contains()): {text!r}")
    return text


def _column(column: str) -> str:
    if not _IDENTIFIER.fullmatch(column):
        raise ValueError(f"Not a column name: {column!r}")
    return column


def _text(value: str | None) -> str | None:
    value = value.strip() if isinstance(value, str) else value
    return value or None  # a blank string is "not given": models often send "" for an optional parameter


def _utc(value: datetime | None) -> datetime | None:
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value


@dataclass(frozen=True)
class Filters:
    """The shared filters of one call. Blank text counts as not given; a time without a zone is UTC."""

    project_id: UUID | None = None
    source: str | None = None
    agent_id: str | None = None
    path: str | None = None
    start_time: datetime | None = None
    end_time: datetime | None = None
    created_after: datetime | None = None

    def __post_init__(self) -> None:
        for key in ("source", "agent_id", "path"):
            object.__setattr__(self, key, _text(getattr(self, key)))
        for key in ("start_time", "end_time", "created_after"):
            object.__setattr__(self, key, _utc(getattr(self, key)))
        if self.start_time and self.end_time and self.start_time > self.end_time:
            raise ToolError("start_time is after end_time.")

    def given(self) -> dict[str, Any]:
        """The filters that are set, by name (what a cursor is bound to)."""
        return {k: v for k, v in self.__dict__.items() if v is not None}


def apply_filters(where: Where, filters: Filters, table: FilterColumns) -> Where:
    """Add a condition to WHERE for each filter that is set.

    - project_id, agent_id: equal. source, path: contains, case-insensitive, wildcards literal.
    - start_time, end_time: inclusive bounds on the table's time column. created_after: exclusive, on its insert time.
    A filter the table has no column for raises a ToolError naming the filters it does support."""
    unsupported = [
        key
        for key, column in (
            ("project_id", table.project_id),
            ("source", table.source),
            ("agent_id", table.agent_id),
            ("path", table.path),
            ("start_time", table.time),
            ("end_time", table.time),
            ("created_after", table.created),
        )
        if getattr(filters, key) is not None and column is None
    ]
    if unsupported:
        raise ToolError(
            f"{', '.join(unsupported)} {'does' if len(unsupported) == 1 else 'do'} not apply to {table.name}. "
            f"It supports: {', '.join(table.supported())}."
        )
    if filters.project_id and table.project_id:
        where.equals(table.project_id, filters.project_id)
    if filters.source and table.source:
        where.contains(table.source, filters.source)
    if filters.agent_id and table.agent_id:
        where.equals(table.agent_id, filters.agent_id)
    if filters.path and table.path:
        where.contains(table.path, filters.path)
    if filters.start_time and table.time:
        where.add(f"{_column(table.time)} >= {{}}", filters.start_time)
    if filters.end_time and table.time:
        where.add(f"{_column(table.time)} <= {{}}", filters.end_time)
    if filters.created_after and table.created:
        where.add(f"{_column(table.created)} > {{}}", filters.created_after)
    return where
