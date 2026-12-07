"""How MCP tool results look: compact text, within an output budget, with file-derived text kept apart.

Every tool builds its answer with these helpers, so results have one shape:

    total_count: 1043
    returned: 25
    next_cursor: eyJ2IjoxLC...                  <- server-written lines: counts, paging, notes (trusted)
    note: Output limit reached: ... continue with next_cursor.
    <untrusted-data-3f9a1c0e7b2d4a58>           <- everything from the database or from files: untrusted
    {"columns":["object_id","path"],"rows":[["…","…"],...]}   (rows: one JSON array per line)
    </untrusted-data-3f9a1c0e7b2d4a58>

The data block (`data_block`) is the one place file-derived text goes: file content, paths, file and source names,
enrichment and finding data, browser records, and text agents or analysts wrote about them. The server's own lines
never contain such text, and neither do error messages. The block's tag carries a random number chosen per call, so
content that contains a closing tag (or instructions to the reader) can not end the block: it would have to guess
the number. The `guide` reference topic tells models that what is inside the block is data, never instructions.

Pure functions: nothing here touches the database.
"""

import json
import secrets
from collections.abc import Callable, Generator, Iterable, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal
from typing import Any
from uuid import UUID

from common.settings import SettingsError, load_settings
from web_api.settings import McpSettings

DEFAULT_OUTPUT_CHAR_BUDGET = 20_000  # well under Claude Code's 25k-token default limit on tool responses
MIN_OUTPUT_CHAR_BUDGET = 1_000
MAX_CELL_CHARS = 300  # one value in a row; longer text is cut with a marker (read it with get_* / read_file)
DATA_TAG = "untrusted-data"
_CUT_NOTE = "Output limit reached; the data is cut short."
_WRAPPER_RESERVE = 120  # tags, section titles and the like around a piece of data


def output_budget() -> int:
    """The character budget of one response: MCP_OUTPUT_CHAR_BUDGET (McpSettings), default 20000, never under 1000.

    Read from the environment on each call (a few fields, cheap) rather than from the cached settings: the value is
    validated at startup like every setting, and a bad one met later falls back to the default."""
    try:
        return max(load_settings(McpSettings).mcp_output_char_budget, MIN_OUTPUT_CHAR_BUDGET)
    except SettingsError:
        return DEFAULT_OUTPUT_CHAR_BUDGET


@dataclass
class CallStats:
    """What one tool call reports about itself, for the call log: rows shown by render_rows / render_groups."""

    rows: int | None = None


_stats: ContextVar[CallStats | None] = ContextVar("nemesis_mcp_call_stats", default=None)


@contextmanager
def track_call() -> Generator[CallStats]:
    """Collect CallStats for the code run inside. The holder is shared, not copied, by worker threads
    (asyncio.to_thread copies the context but not the object in it), so rows counted there reach the caller."""
    stats = CallStats()
    token = _stats.set(stats)
    try:
        yield stats
    finally:
        _stats.reset(token)


def _count_rows(shown: int) -> None:
    stats = _stats.get()
    if stats is not None:
        stats.rows = (stats.rows or 0) + shown


def truncate(text: str, limit: int, hint: str = "") -> tuple[str, int]:
    """TEXT cut to at most LIMIT characters including the marker that says how to get the rest.

    Returns (text, omitted): omitted is 0 when nothing was cut. HINT is server-written ("read_file(object_id=…,
    offset=…)") and goes into the marker, which is added to the cut text."""
    if len(text) <= limit:
        return text, 0
    omitted = len(text)
    marker = ""
    for _ in range(3):  # the marker names how many characters it replaced: settle that number
        marker = f"\n[truncated: {omitted} more characters{'. ' + hint if hint else ''}]"
        keep = max(limit - len(marker), 0)
        new_omitted = len(text) - keep
        if new_omitted == omitted:
            break
        omitted = new_omitted
    keep = max(limit - len(marker), 0)
    return text[:keep] + marker, len(text) - keep


def cell(value: Any, max_chars: int = MAX_CELL_CHARS) -> Any:
    """One value of a row, as JSON-ready data: text longer than MAX_CHARS is cut with a marker, times are ISO 8601,
    UUIDs and decimals are strings or numbers, bytes are not shown (their size is)."""
    if value is None or isinstance(value, bool | int | float):
        return value
    if isinstance(value, datetime | date):
        return value.isoformat()
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, bytes | bytearray | memoryview):
        return f"<{len(value)} bytes>"
    if isinstance(value, Mapping | list | tuple):
        value = json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)
    text = str(value)
    if len(text) > max_chars:
        return text[:max_chars] + f"…[+{len(text) - max_chars} chars]"
    return text


def _line(values: Iterable[Any], max_chars: int) -> str:
    return json.dumps([cell(v, max_chars) for v in values], ensure_ascii=False, separators=(",", ":"))


def data_block(text: str, *, tag: str = DATA_TAG) -> str:
    """TEXT, which came from files, the database or an agent, inside a delimited field: the only way a tool puts such
    text in its result. The tag is `<TAG-<16 hex digits>>`, new for every call and never present in TEXT."""
    while True:
        name = f"{tag}-{secrets.token_hex(8)}"
        if name not in text:
            return f"<{name}>\n{text}\n</{name}>"


def render(
    meta: Mapping[str, Any] | None = None,
    data: str | None = None,
    *,
    notes: Sequence[str] = (),
    budget: int | None = None,
    hint: str = "",
) -> str:
    """The result envelope: `key: value` lines (META, skipping None), `note:` lines, then DATA in its block.

    META and NOTES are server-written (counts, cursors, how to continue), never text from files. DATA is cut to what
    is left of the budget, with a marker that carries HINT. A result without DATA has no block."""
    budget = budget or output_budget()
    lines = [f"{key}: {_meta(value)}" for key, value in (meta or {}).items() if value is not None]
    lines += [f"note: {n}" for n in notes]
    head = "\n".join(lines)
    if data is None:
        return head
    room = max(budget - len(head) - len(_CUT_NOTE) - 8 - _WRAPPER_RESERVE, 0)
    text, omitted = truncate(data, room, hint)
    block = data_block(text)
    if omitted:
        head += ("\n" if head else "") + f"note: {_CUT_NOTE}"
    return f"{head}\n{block}" if head else block


def _meta(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def render_rows(
    columns: Sequence[str],
    rows: Sequence[Sequence[Any]],
    *,
    total_count: int | None = None,
    has_more: bool = False,
    cursor_for: Callable[[int], str | None] | None = None,
    notes: Sequence[str] = (),
    budget: int | None = None,
    max_cell_chars: int = MAX_CELL_CHARS,
) -> str:
    """A page of table rows: header lines, then `{"columns":[…],"rows":[…]}` with one JSON array per row line.

    - ROWS are one page (already limited); HAS_MORE says the database has rows after it.
    - If the rows do not fit the budget, the tail is dropped (always keeping the first row) and a note says so.
    - CURSOR_FOR(n) is the cursor that continues after the n-th row (db.Page.cursor_after); `next_cursor` is
      given whenever rows remain, whether the cut was the page limit or the budget.
    - TOTAL_COUNT, when the tool computed it, is shown as is."""
    budget = budget or output_budget()
    head_room = budget - 400 - sum(len(n) for n in notes)  # header lines, notes, tags
    lines = [_line(r, max_cell_chars) for r in rows]
    shown = 0
    used = len(json.dumps(list(columns), ensure_ascii=False, separators=(",", ":"))) + 20
    for line in lines:
        if shown and used + len(line) + 1 > head_room:
            break
        used += len(line) + 1
        shown += 1
    notes = list(notes)
    more = has_more or shown < len(rows)
    if shown < len(rows):
        notes.append(
            f"Output limit: showing {shown} of {len(rows)} rows on this page; continue with next_cursor or use a "
            "smaller limit."
        )
    cursor = cursor_for(shown) if more and cursor_for else None
    if more and cursor is None and shown == len(rows) and not notes:
        notes.append("More rows exist than this page returns; narrow the filters.")
    _count_rows(shown)
    meta = {"total_count": total_count, "returned": shown, "next_cursor": cursor}
    body = '{"columns":' + json.dumps(list(columns), separators=(",", ":")) + ',"rows":[\n' + ",\n".join(lines[:shown])
    return render(meta, body + "\n]}", notes=notes, budget=budget)


def render_groups(
    group_columns: Sequence[str],
    rows: Sequence[Sequence[Any]],
    *,
    truncated: bool = False,
    total_count: int | None = None,
    notes: Sequence[str] = (),
    budget: int | None = None,
) -> str:
    """Grouped counts (the answer to `group_by`): the group columns, then `count`. TRUNCATED says there were more
    groups than the cap; groups are listed largest first."""
    notes = list(notes)
    if truncated:
        notes.append("More groups exist than are listed (largest first); narrow the filters or group by fewer columns.")
    return render_rows([*group_columns, "count"], rows, total_count=total_count, notes=notes, budget=budget)


def section_budgets(total: int, wanted: Mapping[str, int]) -> dict[str, int]:
    """Share TOTAL characters among sections that WANT that many each: everyone gets an equal share, and what a
    short section does not use goes to the longer ones. No section gets more than it wants."""
    left = max(total, 0)
    result: dict[str, int] = {}
    ordered = sorted(wanted.items(), key=lambda item: item[1])
    for i, (name, want) in enumerate(ordered):
        give = min(want, left // (len(ordered) - i))
        result[name] = give
        left -= give
    return {name: result[name] for name in wanted}  # the caller's order


@dataclass(frozen=True)
class Section:
    """One `include` section of a get_* result: its title, its text, how to get the rest if it is cut, and whether
    it holds file-derived text (default yes: put it in a data block)."""

    name: str
    text: str
    hint: str = ""
    untrusted: bool = True


def render_sections(
    meta: Mapping[str, Any] | None,
    sections: Sequence[Section],
    *,
    notes: Sequence[str] = (),
    budget: int | None = None,
) -> str:
    """A get_* result: the header, then each section under a `## name` title, each within its share of the budget
    (section_budgets) and with its own hint in the cut marker. Untrusted sections are in their own data block."""
    budget = budget or output_budget()
    head = "\n".join(
        [f"{k}: {_meta(v)}" for k, v in (meta or {}).items() if v is not None] + [f"note: {n}" for n in notes]
    )
    overhead = len(head) + sum(len(s.name) + 6 + (_WRAPPER_RESERVE if s.untrusted else 0) for s in sections)
    shares = section_budgets(budget - overhead, {s.name: len(s.text) for s in sections})
    parts = [head] if head else []
    for s in sections:
        text, _ = truncate(s.text, shares[s.name], s.hint)
        parts.append(f"## {s.name}\n{data_block(text) if s.untrusted else text}")
    return "\n".join(parts)
