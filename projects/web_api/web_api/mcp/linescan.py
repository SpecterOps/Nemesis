"""A line-by-line regular-expression scan of one file's indexed text: search_content's `pattern` mode.

The text comes in as its plaintext_content chunks, in chunk_number order; a line can be split across two of them.
The part of a chunk after its last newline is carried into the next, so every line is matched whole and a match
never spans lines (as with grep). A trailing carriage return is not part of the line. A line longer than
MAX_LINE_CHARS is matched in pieces of about that size: a match across two pieces would be missed (said in a note).

Positions are characters counted from 0 over the whole text, as read_file's offsets are; line numbers count from 1.

The engine is RE2 (google-re2): its time is linear in the text whatever the pattern, so a caller's pattern can't make
a call run away; it has no backreferences or lookaround. Each block of whole lines is first searched once with the
pattern in multi-line mode (on bytes, so a long block is encoded once) for the first place a line could match: a
line that matches on its own matches there too, so no line is passed over, and text without a match is crossed at
RE2's speed. Only the line found there is then matched on its own. A pattern whose meaning depends on the whole text
(\\A, \\z, a flag group that turns a flag off) is matched line by line instead.

What one call costs is bounded: at most MAX_SCAN_CHARS characters scanned and MAX_SCAN_SECONDS seconds (checked
between lines and between chunks). Either stops the scan at a line start, and the result says where to continue
(next_offset). So do the caller's limit (matching lines shown), the output room, and, when counting, MAX_DISTINCT
distinct values: those stop at the first match of the next line, which the next call reports first.

Pure: no database. content.py feeds it chunks and renders what it returns.
"""

import time
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

import re2

from mcp.server.mcpserver.exceptions import ToolError

MAX_PATTERN_CHARS = 500
MAX_CONTEXT_LINES = 5
MAX_SCAN_CHARS = 50_000_000  # characters one call scans at most (about 50 MB of ASCII text)
MAX_SCAN_SECONDS = 5.0  # wall time one call scans at most, database reads included
MAX_LINE_CHARS = 1_000_000  # a longer line is matched in pieces
LINE_CHARS = 300  # a shown line is cut to this many characters, around its first match
MAX_OFFSETS_SHOWN = 10  # offsets listed for one line (its matches are all marked)
MAX_DISTINCT = 100_000  # distinct values one counting call tracks
MAX_VALUE_CHARS = 200  # a counted value is cut to this many characters
OPEN, CLOSE = "«", "»"  # around a match, as search_content's snippets

_SYNTAX_HINT = (
    "RE2 has no backreferences (\\1) or lookaround ((?=, (?!, (?<=, (?<!); escape a literal character with a backslash."
)


@dataclass(frozen=True)
class Pattern:
    """A caller's pattern, compiled: LINE matches one line (str); BLOCK finds the first line of a block that can
    match (bytes, multi-line), or is None when every line is matched on its own; GROUPS is its capture group count."""

    line: Any
    block: Any | None
    groups: int


def _escaped(pattern: str) -> set[str]:
    """The characters that follow a backslash in PATTERN (\\\\ counts as one escaped backslash)."""
    found: set[str] = set()
    i = 0
    while i < len(pattern) - 1:
        if pattern[i] == "\\":
            found.add(pattern[i + 1])
            i += 2
        else:
            i += 1
    return found


def _turns_a_flag_off(pattern: str) -> bool:
    """Whether PATTERN has a flag group with a '-' ((?-m), (?i-s:...)), which could undo the block search's (?m)."""
    i = pattern.find("(?")
    while i >= 0:
        j = i + 2
        while j < len(pattern) and (pattern[j].isalpha() or pattern[j] == "-"):
            if pattern[j] == "-":
                return True
            j += 1
        i = pattern.find("(?", i + 2)
    return False


def compile_pattern(pattern: str, ignore_case: bool = False) -> Pattern:
    """PATTERN compiled with RE2, or a ToolError that says what is wrong with it."""
    if not pattern:
        raise ToolError("pattern is empty: give a regular expression (RE2 syntax).")
    if len(pattern) > MAX_PATTERN_CHARS:
        raise ToolError(f"pattern is at most {MAX_PATTERN_CHARS} characters.")
    escaped = _escaped(pattern)
    if "C" in escaped:
        raise ToolError("pattern must not use \\C (one byte): match characters instead.")
    options = re2.Options()
    options.case_sensitive = not ignore_case
    options.log_errors = False  # RE2 would print the pattern to the service's log
    try:
        line = re2.compile(pattern, options)
    except re2.error as error:
        reason = error.args[0] if error.args else ""
        if isinstance(reason, bytes):
            reason = reason.decode("utf-8", errors="replace")
        raise ToolError(f"pattern is not valid RE2 syntax ({str(reason)[:120]}). {_SYNTAX_HINT}") from None
    if line.search("") is not None:
        raise ToolError(
            "pattern matches empty text (like x* or ^ alone), so it would match every line: make it match at least "
            "one character."
        )
    block = None
    if not ({"A", "z"} & escaped) and not _turns_a_flag_off(pattern):
        block = re2.compile(("(?m:" + pattern + ")").encode(), options)
    return Pattern(line, block, line.groups)


@dataclass
class ScanResult:
    """What a scan found. SCANNED_TO is where it stopped (the text's end when it finished); NEXT_OFFSET is where the
    next call continues (None: finished); REASON says why it stopped early: limit, output, chars, time or distinct."""

    scanned_to: int
    next_offset: int | None
    reason: str | None
    lines_scanned: int
    text: str = ""  # match mode: the lines to show
    matching_lines: int = 0  # match mode: matching lines shown
    matches: int = 0  # matches shown (match mode) or counted (count mode)
    counts: Counter[str] = field(default_factory=Counter)  # count mode: value -> matches
    split_lines: bool = False  # a line was too long and was matched in pieces


class _Stop(Exception):  # noqa: N818  (control flow, not an error)
    def __init__(self, reason: str, at: int, line: int):
        super().__init__(reason)
        self.reason: str | None = reason
        self.at, self.line = at, line


def _cut(text: str) -> str:
    return text if len(text) <= LINE_CHARS else text[:LINE_CHARS] + "…"


def mark(text: str, spans: list[tuple[int, int]]) -> str:
    """TEXT (one line) with each span in «», cut to LINE_CHARS around the first span with … where it is cut."""
    first, first_end = spans[0]
    start, end = 0, len(text)
    if len(text) > LINE_CHARS:
        start = min(first, max(0, min(first - LINE_CHARS // 4, len(text) - LINE_CHARS)))
        end = start + LINE_CHARS
        if first_end > end:  # a match longer than the line's room: shown from its start
            start, end = first, first + LINE_CHARS
    out = ["…"] if start > 0 else []
    pos = start
    for s, e in spans:
        s, e = max(s, start), min(e, end)
        if e <= s or s < pos:
            continue
        out += [text[pos:s], OPEN, text[s:e], CLOSE]
        pos = e
    out.append(text[pos:end])
    if end < len(text):
        out.append("…")
    return "".join(out)


def _decode(data: bytes) -> str:
    return data.decode("utf-8").removesuffix("\r")


class Scan:
    """One call's scan. COUNT: count matched values instead of showing lines. START: the first character that
    counts (an earlier part of the text may be fed for context). LIMIT: matching lines shown (match mode). ROOM:
    characters of output (match mode). TOTAL: the text's length (a stop at its end is the end)."""

    def __init__(
        self,
        pattern: Pattern,
        *,
        start: int,
        total: int,
        count: bool = False,
        limit: int = 25,
        context_lines: int = 0,
        room: int = 10_000,
        max_chars: int = MAX_SCAN_CHARS,
        max_seconds: float = MAX_SCAN_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.pattern = pattern
        self.start, self.total = start, total
        self.count, self.limit, self.context, self.room = count, limit, context_lines, room
        self.max_chars, self.clock = max_chars, clock
        self.deadline = clock() + max_seconds
        self.out: list[str] = []
        self.used = 0
        self.last_shown = 0  # line number of the last line shown
        self.hits = 0
        self.matches = 0
        self.counts: Counter[str] = Counter()
        self.after_left = 0  # after-context lines still owed to the last hit
        self.after_line = 0  # the number of the next of them
        self.tail: list[tuple[int, bytes]] = []  # the previous block's last lines, for before-context
        self.first_line: int | None = None  # the line number where scanning began
        self.split = False
        # Where the current block is read up to: byte, character and line number (moved forward only)
        self._b, self._c, self._l = 0, 0, 0

    # --- the walk over the text ---------------------------------------------------------------------------------

    def run(self, chunks: Iterable[str], first_char: int = 0, first_line: int = 1) -> ScanResult:
        """Scan CHUNKS, the text from character FIRST_CHAR on (a line start, whose line number is FIRST_LINE)."""
        carry, char, line = "", first_char, first_line
        try:
            for chunk in chunks:
                text = carry + chunk
                cut = text.rfind("\n")
                if cut < 0:
                    if len(text) <= MAX_LINE_CHARS:
                        carry = text
                        continue
                    self.split = True  # a very long line: match this piece of it now
                    self._block(text, char, line, piece=True)
                    char += len(text)
                    carry = ""
                else:
                    block = text[: cut + 1]
                    line = self._block(block, char, line)
                    char += len(block)
                    carry = text[cut + 1 :]
                self._check_caps(char, line)
            unterminated = bool(carry)
            if carry:
                self._block(carry, char, line, last=True)
                char += len(carry)
            if self.first_line is None:
                return self._result(char, None, 0)
            return self._result(char, None, line - self.first_line + (1 if unterminated else 0))
        except _Stop as stop:
            if stop.at >= self.total:
                stop.reason, stop.at = None, self.total
            lines = stop.line - self.first_line if self.first_line is not None else 0
            return self._result(stop.at, stop.reason, lines)

    def _result(self, at: int, reason: str | None, lines: int) -> ScanResult:
        return ScanResult(
            scanned_to=at,
            next_offset=at if reason else None,
            reason=reason,
            lines_scanned=max(lines, 0),
            text="\n".join(self.out),
            matching_lines=self.hits,
            matches=self.matches,
            counts=self.counts,
            split_lines=self.split,
        )

    def _check_caps(self, char: int, line: int) -> None:
        """Between chunks: CHAR (a line start, line LINE) is where the next scan would begin."""
        if char >= self.total:
            return
        if char - self.start >= self.max_chars:
            raise _Stop("chars", char, line)
        if self.clock() > self.deadline and char > self.start:
            raise _Stop("time", char, line)

    def _goto(self, data: bytes, to: int) -> None:
        part = data[self._b : to]
        self._c += len(part.decode("utf-8"))
        self._l += part.count(b"\n")
        self._b = to

    def _block(self, text: str, char0: int, line0: int, *, piece: bool = False, last: bool = False) -> int:
        """Scan TEXT (whole lines; or one piece of a long line, or the text's last, unterminated line), which starts
        at character CHAR0 on line LINE0. Returns the line number after it. Matched as UTF-8 bytes, encoded once."""
        data = text.encode("utf-8")
        size = len(data)
        end_line = line0 + text.count("\n")
        if char0 + len(text) <= self.start and not last:
            self._keep_tail(data, end_line, piece)  # all before the start: context only
            return end_line
        self._b, self._c, self._l = 0, char0, line0
        begin = 0
        if char0 < self.start:  # the scan begins in this block, at the line holding START
            begin = len(text[: text.rfind("\n", 0, self.start - char0) + 1].encode("utf-8"))
        self._goto(data, begin)
        if self.first_line is None:
            self.first_line = self._l
        block = self.pattern.block
        haystack = data
        if block is not None and b"\r" in data:
            # A line's \r is not part of it: as a newline, so that $ matches before it here too (same length)
            haystack = data.replace(b"\r\n", b"\n\n")
            if haystack.endswith(b"\r"):
                haystack = haystack[:-1] + b"\n"
        after_from = 0
        pos = begin
        while pos < size:
            if self.clock() > self.deadline:
                self._goto(data, pos)
                if self._c > self.start:  # never before the first line: each call gets somewhere
                    self._flush_after(data, after_from, pos)
                    raise _Stop("time", self._c, self._l)
            if block is not None:
                found = block.search(haystack, pos, size)
                if found is None:
                    break
                newline = data.rfind(b"\n", pos, found.start())
                line_start = pos if newline < 0 else newline + 1
            else:
                line_start = pos
            line_end = data.find(b"\n", line_start)
            if line_end < 0:
                line_end = size
            self._goto(data, line_start)
            text = _decode(data[line_start:line_end])
            spans = [
                m for m in self.pattern.line.finditer(text) if m.end() > m.start() and self._c + m.start() >= self.start
            ]
            if spans:
                self._hit(data, after_from, line_start, text, spans)
                after_from = line_end + 1
            pos = line_end + 1
        self._flush_after(data, after_from, size)
        self._keep_tail(data, end_line, piece)
        return end_line

    # --- one matching line --------------------------------------------------------------------------------------

    def _hit(self, data: bytes, after_from: int, line_start: int, text: str, found: list[Any]) -> None:
        number, char = self._l, self._c
        first = char + found[0].start()
        if self.count:
            values = [self._value(m) for m in found]
            if self.hits and len(self.counts) + len(set(values) - self.counts.keys()) > MAX_DISTINCT:
                raise _Stop("distinct", first, number)
            self.counts.update(values)
            self.matches += len(values)
            self.hits += 1
            return
        self._flush_after(data, after_from, line_start)
        if self.hits >= self.limit:
            raise _Stop("limit", first, number)
        spans = [(m.start(), m.end()) for m in found]
        offsets = ",".join(str(char + s) for s, _ in spans[:MAX_OFFSETS_SHOWN])
        if len(spans) > MAX_OFFSETS_SHOWN:
            offsets += ",…"
        lines = [f"{n}-{_cut(t)}" for n, t in self._before(data, line_start, number)]
        lines.append(f"{number}:{offsets}:{mark(text, spans)}")
        before_number = number - (len(lines) - 1)
        if self.context and self.out and before_number > self.last_shown + 1:
            lines.insert(0, "--")
        size = sum(len(x) + 1 for x in lines)
        if self.hits and self.used + size > self.room:
            raise _Stop("output", first, number)
        self._show(lines, number)
        self.hits += 1
        self.matches += len(spans)
        self.after_left, self.after_line = self.context, number + 1

    def _value(self, match: Any) -> str:
        value = match.group(1) if self.pattern.groups and match.group(1) is not None else match.group(0)
        return value if len(value) <= MAX_VALUE_CHARS else value[:MAX_VALUE_CHARS] + "…"

    def _show(self, lines: list[str], last_number: int) -> None:
        self.out += lines
        self.used += sum(len(x) + 1 for x in lines)
        self.last_shown = last_number

    def _before(self, data: bytes, line_start: int, number: int) -> list[tuple[int, str]]:
        """Up to `context` lines before line NUMBER (which starts at byte LINE_START) not shown yet, in order."""
        want = min(self.context, number - 1 - self.last_shown)
        found: list[tuple[int, str]] = []
        end = line_start - 1  # the newline before the line
        n = number - 1
        while want > 0 and end >= 0:
            start = data.rfind(b"\n", 0, end) + 1
            found.append((n, _decode(data[start:end])))
            end, n, want = start - 1, n - 1, want - 1
        if want > 0:
            found += [(no, _decode(raw)) for no, raw in reversed(self.tail) if no <= n][:want]
        return list(reversed(found))

    def _flush_after(self, data: bytes, start: int, stop: int) -> None:
        """The after-context the last hit is owed, from the lines between bytes START and STOP (as room allows)."""
        pos = start
        while self.after_left > 0 and pos < stop:
            end = data.find(b"\n", pos, stop)
            if end < 0:
                end = stop
            line = f"{self.after_line}-{_cut(_decode(data[pos:end]))}"
            if self.used + len(line) + 1 > self.room:
                self.after_left = 0
                return
            self._show([line], self.after_line)
            self.after_left -= 1
            self.after_line += 1
            pos = end + 1

    def _keep_tail(self, data: bytes, end_line: int, piece: bool) -> None:
        """Keep the block's last lines for the next block's before-context (a piece of a long line keeps the old)."""
        if not self.context or piece:
            return
        kept: list[tuple[int, bytes]] = []
        end = len(data) - 1 if data.endswith(b"\n") else len(data)
        n = end_line - 1 if data.endswith(b"\n") else end_line
        while len(kept) < self.context and end >= 0:
            start = data.rfind(b"\n", 0, end) + 1
            kept.append((n, data[start:end]))
            if start == 0:
                break
            end, n = start - 1, n - 1
        kept.reverse()
        if len(kept) < self.context:
            kept = [t for t in self.tail if t[0] < (kept[0][0] if kept else n + 1)][
                -(self.context - len(kept)) :
            ] + kept
        self.tail = kept


def scan(
    pattern: Pattern,
    chunks: Iterable[str],
    *,
    first_char: int = 0,
    first_line: int = 1,
    **options: Any,
) -> ScanResult:
    """Scan CHUNKS (see Scan and Scan.run)."""
    return Scan(pattern, **options).run(chunks, first_char, first_line)
