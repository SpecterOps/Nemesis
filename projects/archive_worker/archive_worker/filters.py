"""An import's file filters (common.models2.api.FileFilters), applied to each member's path inside the archive.

The include/exclude logic is today's (web_api.large_containers.FilePathFilter): no patterns keep everything; only
includes keep what matches one; only excludes keep what matches none; both keep what matches an include or no
exclude (includes are exceptions to the excludes). Globs match like pathlib's PurePath.match; regexes search the
path, case-insensitively.

Regexes come from whoever submitted the import, and Python's ``re`` has no time limit: a pattern with catastrophic
backtracking (``(a+)+$``) against a long path would hold the worker for hours. They are run with the ``regex``
module instead, whose matching takes a timeout: one path gets ``match_seconds`` for all patterns together. A path
whose test runs out of time is not extracted and counts as failed (FilterTimeout); FileFilters bounds how many
patterns there are and how long each is, and member paths are at most MAX_MEMBER_PATH_CHARS.
"""

import time
from pathlib import PurePosixPath
from typing import Any

import regex
from common.models2.api import FileFilters


class FilterTimeout(Exception):
    """Testing one path against the regex filters ran out of time."""


class MemberFilter:
    def __init__(self, filters: FileFilters | None, match_seconds: float = 0.25) -> None:
        self.filters = filters
        self.match_seconds = match_seconds
        # regex ships no type information for its Pattern class
        self._include: list[Any] = []
        self._exclude: list[Any] = []
        if filters is not None and filters.pattern_type == "regex":
            # VERSION0: the re-compatible behaviour (FileFilters validated the patterns with re)
            flags = regex.IGNORECASE | regex.VERSION0
            self._include = [regex.compile(p, flags) for p in filters.include or []]
            self._exclude = [regex.compile(p, flags) for p in filters.exclude or []]

    def _matches(self, path: str, patterns: list[str], compiled: list[Any], deadline: float) -> bool:
        if self.filters is None:
            return False
        if self.filters.pattern_type == "glob":
            pure = PurePosixPath(path)
            return any(pure.match(pattern) for pattern in patterns)
        for pattern in compiled:
            left = deadline - time.monotonic()
            if left <= 0:
                raise FilterTimeout
            try:
                if pattern.search(path, timeout=left):
                    return True
            except TimeoutError:
                raise FilterTimeout from None
        return False

    def keeps(self, path: str) -> bool:
        """Whether the member at PATH ("/"-separated, inside the archive) is extracted. Raises FilterTimeout."""
        if self.filters is None:
            return True
        includes = self.filters.include or []
        excludes = self.filters.exclude or []
        if not includes and not excludes:
            return True
        path = path.replace("\\", "/")
        deadline = time.monotonic() + self.match_seconds
        included = bool(includes) and self._matches(path, includes, self._include, deadline)
        if included:
            return True
        if not excludes:
            return False
        return not self._matches(path, excludes, self._exclude, deadline)
