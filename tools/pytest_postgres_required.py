"""A pytest plugin for CI: the tests that need a real PostgreSQL must run, not skip.

Those tests skip themselves when their NEMESIS_*_POSTGRES_* variable is not set, so a CI job that lost its database (or
its variables) would still be green. With NEMESIS_TEST_POSTGRES_REQUIRED=1 this plugin turns each skip whose reason
mentions postgres into a failure, and fails the run when no collected test is gated on a database at all (the
project's database tests were deleted, renamed or no longer collected). Without the variable it does nothing, so a
developer without a database still skips them.

    NEMESIS_TEST_POSTGRES_REQUIRED=1 PYTHONPATH=tools uv run pytest -p pytest_postgres_required tests
"""

import os
from collections.abc import Generator
from typing import Any

import pytest

REQUIRED_VARIABLE = "NEMESIS_TEST_POSTGRES_REQUIRED"
_GATED = pytest.StashKey[int]()


def _required() -> bool:
    return os.environ.get(REQUIRED_VARIABLE, "").strip().lower() in {"1", "true", "yes"}


def _mentions_postgres(reason: object) -> bool:
    return "postgres" in str(reason).lower()


def _is_gated(item: pytest.Item) -> bool:
    """Whether the test carries a skipif/skip mark whose reason names postgres."""
    return any(
        _mentions_postgres(mark.kwargs.get("reason", ""))
        for name in ("skipif", "skip")
        for mark in item.iter_markers(name)
    )


def pytest_collection_modifyitems(session: pytest.Session, config: pytest.Config, items: list[pytest.Item]) -> None:
    session.stash[_GATED] = sum(1 for item in items if _is_gated(item))


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo[Any]) -> Generator[None]:
    outcome = yield
    report = outcome.get_result()
    # An expected failure (xfail) is reported as skipped too: it ran, so it is not a skip
    if not (_required() and report.skipped) or hasattr(report, "wasxfail"):
        return
    reason = report.longrepr[2] if isinstance(report.longrepr, tuple) else report.longrepr
    if _mentions_postgres(reason):
        report.outcome = "failed"
        report.longrepr = f"{REQUIRED_VARIABLE} is set, but a database test was skipped: {reason}"


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    if _required() and session.stash.get(_GATED, 0) == 0 and not session.config.option.collectonly:
        print(f"\n{REQUIRED_VARIABLE} is set, but no collected test needs a PostgreSQL database.")
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


def pytest_report_header(config: pytest.Config) -> str | None:
    return f"{REQUIRED_VARIABLE}: database tests may not skip" if _required() else None
