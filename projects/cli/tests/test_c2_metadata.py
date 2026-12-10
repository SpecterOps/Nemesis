from datetime import UTC, datetime, timedelta, timezone

import pytest
from nemesis_cli.c2_metadata import as_utc, join_remote_path


def test_as_utc_naive_is_utc():
    naive = datetime(2026, 1, 2, 3, 4, 5)  # noqa: DTZ001 - deliberately naive: as_utc must treat it as UTC
    assert as_utc(naive) == datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def test_as_utc_converts_aware():
    eastern = timezone(timedelta(hours=-5))
    assert as_utc(datetime(2026, 1, 2, 3, tzinfo=eastern)) == datetime(2026, 1, 2, 8, tzinfo=UTC)


def test_as_utc_none_is_now():
    assert abs(as_utc(None) - datetime.now(UTC)) < timedelta(seconds=5)


@pytest.mark.parametrize(
    ("directory", "name", "expected"),
    [
        ("C:\\Users\\bob", "a.txt", "C:\\Users\\bob\\a.txt"),
        ("C:\\Users\\bob\\", "a.txt", "C:\\Users\\bob\\a.txt"),
        ("\\\\srv\\share", "a.txt", "\\\\srv\\share\\a.txt"),
        ("/home/bob", "a.txt", "/home/bob/a.txt"),
        ("/home/bob/", "a.txt", "/home/bob/a.txt"),
        ("", "a.txt", "a.txt"),
        (None, "a.txt", "a.txt"),
        ("/home/bob", "", "/home/bob"),
        ("C:/mixed\\path", "a.txt", "C:/mixed\\path/a.txt"),
    ],
)
def test_join_remote_path(directory, name, expected):
    assert join_remote_path(directory, name) == expected
