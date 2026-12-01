"""Session cookies (expires_utc = 0) are live and past expiries are expired (audit #123)."""

import sqlite3
from contextlib import closing
from datetime import UTC, datetime

from file_enrichment_modules.chromium_cookies.analyzer import _read_report_data

CHROMIUM_EPOCH_OFFSET = 11644473600


def chromium_time(dt: datetime) -> int:
    return int((dt.timestamp() + CHROMIUM_EPOCH_OFFSET) * 1_000_000)


def cookies_db(expiries: list[int | None]) -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute(
        """CREATE TABLE cookies (creation_utc INTEGER, host_key TEXT, source_port INTEGER, path TEXT, name TEXT,
        expires_utc INTEGER, last_access_utc INTEGER, last_update_utc INTEGER, is_secure INTEGER,
        is_httponly INTEGER, is_persistent INTEGER, samesite INTEGER)"""
    )
    for i, expires in enumerate(expiries):
        conn.execute(
            "INSERT INTO cookies VALUES (1, 'example.com', 443, '/', ?, ?, 1, 1, 1, 1, ?, 0)",
            (f"c{i}", expires, int(bool(expires))),
        )
    return conn


def test_session_cookies_are_live():
    future = chromium_time(datetime(2999, 1, 1, tzinfo=UTC))
    past = chromium_time(datetime(2000, 1, 1, tzinfo=UTC))
    with closing(cookies_db([0, 0, None, future, past])) as conn:
        data = _read_report_data(conn)
    assert data["cookie_count"] == 5
    assert data["non_expired_count"] == 4  # two session, one NULL, one future


def test_only_expired_cookies():
    past = chromium_time(datetime(2000, 1, 1, tzinfo=UTC))
    with closing(cookies_db([past, past])) as conn:
        assert _read_report_data(conn)["non_expired_count"] == 0
