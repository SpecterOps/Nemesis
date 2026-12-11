"""Older Chromium schemas (#110) and one malformed value (#121) don't fail the whole file."""

import os
import sqlite3
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
from chromium import cookies, logins
from common.untrusted_sqlite import UnexpectedSqliteSchema, read_untrusted_sqlite
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from tests.test_stored_undecrypted_retry import InsertPool

PROJECT_A = UUID("00000000-0000-0000-0000-00000000000a")

KEY = b"K" * 32
FILE = SimpleNamespace(object_id="obj-1", agent_id="agent", source="host://WS01", project_id=PROJECT_A, path="/x")
# Starts like a DPAPI blob but isn't one: detect_encryption_type raises on it
BAD_DPAPI = b"\x01\x00\x00\x00" + b"\xff" * 8


def v10(plaintext: bytes) -> bytes:
    nonce = os.urandom(12)
    return b"v10" + nonce + AESGCM(KEY).encrypt(nonce, plaintext, None)


def make_db(path, create: str, rows: list[tuple]) -> str:
    conn = sqlite3.connect(path)
    conn.execute(create)
    for row in rows:
        conn.execute(f"INSERT INTO {create.split()[2]} VALUES ({', '.join('?' * len(row))})", row)
    conn.commit()
    conn.close()
    return str(path)


# Cookie DB before v18 (~Chrome 114, Electron apps): no last_update_utc, no source_port
OLD_COOKIES = (
    "CREATE TABLE cookies (host_key, name, path, creation_utc, expires_utc, last_access_utc,"
    " is_secure, is_httponly, is_persistent, samesite, encrypted_value BLOB)"
)
# Login Data from ~Chrome 89-100: no date_password_modified
OLD_LOGINS = (
    "CREATE TABLE logins (origin_url, username_value, signon_realm, date_created, date_last_used,"
    " times_used, password_value BLOB)"
)


def test_old_cookie_schema_reads_missing_columns_as_null(tmp_path):
    db = make_db(tmp_path / "Cookies", OLD_COOKIES, [(".site", "sid", "/", 1, 2, 3, 1, 1, 1, 0, b"v10x")])
    _meta, rows = read_untrusted_sqlite(db, cookies._read_cookie_rows)
    (row,) = rows
    named = dict(zip(cookies.COOKIE_COLUMNS, row, strict=True))
    assert named["last_update_utc"] is None and named["source_port"] is None
    assert named["host_key"] == b".site" and named["encrypted_value"] == b"v10x"


def test_old_login_schema_reads_missing_columns_as_null(tmp_path):
    db = make_db(tmp_path / "Login Data", OLD_LOGINS, [("https://a", "alice", "r", 1, 2, 3, b"v10x")])
    (row,) = read_untrusted_sqlite(db, logins._read_login_rows)
    named = dict(zip(logins.LOGIN_COLUMNS, row, strict=True))
    assert named["date_password_modified"] is None
    assert named["origin_url"] == b"https://a" and named["password_value"] == b"v10x"


@pytest.mark.parametrize(
    ("reader", "create"),
    [
        (cookies._read_cookie_rows, "CREATE TABLE cookies (host_key, name, path)"),
        (logins._read_login_rows, "CREATE TABLE logins (origin_url, signon_realm)"),
    ],
)
def test_missing_required_column_is_an_unexpected_schema(tmp_path, reader, create):
    db = make_db(tmp_path / "db", create, [])
    with pytest.raises(UnexpectedSqliteSchema, match="missing column"):
        read_untrusted_sqlite(db, reader)


@pytest.fixture
def no_keys(monkeypatch):
    for module in (cookies, logins):
        monkeypatch.setattr(module, "get_state_key_id", AsyncMock(return_value=7))
        monkeypatch.setattr(module, "get_state_key_bytes", AsyncMock(return_value=KEY))
        monkeypatch.setattr(module, "try_decrypt_with_all_keys", AsyncMock(return_value=(None, None)))
        monkeypatch.setattr(module, "retry_rows_stored_undecrypted", AsyncMock())


@pytest.mark.asyncio
async def test_one_malformed_cookie_value_does_not_drop_the_rest(tmp_path, no_keys):
    rows = [
        (".site", f"c{i}", "/", 0, 0, 0, 1, 1, 1, 0, value) for i, value in enumerate([v10(b"a"), BAD_DPAPI, v10(b"b")])
    ]
    db = make_db(tmp_path / "Cookies", OLD_COOKIES, rows)
    pool = InsertPool()
    await cookies._insert_cookies(FILE, "bob", "chrome", db, None, pool)
    inserted = pool.conn.inserted
    assert [r[7] for r in inserted] == ["c0", "c1", "c2"]  # name
    assert [r[18] for r in inserted] == ["key", "unknown", "key"]  # encryption_type
    assert [r[21] for r in inserted] == [True, False, True]  # is_decrypted
    assert [r[12] for r in inserted] == [None, None, None]  # last_update_utc, absent in this schema


@pytest.mark.asyncio
async def test_one_malformed_password_value_does_not_drop_the_rest(tmp_path, no_keys):
    rows = [(f"https://site{i}", "alice", "r", 0, 0, 1, value) for i, value in enumerate([v10(b"pw1"), BAD_DPAPI])]
    db = make_db(tmp_path / "Login Data", OLD_LOGINS, rows)
    pool = InsertPool()
    await logins._insert_logins(FILE, "bob", "chrome", db, None, pool)
    inserted = pool.conn.inserted
    assert [r[13] for r in inserted] == ["key", "unknown"]  # encryption_type
    assert [r[18] for r in inserted] == ["pw1", None]  # password_value_dec
