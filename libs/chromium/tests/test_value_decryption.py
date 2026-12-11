"""#55, #111, #122: decrypted Chromium values come out exactly as the browser stored them.

Ciphertexts are built the way Chromium's os_crypt does on Windows: "v10"/"v20" | 12-byte nonce | AES-256-GCM
ciphertext | 16-byte tag. Saved passwords are encrypted as-is; cookies get SHA-256(host_key) prepended to the
plaintext when the Cookies DB `meta` version is >= 24.
"""

import hashlib
import os
import sqlite3
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
from chromium import cookies, helpers, logins, retry
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PROJECT_A = UUID("00000000-0000-0000-0000-00000000000a")

KEY = b"K" * 32  # v10 key (Local State os_crypt.encrypted_key)
ABE_KEY = b"A" * 32  # v20 App-Bound key
WRONG_KEY = b"W" * 32
HOST = ".example.com"
USER, BROWSER = "bob", "chrome"
FILE = SimpleNamespace(object_id="obj-1", agent_id="agent", source="host://WS01", project_id=PROJECT_A, path="/x")
PASSWORD_LENGTHS = [1, 16, 17, 32, 33, 100]


def chrome_encrypt(plaintext: bytes, key: bytes = KEY, prefix: bytes = b"v10") -> bytes:
    nonce = os.urandom(12)
    return prefix + nonce + AESGCM(key).encrypt(nonce, plaintext, None)


def cookie_plaintext(value: bytes, meta_version: int | None, host: str = HOST) -> bytes:
    """What Chromium encrypts for a cookie value in a DB of this version."""
    if meta_version is not None and meta_version >= 24:
        return hashlib.sha256(host.encode()).digest() + value
    return value


def password(n: int) -> str:
    return "".join(chr(ord("a") + i % 26) for i in range(n))


class FakeConn:
    def __init__(self, inserted, executed, rows):
        self.inserted, self.executed, self.rows = inserted, executed, rows

    async def executemany(self, query, rows):
        self.inserted.extend(rows)

    async def fetch(self, query, *params):
        self.executed.append(("fetch", " ".join(query.split()), params))
        return self.rows.get("cookies" if "chromium.cookies" in query else "logins", [])

    async def fetchrow(self, query, *params):
        return None

    async def execute(self, query, *params):
        self.executed.append(("execute", " ".join(query.split()), params))


class FakePool:
    def __init__(self, rows=None):
        self.inserted, self.executed, self.rows = [], [], rows or {}

    def acquire(self):
        conn = FakeConn(self.inserted, self.executed, self.rows)

        class Ctx:
            async def __aenter__(self):
                return conn

            async def __aexit__(self, *exc):
                return False

        return Ctx()


def logins_db(path, passwords: list[bytes]) -> str:
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE logins (origin_url, username_value, signon_realm, date_created, date_last_used,"
        " date_password_modified, times_used, password_value BLOB)"
    )
    for i, enc in enumerate(passwords):
        conn.execute("INSERT INTO logins VALUES (?, 'alice', 'r', 0, 0, 0, 1, ?)", (f"https://site{i}/", enc))
    conn.commit()
    conn.close()
    return str(path)


def cookies_db(path, values: list[tuple[str, bytes]], meta: str | None = None) -> str:
    """`meta` is SQL creating the meta table, or None for a DB without one."""
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE cookies (host_key, name, path, creation_utc, expires_utc, last_access_utc, last_update_utc,"
        " is_secure, is_httponly, is_persistent, samesite, source_port, encrypted_value BLOB)"
    )
    if meta:
        conn.executescript(meta)
    for i, (host, enc) in enumerate(values):
        conn.execute("INSERT INTO cookies VALUES (?, ?, '/', 0, 0, 0, 0, 1, 1, 1, 1, 443, ?)", (host, f"c{i}", enc))
    conn.commit()
    conn.close()
    return str(path)


def meta_table(version) -> str:
    return f"CREATE TABLE meta (key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR); INSERT INTO meta VALUES ('version', '{version}');"


@pytest.fixture
def primary_key(monkeypatch):
    """The profile's own state key is known (primary path)."""
    for module in (logins, cookies):
        monkeypatch.setattr(module, "get_state_key_id", AsyncMock(return_value=7))
        monkeypatch.setattr(
            module, "get_state_key_bytes", AsyncMock(side_effect=lambda _id, t, _p: KEY if t == "key" else ABE_KEY)
        )


@pytest.fixture
def backup_keys(monkeypatch):
    """No key for the profile: every key of the source is tried (backup path); a wrong one comes first."""
    for module in (logins, cookies):
        monkeypatch.setattr(module, "get_state_key_id", AsyncMock(return_value=None))
    keys = [
        {"id": 1, "username": "x", "browser": "y", "key_bytes_dec": WRONG_KEY, "app_bound_key_dec": WRONG_KEY},
        {"id": 2, "username": USER, "browser": BROWSER, "key_bytes_dec": KEY, "app_bound_key_dec": ABE_KEY},
    ]
    monkeypatch.setattr(helpers, "get_all_state_keys_from_source", AsyncMock(return_value=keys))


# --- decrypt_chrome_string ---


@pytest.mark.parametrize("n", [0, *PASSWORD_LENGTHS])
@pytest.mark.parametrize(("prefix", "key", "kind"), [(b"v10", KEY, "key"), (b"v20", ABE_KEY, "abe")])
def test_decrypt_returns_exact_plaintext(n, prefix, key, kind):
    plaintext = password(n).encode()
    assert helpers.decrypt_chrome_string(chrome_encrypt(plaintext, key, prefix), key, kind) == plaintext


def test_decrypt_with_wrong_key_fails_authentication():
    assert helpers.decrypt_chrome_string(chrome_encrypt(b"secret"), WRONG_KEY, "key") is None


@pytest.mark.parametrize("data", [b"v10" + b"\x00" * 20, chrome_encrypt(b"secret")[:-1] + b"\x00", b"v1"])
def test_decrypt_truncated_or_tampered_fails(data):
    assert helpers.decrypt_chrome_string(data, KEY, "key") is None


def test_decrypt_prefix_must_match_encryption_type():
    assert helpers.decrypt_chrome_string(chrome_encrypt(b"secret", ABE_KEY, b"v20"), ABE_KEY, "key") is None


# --- logins (#55, #122) ---


def login_values(pool) -> list[str]:
    return [row[18] for row in pool.inserted]


@pytest.mark.asyncio
@pytest.mark.parametrize(("prefix", "key"), [(b"v10", KEY), (b"v20", ABE_KEY)])
async def test_login_passwords_decrypt_exactly_on_primary_path(tmp_path, primary_key, prefix, key):
    passwords = [password(n) for n in PASSWORD_LENGTHS]
    db = logins_db(tmp_path / "Login Data", [chrome_encrypt(p.encode(), key, prefix) for p in passwords])
    pool = FakePool()
    await logins._insert_logins(FILE, USER, BROWSER, db, None, pool)
    assert login_values(pool) == passwords
    assert all(row[16] is True and row[15] == 7 for row in pool.inserted)


@pytest.mark.asyncio
@pytest.mark.parametrize(("prefix", "key"), [(b"v10", KEY), (b"v20", ABE_KEY)])
async def test_login_passwords_decrypt_exactly_on_backup_path(tmp_path, backup_keys, prefix, key):
    passwords = [password(n) for n in PASSWORD_LENGTHS]
    db = logins_db(tmp_path / "Login Data", [chrome_encrypt(p.encode(), key, prefix) for p in passwords])
    pool = FakePool()
    await logins._insert_logins(FILE, USER, BROWSER, db, None, pool)
    assert login_values(pool) == passwords  # v20 is no longer cut by 32 bytes
    assert all(row[15] == 2 for row in pool.inserted)  # the right key, not the first one tried


@pytest.mark.asyncio
async def test_empty_saved_password_is_decrypted(tmp_path, primary_key):
    db = logins_db(tmp_path / "Login Data", [chrome_encrypt(b"")])
    pool = FakePool()
    await logins._insert_logins(FILE, USER, BROWSER, db, None, pool)
    assert pool.inserted[0][16] is True and pool.inserted[0][18] == ""


@pytest.mark.asyncio
async def test_login_with_no_matching_key_stays_encrypted(tmp_path, monkeypatch):
    monkeypatch.setattr(logins, "get_state_key_id", AsyncMock(return_value=7))
    monkeypatch.setattr(logins, "get_state_key_bytes", AsyncMock(return_value=WRONG_KEY))
    monkeypatch.setattr(helpers, "get_all_state_keys_from_source", AsyncMock(return_value=[]))
    db = logins_db(tmp_path / "Login Data", [chrome_encrypt(b"hunter2")])
    pool = FakePool()
    await logins._insert_logins(FILE, USER, BROWSER, db, None, pool)
    assert pool.inserted[0][16] is False and pool.inserted[0][18] is None


# --- cookies (#111) ---

COOKIE_VALUES = [b"a", b"x" * 16, b"y" * 17, b"z" * 40, b"session=" + b"q" * 100]


def cookie_rows(pool) -> list[tuple]:
    return [(row[23], row[24]) for row in pool.inserted]


@pytest.mark.asyncio
@pytest.mark.parametrize("meta_version", [23, 24])
@pytest.mark.parametrize(("prefix", "key"), [(b"v10", KEY), (b"v20", ABE_KEY)])
@pytest.mark.parametrize("keys", ["primary_key", "backup_keys"])
async def test_cookie_values_follow_meta_version(tmp_path, request, keys, prefix, key, meta_version):
    request.getfixturevalue(keys)
    values = [(HOST, chrome_encrypt(cookie_plaintext(v, meta_version), key, prefix)) for v in COOKIE_VALUES]
    db = cookies_db(tmp_path / "Cookies", values, meta_table(meta_version))
    pool = FakePool()
    await cookies._insert_cookies(FILE, USER, BROWSER, db, None, pool)
    assert cookie_rows(pool) == [(v.decode(), meta_version) for v in COOKIE_VALUES]


@pytest.mark.asyncio
async def test_cookie_value_starting_with_32_bytes_is_kept_in_old_db(tmp_path, primary_key):
    """meta.version 23 has no prefix: a long value is not cut just because of its length."""
    value = b"0123456789abcdef0123456789abcdef-rest"
    db = cookies_db(tmp_path / "Cookies", [(HOST, chrome_encrypt(value))], meta_table(23))
    pool = FakePool()
    await cookies._insert_cookies(FILE, USER, BROWSER, db, None, pool)
    assert cookie_rows(pool) == [(value.decode(), 23)]


@pytest.mark.asyncio
@pytest.mark.parametrize("has_prefix", [True, False])
async def test_cookie_db_without_meta_detects_prefix_by_hash(tmp_path, primary_key, has_prefix):
    plaintext = cookie_plaintext(b"value", 24 if has_prefix else 23)
    db = cookies_db(tmp_path / "Cookies", [(HOST, chrome_encrypt(plaintext))])
    pool = FakePool()
    await cookies._insert_cookies(FILE, USER, BROWSER, db, None, pool)
    assert cookie_rows(pool) == [("value", None)]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "meta",
    [
        "CREATE VIEW meta AS SELECT 'version' AS key, '24' AS value",  # a view is never read
        meta_table("not-a-number"),
        "CREATE TABLE meta (key, value); INSERT INTO meta VALUES ('last_compatible_version', '24');",
    ],
)
async def test_unusable_meta_version_is_unknown(tmp_path, primary_key, meta):
    db = cookies_db(tmp_path / "Cookies", [(HOST, chrome_encrypt(b"value"))], meta)
    pool = FakePool()
    await cookies._insert_cookies(FILE, USER, BROWSER, db, None, pool)
    assert cookie_rows(pool) == [("value", None)]


@pytest.mark.asyncio
async def test_cookie_with_wrong_key_stays_encrypted(tmp_path, monkeypatch):
    monkeypatch.setattr(cookies, "get_state_key_id", AsyncMock(return_value=7))
    monkeypatch.setattr(cookies, "get_state_key_bytes", AsyncMock(return_value=WRONG_KEY))
    monkeypatch.setattr(helpers, "get_all_state_keys_from_source", AsyncMock(return_value=[]))
    db = cookies_db(tmp_path / "Cookies", [(HOST, chrome_encrypt(b"value"))], meta_table(24))
    pool = FakePool()
    await cookies._insert_cookies(FILE, USER, BROWSER, db, None, pool)
    assert pool.inserted[0][21] is False and pool.inserted[0][23] is None


def test_cookie_value_from_plaintext_edges():
    digest = hashlib.sha256(HOST.encode()).digest()
    assert helpers.cookie_value_from_plaintext(b"short", 24, HOST) == b"short"  # malformed: nothing to strip
    assert helpers.cookie_value_from_plaintext(digest, 24, HOST) == b""
    assert helpers.cookie_value_from_plaintext(b"\x00" * 32 + b"v", None, HOST) == b"\x00" * 32 + b"v"
    assert helpers.cookie_value_from_plaintext(digest + b"v", None, None) == digest + b"v"
    assert helpers.cookie_value_from_plaintext(digest + b"v", 23, HOST) == digest + b"v"


# --- retry paths ---


def pending_cookie(row_id, value: bytes, meta_version, prefix=b"v10", key=KEY):
    return {
        "id": row_id,
        "encryption_type": "key" if prefix == b"v10" else "abe",
        "masterkey_guid": None,
        "state_key_id": 7,
        "value_enc": chrome_encrypt(cookie_plaintext(value, meta_version), key, prefix),
        "project_id": FILE.project_id,
        "source": FILE.source,
        "username": USER,
        "browser": BROWSER,
        "host_key": HOST,
        "db_meta_version": meta_version,
    }


def pending_login(row_id, value: bytes, prefix=b"v10", key=KEY):
    row = pending_cookie(row_id, b"", None, prefix, key)
    del row["value_enc"], row["host_key"], row["db_meta_version"]
    row["password_value_enc"] = chrome_encrypt(value, key, prefix)
    return row


def updates(pool, table) -> dict:
    return {e[2][2]: e[2][0] for e in pool.executed if e[0] == "execute" and f"UPDATE chromium.{table}" in e[1]}


@pytest.fixture
def retry_keys(monkeypatch):
    monkeypatch.setattr(
        retry, "get_state_key_bytes", AsyncMock(side_effect=lambda _id, t, _p: KEY if t == "key" else ABE_KEY)
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(("prefix", "key"), [(b"v10", KEY), (b"v20", ABE_KEY)])
async def test_retry_decrypts_cookies_by_meta_version_and_logins_exactly(retry_keys, prefix, key):
    cookie_rows_ = [
        pending_cookie(1, b"y" * 17, 23, prefix, key),
        pending_cookie(2, b"y" * 17, 24, prefix, key),
        pending_cookie(3, b"z" * 40, 24, prefix, key),
        pending_cookie(4, b"z" * 40, None, prefix, key),  # unknown version, prefix detected by hash
    ]
    login_rows = [pending_login(10 + n, password(n).encode(), prefix, key) for n in PASSWORD_LENGTHS]
    pool = FakePool({"cookies": cookie_rows_, "logins": login_rows})
    result = await retry.retry_decrypt_chromium_data_for_state_key(
        FILE.source, USER, BROWSER, pool, project_id=FILE.project_id
    )
    assert (result["cookies_decrypted"], result["logins_decrypted"]) == (4, len(PASSWORD_LENGTHS))
    assert updates(pool, "cookies") == {1: "y" * 17, 2: "y" * 17, 3: "z" * 40, 4: "z" * 40}
    assert updates(pool, "logins") == {10 + n: password(n) for n in PASSWORD_LENGTHS}


@pytest.mark.asyncio
async def test_retry_cookie_query_reads_host_and_meta_version(retry_keys):
    pool = FakePool()
    await retry.retry_decrypt_chromium_data_for_state_key(FILE.source, USER, BROWSER, pool, project_id=FILE.project_id)
    cookie_query = next(q for kind, q, _ in pool.executed if kind == "fetch" and "chromium.cookies" in q)
    login_query = next(q for kind, q, _ in pool.executed if kind == "fetch" and "chromium.logins" in q)
    assert "host_key, db_meta_version" in cookie_query
    assert "db_meta_version" not in login_query


@pytest.mark.asyncio
async def test_retry_with_wrong_key_leaves_rows_pending(monkeypatch):
    monkeypatch.setattr(retry, "get_state_key_bytes", AsyncMock(return_value=WRONG_KEY))
    pool = FakePool({"cookies": [pending_cookie(1, b"v", 24)], "logins": [pending_login(2, b"pw")]})
    result = await retry.retry_decrypt_chromium_data_for_state_key(
        FILE.source, USER, BROWSER, pool, project_id=FILE.project_id
    )
    assert (result["cookies_decrypted"], result["logins_decrypted"]) == (0, 0)
    assert updates(pool, "cookies") == updates(pool, "logins") == {}


def test_abe_v3_without_chromekey_needs_the_cng_key():
    """A v3 App-Bound blob parsed without the 'Google Chromekey1' key has no xored_aes_key: derivation reports that
    the CNG key is missing instead of failing on a KeyError."""
    from unittest.mock import patch

    from chromium import helpers

    content = bytes([3]) + b"\x00" * (32 + 12 + 32 + 16)
    header = b"\x02" * 4
    blob = len(header).to_bytes(4, "little") + header + len(content).to_bytes(4, "little") + content
    parsed = helpers.parse_abe_blob(blob, chromekey=None)
    assert parsed is not None and parsed["version"] == 3 and "xored_aes_key" not in parsed

    with patch.object(helpers.logger, "warning") as warning:
        assert helpers.derive_abe_key(parsed) is None
    assert "Chromekey1" in warning.call_args.args[0]


# --- empty values decrypted with DPAPI (pre-v80 Chrome) are decrypted, not retried forever (#193) ---

DPAPI_BLOB = (
    __import__("pathlib").Path(__file__).resolve().parents[2] / "nemesis_dpapi/tests/fixtures/blob_without_entropy.bin"
).read_bytes()


class EmptyDpapi:
    """A DPAPI manager whose masterkey is decrypted and whose blob holds an empty value."""

    def __init__(self, plaintext: bytes = b""):
        self.plaintext = plaintext

    async def decrypt_blob(self, blob, entropy=None, *, project_id):
        return self.plaintext


@pytest.mark.asyncio
@pytest.mark.parametrize("plaintext", [b"", b"secret"])
async def test_dpapi_login_with_empty_or_set_password_is_decrypted(tmp_path, primary_key, plaintext):
    db = logins_db(tmp_path / "Login Data", [DPAPI_BLOB])
    pool = FakePool()
    await logins._insert_logins(FILE, USER, BROWSER, db, EmptyDpapi(plaintext), pool)
    assert pool.inserted[0][16] is True and pool.inserted[0][18] == plaintext.decode()


@pytest.mark.asyncio
@pytest.mark.parametrize("plaintext", [b"", b"value"])
async def test_dpapi_cookie_with_empty_or_set_value_is_decrypted(tmp_path, primary_key, plaintext):
    db = cookies_db(tmp_path / "Cookies", [(HOST, DPAPI_BLOB)])
    pool = FakePool()
    await cookies._insert_cookies(FILE, USER, BROWSER, db, EmptyDpapi(plaintext), pool)
    row = pool.inserted[0]
    assert True in row and plaintext.decode() in row


def _pending_dpapi(row_id, column):
    guid = str(helpers.Blob.from_bytes(DPAPI_BLOB).masterkey_guid)
    row = pending_cookie(row_id, b"", None)
    row.update({"encryption_type": "dpapi", "masterkey_guid": guid, "state_key_id": None})
    if column == "password_value_enc":
        del row["value_enc"], row["host_key"], row["db_meta_version"]
    row[column] = DPAPI_BLOB
    return row, guid


@pytest.mark.asyncio
async def test_retry_marks_empty_dpapi_values_decrypted():
    cookie, guid = _pending_dpapi(1, "value_enc")
    login, _ = _pending_dpapi(2, "password_value_enc")
    pool = FakePool({"cookies": [cookie], "logins": [login]})
    result = await retry.retry_decrypt_chromium_data(guid, EmptyDpapi(b""), pool, project_id=FILE.project_id)
    assert (result["cookies_decrypted"], result["logins_decrypted"]) == (1, 1)
    assert updates(pool, "cookies") == {1: ""} and updates(pool, "logins") == {2: ""}
