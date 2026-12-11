"""A key that becomes available while a Cookies / Login Data / Local State file is being processed.

Rows are decrypted one by one and stored together at the end. A Local State (state key) or masterkey processed in
between sweeps the stored rows before this file's rows exist, so without a re-check after storing, the rows that were
read before the key arrived stay encrypted until an unrelated key shows up.
"""

import base64
import json
import os
import sqlite3
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID

import pytest
from chromium import cookies, local_state, logins, retry
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from nemesis_dpapi import EncryptionFilter, MasterKeyNotDecryptedError

PROJECT_A = UUID("00000000-0000-0000-0000-00000000000a")

SOURCE, USER, BROWSER, PROJECT = "host://WS01", "bob", "chrome", PROJECT_A
KEY = b"K" * 32
MK_GUID = "11111111-2222-3333-4444-555555555555"
FILE = SimpleNamespace(object_id="obj-1", agent_id="agent", source=SOURCE, project_id=PROJECT, path="/x")


def v10(plaintext: bytes) -> bytes:
    nonce = os.urandom(12)
    return b"v10" + nonce + AESGCM(KEY).encrypt(nonce, plaintext, None)


def state_key(key_bytes_dec=None, app_bound_key_dec=None) -> dict:
    return {
        "id": 7,
        "username": USER,
        "browser": BROWSER,
        "key_bytes_dec": key_bytes_dec,
        "app_bound_key_dec": app_bound_key_dec,
    }


@pytest.fixture
def sweeps(monkeypatch):
    for_state_key = AsyncMock()
    for_masterkey = AsyncMock()
    monkeypatch.setattr(retry, "retry_decrypt_chromium_data_for_state_key", for_state_key)
    monkeypatch.setattr(retry, "retry_decrypt_chromium_data", for_masterkey)
    return SimpleNamespace(state_key=for_state_key, masterkey=for_masterkey)


def manager(decrypted_guids=()):
    dpapi = MagicMock()

    async def get_masterkeys(guid=None, *, project_id, encryption_filter=EncryptionFilter.ALL, **_):
        assert project_id == PROJECT
        assert encryption_filter == EncryptionFilter.DECRYPTED_ONLY
        return [object()] if str(guid) in decrypted_guids else []

    dpapi.get_masterkeys = AsyncMock(side_effect=get_masterkeys)
    return dpapi


# --- retry_rows_stored_undecrypted ---


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("pending_type", "keys"),
    [("key", [state_key(key_bytes_dec=KEY)]), ("abe", [state_key(app_bound_key_dec=KEY)])],
)
async def test_state_key_rows_are_swept_when_a_usable_key_now_exists(monkeypatch, sweeps, pending_type, keys):
    monkeypatch.setattr(retry, "get_all_state_keys_from_source", AsyncMock(return_value=keys))
    pool = MagicMock()
    await retry.retry_rows_stored_undecrypted(
        [(pending_type, None)], SOURCE, USER, BROWSER, None, pool, project_id=PROJECT
    )
    sweeps.state_key.assert_awaited_once_with(SOURCE, USER, BROWSER, pool, project_id=PROJECT)
    assert retry.get_all_state_keys_from_source.await_args.kwargs["project_id"] == PROJECT


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "keys",
    [
        [],  # Local State not processed yet
        [state_key()],  # its key still waits for a masterkey
        [state_key(key_bytes_dec=KEY)],  # only the v10 key: no use for v20 rows
    ],
)
async def test_no_sweep_without_a_usable_state_key(monkeypatch, sweeps, keys):
    monkeypatch.setattr(retry, "get_all_state_keys_from_source", AsyncMock(return_value=keys))
    await retry.retry_rows_stored_undecrypted(
        [("abe", None)], SOURCE, USER, BROWSER, None, MagicMock(), project_id=PROJECT
    )
    sweeps.state_key.assert_not_awaited()


@pytest.mark.asyncio
async def test_dpapi_rows_are_retried_once_per_decrypted_masterkey(monkeypatch, sweeps):
    other = "99999999-8888-7777-6666-555555555555"
    dpapi = manager(decrypted_guids={MK_GUID})
    pool = MagicMock()
    pending = [("dpapi", MK_GUID), ("dpapi", MK_GUID), ("dpapi", other)]

    await retry.retry_rows_stored_undecrypted(pending, SOURCE, USER, BROWSER, dpapi, pool, project_id=PROJECT)

    sweeps.masterkey.assert_awaited_once()
    args, kwargs = sweeps.masterkey.await_args
    assert str(args[0]) == MK_GUID
    assert kwargs == {"project_id": PROJECT, "include_state_key_rows": False}
    sweeps.state_key.assert_not_awaited()


@pytest.mark.asyncio
async def test_nothing_to_retry(monkeypatch, sweeps):
    lookup = AsyncMock(return_value=[state_key(key_bytes_dec=KEY)])
    monkeypatch.setattr(retry, "get_all_state_keys_from_source", lookup)
    dpapi = manager(decrypted_guids={MK_GUID})
    # empty values ("unknown") have no key to wait for; DPAPI rows need a manager to be decrypted
    await retry.retry_rows_stored_undecrypted(
        [("unknown", None), ("dpapi", MK_GUID)], SOURCE, USER, BROWSER, None, MagicMock(), project_id=PROJECT
    )
    await retry.retry_rows_stored_undecrypted([], SOURCE, USER, BROWSER, dpapi, MagicMock(), project_id=PROJECT)
    lookup.assert_not_awaited()
    dpapi.get_masterkeys.assert_not_awaited()
    sweeps.state_key.assert_not_awaited()
    sweeps.masterkey.assert_not_awaited()


# --- Cookies / Login Data: what is handed to the re-check after storing ---


class InsertConn:
    def __init__(self):
        self.inserted = []

    async def executemany(self, query, rows):
        self.inserted.extend(rows)


class InsertPool:
    def __init__(self):
        self.conn = InsertConn()

    def acquire(self):
        conn = self.conn

        class Ctx:
            async def __aenter__(self):
                return conn

            async def __aexit__(self, *exc):
                return False

        return Ctx()


def cookies_db(path, values: list[bytes]) -> str:
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE cookies (host_key, name, path, creation_utc, expires_utc, last_access_utc, last_update_utc,"
        " is_secure, is_httponly, is_persistent, samesite, source_port, encrypted_value BLOB)"
    )
    for i, enc in enumerate(values):
        conn.execute(
            "INSERT INTO cookies VALUES ('.example.com', ?, '/', 0, 0, 0, 0, 1, 1, 1, 1, 443, ?)", (f"c{i}", enc)
        )
    conn.commit()
    conn.close()
    return str(path)


def logins_db(path, values: list[bytes]) -> str:
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE logins (origin_url, username_value, signon_realm, date_created, date_last_used,"
        " date_password_modified, times_used, password_value BLOB)"
    )
    for i, enc in enumerate(values):
        conn.execute("INSERT INTO logins VALUES (?, 'alice', 'r', 0, 0, 0, 1, ?)", (f"https://site{i}/", enc))
    conn.commit()
    conn.close()
    return str(path)


@pytest.fixture
def key_arrives_midway(monkeypatch):
    """The profile's state key shows up after the first row was read: row 1 is stored encrypted, row 2 decrypted."""
    recheck = AsyncMock()
    for module in (cookies, logins):
        monkeypatch.setattr(module, "get_state_key_id", AsyncMock(side_effect=[None, 7]))
        monkeypatch.setattr(module, "get_state_key_bytes", AsyncMock(return_value=KEY))
        monkeypatch.setattr(module, "try_decrypt_with_all_keys", AsyncMock(return_value=(None, None)))
        monkeypatch.setattr(module, "retry_rows_stored_undecrypted", recheck)
    return recheck


@pytest.mark.asyncio
async def test_cookies_stored_undecrypted_are_rechecked_after_insert(tmp_path, key_arrives_midway):
    db = cookies_db(tmp_path / "Cookies", [v10(b"first"), v10(b"second"), b""])
    pool = InsertPool()
    dpapi = MagicMock()

    await cookies._insert_cookies(FILE, USER, BROWSER, db, dpapi, pool)

    assert [row[21] for row in pool.conn.inserted] == [False, True, False]  # is_decrypted
    key_arrives_midway.assert_awaited_once()
    args, kwargs = key_arrives_midway.await_args
    assert args == ([("key", None), ("unknown", None)], SOURCE, USER, BROWSER, dpapi, pool)
    assert kwargs == {"project_id": PROJECT}


@pytest.mark.asyncio
async def test_logins_stored_undecrypted_are_rechecked_after_insert(tmp_path, key_arrives_midway):
    db = logins_db(tmp_path / "Login Data", [v10(b"first"), v10(b"second")])
    pool = InsertPool()

    await logins._insert_logins(FILE, USER, BROWSER, db, None, pool)

    key_arrives_midway.assert_awaited_once()
    assert key_arrives_midway.await_args.args[0] == [("key", None)]


@pytest.mark.asyncio
async def test_all_rows_decrypted_needs_no_recheck(tmp_path, monkeypatch):
    recheck = AsyncMock()
    monkeypatch.setattr(cookies, "get_state_key_id", AsyncMock(return_value=7))
    monkeypatch.setattr(cookies, "get_state_key_bytes", AsyncMock(return_value=KEY))
    monkeypatch.setattr(cookies, "retry_rows_stored_undecrypted", recheck)

    await cookies._insert_cookies(
        FILE, USER, BROWSER, cookies_db(tmp_path / "Cookies", [v10(b"x")]), None, InsertPool()
    )

    recheck.assert_not_awaited()


@pytest.mark.asyncio
async def test_recheck_failure_does_not_fail_the_file(tmp_path, key_arrives_midway):
    key_arrives_midway.side_effect = RuntimeError("db down")
    pool = InsertPool()
    await cookies._insert_cookies(FILE, USER, BROWSER, cookies_db(tmp_path / "Cookies", [v10(b"x")]), None, pool)
    assert len(pool.conn.inserted) == 1


# --- Local State: its masterkey decrypted while the file was processed ---


class StateKeyConn:
    async def execute(self, query, *params):
        return "UPDATE 0"

    async def fetchrow(self, query, *params):
        return {"id": 7}


def local_state_json() -> str:
    blob = b"\x01\x00\x00\x00\xd0\x8c\x9d\xdf\x01\x15\xd1\x11\x8c\x7a\x00\xc0\x4f\xc2\x97\xeb" + b"\x00" * 40
    return json.dumps({"os_crypt": {"encrypted_key": base64.b64encode(b"DPAPI" + blob).decode()}})


@pytest.fixture
def local_state_env(monkeypatch):
    monkeypatch.setattr(local_state.Blob, "from_bytes", MagicMock(return_value=SimpleNamespace(masterkey_guid=MK_GUID)))
    monkeypatch.setattr(local_state, "_get_chromekeys_from_source", AsyncMock(return_value=[]))
    monkeypatch.setattr(local_state, "_add_user_masterkey_link", AsyncMock())
    env = SimpleNamespace(
        sweep=AsyncMock(),
        retry_state_key=AsyncMock(
            return_value={"decrypted_v1": True, "decrypted_abe_stage1": False, "decrypted_abe_stage2": False}
        ),
    )
    monkeypatch.setattr(local_state, "retry_decrypt_chromium_data_for_state_key", env.sweep)
    monkeypatch.setattr(local_state, "retry_decrypt_state_key", env.retry_state_key)
    pool = MagicMock()
    pool.acquire.return_value.__aenter__ = AsyncMock(return_value=StateKeyConn())
    pool.acquire.return_value.__aexit__ = AsyncMock(return_value=False)
    env.pool = pool
    return env


@pytest.mark.asyncio
async def test_state_key_is_retried_when_its_masterkey_was_decrypted_meanwhile(local_state_env):
    dpapi = manager(decrypted_guids={MK_GUID})
    dpapi.decrypt_blob = AsyncMock(side_effect=MasterKeyNotDecryptedError("not yet"))

    await local_state._insert_state_keys(FILE, USER, BROWSER, local_state_json(), local_state_env.pool, dpapi)

    local_state_env.retry_state_key.assert_awaited_once_with(7, dpapi, local_state_env.pool)
    local_state_env.sweep.assert_awaited_once_with(SOURCE, USER, BROWSER, local_state_env.pool, project_id=PROJECT)


@pytest.mark.asyncio
async def test_state_key_waiting_for_a_missing_masterkey_is_left_alone(local_state_env):
    dpapi = manager(decrypted_guids=())
    dpapi.decrypt_blob = AsyncMock(side_effect=MasterKeyNotDecryptedError("not yet"))

    await local_state._insert_state_keys(FILE, USER, BROWSER, local_state_json(), local_state_env.pool, dpapi)

    dpapi.get_masterkeys.assert_awaited_once()
    local_state_env.retry_state_key.assert_not_awaited()
    local_state_env.sweep.assert_not_awaited()


@pytest.mark.asyncio
async def test_decrypted_state_key_needs_no_recheck(local_state_env):
    dpapi = manager(decrypted_guids={MK_GUID})
    dpapi.decrypt_blob = AsyncMock(return_value=KEY)

    await local_state._insert_state_keys(FILE, USER, BROWSER, local_state_json(), local_state_env.pool, dpapi)

    dpapi.get_masterkeys.assert_not_awaited()
    local_state_env.retry_state_key.assert_not_awaited()
    local_state_env.sweep.assert_awaited_once()  # the existing sweep for a decrypted key
