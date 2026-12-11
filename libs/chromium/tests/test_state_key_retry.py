"""#109: once a profile's state key decrypts (Local State processed late, or an ABE key unlocked by a chromekey),
its pending key/abe cookies and logins are decrypted immediately instead of waiting for a masterkey event."""

import base64
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID

import pytest
from chromium import local_state, retry
from nemesis_dpapi import MasterKeyNotFoundError

PROJECT_A = UUID("00000000-0000-0000-0000-00000000000a")

SOURCE, USER, BROWSER, PROJECT = "host://WS01", "bob", "chrome", PROJECT_A
STATE_KEY = b"k" * 32


class FakeConn:
    def __init__(self, cookies=(), logins=(), state_key_id=7):
        self.cookies = list(cookies)
        self.logins = list(logins)
        self.state_key_id = state_key_id
        self.fetch_calls = []
        self.executed = []

    async def fetch(self, query, *params):
        self.fetch_calls.append((query, params))
        return self.cookies if "chromium.cookies" in query else self.logins

    async def fetchrow(self, query, *params):
        return {"id": self.state_key_id} if self.state_key_id else None

    async def execute(self, query, *params):
        self.executed.append((" ".join(query.split()), params))
        return "UPDATE 1"


class FakePool:
    def __init__(self, conn):
        self.conn = conn

    def acquire(self):
        conn = self.conn

        class Ctx:
            async def __aenter__(self):
                return conn

            async def __aexit__(self, *exc):
                return False

        return Ctx()


def pending(row_id, column, encryption_type="key", state_key_id=7):
    return {
        "id": row_id,
        "encryption_type": encryption_type,
        "masterkey_guid": None,
        "state_key_id": state_key_id,
        column: b"ciphertext",
        "project_id": PROJECT,
        "source": SOURCE,
        "username": USER,
        "browser": BROWSER,
    }


def decrypted_updates(conn, table):
    return [
        e for e in conn.executed if e[0].startswith(f"UPDATE chromium.{table} SET") and "is_decrypted = TRUE" in e[0]
    ]


@pytest.fixture
def decrypts(monkeypatch):
    monkeypatch.setattr(retry, "get_state_key_bytes", AsyncMock(return_value=STATE_KEY))
    decrypt = MagicMock(return_value=b"secret-value")
    monkeypatch.setattr(retry, "decrypt_chrome_string", decrypt)
    return decrypt


# --- retry_decrypt_chromium_data_for_state_key ---


@pytest.mark.asyncio
async def test_pending_cookies_and_logins_are_decrypted(decrypts):
    conn = FakeConn(cookies=[pending(1, "value_enc")], logins=[pending(2, "password_value_enc", "abe")])
    result = await retry.retry_decrypt_chromium_data_for_state_key(
        SOURCE, USER, BROWSER, FakePool(conn), project_id=PROJECT
    )
    assert (result["cookies_decrypted"], result["logins_decrypted"]) == (1, 1)
    assert len(decrypted_updates(conn, "cookies")) == 1
    assert len(decrypted_updates(conn, "logins")) == 1


@pytest.mark.asyncio
async def test_query_is_scoped_to_profile_and_undecrypted_key_rows(decrypts):
    conn = FakeConn()
    await retry.retry_decrypt_chromium_data_for_state_key(SOURCE, USER, BROWSER, FakePool(conn), project_id=PROJECT)
    assert len(conn.fetch_calls) == 2
    for query, params in conn.fetch_calls:
        assert params == (SOURCE, USER, BROWSER, PROJECT)
        assert "project_id = $4" in query
        assert "is_decrypted = FALSE" in query
        assert "encryption_type IN ('key', 'abe')" in query
        assert "dpapi" not in query  # DPAPI rows wait for their masterkey


@pytest.mark.asyncio
async def test_no_pending_rows_is_a_noop(decrypts):
    conn = FakeConn()
    result = await retry.retry_decrypt_chromium_data_for_state_key(
        SOURCE, USER, BROWSER, FakePool(conn), project_id=PROJECT
    )
    assert result["cookies_attempted"] == result["logins_attempted"] == 0
    assert conn.executed == []
    decrypts.assert_not_called()


@pytest.mark.asyncio
async def test_unknown_browser_is_a_noop():
    pool = MagicMock()
    result = await retry.retry_decrypt_chromium_data_for_state_key(SOURCE, USER, None, pool, project_id=PROJECT)
    assert result["cookies_attempted"] == 0
    pool.acquire.assert_not_called()


@pytest.mark.asyncio
async def test_rows_without_a_profile_user_are_retried_with_every_source_key(monkeypatch):
    """A profile path the parser cannot read (username None) still gets its rows decrypted once the key exists."""
    monkeypatch.setattr(retry, "get_state_key_bytes", AsyncMock(return_value=None))
    all_keys = AsyncMock(return_value=(b"secret-value", 9))
    monkeypatch.setattr(retry, "try_decrypt_with_all_keys", all_keys)
    row = pending(1, "value_enc", state_key_id=None) | {"username": None, "browser": "unknown"}
    conn = FakeConn(cookies=[row], logins=[pending(2, "password_value_enc", state_key_id=None) | {"username": None}])

    result = await retry.retry_decrypt_chromium_data_for_state_key(
        SOURCE, None, "unknown", FakePool(conn), project_id=PROJECT
    )

    assert (result["cookies_decrypted"], result["logins_decrypted"]) == (1, 1)
    for query, params in conn.fetch_calls:
        assert "username IS NOT DISTINCT FROM $2" in query
        assert params == (SOURCE, None, "unknown", PROJECT)
    assert all(call.kwargs["project_id"] == PROJECT for call in all_keys.await_args_list)
    # the row is linked to the state key that decrypted it
    assert decrypted_updates(conn, "cookies")[0][1][1] == 9


@pytest.mark.asyncio
async def test_masterkey_retry_falls_back_to_every_source_key(monkeypatch):
    monkeypatch.setattr(retry, "get_state_key_bytes", AsyncMock(return_value=None))
    monkeypatch.setattr(retry, "try_decrypt_with_all_keys", AsyncMock(return_value=(None, None)))
    conn = FakeConn(cookies=[pending(1, "value_enc", state_key_id=None)], state_key_id=None)
    result = await retry.retry_decrypt_chromium_data("guid-1", MagicMock(), FakePool(conn), project_id=PROJECT)
    assert result["cookies_decrypted"] == 0
    retry.try_decrypt_with_all_keys.assert_awaited_once()


@pytest.mark.asyncio
async def test_row_that_still_fails_stays_pending(monkeypatch):
    monkeypatch.setattr(retry, "get_state_key_bytes", AsyncMock(return_value=STATE_KEY))
    monkeypatch.setattr(retry, "decrypt_chrome_string", MagicMock(side_effect=ValueError("bad tag")))
    conn = FakeConn(cookies=[pending(1, "value_enc")])
    result = await retry.retry_decrypt_chromium_data_for_state_key(
        SOURCE, USER, BROWSER, FakePool(conn), project_id=PROJECT
    )
    assert result["cookies_decrypted"] == 0
    assert decrypted_updates(conn, "cookies") == []


@pytest.mark.asyncio
async def test_database_error_is_reported_not_raised():
    pool = MagicMock()
    pool.acquire.side_effect = RuntimeError("db down")
    result = await retry.retry_decrypt_chromium_data_for_state_key(SOURCE, USER, BROWSER, pool, project_id=PROJECT)
    assert result["errors"]


# --- Local State processed after Cookies / Login Data ---


def local_state_json() -> str:
    # "DPAPI" header + bytes that detect_encryption_type sees as a DPAPI blob (Blob parsing is patched).
    blob = b"\x01\x00\x00\x00\xd0\x8c\x9d\xdf\x01\x15\xd1\x11\x8c\x7a\x00\xc0\x4f\xc2\x97\xeb" + b"\x00" * 40
    return json.dumps({"os_crypt": {"encrypted_key": base64.b64encode(b"DPAPI" + blob).decode()}})


@pytest.fixture
def local_state_env(monkeypatch):
    blob = SimpleNamespace(masterkey_guid="11111111-2222-3333-4444-555555555555")
    monkeypatch.setattr(local_state.Blob, "from_bytes", MagicMock(return_value=blob))
    monkeypatch.setattr(local_state, "_get_chromekeys_from_source", AsyncMock(return_value=[]))
    retry_mock = AsyncMock()
    monkeypatch.setattr(local_state, "retry_decrypt_chromium_data_for_state_key", retry_mock)
    file_enriched = SimpleNamespace(object_id="obj", agent_id="agent", source=SOURCE, project_id=PROJECT, path="x")
    return file_enriched, retry_mock


@pytest.mark.asyncio
async def test_local_state_with_available_masterkey_decrypts_pending_rows(local_state_env):
    file_enriched, retry_mock = local_state_env
    dpapi = MagicMock()
    dpapi.decrypt_blob = AsyncMock(return_value=STATE_KEY)
    pool = FakePool(FakeConn())
    await local_state._insert_state_keys(file_enriched, USER, BROWSER, local_state_json(), pool, dpapi)
    retry_mock.assert_awaited_once_with(SOURCE, USER, BROWSER, pool, project_id=PROJECT)
    # the state key was decrypted with the file's project's masterkeys only
    assert dpapi.decrypt_blob.await_args.kwargs["project_id"] == PROJECT


@pytest.mark.asyncio
async def test_local_state_key_not_decrypted_leaves_rows_alone(local_state_env):
    file_enriched, retry_mock = local_state_env
    dpapi = MagicMock()
    dpapi.decrypt_blob = AsyncMock(side_effect=MasterKeyNotFoundError("missing"))
    dpapi.get_masterkeys = AsyncMock(return_value=[])
    await local_state._insert_state_keys(file_enriched, USER, BROWSER, local_state_json(), FakePool(FakeConn()), dpapi)
    retry_mock.assert_not_awaited()


def test_scoped_retry_is_exported():
    import chromium

    assert chromium.retry_decrypt_chromium_data_for_state_key is retry.retry_decrypt_chromium_data_for_state_key


@pytest.mark.asyncio
async def test_masterkey_retry_query_is_project_scoped(decrypts):
    """The masterkey path retries DPAPI rows for that masterkey plus key/abe rows, all within its project."""
    conn = FakeConn()
    await retry._retry_decrypt_cookies("guid-1", MagicMock(), FakePool(conn), project_id=PROJECT)
    query, params = conn.fetch_calls[0]
    assert params == ("guid-1", PROJECT)
    assert "encryption_type = 'dpapi' AND masterkey_guid = $1" in query
    assert "AND project_id = $2" in query


@pytest.mark.asyncio
async def test_masterkey_retry_decrypts_dpapi_rows_with_its_project(decrypts, monkeypatch):
    row = pending(1, "value_enc", "dpapi", state_key_id=None)
    row["masterkey_guid"] = "guid-1"
    conn = FakeConn(cookies=[row])
    dpapi = MagicMock()
    dpapi.decrypt_blob = AsyncMock(return_value=b"cookie")
    monkeypatch.setattr(retry.Blob, "from_bytes", MagicMock(return_value=object()))
    result = await retry.retry_decrypt_chromium_data("guid-1", dpapi, FakePool(conn), project_id=PROJECT)
    assert result["cookies_decrypted"] == 1
    assert dpapi.decrypt_blob.await_args.kwargs["project_id"] == PROJECT


@pytest.mark.asyncio
async def test_state_key_fallback_lookup_is_project_scoped(monkeypatch):
    """When a key/abe row has no usable state key, the fallback lookup only considers the row's own project."""
    monkeypatch.setattr(retry, "get_state_key_bytes", AsyncMock(return_value=None))
    conn = FakeConn(cookies=[pending(1, "value_enc", state_key_id=None)])
    queries = []
    original = conn.fetchrow

    async def recording_fetchrow(query, *params):
        queries.append((" ".join(query.split()), params))
        return await original(query, *params)

    conn.fetchrow = recording_fetchrow
    await retry.retry_decrypt_chromium_data_for_state_key(SOURCE, USER, BROWSER, FakePool(conn), project_id=PROJECT)
    ((query, params),) = queries
    assert "project_id = $6" in query and params[-1] == PROJECT


def test_patch_targets_exist():
    """Guards the monkeypatch targets above against renames."""
    assert hasattr(local_state, "Blob") and hasattr(local_state, "_get_chromekeys_from_source")


# --- DPAPI-encrypted rows (pre-v80 Chromium) retried when their masterkey arrives ---

DPAPI_MASTERKEY = UUID("0f0e0d0c-0b0a-4908-8706-050403020100")


def pending_dpapi(row_id, column):
    # asyncpg returns UUID columns as uuid.UUID
    return pending(row_id, column, "dpapi", state_key_id=None) | {"masterkey_guid": DPAPI_MASTERKEY}


@pytest.fixture
def dpapi_manager(monkeypatch):
    monkeypatch.setattr(retry.Blob, "from_bytes", MagicMock(return_value=object()))
    manager = MagicMock()
    manager.decrypt_blob = AsyncMock(return_value=b"secret-value")
    return manager


@pytest.mark.asyncio
@pytest.mark.parametrize("event_guid", [DPAPI_MASTERKEY, str(DPAPI_MASTERKEY), str(DPAPI_MASTERKEY).upper()])
async def test_dpapi_rows_with_uuid_masterkey_column_are_decrypted(dpapi_manager, event_guid):
    conn = FakeConn(cookies=[pending_dpapi(1, "value_enc")], logins=[pending_dpapi(2, "password_value_enc")])
    result = await retry.retry_decrypt_chromium_data(event_guid, dpapi_manager, FakePool(conn), project_id=PROJECT)
    assert (result["cookies_decrypted"], result["logins_decrypted"]) == (1, 1)
    assert dpapi_manager.decrypt_blob.await_args.kwargs["project_id"] == PROJECT


@pytest.mark.asyncio
async def test_dpapi_row_for_another_masterkey_is_not_tried(dpapi_manager):
    conn = FakeConn(cookies=[pending_dpapi(1, "value_enc")])
    other = UUID("00000000-0000-4000-8000-000000000001")
    result = await retry.retry_decrypt_chromium_data(other, dpapi_manager, FakePool(conn), project_id=PROJECT)
    assert result["cookies_decrypted"] == 0
    dpapi_manager.decrypt_blob.assert_not_awaited()


@pytest.mark.asyncio
async def test_dpapi_only_retry_skips_state_key_rows(dpapi_manager):
    conn = FakeConn()
    await retry.retry_decrypt_chromium_data(
        DPAPI_MASTERKEY, dpapi_manager, FakePool(conn), project_id=PROJECT, include_state_key_rows=False
    )
    assert len(conn.fetch_calls) == 2
    for query, params in conn.fetch_calls:
        assert params == (str(DPAPI_MASTERKEY), PROJECT)
        assert "encryption_type = 'dpapi'" in query
        assert "'key'" not in query and "'abe'" not in query
