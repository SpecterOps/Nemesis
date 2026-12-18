"""Chromium upserts never replace decrypted data with undecrypted data (audit #26, #27), against a real Postgres.

Opt-in: needs a throwaway database named "enrichment" with infra/postgres/01-schema.sql loaded, e.g.
    docker run -d --rm --name chromium-test-pg -e POSTGRES_PASSWORD=test -e POSTGRES_DB=enrichment \
        -p 127.0.0.1:55433:5432 -v "$PWD/infra/postgres/01-schema.sql:/docker-entrypoint-initdb.d/01-schema.sql:ro" \
        postgres:18.7
    NEMESIS_TEST_POSTGRES_DSN=postgresql://postgres:test@127.0.0.1:55433/enrichment \
        (cd libs/file_enrichment_modules && uv run pytest tests/test_chromium_upserts_keep_decrypted_postgres.py)
"""

import os
import uuid
from unittest.mock import MagicMock, patch

import asyncpg
import pytest
import pytest_asyncio

with patch("common.storage.StorageMinio", MagicMock()):
    from chromium.cookies import COOKIES_UPSERT_SQL
    from chromium.local_state import STATE_KEYS_UPSERT_SQL
    from chromium.logins import LOGINS_UPSERT_SQL
    from file_enrichment_modules.cng_file.analyzer import CHROME_KEY_UPSERT_SQL

DSN = os.getenv("NEMESIS_TEST_POSTGRES_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="NEMESIS_TEST_POSTGRES_DSN not set")
# The service's own login role for the code under test (NEMESIS_TEST_POSTGRES_SERVICE_DSN); the owner's when not given
SERVICE_DSN = os.getenv("NEMESIS_TEST_POSTGRES_SERVICE_DSN") or DSN

PROJECT_ID = uuid.UUID("5b0d6a5e-3f1c-4b8e-9a51-0c1e2f3a4b5c")
PROJECT_NAME = "chromium-upsert-test"
SOURCE = "host://ws01"


@pytest_asyncio.fixture
async def conn():
    owner = await asyncpg.connect(DSN)
    try:
        await owner.execute(
            "TRUNCATE chromium.logins, chromium.cookies, chromium.state_keys, chromium.chrome_keys RESTART IDENTITY CASCADE"
        )
        await owner.execute(
            "INSERT INTO projects (id, name) VALUES ($1, $2) ON CONFLICT DO NOTHING", PROJECT_ID, PROJECT_NAME
        )
    finally:
        await owner.close()
    c = await asyncpg.connect(SERVICE_DSN)
    yield c
    await c.close()


def login(*, decrypted: bool, password: str | None, enc: bytes = b"v10-enc", times_used: int = 1):
    return (
        None, "agent", SOURCE, PROJECT_ID, "alice", "chrome",
        "https://site", "alice@site", "https://site", None, None,
        None, times_used, "dpapi", None,
        None, decrypted, enc, password,
    )  # fmt: skip


def cookie(*, decrypted: bool, value: str | None, enc: bytes = b"v10-enc"):
    return (
        None, "agent", SOURCE, PROJECT_ID, "alice", "chrome",
        ".site", "sid", "/", None, None, None,
        None, True, True, True, "lax",
        443, "dpapi", None, None,
        decrypted, enc, value, 24,
    )  # fmt: skip


LOCAL_STATE = "C:/Users/alice/AppData/Local/Google/Chrome/User Data/Local State"


def state_key(
    *,
    dpapi: bytes | None,
    abe: bytes | None,
    enc: bytes = b"DPAPI-enc",
    abe_enc: bytes = b"APPB-enc",
    username: str | None = "alice",
    browser: str = "chrome",
    path: str = LOCAL_STATE,
):
    return (
        None, "agent", SOURCE, PROJECT_ID, username, browser, path,
        str(uuid.uuid4()), enc, dpapi or b"", dpapi is not None,
        abe_enc, None,
        None, b"", b"",
        abe or b"", abe is not None,
    )  # fmt: skip


def chrome_key(*, source: str = SOURCE, decrypted: bytes | None, guid: str = "11111111-1111-1111-1111-111111111111"):
    return (None, "agent", source, PROJECT_ID, guid, b"cng-blob", decrypted, decrypted is not None)


@pytest.mark.asyncio
async def test_login_keeps_its_password_when_a_reingest_cannot_decrypt(conn):
    await conn.execute(LOGINS_UPSERT_SQL, *login(decrypted=True, password="hunter2"))
    # A planted or re-encrypted copy of the same login that can't be decrypted
    await conn.execute(LOGINS_UPSERT_SQL, *login(decrypted=False, password=None, enc=b"garbage"))
    row = await conn.fetchrow("SELECT is_decrypted, password_value_dec, password_value_enc FROM chromium.logins")
    assert (row["is_decrypted"], row["password_value_dec"], row["password_value_enc"]) == (True, "hunter2", b"v10-enc")


@pytest.mark.asyncio
async def test_login_is_updated_when_the_new_row_decrypts_or_the_old_did_not(conn):
    await conn.execute(LOGINS_UPSERT_SQL, *login(decrypted=False, password=None))
    await conn.execute(LOGINS_UPSERT_SQL, *login(decrypted=False, password=None, times_used=5))
    assert await conn.fetchval("SELECT times_used FROM chromium.logins") == 5
    await conn.execute(LOGINS_UPSERT_SQL, *login(decrypted=True, password="hunter2"))
    await conn.execute(LOGINS_UPSERT_SQL, *login(decrypted=True, password="changed", times_used=9))
    row = await conn.fetchrow("SELECT password_value_dec, times_used FROM chromium.logins")
    assert (row["password_value_dec"], row["times_used"]) == ("changed", 9)
    assert await conn.fetchval("SELECT count(*) FROM chromium.logins") == 1


@pytest.mark.asyncio
async def test_cookie_keeps_its_value_when_a_reingest_cannot_decrypt(conn):
    await conn.execute(COOKIES_UPSERT_SQL, *cookie(decrypted=True, value="session-token"))
    await conn.execute(COOKIES_UPSERT_SQL, *cookie(decrypted=False, value=None, enc=b"garbage"))
    row = await conn.fetchrow("SELECT is_decrypted, value_dec FROM chromium.cookies")
    assert (row["is_decrypted"], row["value_dec"]) == (True, "session-token")
    await conn.execute(COOKIES_UPSERT_SQL, *cookie(decrypted=True, value="rotated"))
    assert await conn.fetchval("SELECT value_dec FROM chromium.cookies") == "rotated"


@pytest.mark.asyncio
async def test_state_key_groups_are_kept_independently(conn):
    await conn.execute(STATE_KEYS_UPSERT_SQL, *state_key(dpapi=b"K" * 32, abe=None))
    # The re-ingest can't decrypt the DPAPI key but does decrypt the App-Bound key
    await conn.execute(STATE_KEYS_UPSERT_SQL, *state_key(dpapi=None, abe=b"A" * 32, enc=b"other"))
    row = await conn.fetchrow("SELECT * FROM chromium.state_keys")
    assert (row["key_is_decrypted"], row["key_bytes_dec"], row["key_bytes_enc"]) == (True, b"K" * 32, b"DPAPI-enc")
    assert (row["app_bound_key_is_decrypted"], row["app_bound_key_dec"]) == (True, b"A" * 32)
    # Now one that decrypts neither: both survive
    await conn.execute(STATE_KEYS_UPSERT_SQL, *state_key(dpapi=None, abe=None, enc=b"x", abe_enc=b"y"))
    row = await conn.fetchrow("SELECT * FROM chromium.state_keys")
    assert (row["key_bytes_dec"], row["app_bound_key_dec"]) == (b"K" * 32, b"A" * 32)
    # A newer decryptable key replaces the old one
    await conn.execute(STATE_KEYS_UPSERT_SQL, *state_key(dpapi=b"N" * 32, abe=None))
    assert await conn.fetchval("SELECT key_bytes_dec FROM chromium.state_keys") == b"N" * 32
    assert await conn.fetchval("SELECT count(*) FROM chromium.state_keys") == 1


@pytest.mark.asyncio
async def test_a_local_state_without_a_user_is_one_row_however_often_it_is_ingested(conn):
    """A Local State inside a container names no user: ingesting it again (re-enrichment, the container again)
    updates its row, and the upsert returns that row's id."""
    in_zip = "C:/collect.zip!/Users/alice/AppData/Local/Google/Chrome/User Data/Local State"
    unattributed = {"username": None, "browser": "unknown", "path": in_zip}
    first = await conn.fetchval(STATE_KEYS_UPSERT_SQL, *state_key(dpapi=None, abe=None, **unattributed))
    again = await conn.fetchval(STATE_KEYS_UPSERT_SQL, *state_key(dpapi=b"K" * 32, abe=None, **unattributed))
    assert first == again
    row = await conn.fetchrow("SELECT count(*) AS n, bool_and(key_is_decrypted) AS dec FROM chromium.state_keys")
    assert (row["n"], row["dec"]) == (1, True)


@pytest.mark.asyncio
async def test_local_states_of_unknown_users_are_not_merged(conn):
    """Two profiles whose paths name no user (audit #120) and the attributed profile stay three rows."""
    for path in ("C:/collect.zip!/Users/alice/Local State", "C:/collect.zip!/Users/bob/Local State"):
        await conn.execute(
            STATE_KEYS_UPSERT_SQL, *state_key(dpapi=None, abe=None, username=None, browser="unknown", path=path)
        )
    await conn.execute(STATE_KEYS_UPSERT_SQL, *state_key(dpapi=None, abe=None))
    # An attributed profile is the user's, wherever its file was: a copy at another path updates it
    await conn.execute(STATE_KEYS_UPSERT_SQL, *state_key(dpapi=None, abe=None, path="D:/copy/Local State"))
    assert await conn.fetchval("SELECT count(*) FROM chromium.state_keys") == 3
    assert await conn.fetchval("SELECT count(*) FROM chromium.state_keys WHERE username = 'alice'") == 1


@pytest.mark.asyncio
async def test_chrome_key_is_per_source_and_never_downgraded(conn):
    await conn.execute(CHROME_KEY_UPSERT_SQL, *chrome_key(decrypted=b"C" * 32))
    # Same SYSTEM masterkey GUID from another host: a separate row, this host's key untouched
    await conn.execute(CHROME_KEY_UPSERT_SQL, *chrome_key(source="host://planted", decrypted=None))
    rows = await conn.fetch("SELECT source, key_bytes_dec FROM chromium.chrome_keys ORDER BY source")
    assert [(r["source"], r["key_bytes_dec"]) for r in rows] == [("host://planted", None), (SOURCE, b"C" * 32)]
    # Same host, undecryptable copy: kept
    await conn.execute(CHROME_KEY_UPSERT_SQL, *chrome_key(decrypted=None))
    assert await conn.fetchval("SELECT key_bytes_dec FROM chromium.chrome_keys WHERE source = $1", SOURCE) == b"C" * 32
    # The undecrypted planted row is upgraded once it can be decrypted
    await conn.execute(CHROME_KEY_UPSERT_SQL, *chrome_key(source="host://planted", decrypted=b"P" * 32))
    assert await conn.fetchval("SELECT key_is_decrypted FROM chromium.chrome_keys WHERE source = 'host://planted'")
