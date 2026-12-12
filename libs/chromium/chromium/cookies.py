"""Chromium Cookies file parsing and database operations."""

import sqlite3
from contextlib import AsyncExitStack
from uuid import UUID

import asyncpg
from common.logger import get_logger
from common.state_helpers import get_file_enriched_async
from common.storage import StorageMinio
from common.untrusted_sqlite import read_untrusted_sqlite_async, require_tables, select_list
from nemesis_dpapi import Blob, DpapiManager

from .helpers import (
    convert_chromium_timestamp,
    cookie_value_from_plaintext,
    decrypt_chrome_string,
    detect_encryption_type,
    get_state_key_bytes,
    get_state_key_id,
    is_sqlite3,
    parse_chromium_file_path,
    read_cookie_db_meta_version,
    try_decrypt_with_all_keys,
)
from .retry import retry_rows_stored_undecrypted

logger = get_logger(__name__)

# Upsert of one row; a re-ingest never replaces a decrypted value with an undecrypted one (audit #26)
COOKIES_UPSERT_SQL = """
INSERT INTO chromium.cookies
(originating_object_id, agent_id, source, project_id, username, browser,
 host_key, name, path, creation_utc, expires_utc, last_access_utc,
 last_update_utc, is_secure, is_httponly, is_persistent, samesite,
 source_port, encryption_type, masterkey_guid, state_key_id,
 is_decrypted, value_enc, value_dec, db_meta_version)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25)
ON CONFLICT (project_id, source, username, browser, host_key, name, path) WHERE source <> 'unknown://unknown'
DO UPDATE SET
    host_key = EXCLUDED.host_key,
    name = EXCLUDED.name,
    path = EXCLUDED.path,
    creation_utc = EXCLUDED.creation_utc,
    expires_utc = EXCLUDED.expires_utc,
    last_access_utc = EXCLUDED.last_access_utc,
    last_update_utc = EXCLUDED.last_update_utc,
    is_secure = EXCLUDED.is_secure,
    is_httponly = EXCLUDED.is_httponly,
    is_persistent = EXCLUDED.is_persistent,
    samesite = EXCLUDED.samesite,
    source_port = EXCLUDED.source_port,
    encryption_type = EXCLUDED.encryption_type,
    masterkey_guid = EXCLUDED.masterkey_guid,
    state_key_id = EXCLUDED.state_key_id,
    is_decrypted = EXCLUDED.is_decrypted,
    value_enc = EXCLUDED.value_enc,
    value_dec = EXCLUDED.value_dec,
    db_meta_version = EXCLUDED.db_meta_version
-- Never replace a decrypted value with one that isn't (audit #26): keep the stored row instead
WHERE chromium.cookies.is_decrypted IS NOT TRUE OR EXCLUDED.is_decrypted IS TRUE
"""


async def process_chromium_cookies(
    object_id: UUID,
    file_path: str | None = None,
    dpapi_manager: DpapiManager | None = None,
    asyncpg_pool: asyncpg.Pool | None = None,
) -> None:
    """Process Chromium Cookies file and insert cookies into database.

    Args:
        object_id: The object ID of the Cookies file
        file_path: Optional path to already downloaded file
        dpapi_manager: DPAPI manager for decryption
        asyncpg_pool: Async Postgres connection pool
    """
    logger.info("Processing Chromium Cookies file", object_id=object_id)

    file_enriched = await get_file_enriched_async(object_id, asyncpg_pool)

    # Extract username and browser from file path
    username, browser = parse_chromium_file_path(file_enriched.path or "")
    logger.debug("[process_chromium_cookies]", object_id=object_id, browser=browser)

    # Get database file. A download must stay open until parsing is done: the temp file is deleted on close.
    async with AsyncExitStack() as stack:
        if file_path:
            db_path = file_path
        else:
            db_path = (
                await stack.enter_async_context(
                    StorageMinio().download(file_enriched.object_id, project_id=file_enriched.project_id)
                )
            ).name

        if is_sqlite3(db_path) is False:
            logger.warning("File is not a valid SQLite3 database", object_id=object_id)
            return

        assert asyncpg_pool is not None, "asyncpg_pool is required for cookie processing"
        await _insert_cookies(file_enriched, username, browser, db_path, dpapi_manager, asyncpg_pool)

        logger.debug("Completed processing Chromium Cookies", object_id=object_id)


def _translate_samesite(samesite_int: int) -> str:
    """Translate samesite integer value to string.

    Args:
        samesite_int: Integer value from database

    Returns:
        String representation of samesite value
    """
    samesite_map = {-1: "Unspecified", 0: "None", 1: "Lax", 2: "Strict"}
    return samesite_map.get(samesite_int, "Unknown")


COOKIE_COLUMNS = [
    "host_key",
    "name",
    "path",
    "creation_utc",
    "expires_utc",
    "last_access_utc",
    "last_update_utc",
    "is_secure",
    "is_httponly",
    "is_persistent",
    "samesite",
    "source_port",
    "encrypted_value",
]


def _read_cookie_rows(conn: sqlite3.Connection) -> tuple[int | None, list[tuple]]:
    """Return the DB's `meta` version (decides whether values carry a domain hash) and its cookie rows."""
    conn.text_factory = bytes  # Get raw bytes, we'll handle text decoding manually
    require_tables(conn, "cookies")
    meta_version = read_cookie_db_meta_version(conn)
    # Columns added over Chromium versions (last_update_utc: cookie DB v18, ~Chrome 114) read as NULL when absent
    columns = select_list(conn, "cookies", COOKIE_COLUMNS, required=("host_key", "name", "encrypted_value"))
    rows = conn.execute(f"SELECT {columns} FROM cookies").fetchall()  # noqa: S608  # columns from a constant list, quoted
    return meta_version, rows


async def _insert_cookies(
    file_enriched,
    username: str | None,
    browser: str,
    db_path: str,
    dpapi_manager: DpapiManager | None = None,
    asyncpg_pool: asyncpg.Pool | None = None,
) -> None:
    """Extract cookies from Cookies database and insert into chromium.cookies table."""
    assert asyncpg_pool is not None, "asyncpg_pool is required"
    try:
        meta_version, rows = await read_untrusted_sqlite_async(db_path, _read_cookie_rows)

        if not rows:
            return

        # Prepare data for PostgreSQL
        cookies_data = []
        stored_undecrypted: list[tuple[str, str | None]] = []
        for row in rows:
            (
                host_key,
                name,
                path,
                creation_utc,
                expires_utc,
                last_access_utc,
                last_update_utc,
                is_secure,
                is_httponly,
                is_persistent,
                samesite,
                source_port,
                encrypted_value,
            ) = row

            # Decode text fields from bytes (since we set text_factory = bytes)
            host_key = host_key.decode("utf-8", errors="replace") if host_key else None
            name = name.decode("utf-8", errors="replace") if name else None
            path = path.decode("utf-8", errors="replace") if path else None

            # encrypted_value is already binary (what we want)

            if encrypted_value is None:
                encrypted_value = b""

            # Detect encryption type and get masterkey GUID (if applicable)
            try:
                encryption_type, masterkey_guid = detect_encryption_type(encrypted_value)
            except Exception as e:
                # One malformed value is stored undecrypted rather than failing every row of the file (audit #121)
                logger.warning("Unparseable encrypted cookie value; storing it undecrypted", error=type(e).__name__)
                encryption_type, masterkey_guid = "unknown", None
            is_decrypted = False
            value_dec = None
            if masterkey_guid and dpapi_manager:
                try:
                    value_dec_bytes = await dpapi_manager.decrypt_blob(
                        Blob.from_bytes(encrypted_value), project_id=file_enriched.project_id
                    )
                    if value_dec_bytes is not None:  # an empty value decrypts to b""
                        value_dec = value_dec_bytes.decode("utf-8", errors="replace")
                        is_decrypted = True
                except Exception:
                    logger.debug("Cookie value did not decrypt", exc_info=True)

            # Get state key ID for key/abe encryption
            state_key_id = None
            if encryption_type in ["key", "abe"]:
                # Try primary approach: get state key based on username/browser
                if username:  # Only try primary approach if username was extracted
                    state_key_id = await get_state_key_id(
                        file_enriched.source, username, browser, asyncpg_pool, project_id=file_enriched.project_id
                    )
                    if state_key_id:
                        # Retrieve the pre-processed state key for decryption
                        state_key_bytes = await get_state_key_bytes(state_key_id, encryption_type, asyncpg_pool)
                        if state_key_bytes:
                            try:
                                value_dec_bytes = decrypt_chrome_string(
                                    encrypted_value, state_key_bytes, encryption_type
                                )
                                if value_dec_bytes is not None:
                                    value_dec_bytes = cookie_value_from_plaintext(
                                        value_dec_bytes, meta_version, host_key
                                    )
                                    value_dec = value_dec_bytes.decode("utf-8", errors="replace")
                                    is_decrypted = True
                            except Exception as e:
                                logger.warning(
                                    "Failed to decrypt cookie with state key",
                                    state_key_id=state_key_id,
                                    encryption_type=encryption_type,
                                    error=type(e).__name__,
                                )

                # Backup approach: try all state keys from the same source if primary failed
                if not is_decrypted:
                    logger.debug(
                        "Primary decryption failed, trying backup approach with all keys from source",
                        object_id=file_enriched.object_id,
                        encryption_type=encryption_type,
                    )
                    backup_decrypted_bytes, backup_state_key_id = await try_decrypt_with_all_keys(
                        encrypted_value,
                        file_enriched.source,
                        encryption_type,
                        asyncpg_pool,
                        project_id=file_enriched.project_id,
                    )
                    if backup_decrypted_bytes is not None and backup_state_key_id:
                        backup_decrypted_bytes = cookie_value_from_plaintext(
                            backup_decrypted_bytes, meta_version, host_key
                        )
                        value_dec = backup_decrypted_bytes.decode("utf-8", errors="replace")
                        is_decrypted = True
                        state_key_id = backup_state_key_id
                        logger.debug(
                            "Successfully decrypted cookie using backup approach", state_key_id=backup_state_key_id
                        )

            cookie_data_tuple = (
                file_enriched.object_id,
                file_enriched.agent_id,
                file_enriched.source,
                file_enriched.project_id,
                username,
                browser,
                host_key,
                name,
                path,
                convert_chromium_timestamp(creation_utc),
                convert_chromium_timestamp(expires_utc),
                convert_chromium_timestamp(last_access_utc),
                convert_chromium_timestamp(last_update_utc),
                bool(is_secure),
                bool(is_httponly),
                bool(is_persistent),
                _translate_samesite(samesite) if samesite is not None else "Unknown",
                source_port,
                encryption_type,
                masterkey_guid,
                state_key_id,
                is_decrypted,
                encrypted_value,
                value_dec,
                meta_version,
            )
            cookies_data.append(cookie_data_tuple)
            if not is_decrypted:
                stored_undecrypted.append((encryption_type, masterkey_guid))

        # Insert into PostgreSQL using asyncpg
        async with asyncpg_pool.acquire() as conn:
            insert_sql = COOKIES_UPSERT_SQL

            await conn.executemany(insert_sql, cookies_data)

        logger.info("Inserted cookies into database", count=len(cookies_data))

        if stored_undecrypted:
            try:
                await retry_rows_stored_undecrypted(
                    stored_undecrypted,
                    file_enriched.source,
                    username,
                    browser,
                    dpapi_manager,
                    asyncpg_pool,
                    project_id=file_enriched.project_id,
                )
            except Exception as e:
                logger.warning("Failed to retry cookies stored undecrypted", error=type(e).__name__)

    except Exception:
        logger.exception(
            "Error processing Cookies",
            object_id=file_enriched.object_id,
        )
        raise
