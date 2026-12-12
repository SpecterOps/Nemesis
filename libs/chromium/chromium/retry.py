"""Retry decryption logic for Chromium cookies and logins."""

from uuid import UUID

import asyncpg
from common.logger import get_logger
from nemesis_dpapi import Blob, DpapiManager, EncryptionFilter, MasterKeyNotDecryptedError, MasterKeyNotFoundError

from .helpers import (
    cookie_value_from_plaintext,
    decrypt_chrome_string,
    get_all_state_keys_from_source,
    get_state_key_bytes,
    try_decrypt_with_all_keys,
)

logger = get_logger(__name__)


async def retry_decrypt_chromium_data(
    masterkey_guid: UUID,
    dpapi_manager: DpapiManager,
    asyncpg_pool: asyncpg.Pool,
    masterkey_type: str | None = None,
    *,
    project_id: UUID,
    include_state_key_rows: bool = True,
) -> dict:
    """Retry decrypting one project's cookies and logins that failed to decrypt previously.

    When a new masterkey becomes available, this function:
    1. Retries DPAPI-encrypted cookies/logins that use this masterkey
    2. Retries key/abe-encrypted cookies/logins (state keys may now be decrypted), unless
       ``include_state_key_rows`` is False (no state key progressed with this masterkey)

    Args:
        masterkey_guid: The GUID of the newly available masterkey
        dpapi_manager: DpapiManager instance for decryption
        asyncpg_pool: Async Postgres connection pool
        masterkey_type: Optional masterkey type ('system', 'user', 'unknown')
        project_id: ID of the project the masterkey (or key) belongs to; only that project's rows are retried

    Returns:
        Dict with statistics: {
            "cookies_attempted": int,
            "cookies_decrypted": int,
            "logins_attempted": int,
            "logins_decrypted": int,
            "errors": list
        }
    """
    result = {
        "cookies_attempted": 0,
        "cookies_decrypted": 0,
        "logins_attempted": 0,
        "logins_decrypted": 0,
        "errors": [],
    }

    try:
        # Retry cookies
        cookies_result = await _retry_decrypt_cookies(
            masterkey_guid, dpapi_manager, asyncpg_pool, project_id=project_id, dpapi_only=not include_state_key_rows
        )
        result["cookies_attempted"] = cookies_result["attempted"]
        result["cookies_decrypted"] = cookies_result["decrypted"]
        result["errors"].extend(cookies_result["errors"])

        # Retry logins
        logins_result = await _retry_decrypt_logins(
            masterkey_guid, dpapi_manager, asyncpg_pool, project_id=project_id, dpapi_only=not include_state_key_rows
        )
        result["logins_attempted"] = logins_result["attempted"]
        result["logins_decrypted"] = logins_result["decrypted"]
        result["errors"].extend(logins_result["errors"])

        logger.info(
            "Completed retroactive chromium data decryption for masterkey",
            masterkey_guid=masterkey_guid,
            cookies_attempted=result["cookies_attempted"],
            cookies_decrypted=result["cookies_decrypted"],
            logins_attempted=result["logins_attempted"],
            logins_decrypted=result["logins_decrypted"],
            errors=len(result["errors"]),
        )

    except Exception as e:
        error_msg = f"Database error during retroactive chromium data decryption: {str(e)}"
        logger.exception("Error in retry_decrypt_chromium_data", masterkey_guid=masterkey_guid, error=type(e).__name__)
        result["errors"].append(error_msg)

    return result


async def retry_decrypt_chromium_data_for_state_key(
    source: str, username: str | None, browser: str | None, asyncpg_pool: asyncpg.Pool, *, project_id: UUID
) -> dict:
    """Decrypt pending key/abe cookies and logins for one source, username and browser.

    Called once a state key for that profile becomes decrypted (a Local State processed after its Cookies/Login
    Data, or an App-Bound key unlocked by a chromekey). Only rows with ``is_decrypted = FALSE`` are touched, so
    running it again is harmless.
    """
    result = {
        "cookies_attempted": 0,
        "cookies_decrypted": 0,
        "logins_attempted": 0,
        "logins_decrypted": 0,
        "errors": [],
    }
    if not browser:
        return result
    # username is None when the profile could not be read from the path: retry that source's unattributed rows
    scope = (source, username, browser)
    try:
        cookies_result = await _retry_decrypt_cookies(
            None, None, asyncpg_pool, project_id=project_id, state_key_scope=scope
        )
        result["cookies_attempted"] = cookies_result["attempted"]
        result["cookies_decrypted"] = cookies_result["decrypted"]
        result["errors"].extend(cookies_result["errors"])

        logins_result = await _retry_decrypt_logins(
            None, None, asyncpg_pool, project_id=project_id, state_key_scope=scope
        )
        result["logins_attempted"] = logins_result["attempted"]
        result["logins_decrypted"] = logins_result["decrypted"]
        result["errors"].extend(logins_result["errors"])

        logger.info(
            "Decrypted pending chromium data with newly available state key",
            browser=browser,
            cookies_decrypted=result["cookies_decrypted"],
            logins_decrypted=result["logins_decrypted"],
        )
    except Exception as e:
        logger.exception("Error decrypting pending chromium data for state key", error=type(e).__name__)
        result["errors"].append(f"Database error during state key decryption: {e}")
    return result


async def retry_rows_stored_undecrypted(
    pending: list[tuple[str, str | None]],
    source: str,
    username: str | None,
    browser: str,
    dpapi_manager: DpapiManager | None,
    asyncpg_pool: asyncpg.Pool,
    *,
    project_id: UUID,
) -> None:
    """Decrypt a file's just-stored cookies/logins whose key became available while the file was being processed.

    Cookies and Login Data decide each row's decryption before storing all rows at the end. A state key (Local State)
    or masterkey that becomes available in between runs its sweep over the stored rows before these rows exist, and
    nothing would retry them later. ``pending`` holds ``(encryption_type, masterkey_guid)`` of the rows stored
    undecrypted. A sweep only runs when a usable key now exists, so files whose keys are still missing cost one query.
    """
    state_key_types = {encryption_type for encryption_type, _ in pending if encryption_type in ("key", "abe")}
    if state_key_types:
        state_keys = await get_all_state_keys_from_source(source, asyncpg_pool, project_id=project_id)
        usable = any(
            (k["key_bytes_dec"] and "key" in state_key_types) or (k["app_bound_key_dec"] and "abe" in state_key_types)
            for k in state_keys
        )
        if usable:
            await retry_decrypt_chromium_data_for_state_key(
                source, username, browser, asyncpg_pool, project_id=project_id
            )

    if dpapi_manager is None:
        return
    for masterkey_guid in sorted({guid for encryption_type, guid in pending if encryption_type == "dpapi" and guid}):
        decrypted = await dpapi_manager.get_masterkeys(
            guid=UUID(masterkey_guid), project_id=project_id, encryption_filter=EncryptionFilter.DECRYPTED_ONLY
        )
        if decrypted:
            await retry_decrypt_chromium_data(
                UUID(masterkey_guid), dpapi_manager, asyncpg_pool, project_id=project_id, include_state_key_rows=False
            )


def _same_guid(row_guid: UUID | str | None, masterkey_guid: UUID | str | None) -> bool:
    """Compare a row's masterkey GUID (a UUID column, so asyncpg returns a UUID) with the event's GUID."""
    if row_guid is None or masterkey_guid is None:
        return False
    return str(row_guid).lower() == str(masterkey_guid).lower()


def _pending_rows_query(
    table: str,
    value_column: str,
    state_key_scope: tuple | None,
    extra_columns: tuple[str, ...] = (),
    dpapi_only: bool = False,
) -> str:
    """Undecrypted rows of one project to retry: DPAPI rows for a masterkey plus all key/abe rows (only the DPAPI
    rows with ``dpapi_only``), or only one profile's key/abe rows. Parameters: ``(masterkey_guid, project_id)`` or
    ``(source, username, browser, project_id)``."""
    extra = "".join(f", {column}" for column in extra_columns)
    select = f"""
            SELECT id, encryption_type, masterkey_guid, state_key_id,
                   {value_column}, project_id, source, username, browser{extra}
            FROM chromium.{table}
            WHERE is_decrypted = FALSE
    """  # noqa: S608  # table and columns from callers' constants
    if state_key_scope is not None:
        return select + (  # noqa: S608  # table and columns from callers' constants
            "AND encryption_type IN ('key', 'abe') AND source = $1 AND source <> 'unknown://unknown' "
            "AND username IS NOT DISTINCT FROM $2 AND browser = $3 AND project_id = $4"
        )
    if dpapi_only:
        return select + "AND project_id = $2 AND encryption_type = 'dpapi' AND masterkey_guid = $1"
    return (
        select
        + """AND project_id = $2
            AND (
                (encryption_type = 'dpapi' AND masterkey_guid = $1)
                OR encryption_type IN ('key', 'abe')
            )"""
    )


async def _retry_decrypt_cookies(
    masterkey_guid: UUID | None,
    dpapi_manager: DpapiManager | None,
    asyncpg_pool: asyncpg.Pool,
    *,
    project_id: UUID,
    state_key_scope: tuple[str, str | None, str] | None = None,
    dpapi_only: bool = False,
) -> dict:
    """Retry decrypting cookies that previously failed.

    Args:
        masterkey_guid: The GUID of the newly available masterkey
        dpapi_manager: DpapiManager instance for decryption
        asyncpg_pool: Async Postgres connection pool

    Returns:
        Dict with {"attempted": int, "decrypted": int, "errors": list}
    """
    result = {"attempted": 0, "decrypted": 0, "errors": []}

    # Find all undecrypted cookies
    # For DPAPI: only those matching this masterkey
    # For key/abe: all undecrypted (state keys may now be available)
    params = (*state_key_scope, project_id) if state_key_scope is not None else (str(masterkey_guid), project_id)
    async with asyncpg_pool.acquire() as conn:
        # host_key and db_meta_version decide whether the plaintext starts with Chromium's domain hash
        cookies = await conn.fetch(
            _pending_rows_query(
                "cookies", "value_enc", state_key_scope, ("host_key", "db_meta_version"), dpapi_only=dpapi_only
            ),
            *params,
        )

    logger.debug(
        "Found undecrypted cookies to retry",
        masterkey_guid=masterkey_guid,
        count=len(cookies),
    )

    for cookie in cookies:
        result["attempted"] += 1
        cookie_id = cookie["id"]
        encryption_type = cookie["encryption_type"]
        cookie_masterkey_guid = cookie["masterkey_guid"]
        state_key_id = cookie["state_key_id"]
        value_enc = cookie["value_enc"]
        source = cookie["source"]
        row_project = cookie["project_id"]
        username = cookie["username"]
        browser = cookie["browser"]
        host_key = cookie.get("host_key")
        db_meta_version = cookie.get("db_meta_version")

        try:
            value_dec = None
            decrypted = False

            # Try DPAPI decryption
            if (
                encryption_type == "dpapi"
                and dpapi_manager is not None
                and project_id
                and _same_guid(cookie_masterkey_guid, masterkey_guid)
            ):
                try:
                    value_dec_bytes = await dpapi_manager.decrypt_blob(
                        Blob.from_bytes(value_enc), project_id=project_id
                    )
                    if value_dec_bytes is not None:  # an empty value decrypts to b""
                        value_dec = value_dec_bytes.decode("utf-8", errors="replace")
                        decrypted = True
                        logger.debug("Successfully decrypted cookie with DPAPI", cookie_id=cookie_id)
                except (MasterKeyNotFoundError, MasterKeyNotDecryptedError):
                    # Still not available
                    pass
                except Exception as e:
                    logger.warning("Error decrypting cookie with DPAPI", cookie_id=cookie_id, error=type(e).__name__)

            # Try state key decryption (key/abe)
            elif encryption_type in ["key", "abe"]:
                # Try with existing state_key_id if available
                if state_key_id:
                    state_key_bytes = await get_state_key_bytes(state_key_id, encryption_type, asyncpg_pool)
                    if state_key_bytes:
                        try:
                            value_dec_bytes = decrypt_chrome_string(value_enc, state_key_bytes, encryption_type)
                            if value_dec_bytes is not None:
                                value_dec_bytes = cookie_value_from_plaintext(
                                    value_dec_bytes, db_meta_version, host_key
                                )
                                value_dec = value_dec_bytes.decode("utf-8", errors="replace")
                                decrypted = True
                                logger.debug(
                                    "Successfully decrypted cookie with state key",
                                    cookie_id=cookie_id,
                                    state_key_id=state_key_id,
                                )
                        except Exception as e:
                            logger.debug(
                                "Failed to decrypt cookie with state key",
                                cookie_id=cookie_id,
                                state_key_id=state_key_id,
                                error=type(e).__name__,
                            )

                # If no state_key_id or decryption failed, try to find matching state key
                if not decrypted and username and browser:
                    try:
                        async with asyncpg_pool.acquire() as conn:
                            # Try to find a decrypted state key for this source/username/browser
                            state_key_row = await conn.fetchrow(
                                """
                                SELECT id FROM chromium.state_keys
                                WHERE project_id = $6 AND source = $1 AND source <> 'unknown://unknown' AND username = $2 AND browser = $3
                                AND (
                                    (key_is_decrypted = TRUE AND $4 = 'key')
                                    OR (app_bound_key_is_decrypted = TRUE AND $5 = 'abe')
                                )
                                """,
                                source,
                                username,
                                browser,
                                encryption_type,
                                encryption_type,
                                row_project,
                            )
                            if state_key_row:
                                new_state_key_id = state_key_row["id"]
                                state_key_bytes = await get_state_key_bytes(
                                    new_state_key_id, encryption_type, asyncpg_pool
                                )
                                if state_key_bytes:
                                    try:
                                        value_dec_bytes = decrypt_chrome_string(
                                            value_enc, state_key_bytes, encryption_type
                                        )
                                        if value_dec_bytes is not None:
                                            value_dec_bytes = cookie_value_from_plaintext(
                                                value_dec_bytes, db_meta_version, host_key
                                            )
                                            value_dec = value_dec_bytes.decode("utf-8", errors="replace")
                                            decrypted = True
                                            state_key_id = new_state_key_id
                                            logger.debug(
                                                "Successfully decrypted cookie with newly found state key",
                                                cookie_id=cookie_id,
                                                state_key_id=new_state_key_id,
                                            )
                                    except Exception as e:
                                        logger.debug(
                                            "Failed to decrypt cookie with newly found state key",
                                            cookie_id=cookie_id,
                                            error=type(e).__name__,
                                        )
                    except Exception as e:
                        logger.debug(
                            "Error looking up state key for cookie", cookie_id=cookie_id, error=type(e).__name__
                        )

                # Last resort, as at insert time: every decrypted state key of the source (the GCM tag only
                # accepts the right one). Covers rows whose profile could not be read from the path.
                if not decrypted and source:
                    value_dec_bytes, found_state_key_id = await try_decrypt_with_all_keys(
                        value_enc, source, encryption_type, asyncpg_pool, project_id=row_project
                    )
                    if value_dec_bytes is not None and found_state_key_id:
                        value_dec_bytes = cookie_value_from_plaintext(value_dec_bytes, db_meta_version, host_key)
                        value_dec = value_dec_bytes.decode("utf-8", errors="replace")
                        decrypted = True
                        state_key_id = found_state_key_id

            # Update database if decrypted
            if decrypted and value_dec is not None:
                async with asyncpg_pool.acquire() as conn:
                    await conn.execute(
                        """
                        UPDATE chromium.cookies
                        SET value_dec = $1, is_decrypted = TRUE, state_key_id = $2
                        WHERE id = $3
                        """,
                        value_dec,
                        state_key_id,
                        cookie_id,
                    )
                result["decrypted"] += 1

        except Exception as e:
            error_msg = f"Error processing cookie {cookie_id}: {str(e)}"
            logger.warning("Failed to retry decrypt cookie", cookie_id=cookie_id, error=type(e).__name__)
            result["errors"].append(error_msg)

    return result


async def _retry_decrypt_logins(
    masterkey_guid: UUID | None,
    dpapi_manager: DpapiManager | None,
    asyncpg_pool: asyncpg.Pool,
    *,
    project_id: UUID,
    state_key_scope: tuple[str, str | None, str] | None = None,
    dpapi_only: bool = False,
) -> dict:
    """Retry decrypting logins that previously failed.

    Args:
        masterkey_guid: The GUID of the newly available masterkey
        dpapi_manager: DpapiManager instance for decryption
        asyncpg_pool: Async Postgres connection pool

    Returns:
        Dict with {"attempted": int, "decrypted": int, "errors": list}
    """
    result = {"attempted": 0, "decrypted": 0, "errors": []}

    # Find all undecrypted logins
    params = (*state_key_scope, project_id) if state_key_scope is not None else (str(masterkey_guid), project_id)
    async with asyncpg_pool.acquire() as conn:
        logins = await conn.fetch(
            _pending_rows_query("logins", "password_value_enc", state_key_scope, dpapi_only=dpapi_only), *params
        )

    logger.debug(
        "Found undecrypted logins to retry",
        masterkey_guid=masterkey_guid,
        count=len(logins),
    )

    for login in logins:
        result["attempted"] += 1
        login_id = login["id"]
        encryption_type = login["encryption_type"]
        login_masterkey_guid = login["masterkey_guid"]
        state_key_id = login["state_key_id"]
        password_value_enc = login["password_value_enc"]
        source = login["source"]
        row_project = login["project_id"]
        username = login["username"]
        browser = login["browser"]

        try:
            password_dec = None
            decrypted = False

            # Try DPAPI decryption
            if (
                encryption_type == "dpapi"
                and dpapi_manager is not None
                and project_id
                and _same_guid(login_masterkey_guid, masterkey_guid)
            ):
                try:
                    password_dec_bytes = await dpapi_manager.decrypt_blob(
                        Blob.from_bytes(password_value_enc), project_id=project_id
                    )
                    if password_dec_bytes is not None:  # an empty password decrypts to b""
                        password_dec = password_dec_bytes.decode("utf-8", errors="replace")
                        decrypted = True
                        logger.debug("Successfully decrypted login with DPAPI", login_id=login_id)
                except (MasterKeyNotFoundError, MasterKeyNotDecryptedError):
                    # Still not available
                    pass
                except Exception as e:
                    logger.warning("Error decrypting login with DPAPI", login_id=login_id, error=type(e).__name__)

            # Try state key decryption (key/abe)
            elif encryption_type in ["key", "abe"]:
                # Try with existing state_key_id if available
                if state_key_id:
                    state_key_bytes = await get_state_key_bytes(state_key_id, encryption_type, asyncpg_pool)
                    if state_key_bytes:
                        try:
                            password_dec_bytes = decrypt_chrome_string(
                                password_value_enc, state_key_bytes, encryption_type
                            )
                            # The plaintext is the password itself (no prefix for logins, tag already removed)
                            if password_dec_bytes is not None:
                                password_dec = password_dec_bytes.decode("utf-8", errors="replace")
                                decrypted = True
                                logger.debug(
                                    "Successfully decrypted login with state key",
                                    login_id=login_id,
                                    state_key_id=state_key_id,
                                )
                        except Exception as e:
                            logger.debug(
                                "Failed to decrypt login with state key",
                                login_id=login_id,
                                state_key_id=state_key_id,
                                error=type(e).__name__,
                            )

                # If no state_key_id or decryption failed, try to find matching state key
                if not decrypted and source:
                    try:
                        async with asyncpg_pool.acquire() as conn:
                            if username and browser:
                                # Try to find a decrypted state key for this source/username/browser
                                state_key_row = await conn.fetchrow(
                                    """
                                    SELECT id FROM chromium.state_keys
                                    WHERE project_id = $6 AND source = $1 AND source <> 'unknown://unknown' AND username = $2 AND browser = $3
                                    AND (
                                        (key_is_decrypted = TRUE AND $4 = 'key')
                                        OR (app_bound_key_is_decrypted = TRUE AND $5 = 'abe')
                                    )
                                    """,
                                    source,
                                    username,
                                    browser,
                                    encryption_type,
                                    encryption_type,
                                    row_project,
                                )
                            else:
                                # if no username/password, just restrict to SOURCE
                                state_key_row = await conn.fetchrow(
                                    """
                                    SELECT id FROM chromium.state_keys
                                    WHERE project_id = $4 AND source = $1 AND source <> 'unknown://unknown'
                                    AND (
                                        (key_is_decrypted = TRUE AND $2 = 'key')
                                        OR (app_bound_key_is_decrypted = TRUE AND $3 = 'abe')
                                    )
                                    """,
                                    source,
                                    encryption_type,
                                    encryption_type,
                                    row_project,
                                )
                            if state_key_row:
                                new_state_key_id = state_key_row["id"]
                                state_key_bytes = await get_state_key_bytes(
                                    new_state_key_id, encryption_type, asyncpg_pool
                                )
                                if state_key_bytes:
                                    try:
                                        password_dec_bytes = decrypt_chrome_string(
                                            password_value_enc, state_key_bytes, encryption_type
                                        )
                                        if password_dec_bytes is not None:
                                            password_dec = password_dec_bytes.decode("utf-8", errors="replace")
                                            decrypted = True
                                            state_key_id = new_state_key_id
                                            logger.debug(
                                                "Successfully decrypted login with newly found state key",
                                                login_id=login_id,
                                                state_key_id=new_state_key_id,
                                            )
                                    except Exception as e:
                                        logger.debug(
                                            "Failed to decrypt login with newly found state key",
                                            login_id=login_id,
                                            error=type(e).__name__,
                                        )
                    except Exception as e:
                        logger.debug("Error looking up state key for login", login_id=login_id, error=type(e).__name__)

                # Last resort, as at insert time: every decrypted state key of the source (the GCM tag only
                # accepts the right one). Covers rows whose profile could not be read from the path.
                if not decrypted and source:
                    password_dec_bytes, found_state_key_id = await try_decrypt_with_all_keys(
                        password_value_enc, source, encryption_type, asyncpg_pool, project_id=row_project
                    )
                    if password_dec_bytes is not None and found_state_key_id:
                        password_dec = password_dec_bytes.decode("utf-8", errors="replace")
                        decrypted = True
                        state_key_id = found_state_key_id

            # Update database if decrypted
            if decrypted and password_dec is not None:
                async with asyncpg_pool.acquire() as conn:
                    await conn.execute(
                        """
                        UPDATE chromium.logins
                        SET password_value_dec = $1, is_decrypted = TRUE, state_key_id = $2
                        WHERE id = $3
                        """,
                        password_dec,
                        state_key_id,
                        login_id,
                    )
                result["decrypted"] += 1

        except Exception as e:
            error_msg = f"Error processing login {login_id}: {str(e)}"
            logger.warning("Failed to retry decrypt login", login_id=login_id, error=type(e).__name__)
            result["errors"].append(error_msg)

    return result
