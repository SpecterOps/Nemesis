"""Chromium Local State file parsing and database operations."""

import base64
import json
import posixpath
from uuid import UUID

import asyncpg
from common.helpers import get_drive_from_path
from common.logger import get_logger
from common.models2.api import is_known_source
from common.state_helpers import get_file_enriched_async
from common.storage import StorageMinio
from file_linking import add_file_linking
from impacket.dpapi import DPAPI_BLOB
from impacket.uuid import bin_to_string
from nemesis_dpapi import Blob, DpapiManager, EncryptionFilter, MasterKeyNotDecryptedError, MasterKeyNotFoundError

from .helpers import (
    derive_abe_key,
    derive_abe_key_with_chromekeys,
    detect_encryption_type,
    parse_abe_blob,
    parse_chromium_file_path,
)
from .retry import retry_decrypt_chromium_data_for_state_key

logger = get_logger(__name__)


def _keep_decrypted(table: str, flag: str, columns: list[str]) -> list[str]:
    """SET clauses that take the new row's `columns`, unless that would replace a decrypted value (`flag` true in the
    stored row) with one that isn't (audit #26): a re-ingested or planted file can't wipe out recovered keys."""
    keep = f"{table}.{flag} IS TRUE AND EXCLUDED.{flag} IS NOT TRUE"
    return [f"{c} = CASE WHEN {keep} THEN {table}.{c} ELSE EXCLUDED.{c} END" for c in columns]


# The DPAPI key (pre v127) and the App-Bound key (v127+) are decrypted independently, so each keeps its own value
_STATE_KEY_UPDATE = ",\n                    ".join(
    _keep_decrypted(
        "chromium.state_keys",
        "key_is_decrypted",
        ["key_masterkey_guid", "key_bytes_enc", "key_bytes_dec", "key_is_decrypted"],
    )
    + _keep_decrypted(
        "chromium.state_keys",
        "app_bound_key_is_decrypted",
        [
            "app_bound_key_enc",
            "app_bound_key_system_masterkey_guid",
            "app_bound_key_user_masterkey_guid",
            "app_bound_key_system_dec",
            "app_bound_key_user_dec",
            "app_bound_key_dec",
            "app_bound_key_is_decrypted",
        ],
    )
)


# Upsert of one profile's state keys; each decrypted key survives a re-ingest that can't decrypt it (audit #26). A
# profile is its user and browser, or, when the path names no user (e.g. inside a container), its Local State's path:
# the same file ingested again updates its row, and profiles of unknown users stay apart (audit #120).
STATE_KEYS_UPSERT_SQL = f"""
INSERT INTO chromium.state_keys
(originating_object_id, agent_id, source, project_id, username, browser, local_state_path,
 key_masterkey_guid, key_bytes_enc, key_bytes_dec, key_is_decrypted,
 app_bound_key_enc, app_bound_key_system_masterkey_guid,
 app_bound_key_user_masterkey_guid, app_bound_key_system_dec, app_bound_key_user_dec,
 app_bound_key_dec, app_bound_key_is_decrypted)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
ON CONFLICT (project_id, source, username, browser, (CASE WHEN username IS NULL THEN local_state_path END))
    WHERE source <> 'unknown://unknown'
DO UPDATE SET
    local_state_path = EXCLUDED.local_state_path,
{_STATE_KEY_UPDATE}
RETURNING id
"""  # noqa: S608  # constant SQL fragments


async def process_chromium_local_state(
    dpapi_manager: DpapiManager,
    object_id: UUID,
    file_path: str | None = None,
    asyncpg_pool: asyncpg.Pool | None = None,
) -> dict | None:
    """Process Chromium Local State file and insert state keys into database.

    Args:
        dpapi_manager: DPAPI manager for decryption
        object_id: The object ID of the Local State file
        file_path: Optional path to already downloaded file
        asyncpg_pool: Async Postgres connection pool
    """
    logger.info("Processing Chromium Local State file", object_id=object_id)

    file_enriched = await get_file_enriched_async(object_id, asyncpg_pool)

    # Extract username and browser from file path
    username, browser = parse_chromium_file_path(file_enriched.path or "")
    logger.debug("[process_chromium_local_state()]", object_id=object_id, browser=browser)

    # Get file content
    # Blocking reads are fine: this runs in the chromium_localstate enrichment module, on a module_runner worker loop
    # that runs nothing else (see projects/file_enrichment/file_enrichment/module_runner.py)
    if file_path:
        with open(file_path, encoding="utf-8") as f:  # noqa: ASYNC230
            content = f.read()
    else:
        storage = StorageMinio()
        async with storage.download(file_enriched.object_id, project_id=file_enriched.project_id) as temp_file:
            with open(temp_file.name, encoding="utf-8") as f:  # noqa: ASYNC230
                content = f.read()

    assert asyncpg_pool is not None, "asyncpg_pool is required for Local State processing"
    state_key_data = await _insert_state_keys(file_enriched, username, browser, content, asyncpg_pool, dpapi_manager)

    logger.debug("Completed processing Chromium Local State", object_id=object_id)
    return state_key_data


def _parse_app_bound_key(app_bound_key_b64: str) -> tuple[bytes, str | None]:
    """Parse app-bound encrypted key and extract system masterkey GUID.

    Args:
        app_bound_key_b64: Base64 encoded app-bound key

    Returns:
        Tuple of (decoded_bytes, system_masterkey_guid)

    Raises:
        ValueError: If the key doesn't have APPB header
    """
    try:
        app_bound_key_bytes = base64.b64decode(app_bound_key_b64, validate=True)

        # Check for APPB header (first 4 bytes)
        if len(app_bound_key_bytes) < 4 or app_bound_key_bytes[:4] != b"APPB":
            raise ValueError("App-bound key does not have APPB header")

        # Remove APPB header and parse remaining as DPAPI blob
        dpapi_bytes = app_bound_key_bytes[4:]

        blob = DPAPI_BLOB(dpapi_bytes)
        if blob.rawData is not None:
            blob.rawData = blob.rawData[: len(blob.getData())]
            system_masterkey_guid = bin_to_string(blob["GuidMasterKey"]).lower()
            return app_bound_key_bytes, system_masterkey_guid

        return app_bound_key_bytes, None

    except Exception as e:
        logger.warning("Failed to parse app-bound key", error=type(e).__name__)
        return base64.b64decode(app_bound_key_b64), None


async def _add_user_masterkey_link(
    file_enriched, username: str | None, masterkey_guid: UUID, asyncpg_pool: asyncpg.Pool
) -> None:
    """Add file linking entry for user masterkey."""

    # Skip trying to figure out the username/drive if we can
    if r"AppData/Local/Google/Chrome/User Data" in file_enriched.path:
        masterkey_path = posixpath.normpath(
            posixpath.join(
                file_enriched.path,
                "../../../../../Roaming/Microsoft/Protect/<WINDOWS_SECURITY_IDENTIFIER>",
                str(masterkey_guid),
            )
        )
    else:
        # Not an AppData path, so build path based on the drive letter and username (if available)
        drive = get_drive_from_path(file_enriched.path) or ""

        if not username:
            username = "<WINDOWS_USERNAME>"

        masterkey_path = (
            f"{drive}/Users/{username}/AppData/Roaming/Microsoft/Protect/<WINDOWS_SECURITY_IDENTIFIER>/{masterkey_guid}"
        )

    await add_file_linking(
        file_enriched.project_id,
        file_enriched.source,
        file_enriched.path,
        masterkey_path,
        "windows:user_masterkey",
        connection_pool=asyncpg_pool,
    )


async def _get_chromekeys_from_source(source: str, asyncpg_pool: asyncpg.Pool, *, project_id: UUID) -> list[bytes]:
    """A project's decrypted Chrome keys for a source, newest first.

    A source can have more than one (its SYSTEM masterkey rotated, or a planted CNG file): callers try each, and the
    App-Bound key's AES-GCM tag tells the right one apart (see derive_abe_key_with_chromekeys).

    Args:
        source: Source value to match
        project: Only chromekeys of this project are considered
        asyncpg_pool: Async Postgres connection pool

    Returns:
        The decrypted key bytes, possibly empty
    """
    try:
        async with asyncpg_pool.acquire() as conn:
            rows = await conn.fetch(
                """SELECT key_bytes_dec FROM chromium.chrome_keys
                   WHERE project_id = $1 AND source = $2 AND source <> 'unknown://unknown' AND key_is_decrypted = TRUE
                   ORDER BY id DESC""",
                project_id,
                source,
            )
            return [row["key_bytes_dec"] for row in rows if row["key_bytes_dec"]]
    except Exception as e:
        logger.warning("Failed to lookup chrome key from source", error=type(e).__name__)
        return []


async def _insert_state_keys(
    file_enriched,
    username: str | None,
    browser: str,
    content: str,
    asyncpg_pool: asyncpg.Pool,
    dpapi_manager: DpapiManager,
) -> dict | None:
    """Parse Local State JSON and insert state keys into chromium.state_keys table."""
    try:
        # Parse JSON content
        data = json.loads(content)

        # Extract os_crypt section
        os_crypt = data.get("os_crypt", {})

        # DPAPI keys, chromekeys and state keys are only ever used within the file's project.
        state_key_project = file_enriched.project_id

        # Get Chrome key from chrome_keys table if available
        chromekeys = await _get_chromekeys_from_source(file_enriched.source, asyncpg_pool, project_id=state_key_project)

        key_bytes_dec = b""
        key_is_decrypted = False
        app_bound_key_system_dec = b""
        app_bound_key_user_dec = b""
        app_bound_key_dec = b""
        app_bound_key_is_decrypted = False

        # Get encrypted_key (pre v127)
        encrypted_key_b64 = os_crypt.get("encrypted_key")
        key_bytes_enc = b""
        key_masterkey_guid = None

        if encrypted_key_b64:
            logger.debug("Found app bound key encrypted_key in Local State")
            key_bytes_enc = base64.b64decode(encrypted_key_b64)

            if len(key_bytes_enc) < 5 or key_bytes_enc[:5] != b"DPAPI":
                raise ValueError("Encrypted key does not have DPAPI header")

            # Remove DPAPI header and parse remaining as DPAPI blob
            dpapi_blob_bytes = key_bytes_enc[5:]

            encryption_type, _ = detect_encryption_type(dpapi_blob_bytes)
            if encryption_type != "dpapi":
                raise Exception(f"Unsupported encryption type for v1 state key: {encryption_type}")

            dpapi_blob = Blob.from_bytes(dpapi_blob_bytes)
            key_masterkey_guid = str(dpapi_blob.masterkey_guid)
            try:
                key_bytes_dec = await dpapi_manager.decrypt_blob(dpapi_blob, project_id=state_key_project)
                if key_bytes_dec:
                    key_is_decrypted = True
                    logger.debug(
                        "Successfully decrypted encrypted_key state key",
                        masterkey_guid=dpapi_blob.masterkey_guid,
                    )
                else:
                    logger.debug("Failed to decrypt encrypted_key state key with DPAPI")
            except (MasterKeyNotFoundError, MasterKeyNotDecryptedError) as e:
                logger.debug(
                    "Masterkey not found or not decrypted for encrypted_key state key",
                    masterkey_guid=dpapi_blob.masterkey_guid,
                    reason=type(e).__name__,
                )

                await _add_user_masterkey_link(file_enriched, username, dpapi_blob.masterkey_guid, asyncpg_pool)

            except Exception as e:
                logger.warning(
                    f"Unable to decrypt state key DPAPI blob: {dpapi_blob.masterkey_guid}", error=type(e).__name__
                )

        # Get app_bound_encrypted_key (post v127)
        app_bound_key_b64 = os_crypt.get("app_bound_encrypted_key")
        app_bound_key_enc = b""
        app_bound_key_system_masterkey_guid = None
        app_bound_key_user_masterkey_guid = None

        if app_bound_key_b64:
            logger.debug("Found v2 app bound key encrypted_key in Local State")
            app_bound_key_enc, app_bound_key_system_masterkey_guid = _parse_app_bound_key(app_bound_key_b64)
            logger.debug(f"app_bound_key_system_masterkey_guid: {app_bound_key_system_masterkey_guid}")

            drive = get_drive_from_path(file_enriched.path) or ""
            masterkey_path = (
                f"{drive}/Windows/System32/Microsoft/Protect/S-1-5-18/User/{app_bound_key_system_masterkey_guid}"
            )

            # Filename format: <hash>_<machineGuid>
            # Hash comes from Chromium calling NCryptOpenKey with the key name of "Google Chromekey1"
            # Hashing algorithm is described here: https://gist.github.com/leechristensen/40acb67ff5b788d6b78d81443b66b444
            cng_system_private_key_path = f"{drive}/ProgramData/Microsoft/Crypto/SystemKeys/7096db7aeb75c0d3497ecd56d355a695_<WINDOWS_MACHINE_GUID>"

            # add the masterkey file path (now that we know the key GUID) as a link/listing
            await add_file_linking(
                file_enriched.project_id,
                file_enriched.source,
                file_enriched.path,
                masterkey_path,
                "windows:system_masterkey",
                connection_pool=asyncpg_pool,
            )
            await add_file_linking(
                file_enriched.project_id,
                file_enriched.source,
                file_enriched.path,
                cng_system_private_key_path,
                "windows:cng_system_private_key - Contains Chrome key used to encrypt the Local State",
                connection_pool=asyncpg_pool,
            )

            try:
                # Parse only the DPAPI portion (after APPB header)
                if len(app_bound_key_enc) >= 4 and app_bound_key_enc[:4] == b"APPB":
                    dpapi_portion = app_bound_key_enc[4:]
                    # Step 1 - decrypt with a SYSTEM masterkey
                    app_bound_key_system_dec = await dpapi_manager.decrypt_blob(
                        Blob.from_bytes(dpapi_portion), project_id=state_key_project
                    )
                else:
                    logger.warning("App-bound key missing APPB header, cannot decrypt")
                    app_bound_key_system_dec = b""

                if app_bound_key_system_dec:
                    user_blob = Blob.from_bytes(app_bound_key_system_dec)
                    app_bound_key_user_masterkey_guid = str(user_blob.masterkey_guid)

                    try:
                        # Step 2 - decrypt with a _user_ masterkey
                        abe_blob_bytes = await dpapi_manager.decrypt_blob(user_blob, project_id=state_key_project)
                        if abe_blob_bytes:
                            # Store the intermediate value after USER key decryption
                            app_bound_key_user_dec = abe_blob_bytes

                            # Step 3 - parse and derive the final ABE key (using the Chromekey for v3)
                            abe_parsed, derived = derive_abe_key_with_chromekeys(abe_blob_bytes, chromekeys)

                            if abe_parsed:
                                app_bound_key_dec = derived or b""

                                if app_bound_key_dec:
                                    app_bound_key_is_decrypted = True
                                    logger.debug(
                                        "Successfully derived ABE key",
                                        version=abe_parsed.get("version"),
                                        system_masterkey_guid=app_bound_key_system_masterkey_guid,
                                    )
                                else:
                                    raise Exception("Failed to derive ABE key")
                            else:
                                raise Exception("Failed to parse ABE blob")
                        else:
                            raise Exception("Failed to decrypt ABE blob with user masterkey")
                    except (MasterKeyNotFoundError, MasterKeyNotDecryptedError) as e:
                        logger.debug(
                            "ABE key not decrypted. Masterkey not found or not decrypted",
                            masterkey_guid=user_blob.masterkey_guid,
                            reason=type(e).__name__,
                        )

                        await _add_user_masterkey_link(file_enriched, username, user_blob.masterkey_guid, asyncpg_pool)

                    except Exception as e:
                        logger.warning(f"Unable to decrypt/process final app bound key blob: {type(e).__name__}")

            except Exception as e:
                logger.warning(f"Unable to decrypt intermediate/outer app bound key blob: {type(e).__name__}")

        # Skip if no keys are present
        if not key_bytes_enc and not app_bound_key_enc:
            logger.warning("No encryption keys found in Local State file")
            return None

        # Prepare data for PostgreSQL
        state_key_data = {
            "originating_object_id": file_enriched.object_id,
            "agent_id": file_enriched.agent_id,
            "source": file_enriched.source,
            "project_id": file_enriched.project_id,
            "username": username,
            "browser": browser,
            "key_masterkey_guid": key_masterkey_guid,
            "key_bytes_enc": key_bytes_enc,
            "key_bytes_dec": key_bytes_dec,
            "key_is_decrypted": key_is_decrypted,
            "app_bound_key_enc": app_bound_key_enc,
            "app_bound_key_system_masterkey_guid": app_bound_key_system_masterkey_guid,
            "app_bound_key_user_masterkey_guid": app_bound_key_user_masterkey_guid,
            "app_bound_key_system_dec": app_bound_key_system_dec,
            "app_bound_key_user_dec": app_bound_key_user_dec,
            "app_bound_key_dec": app_bound_key_dec,
            "app_bound_key_is_decrypted": app_bound_key_is_decrypted,
        }

        # Create a serializable copy for return (hex encode binary data)
        serializable_data = state_key_data.copy()
        for key, value in serializable_data.items():
            if isinstance(value, bytes):
                serializable_data[key] = value.hex()

        # Insert into PostgreSQL using asyncpg
        state_key_id = None
        async with asyncpg_pool.acquire() as conn:
            insert_sql = STATE_KEYS_UPSERT_SQL

            # The row inserted or updated (its username is NULL when the path names no profile, e.g. in a container)
            result = await conn.fetchrow(
                insert_sql,
                file_enriched.object_id,
                file_enriched.agent_id,
                file_enriched.source,
                file_enriched.project_id,
                username,
                browser,
                file_enriched.path,
                key_masterkey_guid,
                key_bytes_enc,
                key_bytes_dec,
                key_is_decrypted,
                app_bound_key_enc,
                app_bound_key_system_masterkey_guid,
                app_bound_key_user_masterkey_guid,
                app_bound_key_system_dec,
                app_bound_key_user_dec,
                app_bound_key_dec,
                app_bound_key_is_decrypted,
            )
            # A row of an unknown source is never linked to (nor merged with) other rows
            if result and is_known_source(file_enriched.source):
                state_key_id = result["id"]

                logins_updated = await conn.execute(
                    """
                    UPDATE chromium.logins
                    SET state_key_id = $1
                    WHERE project_id = $5 AND source = $2 AND source <> 'unknown://unknown' AND username = $3 AND browser = $4
                    AND state_key_id IS NULL
                    AND encryption_type IN ('key', 'abe')
                """,
                    state_key_id,
                    file_enriched.source,
                    username,
                    browser,
                    state_key_project,
                )

                cookies_updated = await conn.execute(
                    """
                    UPDATE chromium.cookies
                    SET state_key_id = $1
                    WHERE project_id = $5 AND source = $2 AND source <> 'unknown://unknown' AND username = $3 AND browser = $4
                    AND state_key_id IS NULL
                    AND encryption_type IN ('key', 'abe')
                """,
                    state_key_id,
                    file_enriched.source,
                    username,
                    browser,
                    state_key_project,
                )

                logger.info(
                    "Updated existing entries with state key ID",
                    state_key_id=state_key_id,
                    logins_updated=logins_updated,
                    cookies_updated=cookies_updated,
                )

        logger.info(
            "Inserted state keys into database",
            has_encrypted_key=bool(key_bytes_enc),
            has_app_bound_key=bool(app_bound_key_enc),
        )

        # Cookies/Login Data processed before this Local State were stored encrypted. Decrypt them now; otherwise
        # they would wait for an unrelated masterkey upload.
        if key_is_decrypted or app_bound_key_is_decrypted:
            await retry_decrypt_chromium_data_for_state_key(
                file_enriched.source, username, browser, asyncpg_pool, project_id=state_key_project
            )

        # A masterkey decrypted while this file was processed swept chromium.state_keys before this row existed.
        # Retry the row now if a masterkey it still waits for has since become decrypted.
        waiting_for = []
        if key_bytes_enc and not key_is_decrypted:
            waiting_for.append(key_masterkey_guid)
        if app_bound_key_enc and not app_bound_key_user_dec:
            waiting_for.append(
                app_bound_key_user_masterkey_guid if app_bound_key_system_dec else app_bound_key_system_masterkey_guid
            )
        try:
            if state_key_id is not None and await _any_masterkey_decrypted(
                dpapi_manager, waiting_for, state_key_project
            ):
                progress = await retry_decrypt_state_key(state_key_id, dpapi_manager, asyncpg_pool)
                if progress["decrypted_v1"] or progress["decrypted_abe_stage2"]:
                    await retry_decrypt_chromium_data_for_state_key(
                        file_enriched.source, username, browser, asyncpg_pool, project_id=state_key_project
                    )
        except Exception as e:
            logger.warning(
                "Failed to retry state key stored undecrypted", state_key_id=state_key_id, error=type(e).__name__
            )

        return serializable_data

    except json.JSONDecodeError as e:
        logger.exception("Failed to parse Local State JSON", error=type(e).__name__)
        raise
    except Exception as e:
        logger.exception("Error processing Local State", error=type(e).__name__)
        raise


async def _any_masterkey_decrypted(dpapi_manager: DpapiManager, guids: list[str | None], project_id: UUID) -> bool:
    """Whether any of these masterkeys of the project is decrypted now."""
    for guid in guids:
        if guid and await dpapi_manager.get_masterkeys(
            guid=UUID(str(guid)), project_id=project_id, encryption_filter=EncryptionFilter.DECRYPTED_ONLY
        ):
            return True
    return False


async def retry_decrypt_state_key(state_key_id: int, dpapi_manager: DpapiManager, asyncpg_pool: asyncpg.Pool) -> dict:
    """Attempt to decrypt a single state_key record using currently available masterkeys.

    Args:
        state_key_id: The ID of the state_key record to decrypt
        dpapi_manager: DpapiManager instance for decryption
        asyncpg_pool: Async Postgres connection pool

    Returns:
        Dict with decryption results: {
            "decrypted_v1": bool,
            "decrypted_abe_stage1": bool,
            "decrypted_abe_stage2": bool
        }
    """
    result = {
        "decrypted_v1": False,
        "decrypted_abe_stage1": False,
        "decrypted_abe_stage2": False,
    }

    # Fetch the state_key record
    async with asyncpg_pool.acquire() as conn:
        row = await conn.fetchrow(
            """
            SELECT id, project_id, source, username, browser,
                   key_masterkey_guid, key_bytes_enc, key_bytes_dec, key_is_decrypted,
                   app_bound_key_enc, app_bound_key_system_masterkey_guid,
                   app_bound_key_user_masterkey_guid, app_bound_key_system_dec,
                   app_bound_key_user_dec, app_bound_key_dec, app_bound_key_is_decrypted
            FROM chromium.state_keys
            WHERE id = $1
            """,
            state_key_id,
        )

        if not row:
            logger.warning("State key not found", state_key_id=state_key_id)
            return result

        _record_id = row["id"]
        # Keys are only looked up within the state key's own project
        state_key_project = row["project_id"]
        source = row["source"]
        username = row["username"]
        browser = row["browser"]
        _key_masterkey_guid = row["key_masterkey_guid"]
        key_bytes_enc = row["key_bytes_enc"]
        key_bytes_dec = row["key_bytes_dec"]
        key_is_decrypted = row["key_is_decrypted"]
        app_bound_key_enc = row["app_bound_key_enc"]
        _app_bound_key_system_masterkey_guid = row["app_bound_key_system_masterkey_guid"]
        app_bound_key_user_masterkey_guid = row["app_bound_key_user_masterkey_guid"]
        app_bound_key_system_dec = row["app_bound_key_system_dec"]
        app_bound_key_user_dec = row["app_bound_key_user_dec"]
        app_bound_key_dec = row["app_bound_key_dec"]
        app_bound_key_is_decrypted = row["app_bound_key_is_decrypted"]

    # Try to decrypt pre-v127 encrypted_key
    if key_bytes_enc and len(key_bytes_enc) > 0 and not key_is_decrypted:
        try:
            # Remove DPAPI header (first 5 bytes)
            if len(key_bytes_enc) >= 5 and key_bytes_enc[:5] == b"DPAPI":
                dpapi_blob_bytes = key_bytes_enc[5:]

                dpapi_blob = Blob.from_bytes(dpapi_blob_bytes)
                try:
                    key_bytes_dec = await dpapi_manager.decrypt_blob(dpapi_blob, project_id=state_key_project)
                    if key_bytes_dec:
                        key_is_decrypted = True
                        result["decrypted_v1"] = True
                        logger.debug(
                            "Successfully decrypted v1 state key",
                            state_key_id=state_key_id,
                            masterkey_guid=dpapi_blob.masterkey_guid,
                        )

                        # Update database
                        async with asyncpg_pool.acquire() as conn:
                            await conn.execute(
                                """
                                UPDATE chromium.state_keys
                                SET key_bytes_dec = $1, key_is_decrypted = $2,
                                    key_masterkey_guid = $3
                                WHERE id = $4
                                """,
                                key_bytes_dec,
                                key_is_decrypted,
                                str(dpapi_blob.masterkey_guid),
                                state_key_id,
                            )

                except (MasterKeyNotFoundError, MasterKeyNotDecryptedError):
                    # Masterkey still not available, skip silently
                    pass
                except Exception as e:
                    logger.warning("Error decrypting v1 state key", state_key_id=state_key_id, error=type(e).__name__)

        except Exception as e:
            logger.warning("Error processing v1 state key", state_key_id=state_key_id, error=type(e).__name__)

    # Try to decrypt post-v127 app_bound_encrypted_key
    if app_bound_key_enc and len(app_bound_key_enc) > 0:
        # Stage 1: Decrypt outer layer with SYSTEM masterkey
        if len(app_bound_key_system_dec) == 0:
            try:
                if len(app_bound_key_enc) >= 4 and app_bound_key_enc[:4] == b"APPB":
                    dpapi_portion = app_bound_key_enc[4:]
                    system_blob = Blob.from_bytes(dpapi_portion)
                    try:
                        app_bound_key_system_dec = await dpapi_manager.decrypt_blob(
                            system_blob, project_id=state_key_project
                        )
                        if app_bound_key_system_dec:
                            result["decrypted_abe_stage1"] = True
                            logger.debug(
                                "Successfully decrypted ABE stage 1 (SYSTEM key)",
                                state_key_id=state_key_id,
                                system_masterkey_guid=system_blob.masterkey_guid,
                            )

                            # Parse the intermediate blob to get user masterkey GUID
                            try:
                                user_blob = Blob.from_bytes(app_bound_key_system_dec)
                                app_bound_key_user_masterkey_guid = str(user_blob.masterkey_guid)
                            except Exception:
                                app_bound_key_user_masterkey_guid = None

                            # Update database with stage 1 results
                            async with asyncpg_pool.acquire() as conn:
                                await conn.execute(
                                    """
                                    UPDATE chromium.state_keys
                                    SET app_bound_key_system_dec = $1,
                                        app_bound_key_system_masterkey_guid = $2,
                                        app_bound_key_user_masterkey_guid = $3
                                    WHERE id = $4
                                    """,
                                    app_bound_key_system_dec,
                                    str(system_blob.masterkey_guid),
                                    app_bound_key_user_masterkey_guid,
                                    state_key_id,
                                )

                    except (MasterKeyNotFoundError, MasterKeyNotDecryptedError):
                        # SYSTEM masterkey still not available
                        pass
                    except Exception as e:
                        logger.warning(
                            "Error decrypting ABE stage 1", state_key_id=state_key_id, error=type(e).__name__
                        )

            except Exception as e:
                logger.warning("Error processing ABE stage 1", state_key_id=state_key_id, error=type(e).__name__)

        # Stage 2: Decrypt inner layer with USER masterkey and derive final key
        if len(app_bound_key_system_dec) > 0 and not app_bound_key_is_decrypted:
            try:
                user_blob = Blob.from_bytes(app_bound_key_system_dec)
                try:
                    abe_blob_bytes = await dpapi_manager.decrypt_blob(user_blob, project_id=state_key_project)
                    if abe_blob_bytes:
                        # Store the intermediate value after USER key decryption
                        app_bound_key_user_dec = abe_blob_bytes

                        # Get chrome_key from database
                        chromekeys = await _get_chromekeys_from_source(
                            source, asyncpg_pool, project_id=state_key_project
                        )

                        # Always attempt to parse the ABE blob (works for v2 without chromekey)
                        abe_parsed, derived = derive_abe_key_with_chromekeys(abe_blob_bytes, chromekeys)

                        if abe_parsed:
                            app_bound_key_dec = derived or b""
                            if app_bound_key_dec:
                                app_bound_key_is_decrypted = True
                                result["decrypted_abe_stage2"] = True
                                logger.debug(
                                    "Successfully decrypted ABE stage 2 (USER key + ABE derivation)",
                                    state_key_id=state_key_id,
                                    user_masterkey_guid=user_blob.masterkey_guid,
                                    abe_version=abe_parsed.get("version"),
                                )

                                # Update database with final key and intermediate user_dec
                                async with asyncpg_pool.acquire() as conn:
                                    await conn.execute(
                                        """
                                        UPDATE chromium.state_keys
                                        SET app_bound_key_user_dec = $1,
                                            app_bound_key_dec = $2,
                                            app_bound_key_is_decrypted = $3,
                                            app_bound_key_user_masterkey_guid = $4
                                        WHERE id = $5
                                        """,
                                        app_bound_key_user_dec,
                                        app_bound_key_dec,
                                        app_bound_key_is_decrypted,
                                        str(user_blob.masterkey_guid),
                                        state_key_id,
                                    )
                            else:
                                logger.warning("Failed to derive ABE key", state_key_id=state_key_id)
                                # Save the intermediate user_dec value for later retry
                                async with asyncpg_pool.acquire() as conn:
                                    await conn.execute(
                                        """
                                        UPDATE chromium.state_keys
                                        SET app_bound_key_user_dec = $1,
                                            app_bound_key_user_masterkey_guid = $2
                                        WHERE id = $3
                                        """,
                                        app_bound_key_user_dec,
                                        str(user_blob.masterkey_guid),
                                        state_key_id,
                                    )
                        else:
                            # Parsing failed - likely v3 waiting for chromekey
                            if not chromekeys:
                                logger.warning(
                                    "ABE parsing failed, likely v3 waiting for Chrome key",
                                    state_key_id=state_key_id,
                                )
                            else:
                                logger.warning("Failed to parse ABE blob", state_key_id=state_key_id)

                            # Save the intermediate user_dec value for later retry
                            async with asyncpg_pool.acquire() as conn:
                                await conn.execute(
                                    """
                                    UPDATE chromium.state_keys
                                    SET app_bound_key_user_dec = $1,
                                        app_bound_key_user_masterkey_guid = $2
                                    WHERE id = $3
                                    """,
                                    app_bound_key_user_dec,
                                    str(user_blob.masterkey_guid),
                                    state_key_id,
                                )

                except (MasterKeyNotFoundError, MasterKeyNotDecryptedError):
                    # USER masterkey still not available
                    pass
                except Exception as e:
                    logger.warning("Error decrypting ABE stage 2", state_key_id=state_key_id, error=type(e).__name__)

            except Exception as e:
                logger.warning("Error processing ABE stage 2", state_key_id=state_key_id, error=type(e).__name__)

    # If we made any progress, update linked logins and cookies
    if result["decrypted_v1"] or result["decrypted_abe_stage2"]:
        try:
            async with asyncpg_pool.acquire() as conn:
                logins_updated = await conn.execute(
                    """
                    UPDATE chromium.logins
                    SET state_key_id = $1
                    WHERE project_id = $5 AND source = $2 AND source <> 'unknown://unknown' AND username = $3 AND browser = $4
                    AND state_key_id IS NULL
                    AND encryption_type IN ('key', 'abe')
                    """,
                    state_key_id,
                    source,
                    username,
                    browser,
                    state_key_project,
                )

                cookies_updated = await conn.execute(
                    """
                    UPDATE chromium.cookies
                    SET state_key_id = $1
                    WHERE project_id = $5 AND source = $2 AND source <> 'unknown://unknown' AND username = $3 AND browser = $4
                    AND state_key_id IS NULL
                    AND encryption_type IN ('key', 'abe')
                    """,
                    state_key_id,
                    source,
                    username,
                    browser,
                    state_key_project,
                )

                if logins_updated or cookies_updated:
                    logger.info(
                        "Linked state key to existing logins/cookies",
                        state_key_id=state_key_id,
                        logins_updated=logins_updated,
                        cookies_updated=cookies_updated,
                    )

        except Exception as e:
            logger.warning(
                "Error linking logins/cookies to state key", state_key_id=state_key_id, error=type(e).__name__
            )

    return result


async def retry_decrypt_state_keys_for_masterkey(
    masterkey_guid: UUID,
    dpapi_manager: DpapiManager,
    asyncpg_pool: asyncpg.Pool,
    masterkey_type: str | None = None,
    *,
    project_id: UUID,
) -> dict:
    """Find the project's state_keys waiting for this masterkey and try to decrypt them.

    Args:
        masterkey_guid: The GUID of the newly available masterkey
        project_id: ID of the project the masterkey belongs to; only that project's state keys are retried
        dpapi_manager: DpapiManager instance for decryption
        asyncpg_pool: Async Postgres connection pool
        masterkey_type: Optional masterkey type ('system', 'user', 'unknown') for optimization

    Returns:
        Dict with statistics: {
            "state_keys_attempted": int,
            "state_keys_progressed": int,
            "errors": list
        }
    """
    result = {"state_keys_attempted": 0, "state_keys_progressed": 0, "errors": []}

    try:
        async with asyncpg_pool.acquire() as conn:
            # Find all state_keys that might need this masterkey
            # Build query based on masterkey type for optimization
            if masterkey_type == "system":
                # SYSTEM keys only used for v2 ABE stage 1
                query = """
                    SELECT DISTINCT id FROM chromium.state_keys
                    WHERE project_id = $2
                    AND app_bound_key_system_masterkey_guid = $1
                    AND length(app_bound_key_system_dec) = 0
                """
                state_key_rows = await conn.fetch(query, str(masterkey_guid), project_id)
            elif masterkey_type == "user":
                # USER keys used for both v1 and v2 ABE stage 2
                query = """
                    SELECT DISTINCT id FROM chromium.state_keys
                    WHERE project_id = $3
                    AND ((key_masterkey_guid = $1 AND key_is_decrypted = FALSE)
                    OR (app_bound_key_user_masterkey_guid = $2 AND app_bound_key_is_decrypted = FALSE))
                """
                state_key_rows = await conn.fetch(query, str(masterkey_guid), str(masterkey_guid), project_id)
            else:
                # Unknown type - check all possible uses
                query = """
                    SELECT DISTINCT id FROM chromium.state_keys
                    WHERE project_id = $4
                    AND ((key_masterkey_guid = $1 AND key_is_decrypted = FALSE)
                    OR (app_bound_key_system_masterkey_guid = $2 AND length(app_bound_key_system_dec) = 0)
                    OR (app_bound_key_user_masterkey_guid = $3 AND app_bound_key_is_decrypted = FALSE))
                """
                state_key_rows = await conn.fetch(
                    query, str(masterkey_guid), str(masterkey_guid), str(masterkey_guid), project_id
                )

            state_key_ids = [row["id"] for row in state_key_rows]

        logger.debug(
            "Found state keys potentially waiting for masterkey",
            masterkey_guid=masterkey_guid,
            masterkey_type=masterkey_type,
            count=len(state_key_ids),
        )

        # Try to decrypt each state_key
        for state_key_id in state_key_ids:
            result["state_keys_attempted"] += 1
            try:
                decrypt_result = await retry_decrypt_state_key(state_key_id, dpapi_manager, asyncpg_pool)

                # Check if any progress was made
                if (
                    decrypt_result["decrypted_v1"]
                    or decrypt_result["decrypted_abe_stage1"]
                    or decrypt_result["decrypted_abe_stage2"]
                ):
                    result["state_keys_progressed"] += 1

            except Exception as e:
                error_msg = f"Error processing state_key {state_key_id}: {str(e)}"
                logger.warning("Failed to retry decrypt state key", state_key_id=state_key_id, error=type(e).__name__)
                result["errors"].append(error_msg)

        logger.info(
            "Completed retroactive state_key decryption for masterkey",
            masterkey_guid=masterkey_guid,
            attempted=result["state_keys_attempted"],
            progressed=result["state_keys_progressed"],
            errors=len(result["errors"]),
        )

    except Exception as e:
        error_msg = f"Database error during retroactive decryption: {str(e)}"
        logger.exception(
            "Error in retry_decrypt_state_keys_for_masterkey", masterkey_guid=masterkey_guid, error=type(e).__name__
        )
        result["errors"].append(error_msg)

    return result


async def retry_decrypt_state_keys_for_chromekey(
    source: str, chromekey: bytes, asyncpg_pool: asyncpg.Pool, *, project_id: UUID
) -> dict:
    """Find all state_keys from a source waiting for chromekey and try to decrypt them.

    This function handles v3 ABE decryption where the USER masterkey has already been
    applied (app_bound_key_user_dec is populated) but the chromekey is needed to
    complete the final derivation.

    Args:
        source: The source identifier (hostname) for the chromekey
        chromekey: The decrypted Chrome key bytes
        asyncpg_pool: Async Postgres connection pool

    Returns:
        Dict with statistics: {
            "state_keys_attempted": int,
            "state_keys_decrypted": int,
            "errors": list
        }
    """
    result = {"state_keys_attempted": 0, "state_keys_decrypted": 0, "errors": []}

    try:
        async with asyncpg_pool.acquire() as conn:
            # Find all state_keys from this source that have user_dec but aren't fully decrypted
            query = """
                SELECT id, source, username, browser, app_bound_key_user_dec,
                       app_bound_key_user_masterkey_guid
                FROM chromium.state_keys
                WHERE project_id = $2
                AND source = $1 AND source <> 'unknown://unknown'
                AND app_bound_key_is_decrypted = FALSE
                AND app_bound_key_user_dec IS NOT NULL
                AND length(app_bound_key_user_dec) > 0
            """
            state_keys = await conn.fetch(query, source, project_id)
        # A chromekey only unlocks state keys of its own project
        state_key_project = project_id

        logger.debug(
            "Found state keys waiting for chromekey",
            count=len(state_keys),
        )

        # Try to decrypt each state_key with the chromekey
        for row in state_keys:
            state_key_id = row["id"]
            source_val = row["source"]
            username = row["username"]
            browser = row["browser"]
            app_bound_key_user_dec = row["app_bound_key_user_dec"]
            _user_masterkey_guid = row["app_bound_key_user_masterkey_guid"]

            result["state_keys_attempted"] += 1

            try:
                # Parse and derive the final ABE key using the chromekey
                abe_parsed = parse_abe_blob(app_bound_key_user_dec, chromekey)
                logger.debug(
                    "[retry_decrypt_state_keys_for_chromekey] Parsed ABE blob",
                    state_key_id=state_key_id,
                    # Never the parsed fields themselves: they hold key material
                    parsed=bool(abe_parsed),
                    abe_version=abe_parsed.get("version") if abe_parsed else None,
                )

                if abe_parsed:
                    app_bound_key_dec = derive_abe_key(abe_parsed)
                    logger.debug(
                        "[retry_decrypt_state_keys_for_chromekey] Derived ABE key",
                        state_key_id=state_key_id,
                        success=bool(app_bound_key_dec),
                    )

                    if app_bound_key_dec:
                        # Update database with final decrypted key
                        async with asyncpg_pool.acquire() as conn:
                            await conn.execute(
                                """
                                UPDATE chromium.state_keys
                                SET app_bound_key_dec = $1,
                                    app_bound_key_is_decrypted = TRUE
                                WHERE id = $2
                                """,
                                app_bound_key_dec,
                                state_key_id,
                            )

                            # Link to existing logins/cookies
                            logins_updated = await conn.execute(
                                """
                                UPDATE chromium.logins
                                SET state_key_id = $1
                                WHERE project_id = $5 AND source = $2 AND source <> 'unknown://unknown' AND username = $3 AND browser = $4
                                AND state_key_id IS NULL
                                AND encryption_type IN ('key', 'abe')
                                """,
                                state_key_id,
                                source_val,
                                username,
                                browser,
                                state_key_project,
                            )

                            cookies_updated = await conn.execute(
                                """
                                UPDATE chromium.cookies
                                SET state_key_id = $1
                                WHERE project_id = $5 AND source = $2 AND source <> 'unknown://unknown' AND username = $3 AND browser = $4
                                AND state_key_id IS NULL
                                AND encryption_type IN ('key', 'abe')
                                """,
                                state_key_id,
                                source_val,
                                username,
                                browser,
                                state_key_project,
                            )

                        result["state_keys_decrypted"] += 1
                        await retry_decrypt_chromium_data_for_state_key(
                            source_val, username, browser, asyncpg_pool, project_id=state_key_project
                        )

                        logger.debug(
                            "Successfully decrypted ABE v3 with chromekey",
                            state_key_id=state_key_id,
                            browser=browser,
                            abe_version=abe_parsed.get("version"),
                            logins_updated=logins_updated,
                            cookies_updated=cookies_updated,
                        )
                    else:
                        logger.warning(
                            "Failed to derive ABE key with chromekey",
                            state_key_id=state_key_id,
                        )
                else:
                    logger.warning(
                        "Failed to parse ABE blob with chromekey",
                        state_key_id=state_key_id,
                    )

            except Exception as e:
                error_msg = f"Error processing state_key {state_key_id}: {str(e)}"
                logger.warning(
                    "Failed to decrypt state key with chromekey",
                    state_key_id=state_key_id,
                    error=type(e).__name__,
                )
                result["errors"].append(error_msg)

        logger.info(
            "Completed retroactive state_key decryption for chromekey",
            attempted=result["state_keys_attempted"],
            decrypted=result["state_keys_decrypted"],
            errors=len(result["errors"]),
        )

    except Exception as e:
        error_msg = f"Database error during retroactive chromekey decryption: {str(e)}"
        logger.exception("Error in retry_decrypt_state_keys_for_chromekey", error=type(e).__name__)
        result["errors"].append(error_msg)

    return result
