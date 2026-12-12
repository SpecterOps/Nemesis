"""Auto-decryption observer for DPAPI manager."""

import asyncio
import time
from logging import getLogger
from typing import TYPE_CHECKING
from uuid import UUID

from .core import BackupKeyRecoveryBlob, MasterKey, MasterKeyFile, MasterKeyPolicy, MasterKeyType, PlaintextSource
from .decryption_pool import get_decryption_pool
from .eventing import (
    DpapiEvent,
    DpapiObserver,
    NewDomainBackupKeyEvent,
    NewDpapiSystemCredentialEvent,
    NewEncryptedMasterKeyEvent,
)
from .exceptions import MasterKeyDecryptionError, WriteOnceViolationError
from .keys import DpapiSystemCredential, MasterKeyEncryptionKey
from .repositories import EncryptionFilter

if TYPE_CHECKING:
    from .manager import DpapiManager


logger = getLogger(__name__)


class AutoDecryptionObserver(DpapiObserver):
    """Automatically decrypts encrypted masterkeys with available decryption keys.

    This class monitors DPAPI events and attempts automatic decryption of masterkeys:
    - When new domain backup keys are added, attempts to decrypt existing encrypted masterkeys
    - When new DPAPI_SYSTEM credentials are added, attempts to decrypt existing encrypted masterkeys
    - When new encrypted masterkeys are added, attempts to decrypt them using all available
      domain backup keys and DPAPI_SYSTEM credentials

    Every attempt stays within the event's project: keys from one project never decrypt another project's masterkeys.
    """

    def __init__(self, dpapi_manager: "DpapiManager"):
        """Initialize the observer with a reference to the DPAPI manager."""
        self.dpapi_manager = dpapi_manager
        self._background_tasks: set[asyncio.Task] = set()

    async def update(self, event: DpapiEvent) -> None:
        """Handle DPAPI events, specifically new domain backup keys, encrypted masterkeys, and new credentials."""
        if isinstance(event, NewDomainBackupKeyEvent):
            self._create_task(self._handle_new_backup_key(event))
        elif isinstance(event, NewEncryptedMasterKeyEvent):
            await self._handle_new_encrypted_masterkey(event)
        elif isinstance(event, NewDpapiSystemCredentialEvent):
            self._create_task(self._handle_new_sytem_credential(event))

    def _create_task(self, coroutine) -> asyncio.Task:
        """Creates a background task and maintains a reference until its completion

        The purpose of this is to maintain reference to the task so that the garbage collector
        does not prematurely collect and destroy it.
        """
        task = asyncio.create_task(coroutine)
        self._background_tasks.add(task)
        task.add_done_callback(self._background_tasks.discard)

        return task

    async def _handle_new_backup_key(self, event: NewDomainBackupKeyEvent) -> None:
        """Handle a new domain backup key by decrypting existing encrypted masterkeys."""

        logger.debug(f"New domain backup key added: {event.backup_key_guid}, attempting decryption...")

        start_time = time.perf_counter()
        await self._attempt_masterkey_decryption_with_backup_key(event.backup_key_guid, event.project_id)
        end_time = time.perf_counter()

        logger.debug(f"_attempt_masterkey_decryption_with_backup_key took {end_time - start_time:.4f} seconds")

    async def _handle_new_encrypted_masterkey(self, event: NewEncryptedMasterKeyEvent) -> None:
        """Attempt to decrypt a new masterkey using existing domain backup keys."""

        masterkeys = await self.dpapi_manager.get_masterkeys(guid=event.masterkey_guid, project_id=event.project_id)

        if not masterkeys:
            raise ValueError(f"New masterkey {event.masterkey_guid} not found in the DB!")

        masterkey = masterkeys[0]
        if masterkey.plaintext_verified:
            return  # Already decrypted and verified

        # We have an encrypted (or unverified) masterkey, try and decrypt with:
        # - Available domain backup keys (unverified result; a different unverified plaintext is surfaced as a
        #   conflict by the manager)
        # - Available DPAPI_SYSTEM credentials (HMAC-verified, so they also verify an unverified plaintext)
        # - (TODO) Available user credentials

        tasks = [
            self._create_task(self._decrypt_with_backup_keys(masterkey, event.project_id)),
            self._create_task(self._decrypt_with_system_credentials(masterkey, event.project_id)),
        ]

        await asyncio.gather(*tasks, return_exceptions=True)

    async def _handle_new_sytem_credential(self, event: NewDpapiSystemCredentialEvent) -> None:
        """Handle a new DPAPI_SYSTEM credential by attempting to decrypt existing encrypted masterkeys."""

        logger.debug("New DPAPI_SYSTEM credential added. Attempting decryption...")

        start_time = time.perf_counter()
        await self._attempt_masterkey_decryption_with_system_credential(event.credential, event.project_id)
        end_time = time.perf_counter()

        logger.debug(f"_attempt_masterkey_decryption_with_system_credential took {end_time - start_time:.4f} seconds")

    async def _attempt_masterkey_decryption_with_system_credential(
        self, credential: DpapiSystemCredential, project_id: UUID, encrypted_masterkeys: list[MasterKey] | None = None
    ) -> None:
        """Attempt to decrypt all encrypted masterkeys using the new DPAPI system credentials."""
        start_time = time.perf_counter()

        logger.debug("Attempting to decrypt masterkeys with new DPAPI_SYSTEM credential")

        if encrypted_masterkeys is None:
            # Filter out User masterkeys. Unverified plaintexts are included: DPAPI_SYSTEM verifies them.
            encrypted_masterkeys = await self.dpapi_manager.get_masterkeys(
                project_id=project_id,
                encryption_filter=EncryptionFilter.UNVERIFIED,
                masterkey_type=[MasterKeyType.SYSTEM, MasterKeyType.SYSTEM_USER, MasterKeyType.UNKNOWN],
            )

        if not encrypted_masterkeys:
            return

        # Try the machine key first, then the user key
        mk_keys = [
            MasterKeyEncryptionKey.from_dpapi_system_cred(credential.machine_key),
            MasterKeyEncryptionKey.from_dpapi_system_cred(credential.user_key),
        ]
        pool = get_decryption_pool()

        for encrypted_mk in encrypted_masterkeys:
            try:
                if not encrypted_mk.encrypted_key_usercred:
                    continue

                # Runs in a worker process with a round cap and timeout; None if neither key worked
                plaintext_mk = await pool.decrypt(encrypted_mk, mk_keys, source=PlaintextSource.DPAPI_SYSTEM)
                if plaintext_mk is None:
                    continue

                logger.info(f"Successfully decrypted masterkey {encrypted_mk.guid} with DPAPI_SYSTEM credential")
                await self.dpapi_manager.upsert_masterkey(plaintext_mk, project_id=project_id)
            except Exception as e:
                logger.exception(
                    f"Error decrypting masterkey with DPAPI_SYSTEM credential. MasterKey UUID: {encrypted_mk.guid}: {type(e).__name__}"
                )
                continue

        end_time = time.perf_counter()
        logger.debug(f"_attempt_masterkey_decryption_with_system_credential took {end_time - start_time:.4f} seconds")

    async def _attempt_masterkey_decryption_with_backup_key(
        self, backup_key_guid: UUID, project_id: UUID, encrypted_masterkeys: list[MasterKey] | None = None
    ) -> None:
        """Attempt to decrypt masterkeys using a backup key."""

        try:
            if encrypted_masterkeys is None:
                # Filter out SYSTEM masterkeys. Unverified plaintexts are included so that a different plaintext
                # from the domain backup section is surfaced as a conflict.
                encrypted_masterkeys = await self.dpapi_manager.get_masterkeys(
                    project_id=project_id,
                    encryption_filter=EncryptionFilter.UNVERIFIED,
                    masterkey_type=[MasterKeyType.USER, MasterKeyType.UNKNOWN],
                )

            if not encrypted_masterkeys:
                return

            backup_keys = await self.dpapi_manager.get_backup_keys(guid=backup_key_guid, project_id=project_id)

            if not backup_keys:
                return

            new_backup_key = backup_keys[0]

            # Try to decrypt each encrypted masterkey with the new backup key
            for enc_masterkey in encrypted_masterkeys:
                if enc_masterkey.plaintext_verified:
                    continue

                if enc_masterkey.encrypted_key_backup is None:
                    continue

                if enc_masterkey.masterkey_type not in (MasterKeyType.USER, MasterKeyType.UNKNOWN):
                    continue

                # Parse the encrypted backup key bytes into a BackupKeyRecoveryBlob
                try:
                    backup_key_blob = BackupKeyRecoveryBlob.from_bytes(enc_masterkey.encrypted_key_backup)
                except Exception:
                    # Skip if we can't parse the backup key blob
                    logger.debug("Masterkey backup key blob unreadable", exc_info=True)
                    continue

                if backup_key_blob.guid_key != new_backup_key.guid:
                    continue  # This backup key does not match the masterkey's backup key GUID

                masterkey_file = MasterKeyFile(
                    version=0,
                    modified=False,
                    file_path=None,
                    masterkey_guid=enc_masterkey.guid,
                    policy=MasterKeyPolicy.NONE,
                    masterkey_type=enc_masterkey.masterkey_type,
                    domain_backup_key=backup_key_blob,
                    raw_bytes=b"",  # Not needed for decryption
                )

                try:
                    result = masterkey_file.decrypt(new_backup_key)
                except (MasterKeyDecryptionError, ValueError):
                    # Skip masterkeys that can't be decrypted (wrong key, local backup key, etc.)
                    continue

                if result:
                    logger.info(
                        f"Successfully decrypted masterkey {enc_masterkey.guid} with new backup key {new_backup_key.guid}"
                    )
                    new_mk = MasterKey(
                        guid=enc_masterkey.guid,
                        masterkey_type=enc_masterkey.masterkey_type,
                        encrypted_key_usercred=enc_masterkey.encrypted_key_usercred,
                        encrypted_key_backup=enc_masterkey.encrypted_key_backup,
                        plaintext_key=result.plaintext_key,
                        plaintext_key_sha1=result.plaintext_key_sha1,
                        backup_key_guid=result.backup_key_guid,
                        plaintext_source=result.plaintext_source,
                    )

                    try:
                        await self.dpapi_manager.upsert_masterkey(new_mk, project_id=project_id)
                    except WriteOnceViolationError as e:
                        # Logged at error by the manager; carry on with the other masterkeys
                        logger.exception(
                            f"Could not store masterkey {enc_masterkey.guid} decrypted with backup key: {type(e).__name__}"
                        )

        except Exception as e:
            logger.exception(f"Auto-decrypt _attempt_masterkey_decryption_with_backup_key error: {type(e).__name__}")

    async def _decrypt_with_backup_keys(self, masterkey: MasterKey, project_id: UUID) -> None:
        """Attempt to decrypt a masterkey using the project's backup keys."""
        start_time = time.perf_counter()
        if masterkey.encrypted_key_backup is None:
            return  # Cannot decrypt if there's no backup key data

        backup_keys = await self.dpapi_manager.get_backup_keys(project_id=project_id)
        if not backup_keys:
            return

        # Try to decrypt the masterkey with each backup key
        for backup_key in backup_keys:
            try:
                # Parse the encrypted backup key bytes into a BackupKeyRecoveryBlob
                try:
                    backup_key_blob = BackupKeyRecoveryBlob.from_bytes(masterkey.encrypted_key_backup)
                except Exception:
                    # Skip if we can't parse the backup key blob
                    logger.debug("Masterkey backup key blob unreadable", exc_info=True)
                    continue

                masterkey_file = MasterKeyFile(
                    version=0,
                    modified=False,
                    file_path=None,
                    masterkey_guid=masterkey.guid,
                    policy=MasterKeyPolicy.NONE,
                    masterkey_type=masterkey.masterkey_type,
                    domain_backup_key=backup_key_blob,
                    raw_bytes=b"",  # Not needed for decryption
                )

                result = masterkey_file.decrypt(backup_key)
            except Exception:
                logger.debug(f"Failed to decrypt masterkey {masterkey.guid} with backup key {backup_key.guid}")
                continue

            if result:
                new_mk = MasterKey(
                    guid=masterkey.guid,
                    masterkey_type=masterkey.masterkey_type,
                    encrypted_key_usercred=masterkey.encrypted_key_usercred,
                    encrypted_key_backup=masterkey.encrypted_key_backup,
                    plaintext_key=result.plaintext_key,
                    plaintext_key_sha1=result.plaintext_key_sha1,
                    backup_key_guid=result.backup_key_guid,
                    plaintext_source=result.plaintext_source,
                )
                logger.info(f"Successfully decrypted masterkey {masterkey.guid} with backup key {backup_key.guid}")
                await self.dpapi_manager.upsert_masterkey(new_mk, project_id=project_id)
                break

        end_time = time.perf_counter()
        logger.debug(f"_attempt_masterkey_decryption took {end_time - start_time:.4f} seconds")

    async def _decrypt_with_system_credentials(self, masterkey: MasterKey, project_id: UUID) -> None:
        """Attempt to decrypt a masterkey using the project's DPAPI_SYSTEM credentials."""

        if masterkey.masterkey_type == MasterKeyType.USER:
            return  # Skip user masterkeys

        start_time = time.perf_counter()
        if masterkey.encrypted_key_usercred is None:
            return  # Cannot decrypt if there's no user credential data

        system_credentials = await self.dpapi_manager.get_system_credentials(project_id=project_id)
        if not system_credentials:
            return

        # Try to decrypt the masterkey with each system credential
        for credential in system_credentials:
            await self._attempt_masterkey_decryption_with_system_credential(credential, project_id, [masterkey])

        end_time = time.perf_counter()
        logger.debug(f"_decrypt_with_system_credentials took {end_time - start_time:.4f} seconds")
