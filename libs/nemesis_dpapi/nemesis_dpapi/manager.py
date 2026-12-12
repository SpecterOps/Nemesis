"""Main DPAPI manager class."""

from logging import getLogger
from typing import TYPE_CHECKING, Self
from uuid import UUID

import asyncpg

from .auto_decrypt import AutoDecryptionObserver
from .core import Blob, MasterKey, MasterKeyType
from .decryption_pool import shutdown_decryption_pool
from .eventing import (
    DaprDpapiEventPublisher,
    DpapiObserver,
    InMemoryPublisher,
    NewDomainBackupKeyEvent,
    NewDpapiSystemCredentialEvent,
    NewEncryptedMasterKeyEvent,
    NewPlaintextMasterKeyEvent,
)
from .exceptions import MasterKeyNotDecryptedError, MasterKeyNotFoundError, WriteOnceViolationError
from .keys import DomainBackupKey, DpapiSystemCredential
from .storage_in_memory import (
    InMemoryDomainBackupKeyRepository,
    InMemoryDpapiSystemCredentialRepository,
    InMemoryMasterKeyRepository,
)
from .storage_postgres import (
    PostgresDomainBackupKeyRepository,
    PostgresDpapiSystemCredentialRepository,
    PostgresMasterKeyRepository,
)
from .validation import (
    merge_backup_key,
    merge_masterkey,
    validate_and_calculate_sha1,
    validate_no_empty_string,
)

if TYPE_CHECKING:
    from .repositories import (
        DomainBackupKeyRepository,
        DpapiSystemCredentialRepository,
        MasterKeyRepository,
    )

from .protocols import DpapiManagerProtocol
from .repositories import EncryptionFilter

logger = getLogger(__name__)


def require_project(project_id: UUID) -> UUID:
    """Validate the project id every DPAPI operation is scoped to; key material never crosses projects."""
    if not isinstance(project_id, UUID):
        raise ValueError("A project id (UUID) is required for DPAPI operations")
    return project_id


class DpapiManager(DpapiManagerProtocol):
    """Main DPAPI manager for handling masterkeys, backup keys, and blob decryption.

    All key material is scoped to a project: every method takes a required ``project_id`` and only reads, writes or
    decrypts with that project's keys.
    """

    def __init__(
        self,
        storage_backend: str | asyncpg.Pool = "memory",
        auto_decrypt: bool = True,
        publisher: DaprDpapiEventPublisher | None = None,
    ) -> None:
        """Initialize DPAPI manager with specified storage backend.

        Args:
            storage_backend: Either "memory" for in-memory storage or an asyncpg.Pool object
                           for PostgreSQL database storage.
            auto_decrypt: Enable automatic masterkey decryption as new domain backup keys are added.
        """
        super().__init__()
        self._storage_backend = storage_backend
        self._initialized = False
        self._auto_decrypt = auto_decrypt

        # Storage-related fields
        self._masterkey_repo: MasterKeyRepository
        self._backup_key_repo: DomainBackupKeyRepository
        self._dpapi_system_cred_repo: DpapiSystemCredentialRepository
        self._pg_pool: asyncpg.Pool | None = None

        if publisher is None:
            self._publisher = InMemoryPublisher()
        else:
            self._publisher = publisher

        # Auto-decryption observer will be set up during async initialization
        self._auto_decrypt_observer: AutoDecryptionObserver | None = None

    async def _initialize_storage(self) -> None:
        """Initialize storage repositories based on backend type."""
        if self._storage_backend == "memory":
            self._masterkey_repo = InMemoryMasterKeyRepository()
            self._backup_key_repo = InMemoryDomainBackupKeyRepository()
            self._dpapi_system_cred_repo = InMemoryDpapiSystemCredentialRepository()
        elif isinstance(self._storage_backend, asyncpg.Pool):
            # Use provided PostgreSQL connection pool
            self._pg_pool = self._storage_backend

            self._masterkey_repo = PostgresMasterKeyRepository(self._pg_pool)
            self._backup_key_repo = PostgresDomainBackupKeyRepository(self._pg_pool)
            self._dpapi_system_cred_repo = PostgresDpapiSystemCredentialRepository(self._pg_pool)
        else:
            raise ValueError(f"Unsupported storage backend: {self._storage_backend}. Must be 'memory' or asyncpg.Pool")

        # Set up auto-decryption observer after storage is initialized
        if self._auto_decrypt and self._auto_decrypt_observer is None:
            self._auto_decrypt_observer = AutoDecryptionObserver(self)
            await self._publisher.register_subscriber(self._auto_decrypt_observer)

        self._initialized = True

    async def __aenter__(self) -> Self:
        """Async context manager entry."""
        await self._initialize_storage()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        """Async context manager exit."""
        shutdown_decryption_pool()

    async def subscribe(self, observer: DpapiObserver) -> None:
        """Subscribe an observer to DPAPI events.

        Args:
            observer: Observer implementing the update(event) method
        """
        await self._publisher.register_subscriber(observer)

    async def upsert_masterkey(
        self,
        masterkey: MasterKey,
        *,
        project_id: UUID,
    ) -> None:
        """Add or update a project's masterkey (encrypted or plaintext).

        The new record is merged into any stored record for the same GUID: NULL fields are filled from whichever
        side has a value and an UNKNOWN masterkey_type is replaced by a known one. Once a field holds a non-NULL
        value it cannot be changed to a different non-NULL value (write-once), with one exception: a verified
        plaintext (from an HMAC-checked MASTERKEY decryption) replaces a different unverified one (domain backup
        key, LSASS, submitted). Every plaintext disagreement is logged at error level.

        Args:
            masterkey: MasterKey object to add or update
            project_id: ID of the project the masterkey belongs to

        Raises:
            ValueError: If plaintext_key and plaintext_key_sha1 don't match, or project_id is not a UUID
            WriteOnceViolationError: If a field already holds a different non-NULL value, or the record's known
                masterkey_type differs from the new known type. For a plaintext disagreement that kept the stored
                plaintext, ``plaintext_conflict`` describes both sides.
        """
        require_project(project_id)
        if not self._initialized:
            await self._initialize_storage()

        # Validate and calculate SHA1 hash
        # This ensures integrity: if plaintext_key is provided, SHA1 is calculated and verified
        validated_sha1 = validate_and_calculate_sha1(
            masterkey.plaintext_key,
            masterkey.plaintext_key_sha1,
        )

        # Create updated masterkey with validated SHA1 if it changed
        if validated_sha1 != masterkey.plaintext_key_sha1:
            new_masterkey = masterkey.model_copy(
                update={"plaintext_key_sha1": validated_sha1},
            )
        else:
            new_masterkey = masterkey

        # Merge with the stored record: NULL fields are filled from the new record, while two different non-NULL
        # values (or two different known masterkey types) are a write-once conflict.
        existing_list = await self._masterkey_repo.get_masterkeys(guid=new_masterkey.guid, project_id=project_id)
        existing = existing_list[0] if existing_list else None
        plaintext_replaced = False
        if existing is not None:
            new_masterkey, conflicts, plaintext_conflict = merge_masterkey(existing, new_masterkey)
            if plaintext_conflict is not None:
                plaintext_replaced = plaintext_conflict.replaced
                conflict = plaintext_conflict.describe()
                logger.error(
                    "Conflicting plaintexts for DPAPI masterkey %s: existing source %s, new source %s, %s",
                    conflict["masterkey_guid"],
                    conflict["existing_source"],
                    conflict["new_source"],
                    conflict["resolution"],
                )
            if conflicts:
                raise WriteOnceViolationError("masterkey", str(new_masterkey.guid), conflicts, plaintext_conflict)
            if new_masterkey == existing:
                return  # Nothing new (e.g. the same masterkey file ingested again)

        # Call repository to perform the upsert (repository layer also enforces write-once at SQL level)
        await self._masterkey_repo.upsert_masterkey(new_masterkey, project_id=project_id)

        # Publish appropriate event based on what was added. A replaced plaintext is a new key for the GUID, so
        # data that failed to decrypt with the old one is retried.
        # An unverified plaintext that just gained its encrypted MASTERKEY can now be verified with a credential.
        had_plaintext = existing is not None and existing.is_decrypted
        gained_usercred = new_masterkey.encrypted_key_usercred is not None and (
            existing is None or existing.encrypted_key_usercred is None
        )
        if new_masterkey.is_decrypted and (not had_plaintext or plaintext_replaced):
            await self._publisher.publish_event(
                NewPlaintextMasterKeyEvent(project_id=project_id, masterkey_guid=new_masterkey.guid)
            )
        if (
            not new_masterkey.is_decrypted
            and (new_masterkey.encrypted_key_usercred or new_masterkey.encrypted_key_backup)
        ) or (new_masterkey.is_decrypted and not new_masterkey.plaintext_verified and gained_usercred):
            await self._publisher.publish_event(
                NewEncryptedMasterKeyEvent(project_id=project_id, masterkey_guid=new_masterkey.guid)
            )

    async def get_masterkeys(
        self,
        guid: UUID | None = None,
        *,
        project_id: UUID,
        encryption_filter: EncryptionFilter = EncryptionFilter.ALL,
        backup_key_guid: UUID | None = None,
        masterkey_type: list[MasterKeyType] | None = None,
    ) -> list[MasterKey]:
        """Retrieve a project's masterkey(s) with optional filtering.

        Args:
            project: Only this project's masterkeys are returned.
            guid: Optional specific masterkey GUID to retrieve. If provided, returns a list with one MasterKey or empty list.
            encryption_filter: Filter by decryption status (default: ALL). Ignored if guid is provided.
            backup_key_guid: Filter by backup key GUID (default: None for all). Ignored if guid is provided.
            masterkey_type: Filter by user account types (default: None for all). Ignored if guid is provided.

        Returns:
            A list of MasterKeys (empty list if no matches)
        """
        require_project(project_id)
        if not self._initialized:
            await self._initialize_storage()
        return await self._masterkey_repo.get_masterkeys(
            guid,
            project_id=project_id,
            encryption_filter=encryption_filter,
            backup_key_guid=backup_key_guid,
            masterkey_type=masterkey_type,
        )

    async def upsert_domain_backup_key(self, backup_key: DomainBackupKey, *, project_id: UUID) -> int:
        """Add or update a project's domain backup key and decrypt the project's compatible masterkeys.

        Re-submitting a stored key merges into it: the key data must match, and a domain controller is kept once
        set (a submission without one never conflicts, a different one does).

        Args:
            backup_key: Domain backup key to add or update
            project_id: ID of the project the backup key belongs to

        Returns:
            The ID of the inserted or updated backup key

        Raises:
            ValueError: If domain_controller is an empty string, or project_id is not a UUID
            WriteOnceViolationError: If attempting to modify fields that already have values
        """
        require_project(project_id)
        if not self._initialized:
            await self._initialize_storage()

        # Validate that domain_controller is not an empty string (NULL or non-empty only)
        validate_no_empty_string(backup_key.domain_controller, "domain_controller")

        # Merge with the stored record: the key data must match, a missing domain controller never conflicts
        existing_list = await self._backup_key_repo.get_backup_keys(guid=backup_key.guid, project_id=project_id)
        if existing_list:
            backup_key, conflicts = merge_backup_key(existing_list[0], backup_key)
            if conflicts:
                raise WriteOnceViolationError("backup_key", str(backup_key.guid), conflicts)

        # Call repository to perform the upsert (repository layer also enforces write-once at SQL level)
        backup_key_id = await self._backup_key_repo.upsert_backup_key(backup_key, project_id=project_id)

        await self._publisher.publish_event(
            NewDomainBackupKeyEvent(project_id=project_id, backup_key_guid=backup_key.guid)
        )

        return backup_key_id

    async def get_backup_keys(self, guid: UUID | None = None, *, project_id: UUID) -> list[DomainBackupKey]:
        """Retrieve a project's domain backup key(s).

        Args:
            guid: Optional specific backup key GUID to retrieve. If provided, returns a list with one key or empty list.
            project: Only this project's backup keys are returned.

        Returns:
            A list of DomainBackupKey objects (empty list if no matches)
        """
        require_project(project_id)
        if not self._initialized:
            await self._initialize_storage()

        return await self._backup_key_repo.get_backup_keys(guid, project_id=project_id)

    async def upsert_system_credential(self, cred: DpapiSystemCredential, *, project_id: UUID) -> None:
        """Add or update a project's DPAPI system credential.

        Args:
            cred: DPAPI system credential to add or update
            project_id: ID of the project the credential belongs to
        """
        require_project(project_id)
        if not self._initialized:
            await self._initialize_storage()

        await self._dpapi_system_cred_repo.upsert_credential(cred, project_id=project_id)
        await self._publisher.publish_event(NewDpapiSystemCredentialEvent(project_id=project_id, credential=cred))

    async def get_system_credentials(self, *, project_id: UUID) -> list[DpapiSystemCredential]:
        """Retrieve all of a project's DPAPI system credentials.

        Returns:
            A list of DpapiSystemCredential objects (empty list if no matches)
        """
        require_project(project_id)
        if not self._initialized:
            await self._initialize_storage()

        return await self._dpapi_system_cred_repo.get_all_credentials(project_id=project_id)

    async def decrypt_blob(self, blob: Blob, entropy: bytes | None = None, *, project_id: UUID) -> bytes:
        """Decrypt a DPAPI blob using the project's masterkeys.

        Args:
            blob: DPAPI blob to decrypt
            entropy: Optional entropy for the blob
            project: Only this project's masterkeys are used

        Returns:
            Decrypted blob data

        Raises:
            MasterKeyNotFoundError: If required masterkey is not available
            MasterKeyNotDecryptedError: If masterkey exists but is not decrypted
            DPAPIBlobDecryptionError: If blob decryption fails
        """
        require_project(project_id)
        if not self._initialized:
            await self._initialize_storage()

        # Find the required masterkey
        masterkeys = await self._masterkey_repo.get_masterkeys(guid=blob.masterkey_guid, project_id=project_id)
        if not masterkeys:
            raise MasterKeyNotFoundError(blob.masterkey_guid)

        masterkey = masterkeys[0]
        if not masterkey.is_decrypted:
            raise MasterKeyNotDecryptedError(blob.masterkey_guid)

        return blob.decrypt(masterkey, entropy)
