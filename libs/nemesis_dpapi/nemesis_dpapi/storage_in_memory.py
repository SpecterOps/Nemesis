"""Storage backend implementations.

Every repository is scoped to a project: entries are keyed by (project_id, ...) and reads only see the caller's project.
"""

from uuid import UUID

from .core import MasterKey, MasterKeyType
from .exceptions import StorageError, WriteOnceViolationError
from .keys import DomainBackupKey, DpapiSystemCredential
from .repositories import EncryptionFilter
from .validation import merge_backup_key, merge_masterkey


class InMemoryMasterKeyRepository:
    """In-memory storage for masterkeys."""

    def __init__(self) -> None:
        self._masterkeys: dict[tuple[UUID, UUID], MasterKey] = {}

    async def upsert_masterkey(self, masterkey: MasterKey, *, project_id: UUID) -> None:
        """Add or merge a project's masterkey with write-once semantics.

        The new record is merged into any stored record for the GUID (see ``merge_masterkey``): NULL fields are
        filled, an UNKNOWN masterkey_type is replaced by a known one, a verified plaintext replaces a different
        unverified one, and any other different non-NULL value is rejected.

        Raises:
            WriteOnceViolationError: If a field already holds a different non-NULL value
        """
        key = (project_id, masterkey.guid)
        if key in self._masterkeys:
            masterkey, conflicts, plaintext_conflict = merge_masterkey(self._masterkeys[key], masterkey)
            if conflicts:
                raise WriteOnceViolationError("masterkey", str(masterkey.guid), conflicts, plaintext_conflict)

        self._masterkeys[key] = masterkey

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
            guid: Optional specific masterkey GUID to retrieve. If provided, returns a list with one MasterKey or empty list.
            project: Only masterkeys stored for this project are returned.
            encryption_filter: Filter by decryption status (default: ALL). Ignored if guid is provided.
            backup_key_guid: Filter by backup key GUID (default: None for all). Ignored if guid is provided.
            masterkey_type: Filter by user account types (default: None for all). Ignored if guid is provided.

        Returns:
            A list of MasterKeys (empty list if no matches)
        """
        # If guid is provided, return single masterkey as a list
        if guid is not None:
            mk = self._masterkeys.get((project_id, guid))
            return [mk] if mk is not None else []

        # Otherwise, return filtered list
        masterkeys = [mk for (mk_project, _), mk in self._masterkeys.items() if mk_project == project_id]

        # Filter by decryption status
        if encryption_filter == EncryptionFilter.ENCRYPTED_ONLY:
            masterkeys = [mk for mk in masterkeys if not mk.is_decrypted]
        elif encryption_filter == EncryptionFilter.DECRYPTED_ONLY:
            masterkeys = [mk for mk in masterkeys if mk.is_decrypted]
        elif encryption_filter == EncryptionFilter.UNVERIFIED:
            masterkeys = [mk for mk in masterkeys if not mk.plaintext_verified]

        # Filter by backup key GUID
        if backup_key_guid is not None:
            masterkeys = [mk for mk in masterkeys if mk.backup_key_guid == backup_key_guid]

        # Filter by user account type
        if masterkey_type is not None and len(masterkey_type) > 0:
            masterkeys = [mk for mk in masterkeys if mk.masterkey_type in masterkey_type]

        return masterkeys

    async def delete_masterkey(self, guid: UUID, *, project_id: UUID) -> None:
        """Delete a project's masterkey by GUID."""
        if (project_id, guid) not in self._masterkeys:
            raise StorageError(f"Masterkey {guid} not found in project {project_id!r}")
        del self._masterkeys[(project_id, guid)]


class InMemoryDomainBackupKeyRepository:
    """In-memory storage for domain backup keys."""

    def __init__(self) -> None:
        self._backup_keys: dict[tuple[UUID, UUID], DomainBackupKey] = {}
        self._backup_key_ids: dict[tuple[UUID, UUID], int] = {}
        self._next_id: int = 1

    async def upsert_backup_key(self, key: DomainBackupKey, *, project_id: UUID) -> int:
        """Add or update a project's domain backup key with write-once semantics.

        Re-submitting a stored key merges into it: the key data must match, and a NULL domain controller on
        either side never conflicts.

        Returns:
            The ID of the inserted or updated backup key

        Raises:
            WriteOnceViolationError: If attempting to modify fields that already have values
        """
        store_key = (project_id, key.guid)
        if store_key in self._backup_keys:
            existing = self._backup_keys[store_key]

            # Same merge as the PostgreSQL implementation: identical key data, a NULL domain controller never
            # conflicts and is filled from the other side
            merged, conflicts = merge_backup_key(existing, key)
            if conflicts:
                raise WriteOnceViolationError("backup_key", str(key.guid), conflicts)

            self._backup_keys[store_key] = merged
            return self._backup_key_ids[store_key]

        # Insert new key with new ID
        key_id = self._next_id
        self._next_id += 1
        self._backup_keys[store_key] = key
        self._backup_key_ids[store_key] = key_id
        return key_id

    async def get_backup_keys(self, guid: UUID | None = None, *, project_id: UUID) -> list[DomainBackupKey]:
        """Retrieve a project's backup key(s).

        Args:
            guid: Optional specific backup key GUID to retrieve. If provided, returns a list with one key or empty list.
            project: Only backup keys stored for this project are returned.

        Returns:
            A list of DomainBackupKey objects (empty list if no matches)
        """
        if guid is not None:
            key = self._backup_keys.get((project_id, guid))
            return [key] if key is not None else []

        return [key for (key_project, _), key in self._backup_keys.items() if key_project == project_id]

    async def delete_backup_key(self, guid: UUID, *, project_id: UUID) -> None:
        """Delete a project's backup key by GUID."""
        if (project_id, guid) not in self._backup_keys:
            raise StorageError(f"Domain backup key {guid} not found in project {project_id!r}")
        del self._backup_keys[(project_id, guid)]


class InMemoryDpapiSystemCredentialRepository:
    """In-memory storage for DPAPI system credentials."""

    def __init__(self) -> None:
        self._credentials: dict[UUID, list[DpapiSystemCredential]] = {}

    async def upsert_credential(self, cred: DpapiSystemCredential, *, project_id: UUID) -> None:
        """Add or update a project's DPAPI system credential."""
        credentials = self._credentials.setdefault(project_id, [])
        for i, existing_cred in enumerate(credentials):
            if existing_cred.user_key == cred.user_key and existing_cred.machine_key == cred.machine_key:
                credentials[i] = cred
                return
        credentials.append(cred)

    async def get_all_credentials(self, *, project_id: UUID) -> list[DpapiSystemCredential]:
        """Retrieve all of a project's DPAPI system credentials."""
        return list(self._credentials.get(project_id, []))

    async def delete_all_credentials(self, *, project_id: UUID) -> None:
        """Delete all of a project's DPAPI system credentials."""
        self._credentials.pop(project_id, None)
