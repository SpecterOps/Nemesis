"""PostgreSQL storage backend implementations.

Every table is scoped to a project: rows are written with the caller's project, uniqueness is per project, and every
read filters on it, so key material from one project is never returned for another.
"""

from uuid import UUID

import asyncpg

from .core import MasterKey, MasterKeyType, PlaintextSource
from .exceptions import StorageError, WriteOnceViolationError
from .keys import DomainBackupKey, DpapiSystemCredential
from .repositories import EncryptionFilter

MASTKEYS_TABLE = "dpapi.masterkeys"
BACKUPKEYS_TABLE = "dpapi.domain_backup_keys"
SYSTEMCREDS_TABLE = "dpapi.system_credentials"


def _row_to_masterkey(row) -> MasterKey:
    return MasterKey(
        guid=row["guid"],
        masterkey_type=MasterKeyType(row["masterkey_type"]) if row.get("masterkey_type") else MasterKeyType.UNKNOWN,
        encrypted_key_usercred=row["encrypted_key_usercred"],
        encrypted_key_backup=row["encrypted_key_backup"],
        plaintext_key=row["plaintext_key"],
        plaintext_key_sha1=row["plaintext_key_sha1"],
        backup_key_guid=row["backup_key_guid"],
        plaintext_verified=row["plaintext_verified"],
        plaintext_source=PlaintextSource(row["plaintext_source"]) if row["plaintext_source"] else None,
    )


def _row_to_backup_key(row) -> DomainBackupKey:
    return DomainBackupKey(guid=row["guid"], key_data=row["key_data"], domain_controller=row["domain_controller"])


class PostgresMasterKeyRepository:
    """PostgreSQL storage for masterkeys."""

    def __init__(self, connection_pool: asyncpg.Pool) -> None:
        self.pool = connection_pool

    async def upsert_masterkey(self, masterkey: MasterKey, *, project_id: UUID) -> None:
        """Add or merge a project's masterkey with write-once semantics.

        The new record is merged into any stored record for the GUID, mirroring ``merge_masterkey``: NULL columns
        are filled from the new record, an 'unknown' masterkey_type is replaced by a known one, a verified plaintext
        replaces a different unverified one, and any other stored non-NULL value is never overwritten. The row is
        left untouched if any field holds a different non-NULL value (the service layer reports that conflict as a
        WriteOnceViolationError).
        """
        t = MASTKEYS_TABLE
        # Same plaintext (or none on one side) vs. a verified plaintext replacing a different unverified one
        same_plaintext = (
            f"(({t}.plaintext_key_sha1 IS NULL OR EXCLUDED.plaintext_key_sha1 IS NULL OR "
            f"{t}.plaintext_key_sha1 = EXCLUDED.plaintext_key_sha1) AND "
            f"({t}.plaintext_key IS NULL OR EXCLUDED.plaintext_key IS NULL OR "
            f"{t}.plaintext_key = EXCLUDED.plaintext_key))"
        )
        replace_plaintext = f"(NOT {same_plaintext} AND EXCLUDED.plaintext_verified AND NOT {t}.plaintext_verified)"
        # Whose provenance the merged row keeps: the new one if it replaces, fills, or verifies the stored plaintext
        take_new_provenance = (
            f"({replace_plaintext} OR {t}.plaintext_key_sha1 IS NULL OR "
            f"(EXCLUDED.plaintext_verified AND NOT {t}.plaintext_verified))"
        )
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {t} (project_id, guid, encrypted_key_usercred, encrypted_key_backup,
                                      plaintext_key, plaintext_key_sha1, backup_key_guid, masterkey_type,
                                      plaintext_verified, plaintext_source)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                ON CONFLICT (project_id, guid) DO UPDATE SET
                    encrypted_key_usercred = COALESCE({t}.encrypted_key_usercred, EXCLUDED.encrypted_key_usercred),
                    encrypted_key_backup = COALESCE({t}.encrypted_key_backup, EXCLUDED.encrypted_key_backup),
                    plaintext_key = CASE WHEN {replace_plaintext} THEN EXCLUDED.plaintext_key
                                         ELSE COALESCE({t}.plaintext_key, EXCLUDED.plaintext_key) END,
                    plaintext_key_sha1 = CASE WHEN {replace_plaintext} THEN EXCLUDED.plaintext_key_sha1
                                              ELSE COALESCE({t}.plaintext_key_sha1, EXCLUDED.plaintext_key_sha1) END,
                    plaintext_verified = {t}.plaintext_verified OR EXCLUDED.plaintext_verified,
                    plaintext_source = CASE WHEN {take_new_provenance}
                                            THEN COALESCE(EXCLUDED.plaintext_source, {t}.plaintext_source)
                                            ELSE COALESCE({t}.plaintext_source, EXCLUDED.plaintext_source) END,
                    backup_key_guid = COALESCE({t}.backup_key_guid, EXCLUDED.backup_key_guid),
                    masterkey_type = CASE WHEN {t}.masterkey_type = 'unknown'
                                          THEN EXCLUDED.masterkey_type ELSE {t}.masterkey_type END
                WHERE
                    -- Write-once: a NULL on either side never conflicts; two different non-NULL values do,
                    -- except that a verified plaintext replaces a different unverified one.
                    ({t}.encrypted_key_usercred IS NULL OR EXCLUDED.encrypted_key_usercred IS NULL OR
                     {t}.encrypted_key_usercred = EXCLUDED.encrypted_key_usercred)
                    AND ({t}.encrypted_key_backup IS NULL OR EXCLUDED.encrypted_key_backup IS NULL OR
                         {t}.encrypted_key_backup = EXCLUDED.encrypted_key_backup)
                    AND ({same_plaintext} OR {replace_plaintext})
                    AND ({t}.backup_key_guid IS NULL OR EXCLUDED.backup_key_guid IS NULL OR
                         {t}.backup_key_guid = EXCLUDED.backup_key_guid)
                    AND ({t}.masterkey_type = 'unknown' OR EXCLUDED.masterkey_type = 'unknown' OR
                         {t}.masterkey_type = EXCLUDED.masterkey_type)
                """,  # noqa: S608  # constant table names; values are parameters
                project_id,
                str(masterkey.guid),
                masterkey.encrypted_key_usercred,
                masterkey.encrypted_key_backup,
                masterkey.plaintext_key,
                masterkey.plaintext_key_sha1,
                str(masterkey.backup_key_guid) if masterkey.backup_key_guid else None,
                masterkey.masterkey_type.value,
                masterkey.plaintext_verified,
                masterkey.plaintext_source.value if masterkey.plaintext_source else None,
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
            guid: Optional specific masterkey GUID to retrieve. If provided, returns a list with one MasterKey or empty list.
            project: Only masterkeys stored for this project are returned.
            encryption_filter: Filter by decryption status (default: ALL). Ignored if guid is provided.
            backup_key_guid: Filter by backup key GUID (default: None for all). Ignored if guid is provided.
            masterkey_type: Filter by user account types (default: None for all). Ignored if guid is provided.

        Returns:
            A list of MasterKeys (empty list if no matches)
        """
        async with self.pool.acquire() as conn:
            # If guid is provided, return single masterkey as a list
            if guid is not None:
                row = await conn.fetchrow(
                    f"SELECT * FROM {MASTKEYS_TABLE} WHERE project_id = $1 AND guid = $2",  # noqa: S608
                    project_id,
                    str(guid),
                )
                return [_row_to_masterkey(row)] if row else []

            # Otherwise, return filtered list
            params: list = [project_id]
            conditions = ["project_id = $1"]

            if backup_key_guid is not None:
                conditions.append(f"backup_key_guid = ${len(params) + 1}")
                params.append(str(backup_key_guid))

            if masterkey_type is not None and len(masterkey_type) > 0:
                # Use ANY for matching multiple values
                conditions.append(f"masterkey_type = ANY(${len(params) + 1})")
                params.append([t.value for t in masterkey_type])

            rows = await conn.fetch(f"SELECT * FROM {MASTKEYS_TABLE} WHERE " + " AND ".join(conditions), *params)  # noqa: S608  # constant table names; values are parameters
            masterkeys = [_row_to_masterkey(row) for row in rows]

            # Apply decryption filter in Python (could be optimized to SQL)
            if encryption_filter == EncryptionFilter.ENCRYPTED_ONLY:
                masterkeys = [mk for mk in masterkeys if not mk.is_decrypted]
            elif encryption_filter == EncryptionFilter.DECRYPTED_ONLY:
                masterkeys = [mk for mk in masterkeys if mk.is_decrypted]
            elif encryption_filter == EncryptionFilter.UNVERIFIED:
                masterkeys = [mk for mk in masterkeys if not mk.plaintext_verified]

            return masterkeys

    async def delete_masterkey(self, guid: UUID, *, project_id: UUID) -> None:
        """Delete a project's masterkey by GUID."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"DELETE FROM {MASTKEYS_TABLE} WHERE project_id = $1 AND guid = $2",  # noqa: S608
                project_id,
                str(guid),
            )
            if result == "DELETE 0":
                raise StorageError(f"Masterkey {guid} not found in project {project_id!r}")


class PostgresDomainBackupKeyRepository:
    """PostgreSQL storage for domain backup keys."""

    def __init__(self, connection_pool: asyncpg.Pool) -> None:
        self.pool = connection_pool

    async def upsert_backup_key(self, key: DomainBackupKey, *, project_id: UUID) -> int:
        """Add a project's domain backup key, or merge it into the stored one with write-once semantics.

        The key data must match the stored key. A NULL domain_controller on either side never conflicts: the
        stored record keeps its value or takes the new one. Two different domain controllers conflict.

        Returns:
            The ID of the inserted or updated backup key

        Raises:
            WriteOnceViolationError: If the key data or domain controller differ from the stored record
        """
        t = BACKUPKEYS_TABLE
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                INSERT INTO {t} (project_id, guid, key_data, domain_controller)
                VALUES ($1, $2, $3, $4)
                ON CONFLICT (project_id, guid) DO UPDATE SET
                    domain_controller = COALESCE({t}.domain_controller, EXCLUDED.domain_controller)
                WHERE
                    -- Write-once: same key data; a NULL domain controller on either side never conflicts
                    {t}.key_data = EXCLUDED.key_data
                    AND ({t}.domain_controller IS NULL OR EXCLUDED.domain_controller IS NULL OR
                         {t}.domain_controller = EXCLUDED.domain_controller)
                RETURNING id
                """,  # noqa: S608  # constant table names; values are parameters
                project_id,
                str(key.guid),
                key.key_data,
                key.domain_controller,
            )
            if row is None:
                # The WHERE refused the update: the stored record holds different values
                existing = await conn.fetchrow(
                    f"SELECT key_data, domain_controller FROM {t} WHERE project_id = $1 AND guid = $2",  # noqa: S608  # constant table names; values are parameters
                    project_id,
                    str(key.guid),
                )
                fields = []
                if existing is not None and existing["key_data"] != key.key_data:
                    fields.append("key_data")
                if existing is not None and existing["domain_controller"] not in (None, key.domain_controller):
                    fields.append("domain_controller")
                raise WriteOnceViolationError("backup_key", str(key.guid), fields or ["key_data"])
            return row["id"]

    async def get_backup_keys(self, guid: UUID | None = None, *, project_id: UUID) -> list[DomainBackupKey]:
        """Retrieve a project's backup key(s).

        Args:
            guid: Optional specific backup key GUID to retrieve. If provided, returns a list with one key or empty list.
            project: Only backup keys stored for this project are returned.

        Returns:
            A list of DomainBackupKey objects (empty list if no matches)
        """
        async with self.pool.acquire() as conn:
            if guid is not None:
                row = await conn.fetchrow(
                    f"SELECT * FROM {BACKUPKEYS_TABLE} WHERE project_id = $1 AND guid = $2",  # noqa: S608
                    project_id,
                    str(guid),
                )
                return [_row_to_backup_key(row)] if row else []

            rows = await conn.fetch(f"SELECT * FROM {BACKUPKEYS_TABLE} WHERE project_id = $1", project_id)  # noqa: S608  # constant table names; values are parameters
            return [_row_to_backup_key(row) for row in rows]

    async def delete_backup_key(self, guid: UUID, *, project_id: UUID) -> None:
        """Delete a project's backup key by GUID."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"DELETE FROM {BACKUPKEYS_TABLE} WHERE project_id = $1 AND guid = $2",  # noqa: S608
                project_id,
                str(guid),
            )
            if result == "DELETE 0":
                raise StorageError(f"Domain backup key {guid} not found in project {project_id!r}")


class PostgresDpapiSystemCredentialRepository:
    """PostgreSQL storage for DPAPI system credentials."""

    def __init__(self, connection_pool: asyncpg.Pool) -> None:
        self.pool = connection_pool

    async def upsert_credential(self, cred: DpapiSystemCredential, *, project_id: UUID) -> None:
        """Add or update a project's DPAPI system credential."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {SYSTEMCREDS_TABLE} (project_id, user_key, machine_key)
                VALUES ($1, $2, $3)
                ON CONFLICT (project_id, user_key, machine_key) DO NOTHING
                """,  # noqa: S608  # constant table names; values are parameters
                project_id,
                cred.user_key,
                cred.machine_key,
            )

    async def get_all_credentials(self, *, project_id: UUID) -> list[DpapiSystemCredential]:
        """Retrieve all of a project's DPAPI system credentials."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(f"SELECT * FROM {SYSTEMCREDS_TABLE} WHERE project_id = $1", project_id)  # noqa: S608  # constant table names; values are parameters
            return [DpapiSystemCredential(user_key=row["user_key"], machine_key=row["machine_key"]) for row in rows]

    async def delete_all_credentials(self, *, project_id: UUID) -> None:
        """Delete all of a project's DPAPI system credentials."""
        async with self.pool.acquire() as conn:
            await conn.execute(f"DELETE FROM {SYSTEMCREDS_TABLE} WHERE project_id = $1", project_id)  # noqa: S608  # constant table names; values are parameters
