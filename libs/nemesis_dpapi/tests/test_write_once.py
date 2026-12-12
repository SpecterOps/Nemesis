"""Tests for write-once semantics in upsert operations."""

from uuid import UUID, uuid4

import pytest
from nemesis_dpapi.core import MasterKey, MasterKeyType
from nemesis_dpapi.exceptions import WriteOnceViolationError
from nemesis_dpapi.keys import DomainBackupKey
from nemesis_dpapi.manager import DpapiManager

PROJECT_A = UUID("00000000-0000-0000-0000-00000000000a")


class TestMasterKeyWriteOnce:
    """Test write-once semantics for masterkey upserts."""

    @pytest.mark.asyncio
    async def test_insert_new_masterkey(self):
        """Should successfully insert a new masterkey."""
        async with DpapiManager(storage_backend="memory") as manager:
            guid = uuid4()
            masterkey = MasterKey(
                guid=guid,
                masterkey_type=MasterKeyType.USER,
                encrypted_key_usercred=b"encrypted_data",
                plaintext_key=b"plaintext_key_data",
            )

            await manager.upsert_masterkey(masterkey, project_id=PROJECT_A)

            # Verify it was inserted
            result = await manager.get_masterkeys(guid=guid, project_id=PROJECT_A)
            assert len(result) == 1
            assert result[0].guid == guid

    @pytest.mark.asyncio
    async def test_idempotent_update_with_same_values(self):
        """Should allow updating with identical values (idempotent)."""
        async with DpapiManager(storage_backend="memory") as manager:
            guid = uuid4()
            masterkey = MasterKey(
                guid=guid,
                masterkey_type=MasterKeyType.USER,
                encrypted_key_usercred=b"encrypted_data",
            )

            # First insert
            await manager.upsert_masterkey(masterkey, project_id=PROJECT_A)

            # Second insert with same values should succeed
            await manager.upsert_masterkey(masterkey, project_id=PROJECT_A)

            # Verify
            result = await manager.get_masterkeys(guid=guid, project_id=PROJECT_A)
            assert len(result) == 1

    @pytest.mark.asyncio
    async def test_reject_changing_encrypted_key_usercred(self):
        """Should reject attempt to change encrypted_key_usercred."""
        async with DpapiManager(storage_backend="memory") as manager:
            guid = uuid4()

            # First insert
            masterkey1 = MasterKey(
                guid=guid,
                masterkey_type=MasterKeyType.USER,
                encrypted_key_usercred=b"original_data",
            )
            await manager.upsert_masterkey(masterkey1, project_id=PROJECT_A)

            # Try to change encrypted_key_usercred
            masterkey2 = MasterKey(
                guid=guid,
                masterkey_type=MasterKeyType.USER,
                encrypted_key_usercred=b"different_data",
            )

            with pytest.raises(WriteOnceViolationError) as exc_info:
                await manager.upsert_masterkey(masterkey2, project_id=PROJECT_A)

            # Verify error details
            assert exc_info.value.entity_type == "masterkey"
            assert exc_info.value.entity_id == str(guid)
            assert "encrypted_key_usercred" in exc_info.value.fields

    @pytest.mark.asyncio
    async def test_reject_changing_plaintext_key(self):
        """Should reject attempt to change plaintext_key."""
        async with DpapiManager(storage_backend="memory") as manager:
            guid = uuid4()

            # First insert with plaintext
            masterkey1 = MasterKey(
                guid=guid,
                masterkey_type=MasterKeyType.USER,
                plaintext_key=b"original_plaintext",
            )
            await manager.upsert_masterkey(masterkey1, project_id=PROJECT_A)

            # Try to change plaintext_key
            masterkey2 = MasterKey(
                guid=guid,
                masterkey_type=MasterKeyType.USER,
                plaintext_key=b"different_plaintext",
            )

            with pytest.raises(WriteOnceViolationError) as exc_info:
                await manager.upsert_masterkey(masterkey2, project_id=PROJECT_A)

            assert "plaintext_key" in exc_info.value.fields

    @pytest.mark.asyncio
    async def test_unknown_masterkey_type_refined_to_known(self):
        """An UNKNOWN masterkey_type is not a conflict: the known type replaces it."""
        async with DpapiManager(storage_backend="memory") as manager:
            guid = uuid4()
            await manager.upsert_masterkey(
                MasterKey(guid=guid, masterkey_type=MasterKeyType.UNKNOWN), project_id=PROJECT_A
            )
            await manager.upsert_masterkey(
                MasterKey(guid=guid, masterkey_type=MasterKeyType.USER), project_id=PROJECT_A
            )

            result = await manager.get_masterkeys(guid=guid, project_id=PROJECT_A)
            assert result[0].masterkey_type == MasterKeyType.USER

    @pytest.mark.asyncio
    async def test_reject_changing_known_masterkey_type(self):
        """Two different known masterkey types for one GUID conflict."""
        async with DpapiManager(storage_backend="memory") as manager:
            guid = uuid4()
            await manager.upsert_masterkey(
                MasterKey(guid=guid, masterkey_type=MasterKeyType.USER), project_id=PROJECT_A
            )

            with pytest.raises(WriteOnceViolationError) as exc_info:
                await manager.upsert_masterkey(
                    MasterKey(guid=guid, masterkey_type=MasterKeyType.SYSTEM), project_id=PROJECT_A
                )

            assert exc_info.value.fields == ["masterkey_type"]
            result = await manager.get_masterkeys(guid=guid, project_id=PROJECT_A)
            assert result[0].masterkey_type == MasterKeyType.USER

    @pytest.mark.asyncio
    async def test_allow_filling_null_fields(self):
        """Should allow writing to previously NULL fields."""
        async with DpapiManager(storage_backend="memory") as manager:
            guid = uuid4()

            # First insert with only encrypted data
            masterkey1 = MasterKey(
                guid=guid,
                masterkey_type=MasterKeyType.USER,
                encrypted_key_usercred=b"encrypted_data",
            )
            await manager.upsert_masterkey(masterkey1, project_id=PROJECT_A)

            # Add plaintext_key (previously NULL)
            masterkey2 = MasterKey(
                guid=guid,
                masterkey_type=MasterKeyType.USER,
                encrypted_key_usercred=b"encrypted_data",  # Same
                plaintext_key=b"now_decrypted",  # New
            )
            await manager.upsert_masterkey(masterkey2, project_id=PROJECT_A)

            # Verify both fields are set
            result = await manager.get_masterkeys(guid=guid, project_id=PROJECT_A)
            assert result[0].encrypted_key_usercred == b"encrypted_data"
            assert result[0].plaintext_key == b"now_decrypted"

    @pytest.mark.asyncio
    async def test_null_does_not_clear_non_null_field(self):
        """A NULL in the new record is not a conflict and never clears a stored value."""
        async with DpapiManager(storage_backend="memory") as manager:
            guid = uuid4()
            await manager.upsert_masterkey(
                MasterKey(guid=guid, masterkey_type=MasterKeyType.USER, plaintext_key=b"plaintext_data"),
                project_id=PROJECT_A,
            )
            await manager.upsert_masterkey(
                MasterKey(guid=guid, masterkey_type=MasterKeyType.USER, plaintext_key=None),
                project_id=PROJECT_A,
            )

            result = await manager.get_masterkeys(guid=guid, project_id=PROJECT_A)
            assert result[0].plaintext_key == b"plaintext_data"

    @pytest.mark.asyncio
    async def test_sha1_auto_calculation(self):
        """Should auto-calculate SHA1 when plaintext_key is provided."""
        async with DpapiManager(storage_backend="memory") as manager:
            from Crypto.Hash import SHA1

            guid = uuid4()
            plaintext = b"my_plaintext_key"
            expected_sha1 = SHA1.new(plaintext).digest()

            masterkey = MasterKey(
                guid=guid,
                masterkey_type=MasterKeyType.USER,
                plaintext_key=plaintext,
                # Note: plaintext_key_sha1 not provided
            )
            await manager.upsert_masterkey(masterkey, project_id=PROJECT_A)

            # Verify SHA1 was calculated
            result = await manager.get_masterkeys(guid=guid, project_id=PROJECT_A)
            assert result[0].plaintext_key_sha1 == expected_sha1

    @pytest.mark.asyncio
    async def test_sha1_verification_accepts_correct_hash(self):
        """Should accept when provided SHA1 matches plaintext_key."""
        async with DpapiManager(storage_backend="memory") as manager:
            from Crypto.Hash import SHA1

            guid = uuid4()
            plaintext = b"my_plaintext_key"
            correct_sha1 = SHA1.new(plaintext).digest()

            masterkey = MasterKey(
                guid=guid,
                masterkey_type=MasterKeyType.USER,
                plaintext_key=plaintext,
                plaintext_key_sha1=correct_sha1,
            )

            await manager.upsert_masterkey(masterkey, project_id=PROJECT_A)

            # Verify
            result = await manager.get_masterkeys(guid=guid, project_id=PROJECT_A)
            assert result[0].plaintext_key_sha1 == correct_sha1

    @pytest.mark.asyncio
    async def test_sha1_only_update(self):
        """Should allow updating only SHA1 without plaintext_key."""
        async with DpapiManager(storage_backend="memory") as manager:
            guid = uuid4()
            sha1_value = b"1" * 20

            masterkey = MasterKey(
                guid=guid,
                masterkey_type=MasterKeyType.USER,
                plaintext_key_sha1=sha1_value,  # Only SHA1
            )

            await manager.upsert_masterkey(masterkey, project_id=PROJECT_A)

            # Verify
            result = await manager.get_masterkeys(guid=guid, project_id=PROJECT_A)
            assert result[0].plaintext_key_sha1 == sha1_value
            assert result[0].plaintext_key is None

    @pytest.mark.asyncio
    async def test_multiple_field_conflicts(self):
        """Should detect multiple field conflicts."""
        async with DpapiManager(storage_backend="memory") as manager:
            guid = uuid4()

            # First insert
            masterkey1 = MasterKey(
                guid=guid,
                masterkey_type=MasterKeyType.USER,
                encrypted_key_usercred=b"encrypted1",
                plaintext_key=b"plaintext1",
            )
            await manager.upsert_masterkey(masterkey1, project_id=PROJECT_A)

            # Try to change both
            masterkey2 = MasterKey(
                guid=guid,
                masterkey_type=MasterKeyType.USER,
                encrypted_key_usercred=b"encrypted2",  # Changed
                plaintext_key=b"plaintext2",  # Changed
            )

            with pytest.raises(WriteOnceViolationError) as exc_info:
                await manager.upsert_masterkey(masterkey2, project_id=PROJECT_A)

            # Should report both conflicts
            assert "encrypted_key_usercred" in exc_info.value.fields
            assert "plaintext_key" in exc_info.value.fields


class TestDomainBackupKeyWriteOnce:
    """Test write-once semantics for domain backup key upserts."""

    def _create_valid_backup_key_data(self) -> bytes:
        """Create valid PVK file header + private key data for testing."""
        # This is a minimal valid PVK structure for testing
        # In real scenarios, this would be actual RSA private key data
        import struct

        PVK_MAGIC = 0xB0B5F11E
        PVK_VERSION = 0
        KEY_SPEC = 1
        ENCRYPT_TYPE = 0
        ENCRYPT_DATA_SIZE = 0
        PVK_SIZE = 20  # Minimal size

        header = struct.pack(
            "<6I",
            PVK_MAGIC,
            PVK_VERSION,
            KEY_SPEC,
            ENCRYPT_TYPE,
            ENCRYPT_DATA_SIZE,
            PVK_SIZE,
        )

        # Add minimal private key data (would be actual PRIVATE_KEY_BLOB in real usage)
        private_key = b"\x00" * PVK_SIZE

        return header + private_key

    @pytest.mark.asyncio
    async def test_insert_new_backup_key(self):
        """Should successfully insert a new domain backup key."""
        async with DpapiManager(storage_backend="memory") as manager:
            guid = uuid4()
            key_data = self._create_valid_backup_key_data()

            backup_key = DomainBackupKey(
                guid=guid,
                key_data=key_data,
                domain_controller="DC01.contoso.com",
            )

            await manager.upsert_domain_backup_key(backup_key, project_id=PROJECT_A)

            # Verify
            result = await manager.get_backup_keys(guid=guid, project_id=PROJECT_A)
            assert len(result) == 1
            assert result[0].guid == guid

    @pytest.mark.asyncio
    async def test_idempotent_update_backup_key(self):
        """Should allow idempotent updates."""
        async with DpapiManager(storage_backend="memory") as manager:
            guid = uuid4()
            key_data = self._create_valid_backup_key_data()

            backup_key = DomainBackupKey(
                guid=guid,
                key_data=key_data,
            )

            await manager.upsert_domain_backup_key(backup_key, project_id=PROJECT_A)
            await manager.upsert_domain_backup_key(backup_key, project_id=PROJECT_A)  # Should succeed

            result = await manager.get_backup_keys(guid=guid, project_id=PROJECT_A)
            assert len(result) == 1

    @pytest.mark.asyncio
    async def test_reject_changing_key_data(self):
        """Should reject attempt to change key_data."""
        async with DpapiManager(storage_backend="memory") as manager:
            guid = uuid4()
            key_data1 = self._create_valid_backup_key_data()
            key_data2 = self._create_valid_backup_key_data() + b"\xff"  # Different

            # First insert
            backup_key1 = DomainBackupKey(guid=guid, key_data=key_data1)
            await manager.upsert_domain_backup_key(backup_key1, project_id=PROJECT_A)

            # Try to change
            backup_key2 = DomainBackupKey(guid=guid, key_data=key_data2)

            with pytest.raises(WriteOnceViolationError) as exc_info:
                await manager.upsert_domain_backup_key(backup_key2, project_id=PROJECT_A)

            assert exc_info.value.entity_type == "backup_key"
            assert "key_data" in exc_info.value.fields

    @pytest.mark.asyncio
    async def test_reject_changing_domain_controller(self):
        """Should reject attempt to change domain_controller."""
        async with DpapiManager(storage_backend="memory") as manager:
            guid = uuid4()
            key_data = self._create_valid_backup_key_data()

            # First insert
            backup_key1 = DomainBackupKey(
                guid=guid,
                key_data=key_data,
                domain_controller="DC01.contoso.com",
            )
            await manager.upsert_domain_backup_key(backup_key1, project_id=PROJECT_A)

            # Try to change domain_controller
            backup_key2 = DomainBackupKey(
                guid=guid,
                key_data=key_data,
                domain_controller="DC02.contoso.com",  # Different
            )

            with pytest.raises(WriteOnceViolationError) as exc_info:
                await manager.upsert_domain_backup_key(backup_key2, project_id=PROJECT_A)

            assert "domain_controller" in exc_info.value.fields

    @pytest.mark.asyncio
    async def test_allow_filling_null_domain_controller(self):
        """Should allow setting domain_controller when previously NULL."""
        async with DpapiManager(storage_backend="memory") as manager:
            guid = uuid4()
            key_data = self._create_valid_backup_key_data()

            # First insert without domain_controller
            backup_key1 = DomainBackupKey(guid=guid, key_data=key_data)
            await manager.upsert_domain_backup_key(backup_key1, project_id=PROJECT_A)

            # Add domain_controller
            backup_key2 = DomainBackupKey(
                guid=guid,
                key_data=key_data,
                domain_controller="DC01.contoso.com",
            )
            await manager.upsert_domain_backup_key(backup_key2, project_id=PROJECT_A)

            # Verify
            result = await manager.get_backup_keys(guid=guid, project_id=PROJECT_A)
            assert result[0].domain_controller == "DC01.contoso.com"

    @pytest.mark.asyncio
    async def test_resubmitting_without_domain_controller_keeps_it(self):
        """A re-submission that lacks the domain controller is a no-op, not a conflict (same as Postgres)."""
        async with DpapiManager(storage_backend="memory") as manager:
            guid = uuid4()
            key_data = self._create_valid_backup_key_data()
            first = DomainBackupKey(guid=guid, key_data=key_data, domain_controller="DC01.contoso.com")
            key_id = await manager.upsert_domain_backup_key(first, project_id=PROJECT_A)

            again = await manager.upsert_domain_backup_key(
                DomainBackupKey(guid=guid, key_data=key_data), project_id=PROJECT_A
            )

            assert again == key_id
            result = await manager.get_backup_keys(guid=guid, project_id=PROJECT_A)
            assert result[0].domain_controller == "DC01.contoso.com"

    @pytest.mark.asyncio
    async def test_reject_empty_string_domain_controller(self):
        """Should reject empty string for domain_controller."""
        async with DpapiManager(storage_backend="memory") as manager:
            guid = uuid4()
            key_data = self._create_valid_backup_key_data()

            backup_key = DomainBackupKey(
                guid=guid,
                key_data=key_data,
                domain_controller="",  # Empty string
            )

            with pytest.raises(ValueError, match="cannot be empty string"):
                await manager.upsert_domain_backup_key(backup_key, project_id=PROJECT_A)

    @pytest.mark.asyncio
    async def test_case_sensitive_domain_controller(self):
        """Should treat domain_controller as case-sensitive."""
        async with DpapiManager(storage_backend="memory") as manager:
            guid = uuid4()
            key_data = self._create_valid_backup_key_data()

            # First insert with uppercase
            backup_key1 = DomainBackupKey(
                guid=guid,
                key_data=key_data,
                domain_controller="DC01.CONTOSO.COM",
            )
            await manager.upsert_domain_backup_key(backup_key1, project_id=PROJECT_A)

            # Try with lowercase (different value due to case sensitivity)
            backup_key2 = DomainBackupKey(
                guid=guid,
                key_data=key_data,
                domain_controller="dc01.contoso.com",
            )

            with pytest.raises(WriteOnceViolationError):
                await manager.upsert_domain_backup_key(backup_key2, project_id=PROJECT_A)


class TestSystemCredentialWriteOnce:
    """Test that system credentials already have write-once semantics."""

    @pytest.mark.asyncio
    async def test_system_credentials_already_write_once(self):
        """System credentials should already use DO NOTHING (no changes needed)."""
        from nemesis_dpapi.keys import DpapiSystemCredential

        async with DpapiManager(storage_backend="memory", auto_decrypt=False) as manager:
            # First insert
            cred1 = DpapiSystemCredential(user_key=b"0" * 20, machine_key=b"1" * 20)
            await manager.upsert_system_credential(cred1, project_id=PROJECT_A)

            # Second insert with same keys (should succeed, idempotent)
            cred2 = DpapiSystemCredential(user_key=b"0" * 20, machine_key=b"1" * 20)
            await manager.upsert_system_credential(cred2, project_id=PROJECT_A)

            # Verify
            result = await manager.get_system_credentials(project_id=PROJECT_A)
            assert len(result) == 1
