"""Masterkey records from different sources merge instead of conflicting (audit finding #47).

The ``{GUID}`` masterkey file supplies the encrypted key and type; an LSASS dump supplies the plaintext key with an
UNKNOWN type. Whichever arrives first, the stored record must end up with both and decrypt blobs.
"""

from unittest.mock import AsyncMock, MagicMock
from uuid import UUID, uuid4

import pytest
from nemesis_dpapi import DpapiManager, MasterKey, MasterKeyType
from nemesis_dpapi.core import Blob, MasterKeyFile
from nemesis_dpapi.eventing import DpapiObserver, NewEncryptedMasterKeyEvent, NewPlaintextMasterKeyEvent
from nemesis_dpapi.exceptions import WriteOnceViolationError
from nemesis_dpapi.storage_in_memory import InMemoryMasterKeyRepository
from nemesis_dpapi.storage_postgres import PostgresMasterKeyRepository
from nemesis_dpapi.validation import merge_masterkey

PROJECT_A = UUID("00000000-0000-0000-0000-00000000000a")
PROJECT_B = UUID("00000000-0000-0000-0000-00000000000b")

# Real vector (see test_core.py): masterkey_domain.bin has this GUID and plaintext; it decrypts blob_without_entropy.bin
MASTERKEY_GUID = UUID("ed93694f-5a6d-46e2-b821-219f2c0ecd4d")
MASTERKEY_BYTES = bytes.fromhex(
    "36BD60CB9E7E52433169DB00E93ED0A82D3C30C65D948BD8596FB32C267671020B02026B0AE03479DD18374ADBDD7658F45CCE6ED2A45319EFF7A96C411C85F5"
)
PROJECT = PROJECT_A


class RecordingObserver(DpapiObserver):
    def __init__(self) -> None:
        self.events: list = []

    async def update(self, event) -> None:
        self.events.append(event)


def masterkey_file_record(get_file_path) -> MasterKey:
    """The record dpapi_masterkey builds from a {GUID} masterkey file."""
    masterkey_file = MasterKeyFile.from_file(get_file_path("masterkey_domain.bin"))
    backup_key = masterkey_file.domain_backup_key
    return MasterKey(
        guid=masterkey_file.masterkey_guid,
        encrypted_key_usercred=masterkey_file.master_key,
        encrypted_key_backup=backup_key.raw_bytes if backup_key else None,
        backup_key_guid=backup_key.guid_key if backup_key else None,
        masterkey_type=MasterKeyType.USER,
    )


def lsass_record() -> MasterKey:
    """The record lsass_dump builds: plaintext only, type unknown."""
    return MasterKey(guid=MASTERKEY_GUID, masterkey_type=MasterKeyType.UNKNOWN, plaintext_key=MASTERKEY_BYTES)


async def assert_merged_and_decrypts(manager: DpapiManager, file_record: MasterKey, blob_without_entropy: bytes):
    stored = (await manager.get_masterkeys(guid=MASTERKEY_GUID, project_id=PROJECT))[0]
    assert stored.plaintext_key == MASTERKEY_BYTES
    assert stored.encrypted_key_usercred == file_record.encrypted_key_usercred
    assert stored.encrypted_key_backup == file_record.encrypted_key_backup
    assert stored.backup_key_guid == file_record.backup_key_guid
    assert stored.masterkey_type == MasterKeyType.USER
    plaintext = await manager.decrypt_blob(Blob.from_bytes(blob_without_entropy), project_id=PROJECT)
    assert plaintext


@pytest.mark.asyncio
async def test_masterkey_file_then_lsass_plaintext_merges(get_file_path, blob_without_entropy):
    file_record = masterkey_file_record(get_file_path)
    assert file_record.guid == MASTERKEY_GUID
    async with DpapiManager(storage_backend="memory", auto_decrypt=False) as manager:
        observer = RecordingObserver()
        await manager.subscribe(observer)

        await manager.upsert_masterkey(file_record, project_id=PROJECT)
        await manager.upsert_masterkey(lsass_record(), project_id=PROJECT)

        await assert_merged_and_decrypts(manager, file_record, blob_without_entropy)
        assert [type(e) for e in observer.events] == [NewEncryptedMasterKeyEvent, NewPlaintextMasterKeyEvent]


@pytest.mark.asyncio
async def test_lsass_plaintext_then_masterkey_file_merges(get_file_path, blob_without_entropy):
    file_record = masterkey_file_record(get_file_path)
    async with DpapiManager(storage_backend="memory", auto_decrypt=False) as manager:
        observer = RecordingObserver()
        await manager.subscribe(observer)

        await manager.upsert_masterkey(lsass_record(), project_id=PROJECT)
        await manager.upsert_masterkey(file_record, project_id=PROJECT)

        await assert_merged_and_decrypts(manager, file_record, blob_without_entropy)
        # The plaintext was announced once; the encrypted half of an unverified key is announced so that the
        # credential/DPAPI_SYSTEM decryptors can verify it
        assert [type(e) for e in observer.events] == [NewPlaintextMasterKeyEvent, NewEncryptedMasterKeyEvent]


@pytest.mark.asyncio
async def test_same_masterkey_file_twice_is_idempotent(get_file_path):
    file_record = masterkey_file_record(get_file_path)
    async with DpapiManager(storage_backend="memory", auto_decrypt=False) as manager:
        observer = RecordingObserver()
        await manager.subscribe(observer)

        await manager.upsert_masterkey(file_record, project_id=PROJECT)
        await manager.upsert_masterkey(file_record, project_id=PROJECT)

        stored = await manager.get_masterkeys(guid=MASTERKEY_GUID, project_id=PROJECT)
        assert stored == [file_record]
        assert len(observer.events) == 1


@pytest.mark.asyncio
async def test_same_lsass_plaintext_twice_is_idempotent():
    async with DpapiManager(storage_backend="memory", auto_decrypt=False) as manager:
        await manager.upsert_masterkey(lsass_record(), project_id=PROJECT)
        await manager.upsert_masterkey(lsass_record(), project_id=PROJECT)

        stored = (await manager.get_masterkeys(guid=MASTERKEY_GUID, project_id=PROJECT))[0]
        assert stored.plaintext_key == MASTERKEY_BYTES


@pytest.mark.asyncio
async def test_conflicting_plaintext_is_rejected_and_first_kept(get_file_path):
    async with DpapiManager(storage_backend="memory", auto_decrypt=False) as manager:
        await manager.upsert_masterkey(masterkey_file_record(get_file_path), project_id=PROJECT)
        await manager.upsert_masterkey(lsass_record(), project_id=PROJECT)

        forged = MasterKey(guid=MASTERKEY_GUID, masterkey_type=MasterKeyType.UNKNOWN, plaintext_key=b"\x41" * 64)
        with pytest.raises(WriteOnceViolationError) as exc_info:
            await manager.upsert_masterkey(forged, project_id=PROJECT)

        assert exc_info.value.fields == ["plaintext_key"]
        assert exc_info.value.plaintext_conflict is not None
        assert exc_info.value.plaintext_conflict.replaced is False
        stored = (await manager.get_masterkeys(guid=MASTERKEY_GUID, project_id=PROJECT))[0]
        assert stored.plaintext_key == MASTERKEY_BYTES


@pytest.mark.asyncio
async def test_conflicting_sha1_only_is_rejected():
    async with DpapiManager(storage_backend="memory", auto_decrypt=False) as manager:
        await manager.upsert_masterkey(lsass_record(), project_id=PROJECT)

        sha1_only = MasterKey(
            guid=MASTERKEY_GUID, masterkey_type=MasterKeyType.UNKNOWN, plaintext_key_sha1=b"\x01" * 20
        )
        with pytest.raises(WriteOnceViolationError) as exc_info:
            await manager.upsert_masterkey(sha1_only, project_id=PROJECT)
        assert exc_info.value.fields == ["plaintext_key"]


@pytest.mark.asyncio
async def test_conflicting_encrypted_key_still_first_write_wins(get_file_path):
    file_record = masterkey_file_record(get_file_path)
    async with DpapiManager(storage_backend="memory", auto_decrypt=False) as manager:
        await manager.upsert_masterkey(file_record, project_id=PROJECT)

        planted = file_record.model_copy(
            update={"encrypted_key_usercred": b"\x00" * len(file_record.encrypted_key_usercred)}
        )
        with pytest.raises(WriteOnceViolationError) as exc_info:
            await manager.upsert_masterkey(planted, project_id=PROJECT)
        assert exc_info.value.fields == ["encrypted_key_usercred"]

        stored = (await manager.get_masterkeys(guid=MASTERKEY_GUID, project_id=PROJECT))[0]
        assert stored.encrypted_key_usercred == file_record.encrypted_key_usercred


@pytest.mark.asyncio
async def test_unknown_type_does_not_override_known_type():
    guid = uuid4()
    async with DpapiManager(storage_backend="memory", auto_decrypt=False) as manager:
        await manager.upsert_masterkey(MasterKey(guid=guid, masterkey_type=MasterKeyType.SYSTEM), project_id=PROJECT)
        await manager.upsert_masterkey(
            MasterKey(guid=guid, masterkey_type=MasterKeyType.UNKNOWN, plaintext_key=MASTERKEY_BYTES),
            project_id=PROJECT,
        )

        stored = (await manager.get_masterkeys(guid=guid, project_id=PROJECT))[0]
        assert stored.masterkey_type == MasterKeyType.SYSTEM
        assert stored.plaintext_key == MASTERKEY_BYTES


@pytest.mark.asyncio
async def test_merge_is_scoped_to_project(get_file_path):
    async with DpapiManager(storage_backend="memory", auto_decrypt=False) as manager:
        await manager.upsert_masterkey(masterkey_file_record(get_file_path), project_id=PROJECT)
        await manager.upsert_masterkey(lsass_record(), project_id=PROJECT_B)

        stored_a = (await manager.get_masterkeys(guid=MASTERKEY_GUID, project_id=PROJECT))[0]
        stored_b = (await manager.get_masterkeys(guid=MASTERKEY_GUID, project_id=PROJECT_B))[0]
        assert stored_a.plaintext_key is None
        assert stored_b.encrypted_key_usercred is None
        assert stored_b.masterkey_type == MasterKeyType.UNKNOWN


class TestMergeMasterkey:
    def test_fills_null_fields_from_both_sides(self):
        guid = uuid4()
        existing = MasterKey(guid=guid, masterkey_type=MasterKeyType.USER, encrypted_key_usercred=b"enc")
        new = MasterKey(guid=guid, masterkey_type=MasterKeyType.UNKNOWN, plaintext_key=b"pt")

        merged, conflicts, plaintext_conflict = merge_masterkey(existing, new)

        assert conflicts == []
        assert plaintext_conflict is None
        assert merged.encrypted_key_usercred == b"enc"
        assert merged.plaintext_key == b"pt"
        assert merged.plaintext_key_sha1 == new.plaintext_key_sha1
        assert merged.masterkey_type == MasterKeyType.USER

    def test_two_known_types_conflict(self):
        guid = uuid4()
        merged, conflicts, _ = merge_masterkey(
            MasterKey(guid=guid, masterkey_type=MasterKeyType.USER),
            MasterKey(guid=guid, masterkey_type=MasterKeyType.SYSTEM_USER),
        )
        assert conflicts == ["masterkey_type"]
        assert merged.masterkey_type == MasterKeyType.USER

    def test_identical_records_merge_to_same_record(self):
        mk = MasterKey(guid=uuid4(), masterkey_type=MasterKeyType.USER, encrypted_key_usercred=b"e", plaintext_key=b"p")
        merged, conflicts, _ = merge_masterkey(mk, mk)
        assert conflicts == []
        assert merged == mk


@pytest.mark.asyncio
async def test_in_memory_repository_merges_directly():
    repo = InMemoryMasterKeyRepository()
    guid = uuid4()
    await repo.upsert_masterkey(
        MasterKey(guid=guid, masterkey_type=MasterKeyType.USER, encrypted_key_usercred=b"enc"), project_id=PROJECT
    )
    await repo.upsert_masterkey(
        MasterKey(guid=guid, masterkey_type=MasterKeyType.UNKNOWN, plaintext_key=b"pt"), project_id=PROJECT
    )
    stored = (await repo.get_masterkeys(guid=guid, project_id=PROJECT))[0]
    assert stored.encrypted_key_usercred == b"enc"
    assert stored.plaintext_key == b"pt"
    assert stored.masterkey_type == MasterKeyType.USER

    with pytest.raises(WriteOnceViolationError):
        await repo.upsert_masterkey(
            MasterKey(guid=guid, masterkey_type=MasterKeyType.UNKNOWN, plaintext_key=b"other"), project_id=PROJECT
        )


@pytest.mark.asyncio
async def test_postgres_upsert_merges_with_coalesce():
    """The SQL fills NULL columns instead of overwriting them, and lets 'unknown' yield to a known type."""
    conn = MagicMock()
    conn.execute = AsyncMock()
    pool = MagicMock()
    pool.acquire.return_value.__aenter__ = AsyncMock(return_value=conn)
    pool.acquire.return_value.__aexit__ = AsyncMock(return_value=None)

    await PostgresMasterKeyRepository(pool).upsert_masterkey(lsass_record(), project_id=PROJECT)

    sql, *params = conn.execute.await_args.args
    for column in ("encrypted_key_usercred", "encrypted_key_backup"):
        assert f"{column} = COALESCE(dpapi.masterkeys.{column}, EXCLUDED.{column})" in sql
        assert f"EXCLUDED.{column} IS NULL" in sql
    for column in ("plaintext_key", "plaintext_key_sha1"):
        assert f"ELSE COALESCE(dpapi.masterkeys.{column}, EXCLUDED.{column}) END" in sql
    assert "EXCLUDED.plaintext_key_sha1 IS NULL" in sql
    assert "EXCLUDED.plaintext_verified AND NOT dpapi.masterkeys.plaintext_verified" in sql
    assert "masterkey_type = 'unknown'" in sql
    assert params[0] == PROJECT
    assert params[7] == "unknown"
    assert params[8] is False  # plaintext_verified
