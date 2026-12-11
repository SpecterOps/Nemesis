"""LSASS masterkeys merge into a record the {GUID} masterkey file already created (audit finding #47)."""

import hashlib
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from uuid import UUID, uuid4

import pytest
from file_enrichment_modules.lsass_dump import analyzer as lsass_analyzer
from file_enrichment_modules.lsass_dump.analyzer import LsassDumpParser
from nemesis_dpapi import DpapiManager, MasterKey, MasterKeyType
from nemesis_dpapi.core import PlaintextSource

GUID = "3c5e7a90-1b2d-4f60-8a1c-2e4f6a8b0c1d"
PLAINTEXT_HEX = "aa" * 64
PROJECT_ID = UUID("5b0d6a5e-3f1c-4b8e-9a51-0c1e2f3a4b5c")


def lsass_entry(plaintext_hex: str = PLAINTEXT_HEX) -> dict:
    return {
        "guid": GUID,
        "masterkey": plaintext_hex,
        "sha1_masterkey": hashlib.sha1(bytes.fromhex(plaintext_hex)).hexdigest(),
    }


def masterkey_file_record() -> MasterKey:
    return MasterKey(guid=UUID(GUID), masterkey_type=MasterKeyType.USER, encrypted_key_usercred=b"\x01" * 104)


def make_module(manager: DpapiManager) -> LsassDumpParser:
    with patch.object(lsass_analyzer, "StorageMinio"):
        module = LsassDumpParser()
    module.dpapi_manager = manager
    return module


@pytest.mark.asyncio
async def test_lsass_plaintext_merges_into_existing_masterkey_file_record():
    async with DpapiManager(storage_backend="memory", auto_decrypt=False) as manager:
        await manager.upsert_masterkey(masterkey_file_record(), project_id=PROJECT_ID)

        await make_module(manager)._store_masterkeys([lsass_entry()], PROJECT_ID)

        stored = (await manager.get_masterkeys(guid=UUID(GUID), project_id=PROJECT_ID))[0]
        assert stored.plaintext_key == bytes.fromhex(PLAINTEXT_HEX)
        assert stored.encrypted_key_usercred == b"\x01" * 104
        assert stored.masterkey_type == MasterKeyType.USER
        assert stored.is_decrypted


@pytest.mark.asyncio
async def test_conflicting_lsass_plaintext_is_logged_and_first_key_kept():
    async with DpapiManager(storage_backend="memory", auto_decrypt=False) as manager:
        module = make_module(manager)
        await module._store_masterkeys([lsass_entry()], PROJECT_ID)

        with patch.object(lsass_analyzer.logger, "exception") as log_error:
            await module._store_masterkeys([lsass_entry("bb" * 64)], PROJECT_ID)

        log_error.assert_called_once()
        assert log_error.call_args.kwargs["fields"] == ["plaintext_key"]
        stored = (await manager.get_masterkeys(guid=UUID(GUID), project_id=PROJECT_ID))[0]
        assert stored.plaintext_key == bytes.fromhex(PLAINTEXT_HEX)


@pytest.mark.asyncio
async def test_lsass_plaintext_is_stored_unverified_with_its_source():
    async with DpapiManager(storage_backend="memory", auto_decrypt=False) as manager:
        conflicts = await make_module(manager)._store_masterkeys([lsass_entry()], PROJECT_ID)

        assert conflicts == []
        stored = (await manager.get_masterkeys(guid=UUID(GUID), project_id=PROJECT_ID))[0]
        assert stored.plaintext_source == PlaintextSource.LSASS
        assert stored.plaintext_verified is False


@pytest.mark.asyncio
async def test_conflicting_lsass_plaintext_is_returned_without_key_material():
    async with DpapiManager(storage_backend="memory", auto_decrypt=False) as manager:
        module = make_module(manager)
        await module._store_masterkeys([lsass_entry()], PROJECT_ID)

        conflicts = await module._store_masterkeys([lsass_entry("bb" * 64)], PROJECT_ID)

        assert len(conflicts) == 1
        assert conflicts[0]["masterkey_guid"] == GUID
        assert conflicts[0]["plaintext"]["existing_source"] == "lsass"
        assert conflicts[0]["plaintext"]["resolution"] == "kept_existing"
        assert "aa" * 64 not in str(conflicts) and "bb" * 64 not in str(conflicts)


@pytest.mark.asyncio
async def test_lsass_dump_with_conflicting_masterkey_produces_a_finding():
    object_id = uuid4()
    file_enriched = SimpleNamespace(object_id=object_id, file_name="lsass.dmp", project_id=PROJECT_ID)
    conflict = {"masterkey_guid": GUID, "conflicting_fields": ["plaintext_key"]}
    parsed = {
        "logon_sessions": [{"username": "user", "credentials_by_ssp": {}}],
        "credentials": [],
        "ticket_count": 0,
        "masterkeys": [],
        "masterkey_conflicts": [conflict],
    }
    async with DpapiManager(storage_backend="memory", auto_decrypt=False) as manager:
        module = make_module(manager)
        module.storage.upload_file = AsyncMock(return_value=uuid4())
        with patch.object(module, "_parse_lsass_dump", AsyncMock(return_value=parsed)):
            result = await module._analyze_lsass_dump_file("/nonexistent", file_enriched)

    assert result is not None
    assert [f.finding_name for f in result.findings] == ["dpapi_masterkey_conflict"]
    finding = result.findings[0]
    assert finding.object_id == object_id
    assert finding.raw_data == {"conflicts": [conflict]}
    assert GUID in finding.data[0].metadata["summary"]
