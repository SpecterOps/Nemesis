"""LSASS masterkeys merge into a record the {GUID} masterkey file already created (audit finding #47)."""

import hashlib
from unittest.mock import patch
from uuid import UUID

import pytest
from file_enrichment_modules.lsass_dump import analyzer as lsass_analyzer
from file_enrichment_modules.lsass_dump.analyzer import LsassDumpParser
from nemesis_dpapi import DpapiManager, MasterKey, MasterKeyType

GUID = "3c5e7a90-1b2d-4f60-8a1c-2e4f6a8b0c1d"
PLAINTEXT_HEX = "aa" * 64
PROJECT = "test-project"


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
        await manager.upsert_masterkey(masterkey_file_record(), project=PROJECT)

        await make_module(manager)._store_masterkeys([lsass_entry()], PROJECT)

        stored = (await manager.get_masterkeys(guid=UUID(GUID), project=PROJECT))[0]
        assert stored.plaintext_key == bytes.fromhex(PLAINTEXT_HEX)
        assert stored.encrypted_key_usercred == b"\x01" * 104
        assert stored.masterkey_type == MasterKeyType.USER
        assert stored.is_decrypted


@pytest.mark.asyncio
async def test_conflicting_lsass_plaintext_is_logged_and_first_key_kept():
    async with DpapiManager(storage_backend="memory", auto_decrypt=False) as manager:
        module = make_module(manager)
        await module._store_masterkeys([lsass_entry()], PROJECT)

        with patch.object(lsass_analyzer.logger, "error") as log_error:
            await module._store_masterkeys([lsass_entry("bb" * 64)], PROJECT)

        log_error.assert_called_once()
        assert set(log_error.call_args.kwargs["fields"]) == {"plaintext_key", "plaintext_key_sha1"}
        stored = (await manager.get_masterkeys(guid=UUID(GUID), project=PROJECT))[0]
        assert stored.plaintext_key == bytes.fromhex(PLAINTEXT_HEX)
