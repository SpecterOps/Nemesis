"""A masterkey file that disagrees with the stored masterkey is reported as a finding (audit findings #28 / #46)."""

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from uuid import UUID, uuid4

import pytest
from file_enrichment_modules.dpapi_masterkey import analyzer as masterkey_analyzer
from file_enrichment_modules.dpapi_masterkey.analyzer import DPAPIMasterkeyAnalyzer
from nemesis_dpapi import DpapiManager, MasterKey, MasterKeyFile, MasterKeyType

FIXTURE = Path(__file__).resolve().parents[2] / "nemesis_dpapi" / "tests" / "fixtures" / "masterkey_domain.bin"
PROJECT_ID = UUID("5b0d6a5e-3f1c-4b8e-9a51-0c1e2f3a4b5c")


def make_analyzer(manager: DpapiManager) -> DPAPIMasterkeyAnalyzer:
    module = DPAPIMasterkeyAnalyzer.__new__(DPAPIMasterkeyAnalyzer)
    module.dpapi_manager = manager
    module.asyncpg_pool = None
    module.name = "dpapi_masterkey"
    return module


async def run(module: DPAPIMasterkeyAnalyzer):
    object_id = uuid4()
    file_enriched = SimpleNamespace(
        object_id=object_id,
        project_id=PROJECT_ID,
        path="/C:/Users/bob/AppData/Roaming/Microsoft/Protect/S-1-5-21-1-2-3-1001/" + FIXTURE.name,
        source="host://bob-pc",
    )
    with (
        patch.object(masterkey_analyzer, "get_file_enriched_async", AsyncMock(return_value=file_enriched)),
        patch.object(module, "_create_proactive_file_linkings", AsyncMock()),
    ):
        return object_id, await module.process(object_id, str(FIXTURE))


@pytest.mark.asyncio
async def test_masterkey_file_without_conflict_has_no_finding():
    async with DpapiManager(storage_backend="memory", auto_decrypt=False) as manager:
        _, result = await run(make_analyzer(manager))
        assert result is not None
        assert not result.findings


@pytest.mark.asyncio
async def test_masterkey_file_conflicting_with_a_planted_record_is_a_finding():
    guid = MasterKeyFile.from_file(FIXTURE).masterkey_guid
    async with DpapiManager(storage_backend="memory", auto_decrypt=False) as manager:
        # A planted file for the same GUID got there first
        await manager.upsert_masterkey(
            MasterKey(guid=guid, masterkey_type=MasterKeyType.USER, encrypted_key_usercred=b"\x00" * 104),
            project_id=PROJECT_ID,
        )
        object_id, result = await run(make_analyzer(manager))

    assert result is not None
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.finding_name == "dpapi_masterkey_conflict"
    assert finding.object_id == object_id
    assert finding.raw_data["conflicts"][0]["masterkey_guid"] == str(guid)
    assert "encrypted_key_usercred" in finding.raw_data["conflicts"][0]["conflicting_fields"]
