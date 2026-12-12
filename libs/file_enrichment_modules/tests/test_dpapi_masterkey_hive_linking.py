"""System masterkeys get SYSTEM/SECURITY hive linkings whether the file is passed in or downloaded (audit #105)."""

import contextlib
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest
from file_enrichment_modules.dpapi_masterkey import analyzer as mk_module
from file_enrichment_modules.dpapi_masterkey.analyzer import DPAPIMasterkeyAnalyzer

from tests.harness import TEST_PROJECT_ID

FILE_ENRICHED = SimpleNamespace(
    object_id=uuid4(),
    source="host://ws01",
    project_id=TEST_PROJECT_ID,
    path="C:/Windows/System32/Microsoft/Protect/S-1-5-18/User/3c1f0d1e-0000-4000-8000-000000000001",
)


def masterkey_file(policy):
    return SimpleNamespace(
        masterkey_guid=uuid4(),
        master_key=b"\x01" * 104,
        domain_backup_key=None,
        version=2,
        policy=policy,
        local_key=None,
        backup_key=None,
    )


@pytest.fixture
def analyzer():
    module = DPAPIMasterkeyAnalyzer.__new__(DPAPIMasterkeyAnalyzer)
    module.asyncpg_pool = MagicMock()
    module.dpapi_manager = MagicMock()
    module.dpapi_manager.upsert_masterkey = AsyncMock()
    module.dpapi_manager.get_masterkeys = AsyncMock(return_value=[])
    module.storage = MagicMock()
    module.storage.download.return_value = contextlib.nullcontext(SimpleNamespace(name="/nonexistent/downloaded"))
    module._create_proactive_file_linkings = AsyncMock()
    return module


async def run(analyzer, policy, file_path):
    with (
        patch.object(mk_module, "get_file_enriched_async", AsyncMock(return_value=FILE_ENRICHED)),
        patch.object(mk_module.MasterKeyFile, "from_file", return_value=masterkey_file(policy)) as from_file,
    ):
        result = await analyzer.process(FILE_ENRICHED.object_id, file_path)
    return result, from_file


@pytest.mark.asyncio
@pytest.mark.parametrize("file_path", ["/given/path", None])
async def test_system_masterkey_linked_in_both_branches(analyzer, file_path):
    result, from_file = await run(analyzer, SimpleNamespace(value=2), file_path)
    assert result is not None
    analyzer._create_proactive_file_linkings.assert_awaited_once_with(FILE_ENRICHED)
    from_file.assert_called_once_with(file_path or "/nonexistent/downloaded")
    assert analyzer.storage.download.called is (file_path is None)


@pytest.mark.asyncio
@pytest.mark.parametrize("file_path", ["/given/path", None])
@pytest.mark.parametrize("policy", [SimpleNamespace(value=0), SimpleNamespace(value=1), None])
async def test_user_masterkey_not_linked(analyzer, file_path, policy):
    result, _ = await run(analyzer, policy, file_path)
    assert result is not None
    analyzer._create_proactive_file_linkings.assert_not_awaited()
