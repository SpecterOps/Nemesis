"""dpapi_masterkey never pairs hives or creates linkings for files of unknown origin."""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from file_enrichment_modules.dpapi_masterkey.analyzer import DPAPIMasterkeyAnalyzer

from tests.harness.ids import label_uuid

PROJECT_A = label_uuid("proj-a")

UNKNOWN = SimpleNamespace(source="unknown://unknown", project_id=PROJECT_A, path="/C:/Users/bob/AppData/Roaming/x")


@pytest.fixture
def analyzer():
    module = DPAPIMasterkeyAnalyzer.__new__(DPAPIMasterkeyAnalyzer)
    module.asyncpg_pool = MagicMock()
    return module


@pytest.mark.asyncio
async def test_unknown_source_hive_lookup_skips_database(analyzer):
    assert await analyzer._find_existing_hive(UNKNOWN, "/C:/Windows/System32/Config/SYSTEM") is None
    analyzer.asyncpg_pool.acquire.assert_not_called()


@pytest.mark.asyncio
async def test_unknown_source_gets_no_proactive_linkings(analyzer):
    with patch("file_enrichment_modules.dpapi_masterkey.analyzer.add_file_linking") as add_linking:
        await analyzer._create_proactive_file_linkings(UNKNOWN)
    add_linking.assert_not_called()


@pytest.mark.asyncio
async def test_hive_lookup_stays_in_the_masterkey_files_project(analyzer):
    """Another project's hive on the same source is never linked: both pairing queries filter on the project."""
    queries = []

    class Conn:
        async def fetchrow(self, query, *params):
            queries.append((query, params))
            return None

    class Ctx:
        async def __aenter__(self):
            return Conn()

        async def __aexit__(self, *exc):
            return False

    analyzer.asyncpg_pool.acquire = MagicMock(return_value=Ctx())
    known = SimpleNamespace(source="host://ws01", project_id=PROJECT_A, path="C:/Users/bob/AppData/Roaming/x")

    assert await analyzer._find_existing_hive(known, "C:/Windows/System32/Config/SYSTEM") is None

    assert len(queries) == 2
    for query, params in queries:
        assert "project_id = $3" in query
        assert params[0] == "host://ws01" and params[2] == PROJECT_A
