"""Files from unknown://unknown are never listed, linked or used to resolve placeholders as if from one host."""

from unittest.mock import AsyncMock, MagicMock

import pytest
from file_linking.database_service import FileLinkingDatabaseService, FileListingStatus
from file_linking.placeholder_resolver import PlaceholderResolver

UNKNOWN = "unknown://unknown"


@pytest.fixture
def pool():
    return MagicMock()


@pytest.mark.asyncio
async def test_unknown_source_listing_is_not_written(pool):
    service = FileLinkingDatabaseService(pool)
    assert await service.add_file_listing("p", UNKNOWN, "/C:/x", FileListingStatus.COLLECTED) is False
    pool.acquire.assert_not_called()


@pytest.mark.asyncio
async def test_unknown_source_linking_is_not_written(pool):
    service = FileLinkingDatabaseService(pool)
    assert await service.add_file_linking("p", UNKNOWN, "/C:/a", "/C:/b") is False
    pool.acquire.assert_not_called()


@pytest.mark.asyncio
async def test_unknown_source_placeholders_are_not_resolved():
    db = MagicMock()
    db.get_placeholder_entries = AsyncMock()
    db.get_collected_files = AsyncMock()
    resolver = PlaceholderResolver(db)
    assert await resolver.resolve_placeholders_for_file("/C:/Users/bob/AppData/x", "p", UNKNOWN) == 0
    assert await resolver.try_resolve_placeholder_path("p", UNKNOWN, "/C:/Users/<WINDOWS_USERNAME>/x") is None
    db.get_placeholder_entries.assert_not_awaited()
    db.get_collected_files.assert_not_awaited()


@pytest.mark.asyncio
async def test_known_source_listing_is_written():
    conn = MagicMock()
    conn.execute = AsyncMock()
    service = FileLinkingDatabaseService(MagicMock())
    assert await service.add_file_listing("p", "host://WS01", "/C:/x", FileListingStatus.COLLECTED, conn=conn) is True
    conn.execute.assert_awaited_once()
    sql, *params = conn.execute.await_args.args
    assert "ON CONFLICT (project_id, source, path_lower)" in sql
    assert params == ["p", "host://WS01", "/C:/x", None, "collected"]


@pytest.mark.asyncio
async def test_queries_are_limited_to_the_project():
    """Listings and linkings of the same source in another project are never read or rewritten."""
    conn = MagicMock()
    conn.execute = AsyncMock()
    conn.fetch = AsyncMock(return_value=[])
    pool = MagicMock()
    pool.acquire.return_value.__aenter__ = AsyncMock(return_value=conn)
    pool.acquire.return_value.__aexit__ = AsyncMock(return_value=False)
    service = FileLinkingDatabaseService(pool)

    await service.get_placeholder_entries("p", "host://WS01")
    await service.get_collected_files("p", "host://WS01")
    for sql, *params in (call.args for call in conn.fetch.await_args_list):
        assert "project_id = $1 AND source = $2" in sql
        assert params == ["p", "host://WS01"]

    await service.add_file_linking("p", "host://WS01", "/a", "/b", "t")
    await service.update_file_listing_path("p", "host://WS01", "/old", "/new")
    await service.update_file_linking_path("p", "host://WS01", "/old", "/new")
    linking, listing_update, linking_update = (call.args for call in conn.execute.await_args_list)
    assert "ON CONFLICT (project_id, source, file_path_1, file_path_2)" in linking[0]
    assert linking[1:] == ("p", "host://WS01", "/a", "/b", "t")
    for sql, *params in (listing_update, linking_update):
        assert "WHERE project_id = $1 AND source = $2" in sql
        assert params == ["p", "host://WS01", "/old", "/new"]
