"""chromium.downloads.url is the downloaded URL (end of downloads_url_chains), not the tab URL (audit #117)."""

import sqlite3
from contextlib import closing
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID, uuid4

import pytest
from chromium import history

PROJECT_A = UUID("00000000-0000-0000-0000-00000000000a")

FILE = SimpleNamespace(object_id=str(uuid4()), agent_id="a", source="host://ws01", project_id=PROJECT_A)


def make_history(path, with_chains: bool = True, chains_as_view: bool = False) -> str:
    with closing(sqlite3.connect(path)) as conn:
        conn.execute(
            "CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT, start_time INTEGER, end_time INTEGER,"
            " total_bytes INTEGER, tab_url TEXT)"
        )
        conn.executemany(
            "INSERT INTO downloads VALUES (?, ?, 13300000000000000, 13300000000000001, 10, ?)",
            [(1, "C:/a.exe", "https://site/page"), (2, "C:/b.zip", "https://other/page")],
        )
        if chains_as_view:
            conn.execute("CREATE VIEW downloads_url_chains AS SELECT 1 AS id, 0 AS chain_index, 'x' AS url")
        elif with_chains:
            conn.execute("CREATE TABLE downloads_url_chains (id INTEGER, chain_index INTEGER, url TEXT)")
            conn.executemany(
                "INSERT INTO downloads_url_chains VALUES (?, ?, ?)",
                [(1, 0, "https://site/dl?id=1"), (1, 1, "https://cdn.site/a.exe")],  # redirect: last link wins
            )
        conn.commit()
    return str(path)


def pool_with(conn):
    pool = MagicMock()
    pool.acquire.return_value.__aenter__ = AsyncMock(return_value=conn)
    pool.acquire.return_value.__aexit__ = AsyncMock(return_value=False)
    return pool


async def insert(db_path) -> list[tuple]:
    conn = MagicMock(executemany=AsyncMock())
    await history._insert_history_downloads(FILE.object_id, FILE, "bob", "chrome", db_path, pool_with(conn))
    (_, params), _ = conn.executemany.call_args
    return {row[7]: row[6] for row in params}  # download_path -> url


@pytest.mark.asyncio
async def test_url_is_final_link_of_the_redirect_chain(tmp_path):
    urls = await insert(make_history(tmp_path / "History"))
    assert urls["C:/a.exe"] == "https://cdn.site/a.exe"
    assert urls["C:/b.zip"] == "https://other/page"  # no chain entry: tab URL fallback


@pytest.mark.asyncio
@pytest.mark.parametrize("kwargs", [{"with_chains": False}, {"chains_as_view": True}], ids=["missing", "view"])
async def test_without_a_usable_chain_table_tab_url_is_used(tmp_path, kwargs):
    urls = await insert(make_history(tmp_path / "History", **kwargs))
    assert urls == {"C:/a.exe": "https://site/page", "C:/b.zip": "https://other/page"}
