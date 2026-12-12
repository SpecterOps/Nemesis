"""Chromium History file parsing and database operations."""

import sqlite3
from collections.abc import Callable
from contextlib import AsyncExitStack
from uuid import UUID

import asyncpg
from common.logger import get_logger
from common.state_helpers import get_file_enriched_async
from common.storage import StorageMinio
from common.untrusted_sqlite import UnexpectedSqliteSchema, read_untrusted_sqlite_async, require_tables

from .helpers import convert_chromium_timestamp, parse_chromium_file_path

logger = get_logger(__name__)


async def process_chromium_history(
    object_id: UUID, file_path: str | None = None, asyncpg_pool: asyncpg.Pool | None = None
) -> None:
    """Process Chromium History file and insert URLs and downloads into database.

    Args:
        object_id: The object ID of the History file
        file_path: Optional path to already downloaded file
        asyncpg_pool: Async Postgres connection pool
    """
    logger.info("Processing Chromium History file", object_id=object_id)

    file_enriched = await get_file_enriched_async(object_id, asyncpg_pool)

    # Extract username and browser from file path
    username, browser = parse_chromium_file_path(file_enriched.path or "")
    logger.debug("[process_chromium_history]", object_id=object_id, browser=browser)

    # Get database file. A download must stay open until parsing is done: the temp file is deleted on close.
    async with AsyncExitStack() as stack:
        if file_path:
            db_path = file_path
        else:
            db_path = (
                await stack.enter_async_context(
                    StorageMinio().download(file_enriched.object_id, project_id=file_enriched.project_id)
                )
            ).name

        # Process both tables
        assert asyncpg_pool is not None, "asyncpg_pool is required for history processing"
        await _insert_history_urls(object_id, file_enriched, username, browser, db_path, asyncpg_pool)
        await _insert_history_downloads(object_id, file_enriched, username, browser, db_path, asyncpg_pool)

        logger.debug("Completed processing Chromium History", object_id=object_id)


def _table_reader(table: str, query: str) -> Callable[[sqlite3.Connection], list[tuple]]:
    def read(conn: sqlite3.Connection) -> list[tuple]:
        conn.text_factory = lambda x: x.decode("utf-8", errors="replace")
        require_tables(conn, table)
        return conn.execute(query).fetchall()

    return read


async def _insert_history_urls(
    object_id: UUID, file_enriched, username: str | None, browser: str, db_path: str, asyncpg_pool: asyncpg.Pool
) -> None:
    """Extract URLs from History and insert into chromium.history table."""
    try:
        rows = await read_untrusted_sqlite_async(
            db_path, _table_reader("urls", "SELECT url, title, visit_count, last_visit_time FROM urls")
        )

        if not rows:
            return

        # Prepare data for PostgreSQL
        urls_data = []
        for url, title, visit_count, last_visit_time in rows:
            urls_data.append(
                (
                    file_enriched.object_id,
                    file_enriched.agent_id,
                    file_enriched.source,
                    file_enriched.project_id,
                    username,
                    browser,
                    url,
                    title,
                    visit_count,
                    convert_chromium_timestamp(last_visit_time),
                )
            )

        # Insert into PostgreSQL using asyncpg
        async with asyncpg_pool.acquire() as conn:
            insert_sql = """
                INSERT INTO chromium.history
                (originating_object_id, agent_id, source, project_id, username, browser,
                 url, title, visit_count, last_visit_time)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                ON CONFLICT (project_id, source, username, browser, url, title, last_visit_time) WHERE source <> 'unknown://unknown'
                DO UPDATE SET
                    url = EXCLUDED.url,
                    title = EXCLUDED.title,
                    visit_count = EXCLUDED.visit_count,
                    last_visit_time = EXCLUDED.last_visit_time
            """

            await conn.executemany(insert_sql, urls_data)

        logger.info("Inserted URLs into database", count=len(urls_data))

    except Exception as e:
        logger.exception("Error processing History URLs", error=type(e).__name__)
        raise


DOWNLOADS_QUERY = "SELECT tab_url, target_path, start_time, end_time, total_bytes, NULL FROM downloads"
# The URL that was actually downloaded is the last link of the download's redirect chain; tab_url is only the page the
# download started from.
DOWNLOADS_WITH_CHAIN_QUERY = """
    SELECT d.tab_url, d.target_path, d.start_time, d.end_time, d.total_bytes,
           (SELECT c.url FROM downloads_url_chains c WHERE c.id = d.id ORDER BY c.chain_index DESC LIMIT 1)
    FROM downloads d
"""


def _read_download_rows(conn: sqlite3.Connection) -> list[tuple]:
    """Read downloads as (tab_url, target_path, start_time, end_time, total_bytes, download_url) rows."""
    conn.text_factory = lambda x: x.decode("utf-8", errors="replace")
    require_tables(conn, "downloads")
    try:
        require_tables(conn, "downloads_url_chains")
    except UnexpectedSqliteSchema as e:
        # Missing (very old profile) or not a plain table: fall back to the tab URL
        logger.debug("Not using downloads_url_chains", reason=type(e).__name__)
        return conn.execute(DOWNLOADS_QUERY).fetchall()
    return conn.execute(DOWNLOADS_WITH_CHAIN_QUERY).fetchall()


async def _insert_history_downloads(
    object_id: UUID, file_enriched, username: str | None, browser: str, db_path: str, asyncpg_pool: asyncpg.Pool
) -> None:
    """Extract downloads from History and insert into chromium_downloads table."""
    try:
        rows = await read_untrusted_sqlite_async(db_path, _read_download_rows)

        if not rows:
            return

        # Prepare data for PostgreSQL
        downloads_data = []
        for tab_url, target_path, start_time, end_time, total_bytes, download_url in rows:
            downloads_data.append(
                (
                    file_enriched.object_id,
                    file_enriched.agent_id,
                    file_enriched.source,
                    file_enriched.project_id,
                    username,
                    browser,
                    download_url or tab_url,
                    target_path,
                    convert_chromium_timestamp(start_time),
                    convert_chromium_timestamp(end_time),
                    total_bytes,
                )
            )

        # Insert into PostgreSQL using asyncpg
        async with asyncpg_pool.acquire() as conn:
            insert_sql = """
                INSERT INTO chromium.downloads
                (originating_object_id, agent_id, source, project_id, username, browser,
                 url, download_path, start_time, end_time, total_bytes)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                ON CONFLICT (project_id, source, username, browser, url, download_path, start_time) WHERE source <> 'unknown://unknown'
                DO UPDATE SET
                    url = EXCLUDED.url,
                    download_path = EXCLUDED.download_path,
                    start_time = EXCLUDED.start_time,
                    end_time = EXCLUDED.end_time,
                    total_bytes = EXCLUDED.total_bytes
            """

            await conn.executemany(insert_sql, downloads_data)

        logger.info("Inserted downloads into database", count=len(downloads_data))

    except Exception as e:
        logger.exception("Error processing History downloads", error=type(e).__name__)
        raise
