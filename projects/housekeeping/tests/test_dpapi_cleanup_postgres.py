"""DPAPI cleanup against a real Postgres with the Nemesis schema (opt-in).

Run with a throwaway database named "enrichment" that has infra/postgres/01-schema.sql loaded, e.g.
    docker run -d --rm --name hk-test-pg -e POSTGRES_PASSWORD=test -e POSTGRES_DB=enrichment -p 127.0.0.1:55432:5432 \
        -v "$PWD/infra/postgres/01-schema.sql:/docker-entrypoint-initdb.d/01-schema.sql:ro" postgres:18.7
    NEMESIS_HOUSEKEEPING_TEST_POSTGRES_DSN=postgresql://postgres:test@127.0.0.1:55432/enrichment uv run pytest -q
"""

import os
import uuid
from datetime import UTC, datetime, timedelta

import asyncpg
import housekeeping.main as hk
import pytest
import pytest_asyncio

DSN = os.getenv("NEMESIS_HOUSEKEEPING_TEST_POSTGRES_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="NEMESIS_HOUSEKEEPING_TEST_POSTGRES_DSN not set")

NOW = datetime.now(UTC)


@pytest_asyncio.fixture
async def pool(monkeypatch):
    pool = await asyncpg.create_pool(DSN, min_size=1, max_size=2)
    async with pool.acquire() as conn:
        await conn.execute("TRUNCATE dpapi.masterkeys, dpapi.domain_backup_keys, dpapi.system_credentials")
        await conn.execute("DELETE FROM files_enriched WHERE project LIKE 'hk-test-%'")
        await conn.execute("DELETE FROM files WHERE project LIKE 'hk-test-%'")
    monkeypatch.setattr(hk, "db_pool", pool)
    yield pool
    await pool.close()


async def add_backup_key(pool, project: str, updated_at: datetime) -> None:
    async with pool.acquire() as conn:
        await conn.execute(
            "INSERT INTO dpapi.domain_backup_keys (project, guid, key_data, created_at, updated_at) "
            "VALUES ($1, $2, $3, $4, $4)",
            project,
            str(uuid.uuid4()),
            b"key",
            updated_at,
        )


async def add_file(pool, project: str, expiration: datetime) -> None:
    async with pool.acquire() as conn:
        await conn.execute(
            "INSERT INTO files (object_id, agent_id, source, project, timestamp, expiration, path) "
            "VALUES ($1, 'agent', 'host://test', $2, $3, $4, '/x')",
            uuid.uuid4(),
            project,
            NOW - timedelta(days=200),
            expiration,
        )


async def projects_with_keys(pool) -> set[str]:
    async with pool.acquire() as conn:
        rows = await conn.fetch("SELECT project FROM dpapi.domain_backup_keys")
    return {r["project"] for r in rows}


@pytest.mark.asyncio
async def test_keys_follow_their_projects_files(pool):
    # Submitted before any file was uploaded: kept
    await add_backup_key(pool, "hk-test-keys-first", NOW - timedelta(minutes=10))
    # No files and untouched for longer than the default retention: deleted
    await add_backup_key(pool, "hk-test-abandoned", NOW - timedelta(days=hk.DEFAULT_EXPIRATION_DAYS + 1))
    # Every file expired: deleted
    await add_backup_key(pool, "hk-test-expired", NOW - timedelta(days=5))
    await add_file(pool, "hk-test-expired", NOW - timedelta(days=1))
    # A file still within its retention: kept, even though another expired
    await add_backup_key(pool, "hk-test-live", NOW - timedelta(days=5))
    await add_file(pool, "hk-test-live", NOW - timedelta(days=1))
    await add_file(pool, "hk-test-live", NOW + timedelta(days=30))

    assert await hk.delete_expired_dpapi_data() is True

    assert await projects_with_keys(pool) == {"hk-test-keys-first", "hk-test-live"}


@pytest.mark.asyncio
async def test_all_mode_still_deletes_everything(pool):
    await add_backup_key(pool, "hk-test-keys-first", NOW - timedelta(minutes=10))
    await add_backup_key(pool, "hk-test-live", NOW - timedelta(days=5))
    await add_file(pool, "hk-test-live", NOW + timedelta(days=30))

    assert await hk.delete_expired_dpapi_data(hk.EXPIRE_ALL) is True

    assert await projects_with_keys(pool) == set()
