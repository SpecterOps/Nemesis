"""Replayed results don't duplicate enrichments, findings or alerts (audit #84), against a real Postgres.

Opt-in: NEMESIS_TEST_POSTGRES_DSN pointing at a throwaway "enrichment" database with infra/postgres/01-schema.sql
loaded (see libs/file_enrichment_modules/tests/test_chromium_upserts_keep_decrypted_postgres.py for a docker command).
"""

import os
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import asyncpg
import pytest
import pytest_asyncio
from common.models import EnrichmentResult, FileObject, Finding

with patch("common.storage.StorageS3", MagicMock()):
    import file_enrichment.activities.enrichment_modules as enrichment_modules
    import file_enrichment.activities.publish_findings as publish_findings
    import file_enrichment.global_vars as global_vars

PROJECT_ID = uuid.UUID("00000000-0000-0000-0000-0000000000f2")
DSN = os.getenv("NEMESIS_TEST_POSTGRES_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="NEMESIS_TEST_POSTGRES_DSN not set")
# The service's own login role for the code under test (NEMESIS_TEST_POSTGRES_SERVICE_DSN); the owner's when not given
SERVICE_DSN = os.getenv("NEMESIS_TEST_POSTGRES_SERVICE_DSN") or DSN


@pytest_asyncio.fixture
async def pool(monkeypatch):
    pool = await asyncpg.create_pool(DSN, min_size=1, max_size=4)
    service = await asyncpg.create_pool(SERVICE_DSN, min_size=1, max_size=4)
    monkeypatch.setattr(global_vars, "asyncpg_pool", service)
    yield pool
    await service.close()
    await pool.close()


@pytest_asyncio.fixture
async def object_id(pool):
    oid = uuid.uuid4()
    async with pool.acquire() as conn:
        await conn.execute(
            "INSERT INTO projects (id, name) VALUES ('00000000-0000-0000-0000-0000000000f2', 'dedup-test') ON CONFLICT DO NOTHING"
        )
        await conn.execute(
            "INSERT INTO files_enriched (object_id, agent_id, source, project_id, timestamp, path, file_name,"
            " size, magic_type, mime_type, is_plaintext, is_container, hashes)"
            " VALUES ($1, 'a', 'host://x', '00000000-0000-0000-0000-0000000000f2', now(), '/x/a.txt', 'a.txt', 1,"
            " 'text', 'text/plain', true, false, $2)",
            oid,
            '{"md5": "0", "sha1": "0", "sha256": "0"}',
        )
    yield oid
    async with pool.acquire() as conn:
        await conn.execute("DELETE FROM files_enriched WHERE object_id = $1", oid)


def result(object_id, *, secret: str = "hunter2", summary: str = "one") -> EnrichmentResult:
    finding = Finding(
        category="credential",
        finding_name="password_found",
        origin_type="enrichment_module",
        origin_name="test_module",
        object_id=object_id,
        severity=7,
        raw_data={"secret": secret},
        data=[FileObject(type="finding_summary", metadata={"summary": "x"})],
    )
    return EnrichmentResult(module_name="test_module", results={"summary": summary}, findings=[finding])


async def counts(pool, object_id):
    async with pool.acquire() as conn:
        return (
            await conn.fetchval("SELECT count(*) FROM enrichments WHERE object_id = $1", object_id),
            await conn.fetchval("SELECT count(*) FROM findings WHERE object_id = $1", object_id),
        )


@pytest.mark.asyncio
async def test_replayed_results_are_stored_once(pool, object_id):
    await enrichment_modules.store_enrichment_results(object_id, "test_module", result(object_id), PROJECT_ID)
    await enrichment_modules.store_enrichment_results(object_id, "test_module", result(object_id), PROJECT_ID)
    assert await counts(pool, object_id) == (1, 1)


@pytest.mark.asyncio
async def test_rerun_replaces_the_enrichment_and_adds_only_new_findings(pool, object_id):
    await enrichment_modules.store_enrichment_results(object_id, "test_module", result(object_id), PROJECT_ID)
    await enrichment_modules.store_enrichment_results(
        object_id, "test_module", result(object_id, secret="other", summary="two"), PROJECT_ID
    )
    assert await counts(pool, object_id) == (1, 2)
    async with pool.acquire() as conn:
        data = await conn.fetchval("SELECT result_data FROM enrichments WHERE object_id = $1", object_id)
    assert "two" in data


@pytest.fixture
def alert_env(monkeypatch):
    client = SimpleNamespace(publish_event=AsyncMock())
    monkeypatch.setattr(global_vars, "get_dapr_client", lambda: client)
    return client


@pytest.mark.asyncio
async def test_each_finding_is_alerted_once(pool, object_id, alert_env):
    await enrichment_modules.store_enrichment_results(object_id, "test_module", result(object_id), PROJECT_ID)
    await publish_findings.publish_alerts_for_findings(object_id)
    await publish_findings.publish_alerts_for_findings(object_id)  # replay / redelivery
    assert alert_env.publish_event.await_count == 1
    # A new finding for the same file is still alerted
    await enrichment_modules.store_enrichment_results(
        object_id, "test_module", result(object_id, secret="new"), PROJECT_ID
    )
    await publish_findings.publish_alerts_for_findings(object_id)
    assert alert_env.publish_event.await_count == 2


@pytest.mark.asyncio
async def test_a_failed_publish_is_alerted_on_retry(pool, object_id, alert_env):
    await enrichment_modules.store_enrichment_results(object_id, "test_module", result(object_id), PROJECT_ID)
    alert_env.publish_event.side_effect = [RuntimeError("dapr down"), None]
    with pytest.raises(RuntimeError):
        await publish_findings.publish_alerts_for_findings(object_id)
    await publish_findings.publish_alerts_for_findings(object_id)
    assert alert_env.publish_event.await_count == 2
    async with pool.acquire() as conn:
        assert await conn.fetchval("SELECT alerted_at IS NOT NULL FROM findings WHERE object_id = $1", object_id)
