"""The coordinator's side of an archive's listing: the job and its demand row, storing the worker's result, and
discarding what it may have staged."""

import asyncio
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import UUID

import pytest

with patch("common.storage.StorageS3", MagicMock()):
    import common.workflows.setup as wf_setup
    import file_enrichment.activities.archive_listing as listing
    import file_enrichment.global_vars as global_vars
    from common.models import FileEnriched, FileHashes
    from common.worker_contracts.module_run import ModuleRunInput, staged_objects_of_discarded_job

PROJECT = UUID("11111111-1111-1111-1111-111111111111")
OBJECT = UUID("22222222-2222-2222-2222-222222222222")
DEADLINE = "2026-12-16T12:02:00+00:00"
PARENT = "file_enrichment.parent"


def file(mime="application/zip") -> FileEnriched:
    return FileEnriched(
        object_id=OBJECT,
        agent_id="agent",
        source="host://ws01",
        project_id=PROJECT,
        timestamp=datetime(2026, 12, 1, tzinfo=UTC),
        path="/loot/a.zip",
        file_name="a.zip",
        size=10,
        hashes=FileHashes(md5="a" * 32, sha1="b" * 40, sha256="c" * 64),
        magic_type="Zip archive data",
        mime_type=mime,
        is_plaintext=False,
        is_container=mime == "application/zip",
    )


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setattr(wf_setup, "workflow_loop", None)
    pool = MagicMock(execute=AsyncMock(), fetchval=AsyncMock(return_value=False))
    monkeypatch.setattr(global_vars, "asyncpg_pool", pool)
    storage = MagicMock(delete_objects=AsyncMock(), download_bytes=AsyncMock(return_value=b"{}"))
    monkeypatch.setattr(global_vars, "storage", storage)
    mocks = SimpleNamespace(
        get_file_enriched_async=AsyncMock(return_value=file()),
        record_module_outcome=AsyncMock(),
        store_result=AsyncMock(),
    )
    for name, mock in vars(mocks).items():
        monkeypatch.setattr(listing, name, mock)
    return SimpleNamespace(pool=pool, storage=storage, **vars(mocks))


async def run(activity, data):
    wf_setup.workflow_loop = asyncio.get_running_loop()
    return await activity()(SimpleNamespace(workflow_id=PARENT + ":listing"), data)


async def prepared(env) -> dict:
    return await run(listing.prepare_archive_listing, {"object_id": str(OBJECT), "deadline": DEADLINE})


def manifest(job: dict, outcome: str, **entry) -> dict:
    parsed = ModuleRunInput.model_validate(job)
    return {
        "job_id": str(parsed.job.job_id),
        "project_id": str(PROJECT),
        "object_id": str(OBJECT),
        "entries": [{"module_name": "container_analyzer", "outcome": outcome, **entry}],
    }


@pytest.mark.asyncio
async def test_a_listing_job_registers_demand_for_the_worker_first(env):
    job = await prepared(env)
    parsed = ModuleRunInput.model_validate(job)
    assert parsed.modules == ["container_analyzer"] and parsed.job.activity == "worker_list_archive"
    sql, request_id, project_id, expires = env.pool.execute.await_args.args
    assert "INSERT INTO archive_worker_requests" in sql
    assert (request_id, project_id) == (parsed.job.job_id, PROJECT)
    assert expires == datetime.fromisoformat(DEADLINE) + listing.DEMAND_SLACK


@pytest.mark.asyncio
async def test_a_file_that_is_not_an_archive_gets_no_job(env):
    env.get_file_enriched_async.return_value = file(mime="text/plain")
    assert await prepared(env) is None
    env.pool.execute.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_listing_is_stored_as_the_container_modules_result(env, monkeypatch):
    job = await prepared(env)
    staged = MagicMock()
    staged.to_enrichment_result.return_value = "result"
    monkeypatch.setattr(listing, "parse_staged_module_result", lambda *a: staged)
    data = {"job": job, "manifest": manifest(job, "succeeded", result_bytes=2), "parent_workflow_id": PARENT}
    assert await run(listing.store_archive_listing, data) == {"status": "stored"}
    assert env.store_result.await_args.args[2:5] == (OBJECT, "container", "result")
    env.record_module_outcome.assert_awaited_once_with(PARENT, "container", success=["container"])
    # The demand row is removed once the listing is stored
    assert "DELETE FROM archive_worker_requests" in env.pool.execute.await_args.args[0]


@pytest.mark.asyncio
async def test_a_failed_listing_is_recorded_without_the_workers_text(env):
    job = await prepared(env)
    data = {"job": job, "manifest": manifest(job, "failed", error="/secret/path"), "parent_workflow_id": PARENT}
    assert await run(listing.store_archive_listing, data) == {"status": "failed"}
    env.record_module_outcome.assert_awaited_once_with(PARENT, "container", failure=["container:failed"])
    env.store_result.assert_not_awaited()


@pytest.mark.asyncio
async def test_refused_output_deletes_everything_the_job_may_have_staged(env):
    job = await prepared(env)
    bad = manifest(job, "succeeded") | {"object_id": str(PROJECT)}
    data = {"job": job, "manifest": bad, "parent_workflow_id": PARENT}
    assert await run(listing.store_archive_listing, data) == {"status": "violation"}
    parsed = ModuleRunInput.model_validate(job)
    assert env.storage.delete_objects.await_args.args[0] == staged_objects_of_discarded_job(parsed)
    assert env.record_module_outcome.await_args.kwargs == {"failure": ["container:output refused"]}


@pytest.mark.asyncio
async def test_discarding_a_listing_deletes_and_records_the_reason(env):
    job = await prepared(env)
    env.storage.delete_objects.side_effect = RuntimeError("storage away")  # best effort
    data = {"job": job, "parent_workflow_id": PARENT, "reason": "timed out waiting for the archive worker"}
    await run(listing.discard_archive_listing, data)
    assert env.record_module_outcome.await_args.kwargs == {
        "failure": ["container:timed out waiting for the archive worker"]
    }
    assert "DELETE FROM archive_worker_requests" in env.pool.execute.await_args.args[0]


@pytest.mark.asyncio
@pytest.mark.parametrize("recorded_before", [False, True])
async def test_abandoning_a_listing_ends_the_child_and_records_the_failure_once(env, monkeypatch, recorded_before):
    client = MagicMock(terminate_workflow=AsyncMock(side_effect=RuntimeError("already purged")))  # tolerated
    monkeypatch.setattr(global_vars, "async_workflow_client", client)
    env.pool.fetchval = AsyncMock(return_value=recorded_before)
    child = PARENT + ":archive_listing"
    await run(listing.abandon_archive_listing, {"listing_instance_id": child, "parent_workflow_id": PARENT})
    client.terminate_workflow.assert_awaited_once_with(child)
    if recorded_before:
        env.record_module_outcome.assert_not_awaited()
    else:
        assert env.record_module_outcome.await_args.kwargs == {
            "failure": ["container:timed out waiting for the archive worker"]
        }


@pytest.mark.asyncio
async def test_discarding_a_listing_again_does_not_record_its_failure_twice(env):
    job = await prepared(env)
    env.pool.fetchval = AsyncMock(return_value=True)
    await run(listing.discard_archive_listing, {"job": job, "parent_workflow_id": PARENT, "reason": "failed"})
    env.record_module_outcome.assert_not_awaited()
