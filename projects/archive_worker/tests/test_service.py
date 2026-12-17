"""The worker's service surface: admission, the interactive ZIP routes, the listing module run and the registered
activities, against the in-memory store."""

import asyncio
import base64
import threading
import time
import zipfile
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock

import httpx
import pytest
from archive_worker import activities, listing, zipread
from archive_worker.admission import Admission, Busy
from archive_worker.listing import LISTING_MODULE
from archive_worker.routes import zip as zip_routes
from archive_worker.service import WorkerService
from archive_worker.settings import Settings
from common.models import FileEnriched, FileHashes
from common.worker_contracts.archive import ArchiveBatchOutput, ArchiveCallError, ZipListResponse, ZipReadResponse
from common.worker_contracts.identity import WorkerActivity, module_result_object_id, progress_object_id
from common.worker_contracts.jobs import JobEnvelope
from common.worker_contracts.module_run import (
    ModuleEntry,
    ModuleOutcome,
    ModuleRunInput,
    ModuleRunManifest,
    ModuleRunProgress,
    parse_staged_module_result,
    validate_module_run_manifest,
)
from common.workflows.setup import set_workflow_runtime_loop, wf_runtime
from conftest import ARCHIVE, FAR, PROJECT, make_job
from fastapi import FastAPI
from images import build_7z, build_tar, build_zip

TOKEN = "sidecar-token"


def service_for(store, tmp_path, **settings) -> WorkerService:
    values = {"scratch_dir": str(tmp_path / "scratch"), "claims_dir": str(tmp_path)} | settings
    config = Settings(**values)
    admission = Admission(
        config.archive_batch_slots, config.archive_interactive_slots, config.archive_interactive_wait_seconds
    )
    return WorkerService(store, config, admission)


# Admission


@pytest.mark.asyncio
async def test_an_interactive_read_is_served_while_every_batch_slot_is_busy():
    admission = Admission(batch_slots=2, interactive_slots=1, interactive_wait_seconds=1)
    release = threading.Event()
    batches = [asyncio.create_task(admission.run_batch(release.wait, 10)) for _ in range(3)]
    await asyncio.sleep(0.05)
    assert admission.batches_running == 2  # the third waits for a slot
    assert await admission.run_interactive(lambda: "read") == "read"
    release.set()
    assert await asyncio.gather(*batches) == [True, True, True]
    admission.shutdown()


@pytest.mark.asyncio
async def test_an_interactive_read_waits_only_until_its_deadline():
    admission = Admission(batch_slots=1, interactive_slots=1, interactive_wait_seconds=0.1)
    release = threading.Event()
    first = asyncio.create_task(admission.run_interactive(release.wait, 10))
    await asyncio.sleep(0.02)
    started = time.monotonic()
    with pytest.raises(Busy):
        await admission.run_interactive(lambda: "late")
    assert time.monotonic() - started < 1
    # A cancelled caller doesn't free the slot while its thread still runs
    first.cancel()
    with pytest.raises(Busy):
        await admission.run_interactive(lambda: "late")
    release.set()
    await asyncio.sleep(0.05)
    assert await admission.run_interactive(lambda: "now") == "now"
    admission.shutdown()


@pytest.mark.asyncio
async def test_a_failing_call_gives_its_slot_back():
    admission = Admission(batch_slots=1, interactive_slots=1, interactive_wait_seconds=0.1)

    def boom():
        raise ValueError("parser failed")

    for _ in range(3):
        with pytest.raises(ValueError):
            await admission.run_batch(boom)
        with pytest.raises(ValueError):
            await admission.run_interactive(boom)
    assert admission.batches_running == 0
    admission.shutdown()


# Interactive ZIP routes


@pytest.fixture
def zip_client(store, tmp_path, monkeypatch):
    monkeypatch.setenv("APP_API_TOKEN", TOKEN)
    app = FastAPI()
    app.include_router(zip_routes.router)
    app.state.service = service_for(store, tmp_path)
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://worker")


async def post(client, path, body, token: str | None = TOKEN):
    headers = {"dapr-api-token": token} if token else {}
    request = {"project_id": str(PROJECT), "object_id": str(ARCHIVE)} | body
    return await client.post(f"/internal/zip/{path}", json=request, headers=headers)


@pytest.mark.asyncio
async def test_zip_routes_admit_only_the_sidecar(zip_client, store):
    store.add(build_zip([("a.txt", b"a")]))
    assert (await post(zip_client, "list", {}, token=None)).status_code == 401
    assert (await post(zip_client, "list", {}, token="wrong")).status_code == 401
    assert (await post(zip_client, "list", {})).status_code == 200


@pytest.mark.asyncio
async def test_zip_list_pages(zip_client, store):
    store.add(build_zip([(f"f{i}.txt", b"x" * i) for i in range(5)] + [("d/", b"")]))
    first = ZipListResponse.model_validate((await post(zip_client, "list", {"limit": 4})).json())
    assert first.total_members == 6 and [e.path for e in first.entries] == ["f0.txt", "f1.txt", "f2.txt", "f3.txt"]
    assert first.next_offset == 4
    rest = ZipListResponse.model_validate((await post(zip_client, "list", {"offset": 4})).json())
    assert [e.path for e in rest.entries] == ["f4.txt", "d/"] and rest.next_offset is None
    assert rest.entries[0].size == 4
    gone = await post(zip_client, "list", {"offset": 7})
    assert gone.status_code == 416 and ArchiveCallError.model_validate(gone.json()).code == "out_of_range"


@pytest.mark.asyncio
async def test_zip_read_is_bounded(zip_client, store):
    body = bytes(range(256)) * 40
    with pytest.warns(UserWarning, match="Duplicate name"):
        store.add(build_zip([("data.bin", b"old"), ("data.bin", body)]))
    response = await post(zip_client, "read", {"member": "data.bin", "offset": 100, "length": 50})
    read = ZipReadResponse.model_validate(response.json())
    assert read.data == body[100:150] and read.member_size == len(body) == read.declared_size
    assert read.same_name_count == 2 and read.offset == 100
    assert base64.b64decode(response.json()["data"]) == body[100:150]
    end = ZipReadResponse.model_validate(
        (await post(zip_client, "read", {"member": "data.bin", "offset": len(body)})).json()
    )
    assert end.data == b""
    past = await post(zip_client, "read", {"member": "data.bin", "offset": len(body) + 1})
    assert past.status_code == 416 and past.json()["code"] == "out_of_range"
    # Longer than one read may be is refused by the contract
    assert (await post(zip_client, "read", {"member": "data.bin", "length": 10**9})).status_code == 422


@pytest.mark.asyncio
async def test_zip_read_stops_scanning_a_member_at_its_bound(zip_client, store, monkeypatch):
    monkeypatch.setattr(zipread, "MAX_MEMBER_SCAN_BYTES", 1000)
    store.add(build_zip([("big.bin", b"z" * 50_000)]))
    # Only the first MAX_MEMBER_SCAN_BYTES of a member are ever decompressed
    response = await post(zip_client, "read", {"member": "big.bin", "offset": 40_000, "length": 10})
    assert response.status_code == 416
    ok = ZipReadResponse.model_validate((await post(zip_client, "read", {"member": "big.bin", "length": 10})).json())
    assert ok.data == b"z" * 10 and ok.member_size <= 1000 < ok.declared_size


@pytest.mark.asyncio
async def test_zip_route_refusals(zip_client, store):
    store.add(b"plain text, not a zip")
    response = await post(zip_client, "list", {})
    assert response.status_code == 422 and ArchiveCallError.model_validate(response.json()).code == "not_a_zip"

    secret = zipfile.ZipInfo("secret.txt")
    data = bytearray(build_zip([("secret.txt", b"s")]))
    central = data.rfind(b"PK\x01\x02")
    data[central + 8] |= 0x1
    store.add(bytes(data))
    response = await post(zip_client, "read", {"member": secret.filename})
    assert response.status_code == 422 and response.json()["code"] == "encrypted"
    response = await post(zip_client, "read", {"member": "missing.txt"})
    assert response.status_code == 404 and response.json()["code"] == "not_found"

    store.objects.clear()
    response = await post(zip_client, "list", {})
    assert response.status_code == 404 and response.json()["code"] == "not_found"


def refusal(response: httpx.Response) -> dict:
    """The refusal's body, checked against the contract (no text: a code and typed facts)."""
    body = response.json()
    ArchiveCallError.model_validate(body)
    return body


@pytest.mark.asyncio
async def test_zip_refusals_carry_the_numbers_web_api_words_its_message_from(store, tmp_path, monkeypatch):
    monkeypatch.setenv("APP_API_TOKEN", TOKEN)
    app = FastAPI()
    app.include_router(zip_routes.router)
    app.state.service = service_for(store, tmp_path, zip_max_archive_bytes=100, zip_call_seconds=12.5)
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://worker")
    store.add(build_zip([(f"f{i}.txt", b"x" * 50) for i in range(3)]))
    response = await post(client, "list", {})
    assert response.status_code == 413
    assert refusal(response) == {"code": "too_large", "reason": "archive_bytes", "max_archive_bytes": 100}

    app.state.service = service_for(store, tmp_path, zip_call_seconds=12.5)
    monkeypatch.setattr(zipread, "MAX_MEMBERS", 2)
    directory = refusal(await post(client, "list", {}))
    assert directory["code"] == "too_large" and directory["reason"] == "directory" and directory["members"] == 3
    assert 0 < directory["directory_bytes"] < 1000
    monkeypatch.setattr(zipread, "MAX_MEMBERS", 100)
    monkeypatch.setattr(zipread, "MAX_FETCH_BYTES", 10)
    assert refusal(await post(client, "list", {})) == {"code": "too_large", "reason": "fetch_bytes"}
    monkeypatch.undo()
    monkeypatch.setenv("APP_API_TOKEN", TOKEN)

    # The deadline passes before the first fetch: the call's limit, rounded up, is reported
    clock = iter([0.0, 100.0, 100.0, 100.0])
    monkeypatch.setattr(zipread, "now", lambda: next(clock, 100.0))
    response = await post(client, "list", {})
    assert response.status_code == 504 and refusal(response) == {"code": "timed_out", "call_seconds": 13}


@pytest.mark.asyncio
async def test_unsupported_members_say_which_kind(zip_client, store):
    data = bytearray(build_zip([("dir/", b""), ("odd.bin", b"payload")]))
    central = data.rfind(b"PK\x01\x02")
    data[central + 10 : central + 12] = (99).to_bytes(2, "little")  # an AES-style method number zipfile can't read
    store.add(bytes(data))
    response = await post(zip_client, "read", {"member": "dir/"})
    assert response.status_code == 422 and refusal(response) == {"code": "unsupported", "reason": "directory_member"}
    response = await post(zip_client, "read", {"member": "odd.bin"})
    assert refusal(response) == {"code": "unsupported", "reason": "compression_method", "method": 99}


@pytest.mark.asyncio
async def test_zip_routes_answer_busy_when_the_interactive_slot_stays_taken(store, tmp_path, monkeypatch):
    monkeypatch.setenv("APP_API_TOKEN", TOKEN)
    app = FastAPI()
    app.include_router(zip_routes.router)
    service = service_for(store, tmp_path, archive_interactive_wait_seconds=0.05)
    app.state.service = service
    store.add(build_zip([("a.txt", b"a")]))
    release = threading.Event()
    holder = asyncio.create_task(service.admission.run_interactive(release.wait, 10))
    await asyncio.sleep(0.02)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://worker") as client:
        response = await post(client, "list", {})
    assert response.status_code == 503 and response.json()["code"] == "busy"
    release.set()
    await holder


# Listing (LIST_ARCHIVE)


def listing_job(mime: str = "application/zip", deadline: datetime = FAR) -> ModuleRunInput:
    job = JobEnvelope.create(
        workflow_id="file.wf",
        activity=WorkerActivity.LIST_ARCHIVE,
        project_id=PROJECT,
        object_id=ARCHIVE,
        deadline=deadline,
    )
    file = FileEnriched(
        object_id=ARCHIVE,
        agent_id="agent",
        source="host://ws01",
        project_id=PROJECT,
        timestamp=datetime(2026, 12, 1, tzinfo=UTC),
        path="/C:/case/evidence.zip",
        file_name="evidence.zip",
        size=10,
        hashes=FileHashes(md5="a" * 32, sha1="b" * 40, sha256="c" * 64),
        magic_type="Zip archive data",
        mime_type=mime,
        is_plaintext=False,
        is_container=True,
    )
    return ModuleRunInput(job=job, file=file, modules=[LISTING_MODULE])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "archive",
    [
        build_zip([("repo/.git/config", b"[core]"), ("a|b\n.txt", b"x" * 2048)]),
        build_7z([("repo/.git/config", b"[core]"), ("a|b\n.txt", b"x" * 2048)]),
        build_tar([("repo/.git/config", b"[core]"), ("a|b\n.txt", b"x" * 2048)], mode="w:gz"),
    ],
    ids=["zip", "7z", "tar.gz"],
)
async def test_a_listing_stages_the_report_as_a_transform(store, tmp_path, archive):
    store.add(archive)
    job = listing_job()
    manifest = await service_for(store, tmp_path).list_archive(job)
    validate_module_run_manifest(job, manifest)
    [entry] = manifest.entries
    assert entry.outcome == ModuleOutcome.SUCCEEDED
    result = parse_staged_module_result(job, entry, store.get(module_result_object_id(job.job.job_id, LISTING_MODULE)))
    [transform] = result.transforms
    report = store.get(transform.object_id).decode()
    assert "- Total files: 2" in report and "Contains 1 .git repos" in report
    assert "| a\\|b\\n.txt | 2.00 KB |" in report  # names can't break the table
    progress = ModuleRunProgress.model_validate_json(store.get(progress_object_id(job.job.job_id)))
    assert progress.entries[0].outcome == ModuleOutcome.SUCCEEDED


@pytest.mark.asyncio
async def test_a_listing_retried_after_a_crash_is_not_run_again(store, tmp_path):
    store.add(build_zip([("a.txt", b"a")]))
    job = listing_job()
    started = ModuleRunProgress(job_id=job.job.job_id).record(
        ModuleEntry(module_name=LISTING_MODULE, outcome=ModuleOutcome.STARTED)
    )
    store.add(started.model_dump_json().encode(), object_id=progress_object_id(job.job.job_id))
    manifest = await service_for(store, tmp_path).list_archive(job)
    validate_module_run_manifest(job, manifest)
    assert manifest.entries[0].outcome == ModuleOutcome.INTERRUPTED
    assert (PROJECT, module_result_object_id(job.job.job_id, LISTING_MODULE)) not in store.objects


@pytest.mark.asyncio
async def test_listing_outcomes_other_than_success(store, tmp_path):
    service = service_for(store, tmp_path)
    store.add(b"no archive here")
    job = listing_job()
    assert (await service.list_archive(job)).entries[0].outcome == ModuleOutcome.NO_RESULT

    store.objects.clear()
    store.add(b"no archive here")
    job = listing_job(mime="text/plain")
    assert (await service.list_archive(job)).entries[0].outcome == ModuleOutcome.NOT_APPLICABLE

    store.objects.clear()
    store.add(build_zip([("a.txt", b"a")]))
    late = listing_job(deadline=datetime.now(UTC) - timedelta(seconds=1))
    manifest = await service.list_archive(late)
    validate_module_run_manifest(late, manifest)
    assert manifest.entries[0].outcome == ModuleOutcome.NOT_STARTED

    store.objects.clear()
    damaged = build_zip([("a.txt", b"a")]).replace(b"PK\x01\x02", b"PK\x09\x09")  # its directory is gone
    store.add(damaged)
    manifest = await service.list_archive(listing_job())
    validate_module_run_manifest(listing_job(), manifest)
    assert manifest.entries[0].outcome == ModuleOutcome.FAILED


def test_a_listing_table_is_bounded_but_its_summary_counts_everything(monkeypatch):
    monkeypatch.setattr(listing, "MAX_LISTED", 3)
    report = listing.render_listing("big.zip", ((f"f{i}", i) for i in range(10)))
    assert "- Total files: 10" in report and "shows 3 of the 10 members" in report
    assert report.count("\n| f") == 3


# Activities


@pytest.mark.asyncio
async def test_the_activities_are_registered_and_run_on_the_app_loop(store, tmp_path):
    registry = wf_runtime._WorkflowRuntime__worker._registry  # noqa: SLF001 - the SDK has no public listing
    assert {WorkerActivity.EXTRACT_ARCHIVE_BATCH.value, WorkerActivity.LIST_ARCHIVE.value} <= set(registry.activities)
    assert not registry.orchestrators

    ctx = MagicMock()
    set_workflow_runtime_loop(asyncio.get_running_loop())
    activities.set_service(service_for(store, tmp_path))
    try:
        store.add(build_zip([("a.txt", b"a")]))
        job = make_job()
        raw = await registry.activities[WorkerActivity.EXTRACT_ARCHIVE_BATCH.value](ctx, job.model_dump(mode="json"))
        out = ArchiveBatchOutput.model_validate(raw)
        assert [m.member_path for m in out.members] == ["a.txt"]

        listing = listing_job()
        raw = await registry.activities[WorkerActivity.LIST_ARCHIVE.value](ctx, listing.model_dump(mode="json"))
        validate_module_run_manifest(listing, ModuleRunManifest.model_validate(raw))
    finally:
        activities.set_service(None)
    with pytest.raises(RuntimeError, match="not initialized"):
        await registry.activities[WorkerActivity.EXTRACT_ARCHIVE_BATCH.value](ctx, make_job().model_dump(mode="json"))


@pytest.mark.asyncio
async def test_a_cancelled_batch_activity_stops_its_thread(store, tmp_path):
    service = service_for(store, tmp_path)
    store.add(build_zip([(f"m{i}", b"x" * 10) for i in range(50)]))
    gate = threading.Event()
    real_put = store.put_file

    async def slow_put(project_id, object_id, path):
        await asyncio.to_thread(gate.wait, 5)
        await real_put(project_id, object_id, path)

    store.put_file = slow_put
    task = asyncio.create_task(service.extract_batch(make_job()))
    await asyncio.sleep(0.1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    gate.set()
    for _ in range(100):
        if service.admission.batches_running == 0:
            break
        await asyncio.sleep(0.05)
    assert service.admission.batches_running == 0
    assert len(store.puts) < 50
    service.admission.shutdown()
