"""The worker's smaller parts: filters, ranged reads, cursors, member names, scratch, claims, the storage adapter,
settings, the health route, and the promise that nothing in the worker loads a database driver."""

import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import UUID

import httpx
import pytest
from archive_worker.cursor import CursorError, CursorState, decode_cursor
from archive_worker.filters import FilterTimeout, MemberFilter
from archive_worker.members import member_times_and_security, normalize_member_path, unsafe_path_reason
from archive_worker.ranged import RangedFile
from archive_worker.routes import health
from archive_worker.scratch import job_scratch, wipe_scratch
from archive_worker.settings import Settings
from archive_worker.source import ClaimNotFound, claim_path
from archive_worker.store import ObjectMissing, S3ObjectStore
from common.models2.api import FileFilters
from common.object_keys import NoObjectKeyError, StaticKeyring
from common.storage import StorageS3
from common.worker_contracts.archive import ArchiveFormat
from fastapi import FastAPI
from minio.error import S3Error

PROJECT = UUID("a0000000-0000-4000-8000-000000000001")
OBJECT = UUID("b0000000-0000-4000-8000-000000000002")


# Filters


def test_glob_filters_keep_what_today_keeps():
    assert MemberFilter(None).keeps("anything")
    assert MemberFilter(FileFilters()).keeps("anything")
    only_include = MemberFilter(FileFilters(include=["*.docx"]))
    assert only_include.keeps("a/b/report.docx") and not only_include.keeps("a/b/report.pdf")
    only_exclude = MemberFilter(FileFilters(exclude=["*.tmp"]))
    assert only_exclude.keeps("a.docx") and not only_exclude.keeps("x/a.tmp")
    both = MemberFilter(FileFilters(include=["keep.tmp"], exclude=["*.tmp"]))
    assert both.keeps("dir/keep.tmp") and not both.keeps("dir/drop.tmp") and both.keeps("other.bin")
    assert only_include.keeps("dir\\report.docx")  # Windows separators match like "/"


def test_regex_filters_search_case_insensitively():
    keep = MemberFilter(FileFilters(include=[r"\.DOCX$"], pattern_type="regex"))
    assert keep.keeps("a/report.docx") and not keep.keeps("a/report.docx.bak")


def test_a_backtracking_regex_runs_out_of_time_instead_of_hanging():
    # The regex module defuses many classic patterns; this one still backtracks exponentially in it
    member_filter = MemberFilter(FileFilters(include=[r"^(a|aa)+$"], pattern_type="regex"), match_seconds=0.05)
    started = time.monotonic()
    with pytest.raises(FilterTimeout):
        member_filter.keeps("a" * 60 + "!")
    assert time.monotonic() - started < 2


# Ranged reads


def test_ranged_file_reads_in_aligned_cached_blocks():
    data = bytes(range(256)) * 100
    calls: list[tuple[int, int]] = []

    def fetch(offset: int, length: int) -> bytes:
        calls.append((offset, length))
        return data[offset : offset + length]

    file = RangedFile(len(data), fetch, block_bytes=1000, cached_blocks=2)
    file.seek(1500)
    assert file.read(1000) == data[1500:2500]
    assert calls == [(1000, 1000), (2000, 1000)]
    file.seek(1600)
    assert file.read(10) == data[1600:1610] and len(calls) == 2  # cached
    file.seek(-5, 2)
    assert file.read() == data[-5:] and file.tell() == len(data)
    assert file.read(10) == b""
    assert file.fetched == sum(length for _, length in calls)
    with pytest.raises(OSError):
        file.seek(-1)
    with pytest.raises(ValueError):
        RangedFile(10, fetch, block_bytes=0)


def test_a_short_fetch_gives_a_short_read_not_shifted_data():
    file = RangedFile(100, lambda offset, length: bytes([offset]) * (length - 1), block_bytes=10)
    assert file.read(25) == bytes([0]) * 9  # the parser sees the object end early and reports it damaged


# Cursors


def test_cursor_round_trip_and_refusals():
    state = CursorState(f=ArchiveFormat.TAR, p=[512, 1], m=3, b=99)
    assert decode_cursor(state.encode()) == state
    for bad in ["", "not json", '{"v":2,"f":"zip","p":0,"m":0,"b":0}', '{"v":1,"f":"zip","p":0,"m":0,"b":0,"x":1}']:
        with pytest.raises(CursorError):
            decode_cursor(bad)
    with pytest.raises(CursorError):
        CursorState(f=ArchiveFormat.ZIP, p="x" * 2000, m=0, b=0).encode()


# Member names and details


@pytest.mark.parametrize(
    "name",
    ["", "a\x00b", "/etc/passwd", "\\\\server\\share\\x", "C:\\x", "c:x", "../x", "a/../../x", "a/" + "x" * 256],
)
def test_unsafe_member_names(name):
    assert unsafe_path_reason(name) is not None


@pytest.mark.parametrize("name", ["a.txt", "dir/sub/b.bin", "dir\\win.txt", "..hidden", "a..b/c"])
def test_safe_member_names(name):
    assert unsafe_path_reason(name) is None


def test_member_names_and_details_are_normalized():
    assert normalize_member_path("./dir\\a.txt") == "dir/a.txt"
    when = datetime(2026, 1, 2, tzinfo=UTC)
    details = {
        "modification_time": when,
        "access_time": "not a time",
        "security_info": {"owner": "o\x00" * 5000, "group": "g", "mode": 0o1777777},
    }
    fields = member_times_and_security(details)
    assert fields["modification_time"] == when and "access_time" not in fields
    security = fields["security_info"]
    assert security.owner == "o" * 1000 and security.group == "g" and security.mode == 0o177777
    assert member_times_and_security({"security_info": {}}) == {}


# Scratch and claims


def test_scratch_is_wiped_at_start_and_per_job(tmp_path):
    root = tmp_path / "scratch"
    (root / "old-job").mkdir(parents=True)
    (root / "old-job" / "member").write_bytes(b"x")
    (root / "stray").write_bytes(b"x")
    assert wipe_scratch(root) == 2 and list(root.iterdir()) == []
    with job_scratch(root, PROJECT, OBJECT) as path:
        (path / "m").write_bytes(b"x")
        assert path.stat().st_mode & 0o777 == 0o700
    assert not path.exists()
    with pytest.raises(RuntimeError), job_scratch(root, PROJECT, OBJECT) as path:
        raise RuntimeError
    assert not path.exists()


def test_a_claim_must_be_a_regular_file_under_the_claims_folder(tmp_path):
    claims = tmp_path / "claims"
    (claims / "imp").mkdir(parents=True)
    (claims / "imp" / "a.zip").write_bytes(b"x")
    (tmp_path / "outside.zip").write_bytes(b"x")
    (claims / "imp" / "escape.zip").symlink_to(tmp_path / "outside.zip")
    assert claim_path(claims, "imp/a.zip") == (claims / "imp" / "a.zip").resolve()
    for bad in ["imp/missing.zip", "imp", "../outside.zip", "imp/escape.zip", "/etc/passwd"]:
        with pytest.raises(ClaimNotFound):
            claim_path(claims, bad)


# The storage adapter


def s3_error(code: str) -> S3Error:
    return S3Error(MagicMock(), code, "message", "resource", "request-id", "host-id")


@pytest.fixture
def s3(tmp_path, monkeypatch):
    monkeypatch.setenv("S3_BUCKET", "files")
    storage = StorageS3(data_download_dir=str(tmp_path), minio_client=MagicMock(), keyring=StaticKeyring())
    return S3ObjectStore(storage), storage.minio_client


@pytest.mark.asyncio
async def test_the_adapter_reads_and_writes_at_the_given_ids(s3, tmp_path):
    store, minio = s3
    minio.stat_object.return_value = SimpleNamespace(size=42)
    assert await store.size(PROJECT, OBJECT) == 42
    path = tmp_path / "member"
    path.write_bytes(b"data")
    await store.put_file(PROJECT, OBJECT, str(path))
    await store.put_bytes(PROJECT, OBJECT, b"data")
    assert minio.fput_object.call_args.kwargs["object_name"] == f"{PROJECT}/{OBJECT}"
    assert minio.put_object.call_args.kwargs["object_name"] == f"{PROJECT}/{OBJECT}"
    assert await store.read_range(PROJECT, OBJECT, 0, 0) == b""


@pytest.mark.asyncio
async def test_the_adapter_says_missing_for_a_missing_object_or_key(s3):
    store, minio = s3
    minio.stat_object.side_effect = s3_error("NoSuchKey")
    with pytest.raises(ObjectMissing):
        await store.size(PROJECT, OBJECT)
    assert await store.read_small(PROJECT, OBJECT, 10) is None
    minio.stat_object.side_effect = s3_error("AccessDenied")
    with pytest.raises(S3Error):
        await store.size(PROJECT, OBJECT)
    minio.stat_object.side_effect = None
    minio.stat_object.return_value = SimpleNamespace(size=11)
    with pytest.raises(ValueError):
        await store.read_small(PROJECT, OBJECT, 10)


@pytest.mark.asyncio
async def test_the_adapter_says_missing_when_the_project_has_no_key(s3, monkeypatch):
    store, _ = s3

    async def no_key(*args, **kwargs):
        raise NoObjectKeyError(PROJECT)

    monkeypatch.setattr(store._storage, "get_object_stats", no_key)  # noqa: SLF001
    with pytest.raises(ObjectMissing):
        await store.size(PROJECT, OBJECT)


# Settings and the app


def test_settings_defaults_and_bounds():
    settings = Settings()
    assert (settings.archive_batch_slots, settings.archive_interactive_slots) == (3, 1)
    assert settings.archive_interactive_wait_seconds == 5.0
    with pytest.raises(ValueError):
        Settings(archive_batch_slots=0)
    with pytest.raises(ValueError):
        Settings(archive_interactive_wait_seconds=60)


@pytest.mark.asyncio
async def test_health_answers_once_the_service_is_up():
    app = FastAPI()
    app.include_router(health.router)
    app.state.service = None
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://worker") as client:
        assert (await client.get("/healthz")).status_code == 503
        app.state.service = object()
        assert (await client.get("/healthz")).json() == {"status": "healthy"}


def test_the_worker_loads_no_database_driver_and_hosts_no_workflow():
    script = (
        "import sys\n"
        "from archive_worker.main import app\n"
        "from common.auth.deps import unprotected_routes\n"
        "from common.workflows.setup import wf_runtime\n"
        "loaded = sorted(m for m in sys.modules if m.split('.')[0] in {'asyncpg', 'psycopg', 'psycopg2', 'psycopg_pool'})\n"
        "assert not loaded, loaded\n"
        "assert unprotected_routes(app) == [], unprotected_routes(app)\n"
        "registry = wf_runtime._WorkflowRuntime__worker._registry\n"
        "assert not registry.orchestrators, registry.orchestrators\n"
    )
    env = {"S3_ACCESS_KEY": "x", "S3_SECRET_KEY": "y", "PATH": "/usr/bin:/bin", "HOME": str(Path.home())}
    result = subprocess.run(
        [sys.executable, "-c", script], check=False, capture_output=True, text=True, env=env, timeout=120
    )
    assert result.returncode == 0, result.stderr[-2000:]
