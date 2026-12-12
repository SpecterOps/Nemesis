"""Over-long suffixes and file names don't fail the files_enriched insert (audit #78)."""

import asyncio
import hashlib
import os
import re
import threading
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest
from common import data_issues
from common.workflows import setup as wf_setup

with patch("common.storage.StorageS3", MagicMock()):
    from file_enrichment import global_vars
    from file_enrichment.activities import basic_analysis
    from file_enrichment.activities.basic_analysis import process_basic_analysis


def test_long_suffix_enriches_with_no_extension(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(data_issues, "logger", type("L", (), {"warning": lambda self, e, **kw: calls.append(kw)})())
    sample = tmp_path / "sample"
    sample.write_text("hello world\n")
    object_id = str(uuid4())
    path = "C:/loot/report." + "x" * 80
    result = process_basic_analysis(str(sample), {"object_id": object_id, "path": path})
    assert result["extension"] == ""
    assert result["file_name"] == "report." + "x" * 80
    assert result["hashes"]["sha256"]
    assert calls and calls[0]["kind"] == "extension_too_long" and calls[0]["object_id"] == object_id


def test_normal_extension_kept(tmp_path):
    sample = tmp_path / "sample"
    sample.write_text("hello\n")
    assert process_basic_analysis(str(sample), {"object_id": str(uuid4()), "path": "/a/b.txt"})["extension"] == ".txt"


# --- long file names (audit #78) ---

SCHEMAS = [
    Path(__file__).resolve().parents[3] / "infra/postgres/01-schema.sql",
    Path(__file__).resolve().parents[3] / "k8s/helm/nemesis/files/01-schema.sql",
]
PROJECT_ID = uuid4()
LONG_NAME = "n" * 300 + ".txt"  # archive members can have any name length


def test_long_file_name_is_kept_whole(tmp_path):
    sample = tmp_path / "sample"
    sample.write_text("hello\n")
    result = process_basic_analysis(str(sample), {"object_id": str(uuid4()), "path": "/zip/" + LONG_NAME})
    assert result["file_name"] == LONG_NAME


@pytest.mark.parametrize("path", SCHEMAS, ids=lambda p: p.parent.name)
def test_file_name_column_has_no_length_limit(path):
    table = re.search(r"CREATE TABLE IF NOT EXISTS files_enriched \((.*?)\n\);", path.read_text(), re.S).group(1)
    assert re.search(r"^\s*file_name TEXT NOT NULL", table, re.M)


@pytest.mark.skipif(not os.getenv("NEMESIS_TEST_POSTGRES_DSN"), reason="NEMESIS_TEST_POSTGRES_DSN not set")
@pytest.mark.asyncio
async def test_long_file_name_inserts_into_postgres():
    import asyncpg

    conn = await asyncpg.connect(os.environ["NEMESIS_TEST_POSTGRES_DSN"])
    try:
        object_id = uuid4()
        await conn.execute(
            "INSERT INTO projects (id, name) VALUES ('00000000-0000-0000-0000-0000000000f1', 'long-names')"
            " ON CONFLICT DO NOTHING"
        )
        await conn.execute(
            "INSERT INTO files_enriched (object_id, agent_id, source, project_id, timestamp, path, file_name,"
            " size, magic_type, mime_type, is_plaintext, is_container, hashes)"
            " VALUES ($1, 'a', 'host://x', '00000000-0000-0000-0000-0000000000f1', now(), $2, $3, 1, 'text', 'text/plain', true, false,"
            " '{}')",
            object_id,
            "/zip/" + LONG_NAME,
            LONG_NAME,
        )
        assert (
            await conn.fetchval("SELECT length(file_name) FROM files_enriched WHERE object_id = $1", object_id) == 304
        )
        await conn.execute("DELETE FROM files_enriched WHERE object_id = $1", object_id)
    finally:
        await conn.close()


# --- the activity ---


@pytest.fixture
def activity_env(monkeypatch, tmp_path):
    """get_basic_analysis on this loop with mocked tracking and DB, and a storage whose download is a real file."""
    sample = tmp_path / "sample.txt"
    sample.write_text("hello world\n")
    env = SimpleNamespace(downloads=[], closed=[], analysis_threads=[], fail_download=False)

    @asynccontextmanager
    async def download(object_id, *, project_id):
        assert project_id == PROJECT_ID  # the file's project: its object is stored and encrypted under it
        env.downloads.append(object_id)
        if env.fail_download:
            raise ConnectionError("s3 down")
        yield SimpleNamespace(name=str(sample))
        env.closed.append(object_id)

    def analysis(path, file_dict):
        env.analysis_threads.append(threading.current_thread())
        return process_basic_analysis(path, file_dict)

    monkeypatch.setattr(global_vars, "storage", SimpleNamespace(download=download))
    monkeypatch.setattr(global_vars, "tracking_service", SimpleNamespace(update_status=AsyncMock()))
    monkeypatch.setattr(basic_analysis, "process_basic_analysis", analysis)
    env.save = AsyncMock()
    monkeypatch.setattr(basic_analysis, "save_file_enriched_to_db", env.save)

    async def run(object_id):
        monkeypatch.setattr(wf_setup, "workflow_loop", asyncio.get_running_loop())
        ctx = SimpleNamespace(workflow_id="wf-basic")
        return await basic_analysis.get_basic_analysis()(
            ctx, {"object_id": str(object_id), "project_id": str(PROJECT_ID), "path": "/loot/a.txt"}
        )

    env.run = run
    return env


@pytest.mark.asyncio
async def test_activity_analyses_the_download_off_the_loop_and_saves(activity_env):
    object_id = uuid4()
    await activity_env.run(object_id)
    assert activity_env.downloads == [object_id] and activity_env.closed == [object_id]
    assert activity_env.analysis_threads and activity_env.analysis_threads[0] is not threading.main_thread()
    saved = activity_env.save.await_args.args[0]
    assert saved["file_name"] == "a.txt" and saved["extension"] == ".txt" and saved["size"] == 12


@pytest.mark.asyncio
async def test_activity_download_failure_raises_and_saves_nothing(activity_env):
    activity_env.fail_download = True
    with pytest.raises(ConnectionError):
        await activity_env.run(uuid4())
    activity_env.save.assert_not_awaited()
    assert activity_env.analysis_threads == []


@pytest.mark.parametrize("size", [0, 5, (1 << 20) + 7])
def test_file_hashes_match_hashlib(tmp_path, size):
    sample = tmp_path / "sample"
    data = os.urandom(size)
    sample.write_bytes(data)
    assert basic_analysis.file_hashes(str(sample)) == {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def test_file_hashes_missing_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        basic_analysis.file_hashes(str(tmp_path / "gone"))
