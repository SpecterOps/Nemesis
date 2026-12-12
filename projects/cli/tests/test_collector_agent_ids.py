"""Exercise collector configuration, upload metadata, and persistent state together."""

import asyncio
import base64
import logging
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID, uuid4

import pytest
import yaml
from nemesis_cli.cobaltstrike_connector import cobaltstrike_connector as cs
from nemesis_cli.collector_state import collector_state_path
from nemesis_cli.config import CobaltStrikeConfig, MythicConfig, OutflankConfig, load_config
from nemesis_cli.kvstore import KVStore
from nemesis_cli.mythic_connector.config import MythicConfig as RuntimeMythicConfig
from nemesis_cli.mythic_connector.config import UsernamePasswordCredential, get_settings
from nemesis_cli.mythic_connector.handlers import FileHandler
from nemesis_cli.mythic_connector.sync import SyncService
from nemesis_cli.shared.api import FileWithMetadataResponse
from nemesis_cli.stage1_connector import stage1_connector as stage1
from pydantic import ValidationError

SETTINGS_DIR = Path(__file__).resolve().parent.parent / "nemesis_cli" / "examples"
PROJECT_ID = UUID("6d4f2c1e-8b3a-4f5d-9e7c-1a2b3c4d5e6f")


@pytest.mark.parametrize("model", [CobaltStrikeConfig, OutflankConfig, MythicConfig])
@pytest.mark.parametrize("agent_id", ["", " \t\n", None, 123])
def test_invalid_agent_id(model, agent_id):
    data = {"url": "https://c2.local", "credential": {"username": "u", "password": "p"}, "agent_id": agent_id}
    if model is CobaltStrikeConfig:
        data["project"] = "assessment"
    with pytest.raises(ValidationError):
        model(**data)


def mythic_settings(tmp_path, monkeypatch, agent_id):
    # Keep tests independent of local credentials and environment overrides.
    for key in list(os.environ):
        if key.startswith("NEMESIS_MYTHIC__"):
            monkeypatch.delenv(key)
    data = yaml.safe_load((SETTINGS_DIR / "settings_mythic.yaml").read_text())
    data["mythic"].pop("agent_id", None)
    if agent_id is not ...:
        data["mythic"]["agent_id"] = agent_id
    data["db"] = {"path": str(tmp_path / "state")}
    path = tmp_path / "mythic.yaml"
    path.write_text(yaml.safe_dump(data))
    get_settings.cache_clear()
    settings = get_settings(str(path))
    settings.project_id = PROJECT_ID  # looked up when the connector starts
    return settings


@pytest.mark.parametrize("agent_id", ["", " \t\n", None, 123])
def test_mythic_loader_rejects_invalid_id(tmp_path, monkeypatch, agent_id):
    with pytest.raises(ValidationError):
        mythic_settings(tmp_path, monkeypatch, agent_id)


def test_runtime_mythic_constructor_default():
    assert RuntimeMythicConfig("https://mythic.local", UsernamePasswordCredential("u", "p")).agent_id == "mythic"


@pytest.mark.asyncio
@pytest.mark.parametrize("agent_id", [..., "mythic-initial"])
async def test_mythic_id_reaches_upload(tmp_path, monkeypatch, agent_id):
    cfg = mythic_settings(tmp_path, monkeypatch, agent_id)
    svc = SyncService(cfg)
    await svc.initialize_db()
    nemesis = MagicMock()
    nemesis.post_file = AsyncMock(return_value=FileWithMetadataResponse(object_id=uuid4(), submission_id=uuid4()))

    async def fake_download(self, _file_id, callback):
        path = tmp_path / "downloaded.bin"
        path.write_bytes(b"downloaded content")
        await callback(str(path))

    monkeypatch.setattr(FileHandler, "download_file", fake_download)
    meta = {
        "id": 1,
        "agent_file_id": "file-1",
        "filename_text": base64.b64encode(b"test.txt").decode(),
        "full_remote_path_text": base64.b64encode(b"C:/test.txt").decode(),
        "host": "workstation",
    }
    try:
        handler = FileHandler(MagicMock(), nemesis, svc.db, cfg)
        await handler.handle_file(meta)
        nemesis.post_file.assert_called_once()
        uploaded = nemesis.post_file.call_args.args[1]
        assert uploaded.agent_id == ("mythic" if agent_id is ... else agent_id)
        assert uploaded.path == "C:/test.txt"
        assert uploaded.project_id == PROJECT_ID
        assert svc.db.get("filemetafile-1") == 1
    finally:
        svc.db.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["cobaltstrike", "outflank-api", "outflank-directory"])
@pytest.mark.parametrize("custom", [False, True])
async def test_configured_collectors_upload_and_isolate_state(tmp_path, monkeypatch, caplog, mode, custom):
    caplog.set_level(logging.INFO)
    framework = "cobaltstrike" if mode == "cobaltstrike" else "outflank"
    module = cs if framework == "cobaltstrike" else stage1
    data = yaml.safe_load((SETTINGS_DIR / f"settings_{framework}.yaml").read_text())
    data["cache_db_path"] = str(tmp_path / "cache")
    entry = data[framework][0]
    entry.pop("agent_id", None)
    if custom:
        entry["agent_id"] = f"{framework}-initial"
    if mode == "outflank-directory":
        downloads = tmp_path / "downloads"
        downloads.mkdir()
        (downloads / "1").write_bytes(b"downloaded content")
        entry["downloads_dir_path"] = str(downloads)
    # Two servers with the same agent ID and overlapping download IDs must run concurrently.
    data[framework].append({**entry, "url": "https://second.local:7443"})
    config_path = tmp_path / "settings.yaml"
    config_path.write_text(yaml.safe_dump(data))
    cfg = load_config(str(config_path), framework)
    client = MagicMock()
    client.authenticate = AsyncMock(return_value=True)
    client.get_project_info = AsyncMock(return_value={"name": "assessment"})

    async def download_file(_id, path, **_kwargs):
        Path(path).write_bytes(b"downloaded content")
        return True

    client.download_file = AsyncMock(side_effect=download_file)
    context = MagicMock()
    context.__aenter__ = AsyncMock(return_value=client)
    monkeypatch.setattr(
        module,
        "CobaltStrikeClient" if framework == "cobaltstrike" else "OutflankC2Client",
        MagicMock(return_value=context),
    )
    cache = MagicMock()
    cache.initialize = AsyncMock()
    monkeypatch.setattr(module, "ImplantCache", MagicMock(return_value=cache))
    resolve = AsyncMock(return_value=PROJECT_ID)
    monkeypatch.setattr(module, "resolve_project", resolve)
    nemesis = MagicMock()
    nemesis.post_file = AsyncMock(return_value=FileWithMetadataResponse(object_id=uuid4(), submission_id=uuid4()))
    processors = []
    ready = asyncio.Event()
    download = SimpleNamespace(id="1", uid="1", bid="beacon", implant_uid="implant", path="C:/data", name="test.txt")
    host = SimpleNamespace(computer="host", hostname="host")

    def monitor_factory(_client, _cache, processor, _poll):
        processors.append(processor)

        async def start():
            if len(processors) == 2:
                ready.set()
            await asyncio.wait_for(ready.wait(), timeout=5)
            assert not processor.is_processed(download)
            process = (
                processor.process_cobaltstrike_download
                if framework == "cobaltstrike"
                else processor.process_outflank_download
            )
            await process(download, host)
            assert processor.is_processed(download)

        return SimpleNamespace(start=start)

    monkeypatch.setattr(
        module,
        "CobaltStrikeDownloadMonitor" if framework == "cobaltstrike" else "OutflankDownloadMonitor",
        monitor_factory,
    )
    setup = module.setup_cobaltstrike_monitor if framework == "cobaltstrike" else module.setup_outflank_monitor
    await asyncio.gather(*(setup(item, cfg, logging.getLogger(__name__), nemesis) for item in getattr(cfg, framework)))
    assert nemesis.post_file.call_count == 2
    expected_id = f"{framework}-initial" if custom else ("cobaltstrike" if framework == "cobaltstrike" else "stage1")
    assert all(call.args[1].agent_id == expected_id for call in nemesis.post_file.call_args_list)
    # The configured project (Outflank: the one named like the Outflank project) is looked up; uploads carry its id
    expected_project = "my-assessment" if framework == "cobaltstrike" else "assessment"
    assert [call.args[1] for call in resolve.call_args_list] == [expected_project] * 2
    assert all(call.args[1].project_id == PROJECT_ID for call in nemesis.post_file.call_args_list)
    assert len(list((tmp_path / "cache").iterdir())) == 2
    # Each instance logs that it opened its state database, without the C2 URL or the database's path
    opened = [r.getMessage() for r in caplog.records if "connector state database opened" in r.getMessage()]
    assert len(opened) == 2
    assert not any(str(d.resolve()) in r.getMessage() for d in (tmp_path / "cache").iterdir() for r in caplog.records)
    # Setup closes the databases; both reopen with their own persisted records.
    for path in (tmp_path / "cache").iterdir():
        with KVStore(path) as db:
            assert db.get("download:1") is not None


@pytest.mark.asyncio
async def test_mythic_state_isolated_and_persistent(tmp_path, monkeypatch, caplog):
    caplog.set_level(logging.INFO)
    cfg = mythic_settings(tmp_path, monkeypatch, ...)
    first = SyncService(cfg)
    await first.initialize_db()
    logged = [r.args[-1] for r in caplog.records if r.msg == "Mythic connector state: %s"]
    expected = collector_state_path(cfg.db.path, "mythic", cfg.mythic.url, str(PROJECT_ID), cfg.mythic.agent_id)
    assert logged == [expected.resolve()]
    first.db.mset({"last_file_id": 100, "filemetafile-1": 1})
    cfg.mythic.url = "https://second.local:7443"
    second = SyncService(cfg)
    try:
        await second.initialize_db()
        assert second.db.get("last_file_id") is None
        assert second.db.get("filemetafile-1") is None
    finally:
        first.db.close()
        if second.db:
            second.db.close()
    cfg.mythic.url = "https://mythic.local:7443"
    restarted = SyncService(cfg)
    try:
        await restarted.initialize_db()
        assert restarted.db.get("last_file_id") == 100
    finally:
        restarted.db.close()


@pytest.mark.parametrize("component", ["framework", "url", "project", "agent_id"])
def test_state_identity_and_safe_paths(tmp_path, component):
    identity = {"framework": "mythic", "url": "https://c2.local", "project": "assessment", "agent_id": "../../agent"}
    original = collector_state_path(tmp_path, **identity)
    assert original.parent == tmp_path
    assert original == collector_state_path(tmp_path, **{**identity, "url": identity["url"] + "/"})
    assert original != collector_state_path(tmp_path, **{**identity, component: "different"})


def test_state_files_are_separate_per_instance(tmp_path):
    first = collector_state_path(tmp_path, "cobaltstrike", "https://c2.local", "assessment", "cobaltstrike")
    second = collector_state_path(tmp_path, "cobaltstrike", "https://c2.local", "assessment", "other")
    with KVStore(first) as db:
        db.put("download:1", "first")
    with KVStore(second) as db:
        assert db.get("download:1") is None
    with KVStore(first) as db:
        assert db.get("download:1") == b"first"


def test_new_state_root_is_private(tmp_path):
    root = tmp_path / "fresh" / "state"
    collector_state_path(root, "outflank", "https://c2.local", "assessment", "stage1")
    assert root.is_dir()
    assert (root.stat().st_mode & 0o777) == 0o700


def test_existing_state_root_permissions_untouched(tmp_path):
    root = tmp_path / "existing"
    root.mkdir(mode=0o755)
    root.chmod(0o755)
    collector_state_path(root, "outflank", "https://c2.local", "assessment", "stage1")
    assert (root.stat().st_mode & 0o777) == 0o755


@pytest.mark.asyncio
async def test_outflank_configured_project_wins_over_the_outflank_project(tmp_path, monkeypatch):
    data = yaml.safe_load((SETTINGS_DIR / "settings_outflank.yaml").read_text())
    data["cache_db_path"] = str(tmp_path / "cache")
    data["outflank"][0]["project"] = str(PROJECT_ID)
    config_path = tmp_path / "settings.yaml"
    config_path.write_text(yaml.safe_dump(data))
    cfg = load_config(str(config_path), "outflank")
    client = MagicMock()
    client.authenticate = AsyncMock(return_value=True)
    client.get_project_info = AsyncMock(return_value={"name": "assessment"})
    context = MagicMock()
    context.__aenter__ = AsyncMock(return_value=client)
    monkeypatch.setattr(stage1, "OutflankC2Client", MagicMock(return_value=context))
    resolve = AsyncMock(side_effect=RuntimeError("stop after the lookup"))
    monkeypatch.setattr(stage1, "resolve_project", resolve)
    with pytest.raises(RuntimeError, match="stop after the lookup"):
        await stage1.setup_outflank_monitor(cfg.outflank[0], cfg, logging.getLogger(__name__), MagicMock())
    assert resolve.call_args.args[1] == str(PROJECT_ID)
    client.get_project_info.assert_not_awaited()
