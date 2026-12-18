"""The watcher against a real folder and a fake file-enrichment: settling, claiming, submission under a stable import
ID, disposal after the import ends, broken configs, refusals, and the restart reconciliation."""

import json
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from folder_watcher import coordinator
from folder_watcher.config import ConfigError, coerce_metadata_value, find_config_file, parse_config_file
from folder_watcher.watcher import CLAIM_RECORD, Watcher, claimed_name, is_candidate

PROJECT = UUID("11111111-1111-1111-1111-111111111111")
CONFIG = "metadata:\n  agent_id: agent7\n  project: Operation X\n  source: host://ws01\n"


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class FakeCoordinator:
    """file-enrichment's imports: submit records the body and creates the import; set .ended[import_id] to end it."""

    def __init__(self) -> None:
        self.imports: dict[UUID, dict] = {}
        self.submitted: list[dict] = []
        self.refuse: coordinator.Refused | None = None
        self.unavailable = False

    def _status(self, import_id: UUID) -> coordinator.ImportStatus:
        state = self.imports[import_id]
        return coordinator.ImportStatus(
            import_id=import_id, project_id=PROJECT, status=state["status"], outcome=state.get("outcome")
        )

    async def submit(self, body: dict) -> coordinator.ImportStatus:
        if self.unavailable:
            raise coordinator.Unavailable("down")
        if self.refuse:
            raise self.refuse
        self.submitted.append(body)
        import_id = UUID(body["import_id"])
        self.imports.setdefault(import_id, {"status": "submitted"})
        return self._status(import_id)

    async def status(self, import_id: UUID) -> coordinator.ImportStatus | None:
        if self.unavailable:
            raise coordinator.Unavailable("down")
        return self._status(import_id) if import_id in self.imports else None

    def end(self, import_id: UUID, outcome: str) -> None:
        self.imports[import_id] = {"status": "extracted" if outcome == "succeeded" else "failed", "outcome": outcome}


@pytest.fixture
def env(tmp_path):
    intake = tmp_path / "mounted"
    claims = intake / ".claims"
    claims.mkdir(parents=True)
    clock = Clock()
    fake = FakeCoordinator()

    def make(cleanup=True):
        return Watcher(
            intake, claims, settle_seconds=60, cleanup=cleanup, clock=clock, submit=fake.submit, status=fake.status
        )

    return type("Env", (), {"intake": intake, "claims": claims, "clock": clock, "fake": fake, "make": make})


def drop(env, relative: str, data: bytes = b"PK\x03\x04data", config: str | None = CONFIG) -> Path:
    path = env.intake / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    if config is not None:
        (path.parent / "config.yaml").write_text(config)
    return path


async def settle(env, watcher):
    """Two passes SETTLE_SECONDS apart: the file is seen, then found unchanged and claimed."""
    await watcher.tick()
    env.clock.now += 61
    await watcher.tick()


def claim_folders(env) -> list[Path]:
    return [p for p in env.claims.iterdir() if p.is_dir()]


@pytest.mark.asyncio
async def test_a_settled_archive_is_claimed_and_submitted_with_its_config(env):
    path = drop(env, "op/evidence.zip")
    watcher = env.make()
    await watcher.tick()
    assert path.exists() and env.fake.submitted == []  # not settled yet
    env.clock.now += 61
    await watcher.tick()
    assert not path.exists()
    (folder,) = claim_folders(env)
    assert (folder / "archive.zip").read_bytes() == b"PK\x03\x04data"
    (body,) = env.fake.submitted
    assert body["kind"] == "mounted" and body["project"] == "Operation X"
    assert (body["agent_id"], body["source"]) == ("agent7", "host://ws01")
    assert body["path"] == "/op/evidence.zip" and body["original_filename"] == "evidence.zip"
    assert body["claim_path"] == f"{UUID(body['import_id']).hex}/archive.zip"
    assert folder.name == UUID(body["import_id"]).hex


@pytest.mark.asyncio
async def test_a_file_still_being_written_is_not_claimed(env):
    path = drop(env, "big.7z")
    watcher = env.make()
    await watcher.tick()
    env.clock.now += 61
    path.write_bytes(b"more data")
    await watcher.tick()
    assert path.exists() and env.fake.submitted == []
    env.clock.now += 61
    await watcher.tick()
    assert not path.exists() and len(env.fake.submitted) == 1


@pytest.mark.asyncio
async def test_the_kept_folders_configs_hidden_and_partial_files_are_left_alone(env):
    drop(env, "completed/x/old.zip")
    drop(env, "failed/x/bad.zip")
    drop(env, "op/settings.yml", b"metadata: {}\n")
    for name in (".evidence.zip.Xy12ab", ".DS_Store", "big.zip.part", "disk.dd.crdownload", "notes.txt~", "Thumbs.db"):
        drop(env, f"op/{name}")
    drop(env, ".hidden/inside.zip")
    watcher = env.make()
    await settle(env, watcher)
    assert env.fake.submitted == [] and claim_folders(env) == []
    assert (env.intake / "op" / "config.yaml").exists() and (env.intake / "op" / "settings.yml").exists()


@pytest.mark.asyncio
async def test_a_file_whose_name_says_no_format_is_imported_for_the_worker_to_decide(env):
    """A ZIP renamed .dat (or a stray README) is claimed like any container: the worker reads its content."""
    path = drop(env, "op/evidence.dat")
    watcher = env.make()
    await settle(env, watcher)
    assert not path.exists()
    (body,) = env.fake.submitted
    assert body["original_filename"] == "evidence.dat"
    assert body["claim_path"] == f"{UUID(body['import_id']).hex}/archive"
    (folder,) = claim_folders(env)
    assert (folder / "archive").read_bytes() == b"PK\x03\x04data"


@pytest.mark.asyncio
async def test_a_file_that_is_not_an_archive_ends_in_its_projects_failed_folder(env):
    drop(env, "op/README", b"read me")
    watcher = env.make(cleanup=True)
    await settle(env, watcher)
    env.fake.end(UUID(env.fake.submitted[0]["import_id"]), "not_archive")
    await watcher.tick()
    assert (env.intake / "failed" / str(PROJECT) / "README").read_bytes() == b"read me"
    assert claim_folders(env) == []


@pytest.mark.asyncio
async def test_a_successful_import_deletes_the_file(env):
    drop(env, "a.zip")
    watcher = env.make()
    await settle(env, watcher)
    import_id = UUID(env.fake.submitted[0]["import_id"])
    await watcher.tick()
    assert claim_folders(env)  # still running: kept for the worker
    env.fake.end(import_id, "succeeded")
    await watcher.tick()
    assert claim_folders(env) == [] and not (env.intake / "completed").exists()


@pytest.mark.asyncio
async def test_without_cleanup_a_successful_import_is_kept_in_completed(env):
    drop(env, "a.zip")
    watcher = env.make(cleanup=False)
    await settle(env, watcher)
    env.fake.end(UUID(env.fake.submitted[0]["import_id"]), "succeeded")
    await watcher.tick()
    assert (env.intake / "completed" / str(PROJECT) / "a.zip").exists()


@pytest.mark.asyncio
@pytest.mark.parametrize("outcome", ["partial", "unreadable", "not_archive", "failed", "timed_out", "refused"])
async def test_a_file_not_fully_extracted_is_kept_in_failed(env, outcome):
    drop(env, "a.zip")
    watcher = env.make()
    await settle(env, watcher)
    env.fake.end(UUID(env.fake.submitted[0]["import_id"]), outcome)
    await watcher.tick()
    assert (env.intake / "failed" / str(PROJECT) / "a.zip").read_bytes() == b"PK\x03\x04data"
    assert claim_folders(env) == []


@pytest.mark.asyncio
async def test_a_name_already_in_failed_is_not_replaced(env):
    drop(env, "failed/" + str(PROJECT) + "/a.zip", b"older")
    drop(env, "a.zip")
    watcher = env.make()
    await settle(env, watcher)
    env.fake.end(UUID(env.fake.submitted[0]["import_id"]), "failed")
    await watcher.tick()
    kept = env.intake / "failed" / str(PROJECT)
    assert (kept / "a.zip").read_bytes() == b"older" and (kept / "a_1.zip").exists()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "config",
    ["metadata: [1, 2]\n", "metadata:\n  project: yes\n", "metadata:\n  project: [a]\n", "{not yaml", "- a list\n"],
)
async def test_a_broken_config_sends_the_file_to_failed_unknown_without_submitting(env, config):
    drop(env, "a.zip", config=config)
    watcher = env.make()
    await settle(env, watcher)
    assert env.fake.submitted == []
    assert (env.intake / "failed" / "unknown" / "a.zip").exists()


@pytest.mark.asyncio
async def test_a_file_without_a_project_is_not_imported(env):
    drop(env, "a.zip", config=None)
    watcher = env.make()
    await settle(env, watcher)
    await watcher.tick()
    assert env.fake.submitted == [] and (env.intake / "failed" / "unknown" / "a.zip").exists()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "refusal",
    [
        coordinator.Refused(404, "No such project"),
        coordinator.Refused(409, "This import ID belongs to another import"),
        coordinator.Refused(422, "bad request"),
    ],
)
async def test_a_refusal_naming_no_project_is_kept_in_failed_unknown(env, refusal):
    env.fake.refuse = refusal
    drop(env, "a.zip")
    watcher = env.make()
    await settle(env, watcher)
    assert (env.intake / "failed" / "unknown" / "a.zip").exists() and claim_folders(env) == []


@pytest.mark.asyncio
async def test_a_closed_projects_file_is_kept_in_that_projects_failed_folder(env):
    """Not in unknown/: the project's expunge deletes failed/<project id>/ with the rest of its data."""
    env.fake.refuse = coordinator.Refused(409, "The project takes no new data", PROJECT)
    drop(env, "a.zip")
    watcher = env.make()
    await settle(env, watcher)
    assert (env.intake / "failed" / str(PROJECT) / "a.zip").exists() and claim_folders(env) == []
    assert not (env.intake / "failed" / "unknown").exists()
    assert not watcher.remove_project(PROJECT)
    assert not (env.intake / "failed" / str(PROJECT)).exists()


@pytest.mark.asyncio
async def test_a_coordinator_that_is_away_leaves_the_claim_waiting(env):
    env.fake.unavailable = True
    drop(env, "a.zip")
    watcher = env.make()
    await settle(env, watcher)
    (folder,) = claim_folders(env)
    assert (folder / "archive.zip").exists()
    env.fake.unavailable = False
    await watcher.tick()
    assert len(env.fake.submitted) == 1


# --- restart: the claims folder is the state ---


@pytest.mark.asyncio
async def test_after_a_restart_a_claim_the_coordinator_does_not_know_is_submitted_again_under_its_id(env):
    drop(env, "a.zip")
    env.fake.unavailable = True
    await settle(env, env.make())
    (folder,) = claim_folders(env)
    env.fake.unavailable = False
    restarted = env.make()
    await restarted.tick()
    (body,) = env.fake.submitted
    assert UUID(body["import_id"]).hex == folder.name


@pytest.mark.asyncio
async def test_after_a_restart_a_running_import_is_followed_and_not_submitted_again(env):
    drop(env, "a.zip")
    await settle(env, env.make())
    restarted = env.make()
    await restarted.tick()
    assert len(env.fake.submitted) == 1
    env.fake.end(UUID(env.fake.submitted[0]["import_id"]), "succeeded")
    await restarted.tick()
    assert claim_folders(env) == []


@pytest.mark.asyncio
async def test_after_a_restart_an_ended_import_is_disposed_of(env):
    drop(env, "a.zip")
    await settle(env, env.make())
    env.fake.end(UUID(env.fake.submitted[0]["import_id"]), "partial")
    await env.make().tick()
    assert (env.intake / "failed" / str(PROJECT) / "a.zip").exists()


@pytest.mark.asyncio
async def test_a_claim_interrupted_before_its_file_moved_is_dropped(env):
    folder = env.claims / uuid4().hex
    folder.mkdir()
    (folder / CLAIM_RECORD).write_text(json.dumps({"import_id": str(uuid4()), "claimed_name": "archive.zip"}))
    empty = env.claims / uuid4().hex
    empty.mkdir()
    await env.make().tick()
    assert claim_folders(env) == [] and env.fake.submitted == []


@pytest.mark.asyncio
async def test_expunge_removes_the_projects_files_and_claims(env):
    drop(env, "completed/" + str(PROJECT) + "/old.zip")
    drop(env, "a.zip")
    watcher = env.make()
    await settle(env, watcher)
    other = uuid4()
    drop(env, f"failed/{other}/keep.zip")
    assert watcher.remove_project(PROJECT) is False
    assert not (env.intake / "completed" / str(PROJECT)).exists() and claim_folders(env) == []
    assert (env.intake / "failed" / str(other) / "keep.zip").exists()


# --- names and configs ---


@pytest.mark.parametrize(
    ("name", "claimed"),
    [
        ("E.ZIP", "archive.zip"),
        ("x.tar.gz", "archive.tar.gz"),
        ("disk.E01", "archive.e01"),
        ("a b.7z", "archive.7z"),
        ("evidence.dat", "archive"),
        ("README", "archive"),
        ("odd.ext\\with\\backslash", "archive"),
    ],
)
def test_claimed_names_keep_only_the_extension_that_says_the_format(name, claimed):
    assert claimed_name(name) == claimed


@pytest.mark.parametrize(
    ("name", "candidate"),
    [
        ("evidence.zip", True),
        ("evidence.dat", True),
        ("README", True),
        ("config.yaml", False),
        ("Settings.YML", False),
        (".hidden.zip", False),
        ("a.zip.part", False),
        ("a.zip.crdownload", False),
        ("a.tmp", False),
        ("a.zip~", False),
        ("desktop.ini", False),
    ],
)
def test_candidates_are_told_by_name_and_role_only(name, candidate):
    assert is_candidate(name) is candidate


def test_the_nearest_config_wins(tmp_path):
    (tmp_path / "a" / "b").mkdir(parents=True)
    (tmp_path / "config.yaml").write_text("metadata: {project: top}")
    (tmp_path / "a" / "settings.yml").write_text("metadata: {project: middle}")
    found = find_config_file(tmp_path / "a" / "b", tmp_path)
    assert found == tmp_path / "a" / "settings.yml"
    assert parse_config_file(found, tmp_path / "a" / "b" / "x.zip")["project"] == "middle"
    assert find_config_file(tmp_path / "a" / "b", tmp_path / "a" / "b") is None


def test_config_values_are_coerced_or_refused(tmp_path):
    assert coerce_metadata_value("project", 2024, required=True) == "2024"
    for bad in (True, ["x"], "", None, "x" * 300):
        with pytest.raises(ConfigError):
            coerce_metadata_value("project", bad, required=True)
    config = tmp_path / "config.yaml"
    config.write_text("file_filters:\n  include: ['^a']\n")
    parsed = parse_config_file(config, tmp_path / "disk.dd")
    assert parsed["file_filters"] == {"include": ["^a"], "pattern_type": "regex"}
    assert (parsed["agent_id"], parsed["source"]) == ("mounted_container", "disk")
