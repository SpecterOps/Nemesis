"""Opt-in end-to-end runs of the DPAPI/Chromium enrichment modules over real collection datasets.

Nothing from the datasets is stored in the repository: they are found at run time and every assertion is structural
(counts, decryption state, types), never a dataset value.

Enable with:

    NEMESIS_DPAPI_DATASETS=/path/to/dataset1:/path/to/dataset2
    NEMESIS_DPAPI_TEST_POSTGRES_DSN=postgresql://user:pass@127.0.0.1:5432/enrichment   (database with 01-schema.sql)

A dataset is a directory mirroring the collected host (``C/Users/...``, ``C/Windows/System32/config/SYSTEM``, ...);
files outside a drive directory are treated as loose uploads. It may also hold an LSASS minidump, a domain backup key
(``*backupkey*.json`` or a SharpDPAPI ``backupkey`` dump in ``_notes.txt``) and, in ``_notes.txt``, the user's SID and
password. Credentials can instead be given as JSON in NEMESIS_DPAPI_CREDENTIALS:
``{"<dataset dir name>": {"sid": "S-1-5-21-...", "password": "..."}}``.

The modules run against a real DpapiManager (in-memory or Postgres storage) and a real Postgres database (the
Chromium tables and file records), with the stack's plaintext-masterkey observer wired as in file_enrichment.
"""

import asyncio
import base64
import hashlib
import json
import logging
import os
import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import pytest
import pytest_asyncio

DATASETS_ENV = "NEMESIS_DPAPI_DATASETS"
CREDENTIALS_ENV = "NEMESIS_DPAPI_CREDENTIALS"
POSTGRES_ENV = "NEMESIS_DPAPI_TEST_POSTGRES_DSN"

DATASET_DIRS = [Path(p) for p in os.environ.get(DATASETS_ENV, "").split(os.pathsep) if p]

# Two marks: the datasets are real DPAPI material kept outside the repository, so CI (which requires its database
# tests to run: tools/pytest_postgres_required.py) skips these for want of them, not of the database
pytestmark = [
    pytest.mark.skipif(not DATASET_DIRS, reason=f"set {DATASETS_ENV} to run the DPAPI dataset tests"),
    pytest.mark.skipif(not os.environ.get(POSTGRES_ENV), reason=f"set {POSTGRES_ENV} to run the DPAPI dataset tests"),
]

GUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
SID_RE = re.compile(r"\bS-1-5-21-\d+-\d+-\d+-\d+\b")
# A PVK file (magic 0xb0b5f11e) in base64
PVK_B64_RE = re.compile(r"HvG1sA[A-Za-z0-9+/=]{100,}")
HIVE_NAMES = {"SYSTEM", "SECURITY", "SAM"}
CHROMIUM_FILES = {"Local State", "Login Data", "Cookies", "History"}
# Path given to loose files (outside a drive directory) so they look like a normal collection
LOOSE_CHROME_DIR = "C:/Users/user/AppData/Local/Google/Chrome/User Data"
LOOSE_PROTECT_DIR = "C:/Users/user/AppData/Roaming/Microsoft/Protect/S-1-5-21-1-2-3-1000"


# --------------------------------------------------------------------------------------------------------------------
# Dataset discovery
# --------------------------------------------------------------------------------------------------------------------


@dataclass
class Item:
    kind: str  # masterkey, hive, lsass, cng, chromium
    local_path: Path
    windows_path: str


@dataclass
class Dataset:
    # Only the root is shown in reports: paths, keys and credentials stay out of test output
    root: Path
    items: list[Item] = field(default_factory=list, repr=False)
    backup_keys: list[tuple[uuid.UUID, bytes]] = field(default_factory=list, repr=False)
    sid: str | None = field(default=None, repr=False)
    password: str | None = field(default=None, repr=False)

    def of(self, *kinds: str) -> list[Item]:
        return [i for i in self.items if i.kind in kinds]


def _windows_path(root: Path, path: Path) -> str:
    rel = path.relative_to(root).parts
    if len(rel) > 1 and len(rel[0]) == 1 and rel[0].isalpha():
        return f"{rel[0].upper()}:/" + "/".join(rel[1:])
    name = path.name
    if name in ("Local State",):
        return f"{LOOSE_CHROME_DIR}/{name}"
    if name in CHROMIUM_FILES:
        return f"{LOOSE_CHROME_DIR}/Default/{name}"
    if GUID_RE.match(name):
        return f"{LOOSE_PROTECT_DIR}/{name}"
    return f"C:/collected/{name}"


def _classify(path: Path, windows_path: str) -> str | None:
    name = path.name
    with path.open("rb") as f:
        header = f.read(4)
    if header == b"MDMP":
        return "lsass"
    if "/Crypto/SystemKeys/" in windows_path:
        return "cng"
    if GUID_RE.match(name) and path.stat().st_size <= 2048:
        return "masterkey"
    if name.upper() in HIVE_NAMES and path.parent.name.lower() == "config":
        return "hive"
    if name in CHROMIUM_FILES:
        return "chromium"
    return None


def _credentials_from_notes(text: str) -> tuple[str | None, str | None]:
    sid_match = SID_RE.search(text)
    sid = sid_match.group(0) if sid_match else None
    password = None
    match = re.search(r"^\s*Password:\s*(\S+)\s*$", text, re.MULTILINE | re.IGNORECASE)
    if match:
        password = match.group(1)
    else:
        # "DOMAIN\user" on one line and the password on the next
        lines = [line.strip() for line in text.splitlines()]
        for i, line in enumerate(lines[:-1]):
            if re.fullmatch(r"[\w.-]+\\[\w.$-]+", line) and lines[i + 1] and " " not in lines[i + 1]:
                password = lines[i + 1]
                break
    return sid, password


def _backup_key_from_pvk(pvk: bytes, guid: str | None) -> tuple[uuid.UUID, bytes] | None:
    if guid is None:
        return None
    return uuid.UUID(guid), pvk


def load_dataset(root: Path) -> Dataset:
    ds = Dataset(root=root)
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        if path.name.startswith("_notes"):
            continue
        if path.suffix == ".json" and "backupkey" in path.name.lower():
            data = json.loads(path.read_text())
            b64 = data.get("domain_backupkey_b64") or data.get("key")
            guid = data.get("domain_backupkey_guid") or data.get("backup_key_guid")
            if b64 and guid:
                ds.backup_keys.append((uuid.UUID(guid), base64.b64decode(b64)))
            continue
        windows_path = _windows_path(root, path)
        kind = _classify(path, windows_path)
        if kind:
            ds.items.append(Item(kind, path, windows_path))

    notes = root / "_notes.txt"
    if notes.exists():
        text = notes.read_text(errors="replace")
        ds.sid, ds.password = _credentials_from_notes(text)
        for b64 in PVK_B64_RE.findall(text):
            # The backup key GUID is the one SharpDPAPI/the JSON names next to the key
            guid_match = re.search(r"(?:Guid\s*:|backup_key_guid\"\s*:\s*\")\s*([0-9a-f-]{36})", text, re.IGNORECASE)
            key = _backup_key_from_pvk(base64.b64decode(b64), guid_match.group(1) if guid_match else None)
            if key and key[0] not in {k for k, _ in ds.backup_keys}:
                ds.backup_keys.append(key)

    overrides = json.loads(os.environ.get(CREDENTIALS_ENV, "{}") or "{}").get(root.name, {})
    ds.sid = overrides.get("sid", ds.sid)
    ds.password = overrides.get("password", ds.password)
    return ds


DATASETS = [load_dataset(d) for d in DATASET_DIRS if d.is_dir()]


# --------------------------------------------------------------------------------------------------------------------
# Pipeline
# --------------------------------------------------------------------------------------------------------------------


class _Collector(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.WARNING)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)

    def errors(self) -> list[str]:
        return [self.format(r)[:300] for r in self.records if r.levelno >= logging.ERROR]


class PlaintextMasterKeyRetry:
    """What file_enrichment's PlaintextMasterKeyMonitor does when a masterkey gets decrypted."""

    def __init__(self, manager, pool):
        self.manager = manager
        self.pool = pool

    async def update(self, event) -> None:
        from chromium import (
            retry_decrypt_chrome_keys_for_masterkey,
            retry_decrypt_chromium_data,
            retry_decrypt_state_keys_for_masterkey,
        )
        from nemesis_dpapi.eventing import NewPlaintextMasterKeyEvent

        if not isinstance(event, NewPlaintextMasterKeyEvent):
            return
        mks = await self.manager.get_masterkeys(guid=event.masterkey_guid, project_id=event.project_id)
        mk_type = mks[0].masterkey_type.value if mks else None
        await retry_decrypt_chrome_keys_for_masterkey(
            event.masterkey_guid, self.manager, self.pool, mk_type, project_id=event.project_id
        )
        result = await retry_decrypt_state_keys_for_masterkey(
            event.masterkey_guid, self.manager, self.pool, mk_type, project_id=event.project_id
        )
        await retry_decrypt_chromium_data(
            event.masterkey_guid,
            self.manager,
            self.pool,
            mk_type,
            project_id=event.project_id,
            include_state_key_rows=bool(result and result["state_keys_progressed"] > 0),
        )


MODULE_PATHS = [
    "file_enrichment_modules.dpapi_masterkey.analyzer",
    "file_enrichment_modules.registry_hive.analyzer",
    "file_enrichment_modules.lsass_dump.analyzer",
    "file_enrichment_modules.cng_file.analyzer",
    "file_enrichment_modules.chromium_localstate.analyzer",
    "file_enrichment_modules.chromium_logins.analyzer",
    "file_enrichment_modules.chromium_cookies.analyzer",
    "file_enrichment_modules.chromium_history.analyzer",
    "file_enrichment_modules.dpapi_blob.analyzer",
]


class Pipeline:
    """One project's worth of modules, DPAPI manager and file records."""

    def __init__(self, dataset: Dataset, pool, manager, project_id: uuid.UUID, source: str):
        from tests.harness import ModuleTestHarness

        self.dataset = dataset
        self.pool = pool
        self.manager = manager
        self.project_id = project_id
        self.source = source
        self.harness = ModuleTestHarness()
        self.modules = []
        self.processed: dict[str, list[str]] = {}

    def create_modules(self) -> None:
        import importlib

        for module_path in MODULE_PATHS:
            mod = importlib.import_module(module_path)
            module = self.harness.create_module_sync(mod.create_enrichment_module)
            module.asyncpg_pool = self.pool
            if hasattr(module, "dpapi_manager"):
                module.dpapi_manager = self.manager
            self.modules.append(module)

    async def _ensure_project(self) -> None:
        """The project row every stored key and file references (a key step may come before any file)."""
        await self.pool.execute(
            "INSERT INTO projects (id, name) VALUES ($1, $2) ON CONFLICT DO NOTHING",
            self.project_id,
            f"dpapi-ds-{self.project_id.hex[:10]}",
        )

    async def _insert_file(self, item: Item) -> uuid.UUID:
        import magic

        object_id = uuid.uuid4()
        now = datetime.now(UTC)
        magic_type = magic.from_file(str(item.local_path))
        mime_type = magic.from_file(str(item.local_path), mime=True)
        is_plaintext = mime_type.startswith("text/") or mime_type == "application/json"
        name = item.windows_path.rsplit("/", 1)[-1]
        data = item.local_path.read_bytes()
        await self._ensure_project()
        await self.pool.execute(
            """INSERT INTO files_enriched (object_id, agent_id, source, project_id, timestamp, path, file_name,
                   extension, size, magic_type, mime_type, is_plaintext, is_container, hashes)
               VALUES ($1, 'dpapi-dataset-test', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, FALSE, $12::jsonb)""",
            object_id,
            self.source,
            self.project_id,
            now,
            item.windows_path,
            name,
            name.rsplit(".", 1)[-1] if "." in name else None,
            item.local_path.stat().st_size,
            magic_type,
            mime_type,
            is_plaintext,
            json.dumps({alg: hashlib.new(alg, data).hexdigest() for alg in ("md5", "sha1", "sha256")}),
        )
        self.harness.storage.register_file(str(object_id), str(item.local_path))
        return object_id

    async def ingest(self, item: Item) -> list[str]:
        object_id = await self._insert_file(item)
        ran = []
        for module in self.modules:
            if await module.should_process(object_id, str(item.local_path)):
                await module.process(object_id, str(item.local_path))
                ran.append(module.name)
        await drain(self.manager)
        self.processed.setdefault(item.windows_path, []).extend(ran)
        return ran

    async def add_backup_keys(self) -> None:
        from nemesis_dpapi import DomainBackupKey

        for guid, key_data in self.dataset.backup_keys:
            await self.manager.upsert_domain_backup_key(
                DomainBackupKey(guid=guid, key_data=key_data, domain_controller=None), project_id=self.project_id
            )
        await drain(self.manager)

    async def submit_password(self) -> None:
        from nemesis_dpapi import Password
        from nemesis_dpapi.masterkey_decryptor import MasterKeyDecryptorService
        from nemesis_dpapi.types import Sid

        if not (self.dataset.password and self.dataset.sid):
            return
        service = MasterKeyDecryptorService(self.manager)
        await service.process_password_based_credential(
            Password(value=self.dataset.password), Sid(self.dataset.sid), project_id=self.project_id
        )
        await asyncio.gather(*list(service._background_tasks))
        await drain(self.manager)

    async def run_step(self, step: str) -> None:
        """Run one step; a step ending in "~" ingests its files in reverse order (e.g. SYSTEM before SECURITY)."""
        await self._ensure_project()
        reverse = step.endswith("~")
        step = step.rstrip("~")
        if step == "backupkey":
            await self.add_backup_keys()
        elif step == "password":
            await self.submit_password()
        else:
            items = self.dataset.of(step)
            for item in reversed(items) if reverse else items:
                await self.ingest(item)

    async def snapshot(self, attributed_only: bool = False) -> dict:
        """Structural state of the project: decryption counts only.

        With ``attributed_only``, Chromium rows whose profile (user) could not be read from the path are left out:
        their unique keys contain a NULL username, so every upload of such a file adds rows.
        """
        mks = await self.manager.get_masterkeys(project_id=self.project_id)
        where = "project_id = $1" + (" AND username IS NOT NULL" if attributed_only else "")

        async def q(query: str):
            return await self.pool.fetchrow(query.replace("project_id = $1", where), self.project_id)

        logins = await q(
            """SELECT count(*) AS total, count(*) FILTER (WHERE is_decrypted) AS dec,
                      count(*) FILTER (WHERE is_decrypted AND coalesce(password_value_dec, '') = '') AS dec_empty
               FROM chromium.logins WHERE project_id = $1"""
        )
        cookies = await q(
            """SELECT count(*) AS total, count(*) FILTER (WHERE is_decrypted) AS dec
               FROM chromium.cookies WHERE project_id = $1"""
        )
        state_keys = await q(
            """SELECT count(*) AS total,
                      count(*) FILTER (WHERE key_is_decrypted) AS key_dec,
                      count(*) FILTER (WHERE length(app_bound_key_enc) > 0) AS abe,
                      count(*) FILTER (WHERE app_bound_key_is_decrypted) AS abe_dec
               FROM chromium.state_keys WHERE project_id = $1"""
        )
        chrome_keys = await self.pool.fetchrow(
            """SELECT count(*) AS total, count(*) FILTER (WHERE key_is_decrypted) AS dec
               FROM chromium.chrome_keys WHERE project_id = $1""",
            self.project_id,
        )
        return {
            "masterkeys": len(mks),
            "masterkeys_decrypted": sum(1 for m in mks if m.is_decrypted),
            "masterkeys_decrypted_by_type": sorted(
                (t, sum(1 for m in mks if m.is_decrypted and m.masterkey_type.value == t))
                for t in {m.masterkey_type.value for m in mks}
            ),
            "system_credentials": len(await self.manager.get_system_credentials(project_id=self.project_id)),
            "logins": dict(logins),
            "cookies": dict(cookies),
            "state_keys": dict(state_keys),
            "chrome_keys": dict(chrome_keys),
        }

    async def pending_rows(self) -> int:
        """Undecrypted Chromium values of the project."""
        row = await self.pool.fetchrow(
            "SELECT (SELECT count(*) FROM chromium.logins WHERE project_id = $1 AND NOT is_decrypted)"
            " + (SELECT count(*) FROM chromium.cookies WHERE project_id = $1 AND NOT is_decrypted) AS n",
            self.project_id,
        )
        return row["n"]

    async def decrypted_values(self) -> list[str]:
        rows = await self.pool.fetch(
            "SELECT password_value_dec AS v FROM chromium.logins WHERE project_id = $1 AND is_decrypted "
            "UNION ALL SELECT value_dec FROM chromium.cookies WHERE project_id = $1 AND is_decrypted",
            self.project_id,
        )
        return [r["v"] for r in rows]


async def drain(manager) -> None:
    """Wait for the auto-decryption observer's background tasks (and the tasks they start)."""
    observer = manager._auto_decrypt_observer
    for _ in range(50):
        tasks = [t for t in (observer._background_tasks if observer else ()) if not t.done()]
        if not tasks:
            return
        await asyncio.gather(*tasks, return_exceptions=True)


# --------------------------------------------------------------------------------------------------------------------
# Fixtures
# --------------------------------------------------------------------------------------------------------------------


@pytest_asyncio.fixture
async def pg_pool():
    import asyncpg

    pool = await asyncpg.create_pool(os.environ[POSTGRES_ENV], min_size=1, max_size=8)
    yield pool
    await pool.close()


@pytest.fixture
def log_collector():
    collector = _Collector()
    root = logging.getLogger()
    root.addHandler(collector)
    yield collector
    root.removeHandler(collector)


async def run_scenario(dataset: Dataset, pool, storage: str, steps: list[str]) -> tuple[dict, list[str]]:
    from nemesis_dpapi import DpapiManager

    project_id = uuid.uuid4()
    source = f"host://dpapi-ds-{project_id.hex[:10]}"
    async with DpapiManager(storage_backend=pool if storage == "postgres" else "memory") as manager:
        pipeline = Pipeline(dataset, pool, manager, project_id, source)
        pipeline.create_modules()
        await manager.subscribe(PlaintextMasterKeyRetry(manager, pool))
        for step in steps:
            await pipeline.run_step(step)
        return await pipeline.snapshot(), await pipeline.decrypted_values()


KEY_STEPS = ["backupkey", "hive", "lsass", "password"]
DATA_STEPS = ["masterkey", "cng", "chromium"]

ORDERS = {
    "keys_first": KEY_STEPS + DATA_STEPS,
    "data_first": DATA_STEPS + KEY_STEPS,
    "interleaved": ["masterkey", "chromium", "hive", "backupkey", "cng", "lsass", "password"],
    "reversed": [f"{step}~" for step in reversed(KEY_STEPS + DATA_STEPS)],
}


def _ids(ds: Dataset) -> str:
    return f"dataset{DATASETS.index(ds)}"


def _assert_values_printable(values: list[str]) -> None:
    for v in values:
        assert isinstance(v, str)
        assert v, "a decrypted value is empty"
        assert v.isprintable(), "a decrypted value is not printable text"


@pytest.mark.asyncio
@pytest.mark.parametrize("storage", ["memory", "postgres"])
@pytest.mark.parametrize("dataset", DATASETS, ids=_ids)
async def test_ingestion_order_does_not_change_the_outcome(dataset, storage, pg_pool, log_collector):
    results = {}
    for name, steps in ORDERS.items():
        results[name] = await run_scenario(dataset, pg_pool, storage, steps)

    baseline, values = results["keys_first"]
    print(f"\n{_ids(dataset)} {storage}: {json.dumps(baseline, default=str)}")
    for name, (snapshot, _) in results.items():
        assert snapshot == baseline, f"order {name} differs from keys_first"
    assert baseline["masterkeys"] > 0
    assert baseline["masterkeys_decrypted"] > 0
    if baseline["logins"]["dec"] or baseline["cookies"]["dec"]:
        _assert_values_printable(values)
    assert not log_collector.errors(), log_collector.errors()


@pytest.mark.asyncio
@pytest.mark.parametrize("dataset", DATASETS, ids=_ids)
async def test_reingesting_everything_is_idempotent(dataset, pg_pool, log_collector):
    from nemesis_dpapi import DpapiManager

    project_id = uuid.uuid4()
    async with DpapiManager(storage_backend=pg_pool) as manager:
        pipeline = Pipeline(dataset, pg_pool, manager, project_id, f"host://dpapi-ds-{project_id.hex[:10]}")
        pipeline.create_modules()
        await manager.subscribe(PlaintextMasterKeyRetry(manager, pg_pool))
        for step in ORDERS["keys_first"]:
            await pipeline.run_step(step)
        first = await pipeline.snapshot(attributed_only=True)
        pending_first = await pipeline.pending_rows()
        for step in ORDERS["data_first"]:
            await pipeline.run_step(step)
        second = await pipeline.snapshot(attributed_only=True)
        pending_second = await pipeline.pending_rows()
    assert second == first
    # Unattributed rows are added again, but decrypted like the first copies
    assert pending_second == pending_first
    assert not log_collector.errors(), log_collector.errors()


@pytest.mark.asyncio
@pytest.mark.parametrize("key_step", ["backupkey", "hive", "lsass"])
@pytest.mark.parametrize("dataset", DATASETS, ids=_ids)
async def test_each_key_source_alone_before_and_after_the_data(dataset, key_step, pg_pool, log_collector):
    before, _ = await run_scenario(dataset, pg_pool, "postgres", [key_step, *DATA_STEPS])
    after, values = await run_scenario(dataset, pg_pool, "postgres", [*DATA_STEPS, key_step])
    print(f"\n{_ids(dataset)} {key_step}: {json.dumps(before, default=str)}")
    assert after == before
    if after["logins"]["dec"] or after["cookies"]["dec"]:
        _assert_values_printable(values)
    assert not log_collector.errors(), log_collector.errors()


@pytest.mark.asyncio
@pytest.mark.parametrize("dataset", [d for d in DATASETS if d.password and d.sid], ids=_ids)
async def test_password_decrypts_the_users_masterkeys(dataset, pg_pool, log_collector):
    """A submitted password is used once, on the masterkeys already stored (it is not kept for later uploads)."""
    snapshot, values = await run_scenario(dataset, pg_pool, "postgres", [*DATA_STEPS, "password"])
    print(f"\n{_ids(dataset)} password: {json.dumps(snapshot, default=str)}")
    assert dict(snapshot["masterkeys_decrypted_by_type"]).get("user", 0) > 0
    if snapshot["logins"]["dec"] or snapshot["cookies"]["dec"]:
        _assert_values_printable(values)
    assert not log_collector.errors(), log_collector.errors()
