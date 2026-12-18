"""The Postgres repositories against a real database: the merge/write-once SQL only runs for real here.

Opt-in: set NEMESIS_DPAPI_TEST_POSTGRES_DSN to a throwaway database with infra/postgres/01-schema.sql loaded, e.g.

    docker run -d --rm --name dpapi-pg -e POSTGRES_PASSWORD=pw -p 127.0.0.1:55432:5432 \
        -v $PWD/infra/postgres/01-schema.sql:/docker-entrypoint-initdb.d/01-schema.sql:ro postgres:18
    NEMESIS_DPAPI_TEST_POSTGRES_DSN=postgresql://postgres:pw@127.0.0.1:55432/postgres

With NEMESIS_DPAPI_TEST_SERVICE_DSN as well (nemesis_enrichment's URL), the repositories run as file-enrichment's
own role. Every test works in its own random project and deletes its rows afterwards.
"""

import base64
import json
import os
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from nemesis_dpapi import DomainBackupKey, DpapiManager, MasterKey, MasterKeyType
from nemesis_dpapi.core import Blob, MasterKeyFile, PlaintextSource
from nemesis_dpapi.exceptions import WriteOnceViolationError
from nemesis_dpapi.storage_postgres import PostgresDomainBackupKeyRepository, PostgresMasterKeyRepository

# masterkey_domain.bin's GUID and plaintext, which decrypt blob_without_entropy.bin
from tests.test_masterkey_merge import MASTERKEY_BYTES, MASTERKEY_GUID

DSN = os.environ.get("NEMESIS_DPAPI_TEST_POSTGRES_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="set NEMESIS_DPAPI_TEST_POSTGRES_DSN to run against Postgres")
# file-enrichment's own login role for the code under test (NEMESIS_DPAPI_TEST_SERVICE_DSN); the owner's when not given
SERVICE_DSN = os.environ.get("NEMESIS_DPAPI_TEST_SERVICE_DSN") or DSN


@pytest_asyncio.fixture
async def pool():
    import asyncpg

    pool = await asyncpg.create_pool(SERVICE_DSN, min_size=1, max_size=4)
    yield pool
    await pool.close()


async def _new_project():
    """A new project's id (made by the owner), its dpapi rows deleted after."""
    import asyncpg

    pool = await asyncpg.create_pool(DSN, min_size=1, max_size=1)
    async with pool.acquire() as conn:
        project_id = await conn.fetchval(
            "INSERT INTO projects (name) VALUES ($1) RETURNING id", f"pgtest-{uuid4().hex[:12]}"
        )
    yield project_id
    async with pool.acquire() as conn:
        for table in ("dpapi.masterkeys", "dpapi.domain_backup_keys", "dpapi.system_credentials"):
            await conn.execute(f"DELETE FROM {table} WHERE project_id = $1", project_id)
    await pool.close()


@pytest_asyncio.fixture
async def project_id():
    async for project_id in _new_project():
        yield project_id


@pytest_asyncio.fixture
async def other_project_id():
    async for project_id in _new_project():
        yield project_id


def file_record(get_file_path) -> MasterKey:
    masterkey_file = MasterKeyFile.from_file(get_file_path("masterkey_domain.bin"))
    backup_key = masterkey_file.domain_backup_key
    return MasterKey(
        guid=masterkey_file.masterkey_guid,
        encrypted_key_usercred=masterkey_file.master_key,
        encrypted_key_backup=backup_key.raw_bytes if backup_key else None,
        backup_key_guid=backup_key.guid_key if backup_key else None,
        masterkey_type=MasterKeyType.USER,
    )


def lsass_record(plaintext: bytes = MASTERKEY_BYTES) -> MasterKey:
    return MasterKey(guid=MASTERKEY_GUID, masterkey_type=MasterKeyType.UNKNOWN, plaintext_key=plaintext)


def backup_key(read_file_text, domain_controller: str | None = None) -> DomainBackupKey:
    data = json.loads(read_file_text("backupkey.json"))
    return DomainBackupKey(
        guid=UUID(data["backup_key_guid"]), key_data=base64.b64decode(data["key"]), domain_controller=domain_controller
    )


async def stored(pool, project_id) -> MasterKey:
    return (await PostgresMasterKeyRepository(pool).get_masterkeys(guid=MASTERKEY_GUID, project_id=project_id))[0]


@pytest.mark.asyncio
@pytest.mark.parametrize("lsass_first", [False, True])
async def test_file_and_lsass_records_merge_in_either_order(
    pool, project_id, get_file_path, blob_without_entropy, lsass_first
):
    async with DpapiManager(storage_backend=pool, auto_decrypt=False) as manager:
        records = [file_record(get_file_path), lsass_record()]
        for record in reversed(records) if lsass_first else records:
            await manager.upsert_masterkey(record, project_id=project_id)

        mk = await stored(pool, project_id)
        assert mk.plaintext_key == MASTERKEY_BYTES
        assert mk.encrypted_key_usercred == records[0].encrypted_key_usercred
        assert mk.encrypted_key_backup == records[0].encrypted_key_backup
        assert mk.backup_key_guid == records[0].backup_key_guid
        assert mk.masterkey_type == MasterKeyType.USER
        assert await manager.decrypt_blob(Blob.from_bytes(blob_without_entropy), project_id=project_id)


@pytest.mark.asyncio
async def test_repository_sql_merges_without_the_manager(pool, project_id, get_file_path):
    """The SQL alone fills NULL columns and lets 'unknown' yield to a known type."""
    repo = PostgresMasterKeyRepository(pool)
    await repo.upsert_masterkey(lsass_record(), project_id=project_id)
    await repo.upsert_masterkey(file_record(get_file_path), project_id=project_id)

    mk = await stored(pool, project_id)
    assert mk.plaintext_key == MASTERKEY_BYTES
    assert mk.encrypted_key_usercred is not None
    assert mk.masterkey_type == MasterKeyType.USER


@pytest.mark.asyncio
async def test_repository_sql_never_overwrites_a_conflicting_row(pool, project_id, get_file_path):
    repo = PostgresMasterKeyRepository(pool)
    await repo.upsert_masterkey(lsass_record(), project_id=project_id)
    conflicting = file_record(get_file_path).model_copy(update={"plaintext_key": b"\x07" * 64})
    await repo.upsert_masterkey(conflicting, project_id=project_id)

    mk = await stored(pool, project_id)
    assert mk.plaintext_key == MASTERKEY_BYTES
    # The whole row is left alone, not only the conflicting column
    assert mk.encrypted_key_usercred is None
    assert mk.masterkey_type == MasterKeyType.UNKNOWN


@pytest.mark.asyncio
async def test_conflicting_plaintext_is_rejected_and_first_key_kept(pool, project_id):
    async with DpapiManager(storage_backend=pool, auto_decrypt=False) as manager:
        await manager.upsert_masterkey(lsass_record(), project_id=project_id)
        with pytest.raises(WriteOnceViolationError):
            await manager.upsert_masterkey(lsass_record(b"\x07" * 64), project_id=project_id)
        assert (await stored(pool, project_id)).plaintext_key == MASTERKEY_BYTES


@pytest.mark.asyncio
async def test_reingest_is_idempotent_and_publishes_nothing(pool, project_id, get_file_path):
    async with DpapiManager(storage_backend=pool, auto_decrypt=False) as manager:
        await manager.upsert_masterkey(file_record(get_file_path), project_id=project_id)
        await manager.upsert_masterkey(lsass_record(), project_id=project_id)
        before = await stored(pool, project_id)

        events = []

        class Recorder:
            async def update(self, event):
                events.append(event)

        await manager.subscribe(Recorder())  # ty: ignore[invalid-argument-type]
        await manager.upsert_masterkey(file_record(get_file_path), project_id=project_id)
        await manager.upsert_masterkey(lsass_record(), project_id=project_id)

        assert await stored(pool, project_id) == before
        assert events == []
        async with pool.acquire() as conn:
            assert await conn.fetchval("SELECT count(*) FROM dpapi.masterkeys WHERE project_id = $1", project_id) == 1


@pytest.mark.asyncio
async def test_masterkeys_do_not_cross_projects(pool, project_id, other_project_id):
    async with DpapiManager(storage_backend=pool, auto_decrypt=False) as manager:
        await manager.upsert_masterkey(lsass_record(), project_id=project_id)
        await manager.upsert_masterkey(
            lsass_record(b"\x07" * 64), project_id=other_project_id
        )  # no conflict across projects
        assert (await stored(pool, project_id)).plaintext_key == MASTERKEY_BYTES
        assert (await stored(pool, other_project_id)).plaintext_key == b"\x07" * 64


@pytest.mark.asyncio
@pytest.mark.parametrize("key_first", [True, False])
async def test_backup_key_decrypts_user_masterkey_in_either_order(
    pool, project_id, get_file_path, read_file_text, key_first
):
    async with DpapiManager(storage_backend=pool, auto_decrypt=True) as manager:
        steps = [
            lambda: manager.upsert_domain_backup_key(backup_key(read_file_text), project_id=project_id),
            lambda: manager.upsert_masterkey(file_record(get_file_path), project_id=project_id),
        ]
        for step in steps if key_first else reversed(steps):
            await step()
        observer = manager._auto_decrypt_observer
        assert observer is not None
        while pending := [t for t in observer._background_tasks if not t.done()]:
            for task in pending:
                await task

        assert (await stored(pool, project_id)).plaintext_key == MASTERKEY_BYTES


@pytest.mark.asyncio
async def test_backup_key_resubmitted_without_domain_controller(pool, project_id, read_file_text):
    """Re-submitting a stored backup key without its DC (or with it, after a submission without) is a no-op that
    keeps the DC; it used to fail on the write-once WHERE returning no row."""
    repo = PostgresDomainBackupKeyRepository(pool)
    async with DpapiManager(storage_backend=pool, auto_decrypt=False) as manager:
        key_id = await manager.upsert_domain_backup_key(backup_key(read_file_text), project_id=project_id)
        assert (
            await manager.upsert_domain_backup_key(backup_key(read_file_text, "DC01"), project_id=project_id) == key_id
        )
        assert await manager.upsert_domain_backup_key(backup_key(read_file_text), project_id=project_id) == key_id

        keys = await repo.get_backup_keys(project_id=project_id)
        assert [k.domain_controller for k in keys] == ["DC01"]

        with pytest.raises(WriteOnceViolationError):
            await manager.upsert_domain_backup_key(backup_key(read_file_text, "DC02"), project_id=project_id)
        with pytest.raises(WriteOnceViolationError):
            await repo.upsert_backup_key(backup_key(read_file_text, "DC02"), project_id=project_id)
        assert [k.domain_controller for k in await repo.get_backup_keys(project_id=project_id)] == ["DC01"]


def provenance_record(plaintext: bytes, source: PlaintextSource, verified: bool = False) -> MasterKey:
    return MasterKey(
        guid=MASTERKEY_GUID,
        masterkey_type=MasterKeyType.UNKNOWN,
        plaintext_key=plaintext,
        plaintext_source=source,
        plaintext_verified=verified,
    )


@pytest.mark.asyncio
async def test_repository_sql_lets_a_verified_plaintext_replace_an_unverified_one(pool, project_id, get_file_path):
    repo = PostgresMasterKeyRepository(pool)
    await repo.upsert_masterkey(file_record(get_file_path), project_id=project_id)
    await repo.upsert_masterkey(
        provenance_record(b"\x07" * 64, PlaintextSource.DOMAIN_BACKUP_KEY), project_id=project_id
    )
    await repo.upsert_masterkey(
        provenance_record(MASTERKEY_BYTES, PlaintextSource.CREDENTIAL, verified=True), project_id=project_id
    )

    mk = await stored(pool, project_id)
    assert mk.plaintext_key == MASTERKEY_BYTES
    assert mk.plaintext_verified is True
    assert mk.plaintext_source == PlaintextSource.CREDENTIAL
    assert mk.encrypted_key_usercred is not None  # the rest of the row is kept
    assert mk.masterkey_type == MasterKeyType.USER


@pytest.mark.asyncio
async def test_repository_sql_never_lets_unverified_replace_verified(pool, project_id):
    repo = PostgresMasterKeyRepository(pool)
    await repo.upsert_masterkey(
        provenance_record(MASTERKEY_BYTES, PlaintextSource.CREDENTIAL, verified=True), project_id=project_id
    )
    await repo.upsert_masterkey(provenance_record(b"\x07" * 64, PlaintextSource.LSASS), project_id=project_id)
    await repo.upsert_masterkey(
        provenance_record(b"\x08" * 64, PlaintextSource.DPAPI_SYSTEM, True), project_id=project_id
    )

    mk = await stored(pool, project_id)
    assert mk.plaintext_key == MASTERKEY_BYTES
    assert mk.plaintext_source == PlaintextSource.CREDENTIAL


@pytest.mark.asyncio
async def test_repository_sql_promotes_the_same_key_when_verified(pool, project_id):
    repo = PostgresMasterKeyRepository(pool)
    await repo.upsert_masterkey(provenance_record(MASTERKEY_BYTES, PlaintextSource.LSASS), project_id=project_id)
    assert (await stored(pool, project_id)).plaintext_verified is False
    await repo.upsert_masterkey(
        provenance_record(MASTERKEY_BYTES, PlaintextSource.DPAPI_SYSTEM, verified=True), project_id=project_id
    )
    await repo.upsert_masterkey(provenance_record(MASTERKEY_BYTES, PlaintextSource.LSASS), project_id=project_id)

    mk = await stored(pool, project_id)
    assert mk.plaintext_verified is True
    assert mk.plaintext_source == PlaintextSource.DPAPI_SYSTEM


@pytest.mark.asyncio
async def test_schema_refuses_a_verified_row_from_an_unverifiable_source(pool, project_id):
    import asyncpg

    async with pool.acquire() as conn:
        with pytest.raises(asyncpg.CheckViolationError):
            await conn.execute(
                "INSERT INTO dpapi.masterkeys (project_id, guid, plaintext_key, plaintext_key_sha1, plaintext_verified,"
                " plaintext_source) VALUES ($1, $2, $3, $4, TRUE, 'lsass')",
                project_id,
                str(uuid4()),
                b"\x01" * 64,
                b"\x02" * 20,
            )
