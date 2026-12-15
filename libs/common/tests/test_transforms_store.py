"""common.transforms_store against a real Postgres: the asyncpg functions (file_enrichment) and their psycopg twins
(web-api's add_transform) run the same cases, so both follow one rule.

Opt-in: NEMESIS_TEST_POSTGRES_URL, the database owner's URL of a database loaded from infra/postgres/01-schema.sql.
"""

import asyncio
import os
import uuid
from dataclasses import dataclass
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import asyncpg
import psycopg
import pytest
from common.models import Transform
from common.transforms_store import (
    delete_unused_transform_files,
    delete_unused_transform_files_psycopg,
    file_project_id,
    replace_module_transforms,
    replace_module_transforms_psycopg,
)

URL = os.getenv("NEMESIS_TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not URL, reason="NEMESIS_TEST_POSTGRES_URL not set")
# The service's own login role for the code under test (NEMESIS_TEST_POSTGRES_SERVICE_DSN); the owner's when not given
SERVICE_DSN = os.getenv("NEMESIS_TEST_POSTGRES_SERVICE_DSN") or URL
PROJECT_ID = uuid.UUID("7a1d0c4e-0000-4000-8000-00000000f001")
PROJECT_NAME = "transforms-store-test"


def add_file(object_id: uuid.UUID) -> None:
    with psycopg.connect(URL, autocommit=True) as conn:
        conn.execute(
            "INSERT INTO projects (id, name) VALUES (%s, %s) ON CONFLICT DO NOTHING", (PROJECT_ID, PROJECT_NAME)
        )
        conn.execute(
            "INSERT INTO files_enriched (object_id, agent_id, source, project_id, timestamp, path, file_name,"
            " size, magic_type, mime_type, is_plaintext, is_container, hashes)"
            " VALUES (%s, 'a', 'host://x', %s, now(), '/x/a', 'a', 1,"
            " 'text', 'text/plain', true, false, %s)",
            (object_id, PROJECT_ID, '{"md5": "0", "sha1": "0", "sha256": "0"}'),
        )


def transform_ids(object_id: uuid.UUID, module: str | None = None) -> set[uuid.UUID]:
    with psycopg.connect(URL, autocommit=True) as conn:
        rows = conn.execute(
            "SELECT transform_object_id FROM transforms WHERE object_id = %s AND (%s::text IS NULL OR module_name = %s)",
            (object_id, module, module),
        ).fetchall()
    return {r[0] for r in rows}


def transforms(*ids: uuid.UUID) -> list[Transform]:
    return [Transform(type="displayable_parsed", object_id=t, metadata={"file_name": "x.md"}) for t in ids]


@dataclass
class Twin:
    """One implementation: STORE (object_id, module, transforms) -> replaced ids, in one transaction, then
    CLEANUP(storage, ids)."""

    name: str
    store: Any
    cleanup: Any


async def _asyncpg_store(object_id, module, items):
    conn = await asyncpg.connect(SERVICE_DSN)
    try:
        async with conn.transaction():
            return await replace_module_transforms(conn, object_id, module, items)
    finally:
        await conn.close()


async def _asyncpg_cleanup(storage, ids):
    pool = await asyncpg.create_pool(SERVICE_DSN, min_size=1, max_size=2)
    try:
        await delete_unused_transform_files(pool, storage, ids, PROJECT_ID)
    finally:
        await pool.close()


async def _psycopg_store(object_id, module, items):
    def run():
        with psycopg.connect(SERVICE_DSN) as conn:  # one transaction, committed when the block ends
            return replace_module_transforms_psycopg(conn, object_id, module, items)

    return await asyncio.to_thread(run)


async def _psycopg_cleanup(storage, ids):
    await delete_unused_transform_files_psycopg(lambda: psycopg.connect(SERVICE_DSN), storage, ids, PROJECT_ID)


TWINS = [
    Twin("asyncpg", _asyncpg_store, _asyncpg_cleanup),
    Twin("psycopg", _psycopg_store, _psycopg_cleanup),
]


@pytest.fixture(params=TWINS, ids=lambda t: t.name)
def env(request):
    twin: Twin = request.param
    storage = MagicMock(delete_object=AsyncMock())
    object_id = uuid.uuid4()
    add_file(object_id)

    def store(module, *ids):
        async def both():
            replaced = await twin.store(object_id, module, transforms(*ids))
            await twin.cleanup(storage, replaced)
            return replaced

        return asyncio.run(both())

    yield store, storage, object_id
    with psycopg.connect(URL, autocommit=True) as conn:
        conn.execute("DELETE FROM files_enriched WHERE project_id = %s", (PROJECT_ID,))
        conn.execute("DELETE FROM projects WHERE id = %s", (PROJECT_ID,))


def test_rerun_replaces_the_modules_transforms_and_deletes_the_old_file(env):
    store, storage, object_id = env
    first, second = uuid.uuid4(), uuid.uuid4()
    assert store("mod_a", first) == []
    assert store("mod_a", second) == [first]  # replay / re-run
    assert transform_ids(object_id) == {second}
    # From the file's project: objects are stored under it
    storage.delete_object.assert_awaited_once_with(first, project_id=PROJECT_ID)


def test_other_modules_transforms_are_untouched(env):
    store, _storage, object_id = env
    a, b, a2 = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    store("mod_a", a)
    store("mod_b", b)
    store("mod_a", a2)
    assert transform_ids(object_id, "mod_b") == {b}
    assert transform_ids(object_id, "mod_a") == {a2}


def test_same_output_kept_and_files_still_in_use_are_not_deleted(env):
    store, storage, object_id = env
    kept, published = uuid.uuid4(), uuid.uuid4()
    store("mod_a", kept, published)
    add_file(published)  # this output was also submitted as a file of its own
    store("mod_a", kept)
    assert transform_ids(object_id) == {kept}
    storage.delete_object.assert_not_awaited()


def test_an_object_another_transform_row_refers_to_is_not_deleted(env):
    store, storage, object_id = env
    shared = uuid.uuid4()
    store("mod_a", shared)
    store("mod_b", shared)  # the same object, recorded by another module too
    store("mod_a", uuid.uuid4())
    assert transform_ids(object_id, "mod_b") == {shared}
    storage.delete_object.assert_not_awaited()


def test_a_failed_file_delete_does_not_fail_the_store(env):
    store, storage, object_id = env
    storage.delete_object.side_effect = RuntimeError("seaweedfs down")
    store("mod_a", uuid.uuid4())
    new = uuid.uuid4()
    store("mod_a", new)
    assert transform_ids(object_id) == {new}


def test_metadata_is_stored_as_json(env):
    store, _storage, _object_id = env
    first = uuid.uuid4()
    store("mod_a", first)
    with psycopg.connect(URL, autocommit=True) as conn:
        row = conn.execute(
            "SELECT metadata, module_name, type FROM transforms WHERE transform_object_id = %s", (first,)
        ).fetchone()
    assert row == ({"file_name": "x.md"}, "mod_a", "displayable_parsed")


def test_file_project_id_reads_the_files_project(env):
    _store, _storage, object_id = env

    async def lookup(oid):
        pool = await asyncpg.create_pool(URL, min_size=1, max_size=1)
        try:
            return await file_project_id(pool, oid)
        finally:
            await pool.close()

    assert asyncio.run(lookup(object_id)) == PROJECT_ID
    with pytest.raises(LookupError):
        asyncio.run(lookup(uuid.uuid4()))
