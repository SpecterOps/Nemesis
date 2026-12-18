"""A placeholder link and the file it names, written at the same time, end resolved (against a real Postgres).

Opt-in: NEMESIS_TEST_POSTGRES_DSN pointing at a throwaway "enrichment" database with infra/postgres/01-schema.sql
loaded, e.g.
    docker run -d --rm --name fl-test-pg -e POSTGRES_PASSWORD=test -e POSTGRES_DB=enrichment -p 127.0.0.1:55432:5432 \\
        -v "$PWD/infra/postgres/01-schema.sql:/docker-entrypoint-initdb.d/01-schema.sql:ro" postgres:18.7
    NEMESIS_TEST_POSTGRES_DSN=postgresql://postgres:test@127.0.0.1:55432/enrichment uv run pytest -q
"""

import os
import uuid
from datetime import UTC, datetime

import asyncpg
import pytest
import pytest_asyncio
from common.models import FileEnriched, FileHashes
from file_linking import FileListingStatus
from file_linking.rules_engine import FileLinkingEngine

DSN = os.getenv("NEMESIS_TEST_POSTGRES_DSN")
pytestmark = [pytest.mark.asyncio, pytest.mark.skipif(not DSN, reason="NEMESIS_TEST_POSTGRES_DSN not set")]

SOURCE = "host://placeholder-race"
LOCAL_STATE = "/C:/collect.zip!/Users/bob/AppData/Local/Google/Chrome/User Data/Local State"
TEMPLATE = "/C:/collect.zip!/Users/bob/AppData/Roaming/Microsoft/Protect/<WINDOWS_SECURITY_IDENTIFIER>/1234abcd"
REAL = "/C:/collect.zip!/Users/bob/AppData/Roaming/Microsoft/Protect/S-1-5-21-1-2-3-1104/1234abcd"


@pytest_asyncio.fixture
async def pool():
    pool = await asyncpg.create_pool(DSN, min_size=1, max_size=4)
    yield pool
    await pool.close()


@pytest_asyncio.fixture
async def project(pool):
    project_id = uuid.uuid4()
    await pool.execute("INSERT INTO projects (id, name) VALUES ($1, $2)", project_id, f"fl-race-{project_id.hex[:8]}")
    yield project_id
    await pool.execute("DELETE FROM file_linkings WHERE project_id = $1", project_id)
    await pool.execute("DELETE FROM file_listings WHERE project_id = $1", project_id)
    await pool.execute("DELETE FROM files_enriched WHERE project_id = $1", project_id)
    await pool.execute("DELETE FROM projects WHERE id = $1", project_id)


def engine(pool, tmp_path) -> FileLinkingEngine:
    rules = tmp_path / "rules"
    rules.mkdir(exist_ok=True)
    return FileLinkingEngine(connection_pool=pool, rules_dir=str(rules))


async def masterkey_file(pool, project_id) -> FileEnriched:
    file = FileEnriched(
        object_id=uuid.uuid4(),
        agent_id="test",
        source=SOURCE,
        project_id=project_id,
        timestamp=datetime.now(UTC),
        path=REAL,
        file_name="1234abcd",
        size=740,
        hashes=FileHashes(md5="0" * 32, sha1="0" * 40, sha256="0" * 64),
        magic_type="data",
        mime_type="application/octet-stream",
        is_plaintext=False,
        is_container=False,
    )
    await pool.execute(
        """INSERT INTO files_enriched (object_id, agent_id, source, project_id, timestamp, path, file_name, size,
               magic_type, mime_type, is_plaintext, is_container, hashes)
           VALUES ($1, 'test', $2, $3, now(), $4, '1234abcd', 740, 'data', 'application/octet-stream', FALSE, FALSE,
               '{}'::jsonb)""",
        file.object_id,
        SOURCE,
        project_id,
        REAL,
    )
    return file


async def state(pool, project_id):
    listings = await pool.fetch(
        "SELECT path, status, object_id IS NOT NULL AS stored FROM file_listings WHERE project_id = $1 ORDER BY path",
        project_id,
    )
    linkings = await pool.fetch(
        "SELECT file_path_1, file_path_2 FROM file_linkings WHERE project_id = $1 ORDER BY 1, 2", project_id
    )
    return [tuple(r) for r in listings], [tuple(r) for r in linkings]


async def test_the_file_listed_between_the_placeholders_check_and_its_write_resolves_it(pool, project, tmp_path):
    """The masterkey is listed (and runs its forward resolution, finding nothing) after the link's backward check
    missed it but before the placeholder is written: the check after writing resolves it."""
    linker, lister = engine(pool, tmp_path), engine(pool, tmp_path)
    mk = await masterkey_file(pool, project)
    real_check = linker.placeholder_resolver.try_resolve_placeholder_path

    checks = []

    async def check_then_list_the_file(project_id, source, placeholder_path):
        found = await real_check(project_id, source, placeholder_path)
        checks.append(found)
        if len(checks) == 1:
            await lister.apply_linking_rules(mk)  # the masterkey's workflow, in between
        return found

    linker.placeholder_resolver.try_resolve_placeholder_path = check_then_list_the_file

    await linker.add_programmatic_linking(project, SOURCE, LOCAL_STATE, [TEMPLATE], "windows:user_masterkey")

    assert checks == [None, REAL]  # the first check missed the file; the one after writing found it
    listings, linkings = await state(pool, project)
    assert listings == [(REAL, "collected", True)]
    assert linkings == [(LOCAL_STATE, REAL)]


async def test_a_placeholder_written_before_the_file_is_listed_is_resolved_by_it(pool, project, tmp_path):
    linker, lister = engine(pool, tmp_path), engine(pool, tmp_path)
    await linker.add_programmatic_linking(project, SOURCE, LOCAL_STATE, [TEMPLATE], "windows:user_masterkey")
    assert (await state(pool, project))[0] == [(TEMPLATE, "needs_to_be_collected", False)]

    await lister.apply_linking_rules(await masterkey_file(pool, project))

    listings, linkings = await state(pool, project)
    assert listings == [(REAL, "collected", True)]
    assert linkings == [(LOCAL_STATE, REAL)]


async def test_a_placeholder_left_beside_the_listed_file_merges_into_it(pool, project, tmp_path):
    """Both rows exist (the race's leftover): resolving drops the placeholder listing and moves its linking, and a
    linking that already points at the file is not doubled."""
    linker = engine(pool, tmp_path)
    db = linker.db_service
    await db.add_file_listing(project, SOURCE, TEMPLATE, FileListingStatus.NEEDS_TO_BE_COLLECTED)
    mk = await masterkey_file(pool, project)
    await db.add_file_listing(project, SOURCE, REAL, FileListingStatus.COLLECTED, object_id=mk.object_id)
    await db.add_file_linking(project, SOURCE, LOCAL_STATE, TEMPLATE, "windows:user_masterkey")
    await db.add_file_linking(project, SOURCE, "/C:/other/Local State", TEMPLATE, "windows:user_masterkey")
    await db.add_file_linking(project, SOURCE, "/C:/other/Local State", REAL, "windows:user_masterkey")

    assert await db.update_file_linking_path(project, SOURCE, TEMPLATE, REAL)
    assert await db.update_file_listing_path(project, SOURCE, TEMPLATE, REAL)

    listings, linkings = await state(pool, project)
    assert listings == [(REAL, "collected", True)]
    assert linkings == [(LOCAL_STATE, REAL), ("/C:/other/Local State", REAL)]
