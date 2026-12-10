"""The YARA rule set version and compile status, against a real Postgres.

yara_ruleset.version must count up for every change that changes what file enrichment compiles (and only for those:
the workers write compile_error after each load, so counting that would reload forever), and the rule manager must
record the version it loaded and each rule's compile status.

Opt-in: needs a throwaway database named "enrichment" with infra/postgres/01-schema.sql loaded, e.g.
    docker run -d --rm --name yara-test-pg -e POSTGRES_PASSWORD=test -e POSTGRES_DB=enrichment \
        -p 127.0.0.1:55433:5432 -v "$PWD/infra/postgres/01-schema.sql:/docker-entrypoint-initdb.d/01-schema.sql:ro" \
        postgres:18.7
    NEMESIS_TEST_POSTGRES_DSN=postgresql://postgres:test@127.0.0.1:55433/enrichment \
        (cd libs/file_enrichment_modules && uv run pytest tests/test_yara_ruleset_postgres.py)
"""

import os
import tempfile

import asyncpg
import pytest
import pytest_asyncio

# The rule manager checks its rules folder at import time
os.environ.setdefault("YARA_RULES_FOLDER_PATH", tempfile.gettempdir())

from file_enrichment_modules.yara.yara_manager import YaraRuleManager

DSN = os.getenv("NEMESIS_TEST_POSTGRES_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="NEMESIS_TEST_POSTGRES_DSN not set")

GOOD = "rule ruleset_test_good { condition: true }"
BAD = "rule ruleset_test_bad { condition: not_declared_anywhere }"


@pytest_asyncio.fixture
async def conn():
    c = await asyncpg.connect(DSN)
    await c.execute("DELETE FROM yara_rules WHERE name LIKE 'ruleset_test_%'")
    yield c
    await c.execute("DELETE FROM yara_rules WHERE name LIKE 'ruleset_test_%'")
    await c.close()


@pytest_asyncio.fixture
async def pool():
    p = await asyncpg.create_pool(DSN, min_size=1, max_size=2)
    yield p
    await p.close()


async def version(conn) -> int:
    return await conn.fetchval("SELECT version FROM yara_ruleset")


async def add(conn, name="ruleset_test_good", content=GOOD, **columns):
    await conn.execute(
        "INSERT INTO yara_rules (name, content, source, enabled, alert_enabled) VALUES ($1, $2, $3, $4, $5)",
        name,
        content,
        columns.get("source", "test"),
        columns.get("enabled", True),
        columns.get("alert_enabled", True),
    )


@pytest.mark.asyncio
async def test_ruleset_has_exactly_one_row(conn):
    assert await conn.fetchval("SELECT count(*) FROM yara_ruleset") == 1
    with pytest.raises(asyncpg.exceptions.PostgresError):
        await conn.execute("INSERT INTO yara_ruleset (id, version) VALUES (false, 0)")
    with pytest.raises(asyncpg.UniqueViolationError):
        await conn.execute("INSERT INTO yara_ruleset (id, version) VALUES (true, 0)")


@pytest.mark.asyncio
async def test_insert_and_delete_count_up(conn):
    before = await version(conn)
    await add(conn)
    assert await version(conn) == before + 1
    await conn.execute("DELETE FROM yara_rules WHERE name = 'ruleset_test_good'")
    assert await version(conn) == before + 2


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change",
    [
        "content = content || ' '",
        "enabled = false",
        "source = 'elsewhere'",
        "source = NULL",
        "name = 'ruleset_test_renamed'",
    ],
)
async def test_changes_to_what_is_compiled_count_up(conn, change):
    await add(conn)
    before = await version(conn)
    await conn.execute(f"UPDATE yara_rules SET {change} WHERE name = 'ruleset_test_good'")
    assert await version(conn) == before + 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change",
    [
        "compile_error = 'boom'",
        "alert_enabled = false",
        "updated_at = now() - interval '1 day'",
        "enabled = enabled, content = content",  # a save that changed nothing
    ],
)
async def test_other_changes_do_not_count_up(conn, change):
    await add(conn)
    before = await version(conn)
    await conn.execute(f"UPDATE yara_rules SET {change} WHERE name = 'ruleset_test_good'")
    assert await version(conn) == before


@pytest.mark.asyncio
async def test_statements_that_change_no_rows_do_not_count_up(conn):
    await add(conn)
    before = await version(conn)
    # What every file enrichment start does for the disk rules that are already stored
    await conn.execute(
        "INSERT INTO yara_rules (name, content) VALUES ('ruleset_test_good', 'x') ON CONFLICT (name) DO NOTHING"
    )
    await conn.execute("UPDATE yara_rules SET enabled = false WHERE name = 'ruleset_test_missing'")
    await conn.execute("DELETE FROM yara_rules WHERE name = 'ruleset_test_missing'")
    assert await version(conn) == before


@pytest.mark.asyncio
async def test_a_multi_row_statement_counts_up_once(conn):
    await add(conn, "ruleset_test_a")
    await add(conn, "ruleset_test_b")
    before = await version(conn)
    await conn.execute("UPDATE yara_rules SET enabled = false WHERE name LIKE 'ruleset_test_%'")
    assert await version(conn) == before + 1


@pytest.mark.asyncio
async def test_updated_at_means_edited_not_checked(conn):
    await add(conn)
    await conn.execute("UPDATE yara_rules SET updated_at = '2020-01-01' WHERE name = 'ruleset_test_good'")
    await conn.execute("UPDATE yara_rules SET compile_error = 'boom' WHERE name = 'ruleset_test_good'")
    edited = "SELECT updated_at FROM yara_rules WHERE name = 'ruleset_test_good'"
    assert (await conn.fetchval(edited)).year == 2020
    await conn.execute("UPDATE yara_rules SET content = content || ' ' WHERE name = 'ruleset_test_good'")
    assert (await conn.fetchval(edited)).year > 2020


@pytest.mark.asyncio
async def test_the_rule_manager_records_status_and_version_without_counting_up(conn, pool):
    await add(conn, "ruleset_test_good", GOOD)
    await add(conn, "ruleset_test_bad", BAD)
    await add(conn, "ruleset_test_off", BAD, enabled=False)
    await conn.execute("UPDATE yara_rules SET compile_error = 'stale' WHERE name = 'ruleset_test_off'")

    manager = YaraRuleManager()
    manager.asyncpg_pool = pool
    await manager.load_db_rules()
    loaded = await version(conn)
    assert manager.loaded_version == loaded

    rows = dict(await conn.fetch("SELECT name, compile_error FROM yara_rules WHERE name LIKE 'ruleset_test_%'"))
    assert rows["ruleset_test_good"] is None
    assert "not_declared_anywhere" in rows["ruleset_test_bad"]
    assert rows["ruleset_test_off"] is None  # disabled: not compiled, no error
    # Writing the statuses did not change the version: the next check does not load again
    assert await manager.reload_if_changed() is False

    # Fixing the rule counts up; the next check loads and clears its error
    await conn.execute(
        "UPDATE yara_rules SET content = $1 WHERE name = 'ruleset_test_bad'", GOOD.replace("good", "bad")
    )
    assert await manager.reload_if_changed() is True
    assert await conn.fetchval("SELECT compile_error FROM yara_rules WHERE name = 'ruleset_test_bad'") is None
    assert manager.loaded_version == await version(conn)
    manager._clear_scanner()


@pytest.mark.asyncio
async def test_a_second_worker_writing_the_same_status_changes_nothing(conn, pool):
    await add(conn, "ruleset_test_bad", BAD)
    first, second = YaraRuleManager(), YaraRuleManager()
    first.asyncpg_pool = second.asyncpg_pool = pool
    await first.load_db_rules()
    stamp = await conn.fetchval("SELECT xmin::text FROM yara_rules WHERE name = 'ruleset_test_bad'")
    await second.load_db_rules()
    # IS DISTINCT FROM: the row was not rewritten
    assert await conn.fetchval("SELECT xmin::text FROM yara_rules WHERE name = 'ruleset_test_bad'") == stamp
    first._clear_scanner()
