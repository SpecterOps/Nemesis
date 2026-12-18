"""Each project's YARA rule set, its seed rules and compile status, against a real Postgres.

yara_rulesets.version must count up, for the project concerned, for every change that changes what file enrichment
compiles (and only for those: the workers write compile_error after each load, so counting that would load again
forever); a new project must start with a copy of the seed rules; and the rule manager must record each rule's compile
status and the version it checked, and use a project's rules only while the YARA tool is on there.

Opt-in: needs a throwaway database named "enrichment" with infra/postgres/01-schema.sql loaded, e.g.
    docker run -d --rm --name yara-test-pg -e POSTGRES_PASSWORD=test -e POSTGRES_DB=enrichment \
        -p 127.0.0.1:55433:5432 -v "$PWD/infra/postgres/01-schema.sql:/docker-entrypoint-initdb.d/01-schema.sql:ro" \
        postgres:18.7
    NEMESIS_TEST_POSTGRES_DSN=postgresql://postgres:test@127.0.0.1:55433/enrichment \
        (cd libs/file_enrichment_modules && uv run pytest tests/test_yara_ruleset_postgres.py)
"""

import os
import tempfile
import uuid

import asyncpg
import pytest
import pytest_asyncio

# The rule manager checks its rules folder at import time
os.environ.setdefault("YARA_RULES_FOLDER_PATH", tempfile.gettempdir())

from file_enrichment_modules.yara.yara_manager import YaraRuleManager

DSN = os.getenv("NEMESIS_TEST_POSTGRES_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="NEMESIS_TEST_POSTGRES_DSN not set")
# The service's own login role for the code under test (NEMESIS_TEST_POSTGRES_SERVICE_DSN); the owner's when not given
SERVICE_DSN = os.getenv("NEMESIS_TEST_POSTGRES_SERVICE_DSN") or DSN

GOOD = "rule ruleset_test_good { condition: true }"
BAD = "rule ruleset_test_bad { condition: not_declared_anywhere }"
PREFIX = "yara-ruleset-test-"


async def _cleanup(c):
    await c.execute(
        "DELETE FROM yara_rules WHERE project_id IN (SELECT id FROM projects WHERE name LIKE $1)", f"{PREFIX}%"
    )
    await c.execute("DELETE FROM projects WHERE name LIKE $1", f"{PREFIX}%")
    await c.execute("DELETE FROM yara_seed_rules WHERE name LIKE 'ruleset_test_%'")


@pytest_asyncio.fixture
async def conn():
    c = await asyncpg.connect(DSN)
    await _cleanup(c)
    yield c
    await _cleanup(c)
    await c.close()


@pytest_asyncio.fixture
async def pool():
    p = await asyncpg.create_pool(SERVICE_DSN, min_size=1, max_size=2)
    yield p
    await p.close()


async def new_project(conn, yara_on=True) -> uuid.UUID:
    project = await conn.fetchval(
        "INSERT INTO projects (name) VALUES ($1) RETURNING id", f"{PREFIX}{uuid.uuid4().hex[:8]}"
    )
    await conn.execute(
        "INSERT INTO auth.tool_settings (tool, enabled) VALUES ('yara', true) ON CONFLICT (tool) DO UPDATE SET enabled = true"
    )
    await conn.execute(
        "INSERT INTO auth.project_tools (project_id, tool, enabled) VALUES ($1, 'yara', $2)", project, yara_on
    )
    return project


@pytest_asyncio.fixture
async def project(conn):
    return await new_project(conn)


async def version(conn, project) -> int:
    return await conn.fetchval("SELECT version FROM yara_rulesets WHERE project_id = $1", project)


async def add(conn, project, name="ruleset_test_good", content=GOOD, **columns):
    await conn.execute(
        "INSERT INTO yara_rules (project_id, name, content, source, enabled) VALUES ($1, $2, $3, $4, $5)",
        project,
        name,
        content,
        columns.get("source", "test"),
        columns.get("enabled", True),
    )


@pytest.mark.asyncio
async def test_a_new_project_has_a_rule_set(conn, project):
    assert await conn.fetchval("SELECT count(*) FROM yara_rulesets WHERE project_id = $1", project) == 1


@pytest.mark.asyncio
async def test_insert_and_delete_count_up_for_their_project_only(conn, project):
    other = await new_project(conn)
    before, other_before = await version(conn, project), await version(conn, other)
    await add(conn, project)
    assert await version(conn, project) == before + 1
    await conn.execute("DELETE FROM yara_rules WHERE project_id = $1", project)
    assert await version(conn, project) == before + 2
    assert await version(conn, other) == other_before


@pytest.mark.asyncio
async def test_the_same_name_in_two_projects_is_two_rules(conn, project):
    other = await new_project(conn)
    await add(conn, project)
    await add(conn, other)
    assert await conn.fetchval("SELECT count(*) FROM yara_rules WHERE name = 'ruleset_test_good'") == 2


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
async def test_changes_to_what_is_compiled_count_up(conn, project, change):
    await add(conn, project)
    before = await version(conn, project)
    await conn.execute(f"UPDATE yara_rules SET {change} WHERE project_id = $1", project)
    assert await version(conn, project) == before + 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change",
    [
        "compile_error = 'boom'",
        "updated_at = now() - interval '1 day'",
        "enabled = enabled, content = content",  # a save that changed nothing
    ],
)
async def test_other_changes_do_not_count_up(conn, project, change):
    await add(conn, project)
    before = await version(conn, project)
    await conn.execute(f"UPDATE yara_rules SET {change} WHERE project_id = $1", project)
    assert await version(conn, project) == before


@pytest.mark.asyncio
async def test_statements_that_change_no_rows_do_not_count_up(conn, project):
    await add(conn, project)
    before = await version(conn, project)
    await conn.execute(
        "INSERT INTO yara_rules (project_id, name, content) VALUES ($1, 'ruleset_test_good', 'x') "
        "ON CONFLICT (project_id, name) DO NOTHING",
        project,
    )
    await conn.execute("UPDATE yara_rules SET enabled = false WHERE name = 'ruleset_test_missing'")
    await conn.execute("DELETE FROM yara_rules WHERE name = 'ruleset_test_missing'")
    assert await version(conn, project) == before


@pytest.mark.asyncio
async def test_a_multi_row_statement_counts_up_once_per_project(conn, project):
    other = await new_project(conn)
    for p in (project, other):
        await add(conn, p, "ruleset_test_a")
        await add(conn, p, "ruleset_test_b")
    before, other_before = await version(conn, project), await version(conn, other)
    await conn.execute("UPDATE yara_rules SET enabled = false WHERE name LIKE 'ruleset_test_%'")
    assert await version(conn, project) == before + 1
    assert await version(conn, other) == other_before + 1


@pytest.mark.asyncio
async def test_updated_at_means_edited_not_checked(conn, project):
    await add(conn, project)
    edited = "SELECT updated_at FROM yara_rules WHERE project_id = $1"
    await conn.execute("UPDATE yara_rules SET updated_at = '2020-01-01' WHERE project_id = $1", project)
    await conn.execute("UPDATE yara_rules SET compile_error = 'boom' WHERE project_id = $1", project)
    assert (await conn.fetchval(edited, project)).year == 2020
    await conn.execute("UPDATE yara_rules SET content = content || ' ' WHERE project_id = $1", project)
    assert (await conn.fetchval(edited, project)).year > 2020


# --- the seed rules ---


@pytest.mark.asyncio
async def test_a_new_project_gets_a_copy_of_the_seed_rules(conn):
    await conn.execute(
        "INSERT INTO yara_seed_rules (name, content, source) VALUES ('ruleset_test_seed', $1, 'x.yar')", GOOD
    )
    project = await new_project(conn)
    rows = await conn.fetch("SELECT name, content, source, enabled FROM yara_rules WHERE project_id = $1", project)
    assert [tuple(r) for r in rows] == [("ruleset_test_seed", GOOD, "x.yar", True)]
    assert await conn.fetchval("SELECT seeded FROM yara_rulesets WHERE project_id = $1", project) is True

    # The copy is the project's: changing the seed rule later doesn't reach it, nor does seeding again
    await conn.execute("UPDATE yara_seed_rules SET content = $1 WHERE name = 'ruleset_test_seed'", BAD)
    await conn.fetchval("SELECT seed_yara_rules()")
    assert await conn.fetchval("SELECT content FROM yara_rules WHERE project_id = $1", project) == GOOD


@pytest.mark.asyncio
async def test_a_project_created_before_there_were_seed_rules_gets_them_later(conn):
    await conn.execute("DELETE FROM yara_seed_rules")
    project = await new_project(conn)
    await add(conn, project, "ruleset_test_mine", GOOD.replace("good", "mine"))
    assert await conn.fetchval("SELECT seeded FROM yara_rulesets WHERE project_id = $1", project) is False

    await conn.execute(
        "INSERT INTO yara_seed_rules (name, content) VALUES ('ruleset_test_seed', $1), ('ruleset_test_mine', $2)",
        GOOD,
        BAD,
    )
    assert await conn.fetchval("SELECT seed_yara_rules()") >= 1
    rows = dict(await conn.fetch("SELECT name, content FROM yara_rules WHERE project_id = $1", project))
    # The project's own rule of the same name is kept
    assert rows == {"ruleset_test_seed": GOOD, "ruleset_test_mine": GOOD.replace("good", "mine")}


@pytest.mark.asyncio
async def test_a_closed_project_gets_no_seed_rules_and_no_new_rules(conn):
    await conn.execute("DELETE FROM yara_seed_rules")
    project = await new_project(conn)
    await conn.execute("UPDATE projects SET state = 'expunging_raw' WHERE id = $1", project)
    await conn.execute("INSERT INTO yara_seed_rules (name, content) VALUES ('ruleset_test_seed', $1)", GOOD)
    await conn.fetchval("SELECT seed_yara_rules()")
    assert await conn.fetchval("SELECT count(*) FROM yara_rules WHERE project_id = $1", project) == 0
    with pytest.raises(asyncpg.PostgresError, match="the project is closed"):
        await add(conn, project)


@pytest.mark.asyncio
async def test_the_default_project_made_with_the_schema_has_a_rule_set(conn):
    """The default project is inserted before the trigger that starts a project's rule set exists."""
    default = await conn.fetchval("SELECT id FROM projects WHERE name = 'default'")
    assert await conn.fetchval("SELECT count(*) FROM yara_rulesets WHERE project_id = $1", default) == 1


@pytest.mark.asyncio
async def test_seeding_gives_a_project_without_a_rule_set_one_and_its_seed_rules(conn):
    project = await new_project(conn)
    await conn.execute("DELETE FROM yara_rulesets WHERE project_id = $1", project)
    await conn.execute("INSERT INTO yara_seed_rules (name, content) VALUES ('ruleset_test_seed', $1)", GOOD)
    await conn.fetchval("SELECT seed_yara_rules()")
    assert await conn.fetchval("SELECT seeded FROM yara_rulesets WHERE project_id = $1", project) is True
    assert await conn.fetchval("SELECT count(*) FROM yara_rules WHERE project_id = $1", project) == 1


# --- the rule manager ---


@pytest.mark.asyncio
async def test_the_rule_manager_records_status_and_version_without_counting_up(conn, pool, project):
    await add(conn, project, "ruleset_test_good", GOOD)
    await add(conn, project, "ruleset_test_bad", BAD)
    await add(conn, project, "ruleset_test_off", BAD, enabled=False)
    await conn.execute("UPDATE yara_rules SET compile_error = 'stale' WHERE name = 'ruleset_test_off'")

    manager = YaraRuleManager()
    manager.asyncpg_pool = pool
    rules = await manager.rules_for(project)
    assert rules.version == await version(conn, project)
    assert {r.identifier for r in manager.match(rules, b"x")} == {"ruleset_test_good"}

    status = "SELECT name, compile_error FROM yara_rules WHERE project_id = $1"
    rows = dict(await conn.fetch(status, project))
    assert rows["ruleset_test_good"] is None
    assert "not_declared_anywhere" in rows["ruleset_test_bad"]
    assert rows["ruleset_test_off"] is None  # disabled: not compiled, no error
    # Writing the statuses did not change the version, and the version is recorded as checked
    assert await conn.fetchval("SELECT checked_version FROM yara_rulesets WHERE project_id = $1", project) == (
        await version(conn, project)
    )
    assert await manager.rules_for(project) is rules

    # Fixing the rule counts up; the watcher's check compiles it and clears its error
    await conn.execute(
        "UPDATE yara_rules SET content = $1 WHERE project_id = $2 AND name = 'ruleset_test_bad'",
        GOOD.replace("good", "bad"),
        project,
    )
    assert await manager.compile_pending() >= 1
    assert dict(await conn.fetch(status, project))["ruleset_test_bad"] is None
    assert (await manager.rules_for(project)).version == await version(conn, project)


@pytest.mark.asyncio
async def test_no_rules_while_the_tool_is_off_in_the_project(conn, pool):
    project = await new_project(conn, yara_on=False)
    await add(conn, project)
    manager = YaraRuleManager()
    manager.asyncpg_pool = pool
    assert await manager.rules_for(project) is None

    await conn.execute("UPDATE auth.project_tools SET enabled = true WHERE project_id = $1 AND tool = 'yara'", project)
    assert await manager.rules_for(project) is not None
    await conn.execute("UPDATE auth.tool_settings SET enabled = false WHERE tool = 'yara'")
    try:
        assert await manager.rules_for(project) is None
    finally:
        await conn.execute("UPDATE auth.tool_settings SET enabled = true WHERE tool = 'yara'")


@pytest.mark.asyncio
async def test_a_second_worker_writing_the_same_status_changes_nothing(conn, pool, project):
    await add(conn, project, "ruleset_test_bad", BAD)
    first, second = YaraRuleManager(), YaraRuleManager()
    first.asyncpg_pool = second.asyncpg_pool = pool
    await first.rules_for(project)
    stamp = "SELECT xmin::text FROM yara_rules WHERE project_id = $1"
    before = await conn.fetchval(stamp, project)
    await second.rules_for(project)
    # IS DISTINCT FROM: the row was not rewritten
    assert await conn.fetchval(stamp, project) == before


@pytest.mark.asyncio
async def test_store_seed_rules_makes_the_seed_rules_those_on_disk(conn, pool, tmp_path, monkeypatch):
    from file_enrichment_modules.yara import yara_manager

    await conn.execute("INSERT INTO yara_seed_rules (name, content) VALUES ('ruleset_test_gone', $1)", GOOD)
    (tmp_path / "seed.yar").write_text("rule ruleset_test_disk { condition: true }\n")
    monkeypatch.setattr(yara_manager, "YARA_RULES_FOLDER_PATH", f"{tmp_path}/")
    manager = YaraRuleManager()
    manager.asyncpg_pool = pool
    await manager.initialize()

    assert [r["name"] for r in await conn.fetch("SELECT name FROM yara_seed_rules")] == ["ruleset_test_disk"]
    project = await new_project(conn)
    assert [r["name"] for r in await conn.fetch("SELECT name FROM yara_rules WHERE project_id = $1", project)] == [
        "ruleset_test_disk"
    ]
