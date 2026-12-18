"""Definition storage and built-in seeds against a real Postgres (pg_support.py says how to run them)."""

import asyncio

import pytest
import pytest_asyncio
from agents import definitions
from agents.definitions import DefinitionError, DefinitionExists, DefinitionNotFound
from pg_support import connect, definition, needs_postgres, reset

pytestmark = [needs_postgres, pytest.mark.asyncio]


@pytest_asyncio.fixture
async def conn():
    async with connect() as c:
        await reset(c)
        yield c


def seed(name="triage", **fields):
    return definition(name, builtin=True, **{"system_prompt": "v1", **fields})


async def test_create_load_list_update_delete(conn):
    created = await definitions.create(conn, definition("alpha", system_prompt="hi"), username="ann")
    assert created.updated_by == "ann" and not created.builtin and created.created_at is not None
    await definitions.create(conn, definition("beta"), username="ann")
    assert [d.name for d in await definitions.list_definitions(conn)] == ["alpha", "beta"]

    edited = created.model_copy(update={"system_prompt": "hello", "enabled": False})
    updated = await definitions.update(conn, edited, username="bob")
    assert (updated.system_prompt, updated.enabled, updated.updated_by) == ("hello", False, "bob")
    assert updated.updated_at >= created.updated_at
    assert (await definitions.load(conn, "alpha")).system_prompt == "hello"

    assert await definitions.delete(conn, "alpha") is True
    assert await definitions.delete(conn, "alpha") is False
    assert await definitions.load(conn, "alpha") is None


async def test_transform_settings_are_stored_and_loaded(conn):
    defn = definition(
        "summ",
        input_kind="object_id",
        output_handler="transform",
        write_policy={"add_transform": "auto"},
        transform_type="text_summary",
        transform_title="Text Summary",
    )
    await definitions.create(conn, defn, username="ann")
    loaded = await definitions.load(conn, "summ")
    assert (loaded.transform_type, loaded.transform_title) == ("text_summary", "Text Summary")
    cleared = await definitions.update(conn, loaded.model_copy(update={"transform_type": None}), username="ann")
    assert cleared.transform_type is None and cleared.transform_title == "Text Summary"


async def test_create_refuses_a_taken_name_and_never_makes_a_builtin(conn):
    await definitions.create(conn, definition("alpha"), username="ann")
    with pytest.raises(DefinitionExists):
        await definitions.create(conn, definition("alpha"), username="ann")
    made = await definitions.create(conn, definition("gamma", builtin=True), username="ann")
    assert made.builtin is False


async def test_update_of_a_missing_definition(conn):
    with pytest.raises(DefinitionNotFound):
        await definitions.update(conn, definition("nobody"), username="ann")


async def test_update_keeps_builtin_and_the_pause(conn):
    await definitions.seed_builtins(conn, [seed()])
    await conn.execute("UPDATE agent_definitions SET paused_reason = 'breaker' WHERE name = 'triage'")
    stored = await definitions.load(conn, "triage")
    edited = stored.model_copy(update={"builtin": False, "paused_reason": None, "system_prompt": "mine"})
    saved = await definitions.update(conn, edited, username="ann")
    assert saved.builtin and saved.paused_reason == "breaker" and saved.system_prompt == "mine"


async def test_a_ui_defined_row_cannot_be_saved_with_a_builtin_hook(conn, monkeypatch):
    from agents import hooks  # noqa: PLC0415

    monkeypatch.setitem(hooks.INPUT_BUILDERS, "special", hooks.INPUT_BUILDERS["none"])
    await definitions.create(conn, definition("alpha"), username="ann")
    edited = definition("alpha", builtin=True, input_builder="special")
    with pytest.raises(DefinitionError, match="built-in agents only"):
        await definitions.update(conn, edited, username="ann")


async def test_seeds_insert_update_when_unedited_and_keep_when_edited(conn):
    result = await definitions.seed_builtins(conn, [seed("triage"), seed("summary")])
    assert result == {"inserted": ["triage", "summary"], "updated": [], "kept": []}
    row = await definitions.load(conn, "triage")
    assert row.builtin and row.updated_by is None and row.system_prompt == "v1"

    # A new seed overwrites a row nobody edited
    result = await definitions.seed_builtins(
        conn, [seed("triage", system_prompt="v2"), seed("summary", system_prompt="v2")]
    )
    assert result["updated"] == ["triage", "summary"]
    assert (await definitions.load(conn, "triage")).system_prompt == "v2"

    # An edited row is kept
    edited = (await definitions.load(conn, "triage")).model_copy(update={"system_prompt": "the analyst's"})
    await definitions.update(conn, edited, username="ann")
    result = await definitions.seed_builtins(
        conn, [seed("triage", system_prompt="v3"), seed("summary", system_prompt="v3")]
    )
    assert result == {"inserted": [], "updated": ["summary"], "kept": ["triage"]}
    assert (await definitions.load(conn, "triage")).system_prompt == "the analyst's"

    # Reset to default: the seed, and unedited again (so the next seed applies)
    reset_row = await definitions.reset_to_default(conn, "triage", [seed("triage", system_prompt="v3")])
    assert reset_row.system_prompt == "v3" and reset_row.updated_by is None and reset_row.builtin
    result = await definitions.seed_builtins(conn, [seed("triage", system_prompt="v4")])
    assert result["updated"] == ["triage"]


async def test_seeds_leave_a_ui_defined_row_of_the_same_name_alone(conn):
    await definitions.create(conn, definition("triage", system_prompt="mine"), username="ann")
    # Even with updated_by cleared, a row that isn't built-in never takes a seed
    await conn.execute("UPDATE agent_definitions SET updated_by = NULL WHERE name = 'triage'")
    assert (await definitions.seed_builtins(conn, [seed("triage")]))["kept"] == ["triage"]
    assert (await definitions.load(conn, "triage")).system_prompt == "mine"


async def test_seeding_keeps_a_pause(conn):
    await definitions.seed_builtins(conn, [seed()])
    await conn.execute("UPDATE agent_definitions SET paused_reason = 'breaker' WHERE name = 'triage'")
    await definitions.seed_builtins(conn, [seed(system_prompt="v2")])
    row = await definitions.load(conn, "triage")
    assert row.paused_reason == "breaker" and row.system_prompt == "v2"


async def test_reset_restores_a_deleted_builtin_and_refuses_a_name_without_a_seed(conn):
    reset_row = await definitions.reset_to_default(conn, "triage", [seed()])
    assert reset_row.builtin and reset_row.system_prompt == "v1"
    with pytest.raises(DefinitionNotFound):
        await definitions.reset_to_default(conn, "other", [seed()])


async def test_replicas_seeding_at_once_take_turns(conn):
    seeds = [seed(f"agent-{i}") for i in range(5)]

    async def one():
        async with connect() as c:
            return await definitions.seed_builtins(c, seeds)

    results = await asyncio.gather(*(one() for _ in range(4)))
    assert sorted(name for r in results for name in r["inserted"]) == [s.name for s in seeds]
    assert len(await definitions.list_definitions(conn)) == 5


async def test_web_api_reads_the_same_policy_from_the_stored_row(conn):
    """The columns web-api's caller check reads (web_api/mcp/caller.py), stored by the runtime and read back raw,
    give the policy the runtime computes (common.agent_policy on both sides): for the built-in seeds and for an agent
    with tools."""
    from agents.definitions import effective_write_policy, load_seed_files  # noqa: PLC0415
    from common.agent_policy import agent_policy  # noqa: PLC0415

    seeds = load_seed_files()
    await definitions.seed_builtins(conn, seeds)
    tooled = definition(
        "reader",
        input_kind="object_id",
        input_builder="file_text",
        toolsets=[{"server": "nemesis", "tools": ["read_file", "tag_file", "triage_finding", "create_finding"]}],
        write_policy={"tag_file": "auto", "triage_finding": "auto", "create_finding": "deny"},
    )
    await definitions.create(conn, tooled, username="ann")
    for defn in [*seeds, tooled]:
        async with conn.cursor() as cur:
            await cur.execute(
                "SELECT toolsets, write_policy, input_builder, allow_auto_after_untrusted_read, output_handler "
                "FROM agent_definitions WHERE name = %s",
                (defn.name,),
            )
            toolsets, write_policy, input_builder, allow_auto, output_handler = await cur.fetchone()
        stored = agent_policy(
            toolsets=toolsets,
            write_policy=write_policy,
            input_builder=input_builder,
            allow_auto_after_untrusted_read=allow_auto,
            output_handler=output_handler,
        )
        assert dict(stored.write_policy) == effective_write_policy(defn), defn.name
        assert {("nemesis", tool) for tool in stored.tools} == defn.allowed_tools() | defn.handler_tools(), defn.name
    assert dict(stored.write_policy) == {"tag_file": "auto", "triage_finding": "approve", "create_finding": "deny"}
