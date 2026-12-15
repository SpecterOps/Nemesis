"""The agent editor's test runs (POST /agents/test-runs) and the file trigger's preview against a real Postgres
(pg_support.py says how to run them): a draft runs once as the caller as the agent would, but no write runs without
approval, without being saved; it is refused as saving or starting it would be; and it leaves the stored agent's runs alone."""

from uuid import UUID

import pytest
import test_control_postgres
from agents import definitions, runs
from common.auth.permissions import Permission
from pg_support import (
    PROJECT_A,
    PROJECT_B,
    add_file,
    add_finding,
    add_workflow,
    arrived,
    needs_postgres,
    set_tool,
)
from test_control_postgres import EDITOR, OPERATOR, as_caller, run_count, ui_agent, who

pytestmark = [needs_postgres, pytest.mark.asyncio]

world = test_control_postgres.world  # the control tests' fixture: two projects, users, a file and finding in each

# A draft that writes: tags at once, may not make findings, triages with approval (never saved in most tests)
WRITER = ui_agent(
    name="draft-writer",
    input_kind="object_id",
    input_builder="file_text",
    prompt_template="{content}",
    toolsets=[{"server": "nemesis", "tools": ["search_files", "tag_file", "create_finding", "triage_finding"]}],
    write_policy={"tag_file": "auto", "create_finding": "deny", "triage_finding": "approve"},
    allow_auto_after_untrusted_read=True,
)


async def run_of(conn, run_id):
    cur = await conn.execute(
        "SELECT agent_name, trigger_type, trigger_key, started_by, principal_user_id, project_id, object_id, "
        "max_attempts, priority, status, definition_snapshot FROM agent_runs WHERE id = %s",
        (run_id,),
    )
    names = [c.name for c in cur.description]
    return dict(zip(names, await cur.fetchone(), strict=True))


async def stored(conn, name):
    cur = await conn.execute("SELECT count(*) FROM agent_definitions WHERE name = %s", (name,))
    return (await cur.fetchone())[0]


# --- the happy path ------------------------------------------------------------------------------------------------


async def test_a_draft_runs_once_as_the_caller_with_every_write_held_for_approval_and_is_not_saved(world):
    with as_caller(who(world.carol, "carol", *EDITOR)) as client:
        response = client.post(
            "/agents/test-runs", json={"definition": WRITER, "input": {"object_id": str(world.file_a)}}
        )
    assert response.status_code == 201, response.text
    answer = response.json()
    assert answer["status"] == "queued" and answer["done"] is False and answer["trigger_type"] == "test"
    assert answer["agent_name"] == "draft-writer" and answer["project_id"] == str(PROJECT_A)
    # auto becomes approve; approve and deny stay
    held = {"create_finding": "deny", "tag_file": "approve", "triage_finding": "approve"}
    assert answer["write_policy"] == held
    row = await run_of(world.conn, UUID(answer["run_id"]))
    assert (row["agent_name"], row["trigger_type"], row["trigger_key"], row["started_by"]) == (
        "draft-writer",
        "test",
        None,
        "agents-test-carol",
    )
    assert (row["principal_user_id"], row["project_id"], row["object_id"]) == (world.carol, PROJECT_A, world.file_a)
    assert (row["max_attempts"], row["priority"], row["status"]) == (1, runs.PRIORITY_PERSON, "queued")
    snapshot = row["definition_snapshot"]
    assert snapshot["write_policy"] == held
    assert snapshot["allow_auto_after_untrusted_read"] is False
    assert snapshot["toolsets"] == WRITER["toolsets"]  # its allowlist, exactly
    assert await stored(world.conn, "draft-writer") == 0


async def test_an_output_handlers_write_is_held_for_approval_too(world):
    draft = ui_agent(
        name="draft-transform",
        input_kind="object_id",
        input_builder="file_text",
        output_handler="transform",
        prompt_template="{content}",
        write_policy={"add_transform": "auto"},
    )
    with as_caller(who(world.carol, "carol", *EDITOR)) as client:
        response = client.post(
            "/agents/test-runs", json={"definition": draft, "input": {"object_id": str(world.file_a)}}
        )
    assert response.status_code == 201, response.text
    assert response.json()["write_policy"] == {"add_transform": "approve"}


async def test_the_stored_definitions_enabled_and_pause_do_not_block_a_test_run(world):
    """The draft of a saved agent (here the disabled, breaker-paused built-in translator) runs as the draft says."""
    await world.conn.execute(
        "UPDATE agent_definitions SET enabled = FALSE, paused_reason = 'breaker' WHERE name = 'translator'"
    )
    draft = next(s for s in world.seeds if s.name == "translator").model_dump(mode="json")
    with as_caller(who(world.alice, "alice", *EDITOR)) as client:
        response = client.post(
            "/agents/test-runs",
            json={"definition": draft, "input": {"object_id": str(world.file_a), "target_language": "German"}},
        )
    assert response.status_code == 201, response.text  # a built-in's hooks: checked as the built-in it is
    row = await run_of(world.conn, UUID(response.json()["run_id"]))
    assert row["agent_name"] == "translator" and row["trigger_type"] == "test"
    assert set(row["definition_snapshot"]["write_policy"].values()) == {"approve"}


async def test_a_text_draft_works_in_the_named_project(world):
    with as_caller(who(world.bob, "bob", *EDITOR)) as client:
        response = client.post(
            "/agents/test-runs", json={"definition": ui_agent(), "input": {"text": "hi"}, "project": str(PROJECT_B)}
        )
    with as_caller(who(world.bob, "bob", *EDITOR, active_project_id=PROJECT_A)) as client:
        working = client.post("/agents/test-runs", json={"definition": ui_agent(), "input": {"text": "hi"}})
        # the active project bounds the request: another project is not reached
        outside = client.post(
            "/agents/test-runs", json={"definition": ui_agent(), "input": {"text": "hi"}, "project": str(PROJECT_B)}
        )
    assert response.status_code == 201, response.text
    assert response.json()["project_id"] == str(PROJECT_B)
    assert working.json()["project_id"] == str(PROJECT_A)
    assert outside.status_code == 404


# --- refusals --------------------------------------------------------------------------------------------------------


async def test_a_test_run_needs_settings_manage(world):
    with as_caller(who(world.carol, "carol", *OPERATOR)) as client:
        response = client.post("/agents/test-runs", json={"definition": ui_agent(), "input": {"text": "hi"}})
    assert response.status_code == 403
    assert await run_count(world.conn) == 0


async def test_a_draft_that_could_not_be_saved_is_refused_with_every_problem(world):
    bad = ui_agent(
        input_builder="finding_triage",
        toolsets=[{"server": "nemesis", "tools": ["no_such_tool"]}],
        triggers=[{"type": "action_decided"}],
    )
    with as_caller(who(world.carol, "carol", *EDITOR)) as client:
        response = client.post("/agents/test-runs", json={"definition": bad, "input": {"text": "hi"}})
        not_object = client.post("/agents/test-runs", json={"definition": ["x"]})
        extra = client.post("/agents/test-runs", json={"definition": ui_agent(), "surprise": 1})
    assert response.status_code == 422
    problems = response.json()["problems"]
    assert any("finding_triage" in p for p in problems) and any("no_such_tool" in p for p in problems)
    assert any("not built yet" in p and "docs/agents.md#not-built-yet" in p for p in problems)
    assert not_object.status_code == 422 and extra.status_code == 422
    assert await run_count(world.conn) == 0


async def test_what_a_start_of_the_draft_needs_of_the_caller_refuses_the_test_run(world):
    """As for a start: the draft's run_permission and what its output handler writes with, in the run's project (an
    allowlisted write tool is checked per call by web-api, as for any run)."""
    transform = ui_agent(
        name="draft-transform",
        input_kind="object_id",
        input_builder="file_text",
        output_handler="transform",
        prompt_template="{content}",
        write_policy={"add_transform": "auto"},
    )
    body = {"definition": transform, "input": {"object_id": str(world.file_a)}}
    with as_caller(who(world.alice, "alice", *(set(EDITOR) - {Permission.FILES_ADD_TRANSFORM}))) as client:
        no_write = client.post("/agents/test-runs", json=body)
    triage_only = {**transform, "run_permission": Permission.ASSISTANTS_RUN_TRIAGE.value}
    with as_caller(who(world.alice, "alice", *(set(EDITOR) - {Permission.ASSISTANTS_RUN_TRIAGE}))) as client:
        no_run = client.post("/agents/test-runs", json={**body, "definition": triage_only})
    assert no_write.status_code == 403 and "files:AddTransform" in no_write.json()["detail"]
    assert no_run.status_code == 403 and "assistants:RunTriage" in no_run.json()["detail"]
    assert await run_count(world.conn) == 0


async def test_a_file_the_caller_cannot_see_or_in_another_project_is_refused(world):
    with as_caller(who(world.alice, "alice", *EDITOR)) as client:
        unseen = client.post(
            "/agents/test-runs", json={"definition": WRITER, "input": {"object_id": str(world.file_b)}}
        )
        unreachable = client.post(
            "/agents/test-runs", json={"definition": ui_agent(), "input": {"text": "x"}, "project": str(PROJECT_B)}
        )
    with as_caller(who(world.bob, "bob", *EDITOR)) as client:
        elsewhere = client.post(
            "/agents/test-runs",
            json={"definition": WRITER, "input": {"object_id": str(world.file_a)}, "project": str(PROJECT_B)},
        )
        bad_input = client.post("/agents/test-runs", json={"definition": WRITER, "input": {"text": "x"}})
    assert unseen.status_code == 404 and unreachable.status_code == 404
    assert elsewhere.status_code == 422 and "another project" in elsewhere.json()["detail"]
    assert bad_input.status_code == 422
    assert await run_count(world.conn) == 0


async def test_the_global_pause_and_the_assistants_switch_refuse_a_test_run(world):
    body = {"definition": ui_agent(), "input": {"text": "hi"}, "project": str(PROJECT_A)}
    await world.conn.execute("INSERT INTO agent_global_pause (id, paused, reason) VALUES (1, TRUE, 'outage')")
    with as_caller(who(world.carol, "carol", *EDITOR)) as client:
        paused = client.post("/agents/test-runs", json=body)
    await world.conn.execute("DELETE FROM agent_global_pause")
    await set_tool(world.conn, PROJECT_A, "assistants", False)
    with as_caller(who(world.carol, "carol", *EDITOR)) as client:
        off = client.post("/agents/test-runs", json=body)
    assert paused.status_code == 409 and "outage" in paused.json()["detail"]
    assert off.status_code == 403 and "switched off" in off.json()["detail"]
    assert await run_count(world.conn) == 0


async def test_a_test_run_is_not_rerun_and_is_cancelled_by_its_snapshot(world):
    with as_caller(who(world.carol, "carol", *EDITOR)) as client:
        started = client.post(
            "/agents/test-runs", json={"definition": ui_agent(), "input": {"text": "hi"}, "project": str(PROJECT_A)}
        )
        run_id = started.json()["run_id"]
        rerun = client.post(f"/agent-runs/{run_id}/rerun")
        cancelled = client.post(f"/agent-runs/{run_id}/cancel")
    assert rerun.status_code == 409 and "test run" in rerun.json()["detail"]
    assert cancelled.status_code == 200 and cancelled.json()["status"] == "cancelled"


# --- action_decided ----------------------------------------------------------------------------------------------


async def test_saving_an_action_decided_trigger_is_refused_as_not_built_yet(world):
    body = ui_agent(name="on-decisions", triggers=[{"type": "action_decided"}])
    with as_caller(who(world.carol, "carol", *EDITOR)) as client:
        response = client.post("/agents/definitions", json=body)
    assert response.status_code == 422
    assert response.json()["problems"] == [
        "the action_decided trigger is not built yet (see docs/agents.md#not-built-yet)"
    ]
    assert await stored(world.conn, "on-decisions") == 0


# --- the file trigger's preview ----------------------------------------------------------------------------------


async def enriched(conn, object_id, project_id, ago="1 hour", status="COMPLETED", runtime=5):
    """OBJECT_ID arrived AGO, and its enrichment workflow STATUS (RUNTIME seconds after it started)."""
    await arrived(conn, object_id, ago)
    await add_workflow(conn, object_id, project_id, status=status, ago=ago, runtime=runtime)


async def test_the_preview_counts_matching_enriched_files_in_the_callers_projects(world):
    conn = world.conn
    docx_a = await add_file(conn, PROJECT_A, "/data/report.DOCX", extension=".DOCX")
    old_a = await add_file(conn, PROJECT_A, "/data/old.docx", extension=".docx")
    running_a = await add_file(conn, PROJECT_A, "/data/running.docx", extension=".docx")
    docx_b = await add_file(conn, PROJECT_B, "/data/b.docx", extension=".docx")
    await enriched(conn, docx_a, PROJECT_A, "2 hours")
    await enriched(conn, old_a, PROJECT_A, "3 days")
    await enriched(conn, running_a, PROJECT_A, "1 hour", status="RUNNING", runtime=None)
    await enriched(conn, docx_b, PROJECT_B, "1 hour")
    await enriched(conn, world.file_a, PROJECT_A, "1 hour")  # a.txt: no match
    too_old = await add_file(conn, PROJECT_A, "/data/ancient.docx", extension=".docx")
    await enriched(conn, too_old, PROJECT_A, "8 days")
    await add_finding(conn, docx_a)

    def preview(principal, trigger, **body):
        with as_caller(principal) as client:
            return client.post("/agents/file-trigger-preview", json={"trigger": trigger, **body})

    alice = who(world.alice, "alice", *EDITOR)
    response = preview(alice, {"extensions": [".docx"]})
    assert response.status_code == 200, response.text
    assert (response.json()["last_24h"], response.json()["last_7d"], response.json()["projects"]) == (1, 2, 1)
    # bob sees B too
    bob = preview(who(world.bob, "bob", *EDITOR), {"extensions": ["docx"]}).json()
    assert (bob["last_24h"], bob["last_7d"]) == (2, 3)
    # has_findings narrows it
    with_findings = preview(alice, {"extensions": ["docx"], "has_findings": True}).json()
    assert (with_findings["last_24h"], with_findings["last_7d"]) == (1, 1)
    without = preview(alice, {"extensions": ["docx"], "has_findings": False}).json()
    assert (without["last_24h"], without["last_7d"]) == (0, 1)


async def test_the_preview_refuses_a_trigger_without_a_filter_and_callers_without_settings_manage(world):
    with as_caller(who(world.carol, "carol", *EDITOR)) as client:
        none = client.post("/agents/file-trigger-preview", json={"trigger": {"has_findings": True}})
        bad = client.post("/agents/file-trigger-preview", json={"trigger": {"extensions": "docx"}})
    with as_caller(who(world.carol, "carol", *OPERATOR)) as client:
        forbidden = client.post("/agents/file-trigger-preview", json={"trigger": {"extensions": ["docx"]}})
    assert none.status_code == 422 and none.json()["problems"] == [definitions.FILE_TRIGGER_NEEDS_A_FILTER]
    assert bad.status_code == 422
    assert forbidden.status_code == 403


async def test_a_stored_definition_of_the_same_name_saying_auto_changes_nothing(world):
    saved = {**WRITER, "write_policy": {"tag_file": "auto", "create_finding": "auto", "triage_finding": "auto"}}
    with as_caller(who(world.carol, "carol", *EDITOR)) as client:
        assert client.post("/agents/definitions", json=saved).status_code == 201
        response = client.post(
            "/agents/test-runs", json={"definition": WRITER, "input": {"object_id": str(world.file_a)}}
        )
    assert response.status_code == 201, response.text
    assert response.json()["write_policy"] == {
        "create_finding": "deny",
        "tag_file": "approve",
        "triage_finding": "approve",
    }
    row = await run_of(world.conn, UUID(response.json()["run_id"]))
    assert row["definition_snapshot"]["write_policy"] == response.json()["write_policy"]
