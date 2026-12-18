"""The control surface's routes (plan §11) against a real Postgres with two projects (pg_support.py says how to run
them): the definitions (read, create, edit, delete, reset, resume), the global pause, starting a run for each input
kind with the up-front refusal, and the runs list, detail, cancel and re-run with who sees which run."""

from contextlib import contextmanager
from types import SimpleNamespace
from uuid import UUID

import agents.main as agents_main
import psycopg
import pytest
import pytest_asyncio
from agents import definitions, limits
from agents.dispatcher import Dispatcher
from agents.worker import Worker
from common.auth.permissions import SYSTEM_PERMISSIONS, Permission
from common.auth.principal import Principal
from common.auth.tokens import TokenKind
from fastapi import Request
from fastapi.testclient import TestClient
from pg_support import (
    DSN,
    PROJECT_A,
    PROJECT_B,
    add_file,
    add_finding,
    add_user,
    close_project,
    connect,
    definition,
    needs_postgres,
    reset,
    settings,
    store_definition,
)

pytestmark = [needs_postgres, pytest.mark.asyncio]

RUN, TRIAGE = Permission.ASSISTANTS_RUN_ANALYSIS, Permission.ASSISTANTS_RUN_TRIAGE
# What an Operator holds in a project, of what the agents need: running them, opening their items, and their writes
OPERATOR = (
    RUN,
    TRIAGE,
    Permission.FILES_VIEW,
    Permission.FINDINGS_VIEW,
    Permission.FINDINGS_TRIAGE,
    Permission.FINDINGS_CREATE,
    Permission.FILES_ADD_TRANSFORM,
)
EDITOR = (*OPERATOR, Permission.SETTINGS_MANAGE)
# alice is in A; bob and carol are in A and B (carol through a global access grant)
PROJECTS_OF = {"alice": (PROJECT_A,), "bob": (PROJECT_A, PROJECT_B), "carol": (PROJECT_A, PROJECT_B)}


def who(
    user_id: UUID,
    name: str,
    *permissions: Permission,
    projects: tuple[UUID, ...] | None = None,
    project_permissions: dict[UUID, frozenset[str]] | None = None,
    token_project_ids: tuple[UUID, ...] | None = None,
    active_project_id: UUID | None = None,
) -> Principal:
    """The Principal of a request by NAME: PERMISSIONS (an Operator's unless given), the system ones through a system
    role and the others in each of PROJECTS (the user's own unless given), or exactly PROJECT_PERMISSIONS."""
    held = frozenset(permissions or OPERATOR)
    system = held & SYSTEM_PERMISSIONS
    if project_permissions is None:
        in_project = frozenset(p.value for p in held - system)
        project_permissions = dict.fromkeys(PROJECTS_OF[name] if projects is None else projects, in_project)
    return Principal(
        user_id=user_id,
        username=f"agents-test-{name}",
        kind="user",
        roles=("test",),
        permissions=frozenset(p.value for p in system),
        credential=TokenKind.API if token_project_ids is not None else TokenKind.SESSION,
        credential_id="test",
        token_project_ids=token_project_ids,
        active_project_id=active_project_id,
        project_permissions=project_permissions,
    )


@pytest_asyncio.fixture
async def world(monkeypatch):
    """Two projects; alice in A, bob in A and B, carol everywhere; a file and a finding in each project; the built-in
    definitions seeded; the service's routes reading this database."""
    async with connect() as conn:
        await reset(conn)
        seeds = definitions.load_seed_files()
        await definitions.seed_builtins(conn, seeds)
        users = {
            "alice": await add_user(conn, "alice", projects=(PROJECT_A,)),
            "bob": await add_user(conn, "bob", projects=(PROJECT_A, PROJECT_B)),
            "carol": await add_user(conn, "carol", everywhere=True),
        }
        file_a, file_b = await add_file(conn, PROJECT_A), await add_file(conn, PROJECT_B)
        finding_a, finding_b = await add_finding(conn, file_a), await add_finding(conn, file_b)
        cfg = settings()
        monkeypatch.setattr(agents_main, "_connect", connect)
        monkeypatch.setattr(agents_main, "agents_connection_str", lambda: DSN)
        monkeypatch.setattr(
            agents_main,
            "runtime",
            SimpleNamespace(settings=cfg, seeds=seeds, dispatcher=Dispatcher(connect, cfg), keys=None),
        )
        yield SimpleNamespace(
            conn=conn,
            cfg=cfg,
            seeds=seeds,
            file_a=file_a,
            file_b=file_b,
            finding_a=finding_a,
            finding_b=finding_b,
            **users,
        )


@contextmanager
def as_caller(principal: Principal):
    app = agents_main.app

    def fake_authenticator(request: Request) -> None:
        request.state.principal = principal

    app.dependency_overrides[agents_main.authenticator] = fake_authenticator
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.clear()


async def run_count(conn) -> int:
    cur = await conn.execute("SELECT count(*) FROM agent_runs")
    return (await cur.fetchone())[0]


async def run_row(conn, run_id):
    cur = await conn.execute(
        "SELECT agent_name, started_by, principal_user_id, token_project_ids, project_id, object_id, finding_id, input, "
        "status, priority, trigger_type FROM agent_runs WHERE id = %s",
        (run_id,),
    )
    return await cur.fetchone()


def ui_agent(name="notes", **fields):
    return {
        "name": name,
        "display_name": "Notes",
        "input_kind": "text",
        "prompt_template": "Summarize: {text}",
        **fields,
    }


# --- definitions ---------------------------------------------------------------------------------------------------


async def test_the_list_shows_every_definition_with_what_is_in_effect_its_status_spend_and_runs(world):
    await world.conn.execute(
        "INSERT INTO agent_spend (agent_name, cost) VALUES ('text-summarizer', 0.5), ('text-summarizer', 0.25)"
    )
    await world.conn.execute(
        "UPDATE agent_definitions SET paused_reason = 'Paused after 5 failed runs in a row' "
        "WHERE name = 'credential-analyzer'"
    )
    with as_caller(who(world.alice, "alice", RUN)) as client:
        response = client.get("/agents/definitions")
    assert response.status_code == 200
    body = response.json()
    views = {v["definition"]["name"]: v for v in body["definitions"]}
    assert sorted(views) == sorted(seed.name for seed in world.seeds)
    assert body["recent_window_hours"] == 24

    summarizer = views["text-summarizer"]
    assert summarizer["effective"]["limits"]["max_requests"] == 8  # the seed's own
    assert summarizer["effective"]["limits"]["max_attempts"] == world.cfg.agent_max_attempts  # the default
    assert summarizer["effective"]["budget"] == {
        "max_budget": world.cfg.agent_max_budget,
        "budget_duration": world.cfg.agent_budget_duration,
    }
    assert summarizer["effective"]["write_permissions"] == ["files:AddTransform"]
    assert summarizer["spend"]["source"] == "ledger" and summarizer["spend"]["spent"] == pytest.approx(0.75)
    assert summarizer["status"] == {
        "enabled": True,
        "paused_reason": None,
        "global_pause": None,
        "runnable": True,
        "held_reason": None,
        "held_waiting": None,
        "dispatch": None,
    }
    assert summarizer["runs"]["recent"]["failure_rate"] is None
    assert views["credential-analyzer"]["status"]["runnable"] is False
    assert "5 failed runs" in views["credential-analyzer"]["status"]["paused_reason"]
    # the finding validator's write policy is what web-api will apply (its override keeps auto)
    validator = views["finding-validator"]["effective"]
    assert validator["write_permissions"] == ["findings:Triage"]


async def test_the_recent_failure_rate_counts_runs_that_ended_in_the_window(world):
    defn = await store_definition(world.conn, definition("notes-x"))
    rows = [("succeeded", "1 hour"), ("failed", "2 hours"), ("budget_exceeded", "3 hours"), ("failed", "3 days")]
    for status, ago in rows + [("cancelled", "1 hour")]:
        await world.conn.execute(
            "INSERT INTO agent_runs (agent_name, definition_snapshot, trigger_type, started_by, principal_user_id, "
            "project_id, status, finished_at) "
            "VALUES (%s, '{}', 'manual', 'x', %s, %s, %s, CURRENT_TIMESTAMP - %s::interval)",
            (defn.name, world.alice, PROJECT_A, status, ago),
        )
    await world.conn.execute(
        "INSERT INTO agent_runs (agent_name, definition_snapshot, trigger_type, started_by, principal_user_id, "
        "project_id) VALUES (%s, '{}', 'manual', 'x', %s, %s)",
        (defn.name, world.alice, PROJECT_B),
    )
    with as_caller(who(world.alice, "alice")) as client:
        view = client.get("/agents/definitions/notes-x").json()
    assert view["runs"]["queued"] == 1
    assert view["runs"]["recent"] == {"window_hours": 24, "ended": 3, "failed": 2, "failure_rate": pytest.approx(2 / 3)}


async def test_spend_comes_from_litellm_with_per_agent_keys_and_a_failure_is_reported(world, monkeypatch):
    from agents.keys import KeyMode

    class Keys:
        mode = KeyMode.PER_AGENT

        async def spend(self, defn, conn=None):
            if defn.name == "translator":
                raise RuntimeError("LiteLLM /key/info answered 500")
            return 1.5

    world_runtime = agents_main.runtime
    monkeypatch.setattr(agents_main, "runtime", SimpleNamespace(**{**vars(world_runtime), "keys": Keys()}))
    with as_caller(who(world.alice, "alice")) as client:
        views = {v["definition"]["name"]: v for v in client.get("/agents/definitions").json()["definitions"]}
    assert views["text-summarizer"]["spend"]["spent"] == 1.5
    assert views["text-summarizer"]["spend"]["source"] == "litellm"
    assert views["translator"]["spend"]["spent"] is None and "500" in views["translator"]["spend"]["error"]


async def test_one_definition_and_a_missing_one(world):
    with as_caller(who(world.alice, "alice")) as client:
        assert client.get("/agents/definitions/translator").json()["definition"]["display_name"] == "Text Translator"
        assert client.get("/agents/definitions/nope").status_code == 404


async def test_a_stored_row_that_no_longer_passes_is_shown_with_its_problems(world):
    await world.conn.execute(
        'UPDATE agent_definitions SET toolsets = \'[{"server": "nemesis", "tools": ["gone_tool"]}]\' '
        "WHERE name = 'translator'"
    )
    with as_caller(who(world.alice, "alice")) as client:
        view = client.get("/agents/definitions/translator").json()
    assert view["status"]["runnable"] is False and any("gone_tool" in p for p in view["problems"])
    assert view["definition"]["name"] == "translator" and view["effective"] is None


async def test_a_new_definition_is_saved_as_ui_defined_by_its_editor_with_its_effective_policy(world):
    body = ui_agent(
        toolsets=[{"server": "nemesis", "tools": ["read_file", "create_finding"]}],
        write_policy={"create_finding": "auto"},
        builtin=True,  # ignored: kept by the runtime
        updated_by="someone-else",  # ignored
    )
    with as_caller(who(world.carol, "carol", *EDITOR)) as client:
        response = client.post("/agents/definitions", json=body)
    assert response.status_code == 201, response.text
    view = response.json()
    assert view["definition"]["builtin"] is False and view["definition"]["updated_by"] == "agents-test-carol"
    # it reads file content: auto on create_finding becomes approve
    assert view["effective"]["write_policy"] == {"create_finding": "approve"}
    with as_caller(who(world.carol, "carol", *EDITOR)) as client:
        assert client.post("/agents/definitions", json=body).status_code == 409


async def test_a_write_tool_needs_a_policy_and_an_edit_shows_the_policy_after_the_untrusted_read_rule(world):
    tools = {"toolsets": [{"server": "nemesis", "tools": ["read_file", "create_finding", "tag_file"]}]}
    with as_caller(who(world.carol, "carol", *EDITOR)) as client:
        missing = client.post("/agents/definitions", json=ui_agent(**tools, write_policy={"tag_file": "auto"}))
        assert missing.status_code == 422
        assert missing.json()["problems"] == ["write tool 'create_finding' has no write_policy (auto, approve or deny)"]

        body = ui_agent(**tools, write_policy={"create_finding": "auto", "tag_file": "auto"})
        created = client.post("/agents/definitions", json=body)
        assert created.status_code == 201, created.text
        # read_file returns file content: create_finding waits for approval, tag_file (additive) stays auto
        assert created.json()["effective"]["write_policy"] == {"create_finding": "approve", "tag_file": "auto"}
        assert created.json()["effective"]["receives_untrusted_content"] is True

        name = body["name"]
        edited = client.put(f"/agents/definitions/{name}", json={**body, "allow_auto_after_untrusted_read": True})
        assert edited.status_code == 200, edited.text
        assert edited.json()["effective"]["write_policy"] == {"create_finding": "auto", "tag_file": "auto"}
        assert edited.json()["definition"]["write_policy"] == {"create_finding": "auto", "tag_file": "auto"}


async def test_an_output_handlers_write_tool_needs_a_policy_on_save(world):
    """The transform handler writes with add_transform (common.agent_policy.HANDLER_TOOLS): a definition naming it with
    no policy for add_transform is refused; with one, the effective policy carries it (it is no toolset: the model is
    not offered it)."""
    fields = {
        "input_kind": "object_id",
        "input_builder": "file_text",
        "output_handler": "transform",
        "prompt_template": "{content}",
    }
    with as_caller(who(world.carol, "carol", *EDITOR)) as client:
        missing = client.post("/agents/definitions", json=ui_agent(**fields))
        assert missing.status_code == 422
        assert missing.json()["problems"] == [
            "the transform output_handler writes with 'add_transform', which has no write_policy (auto, approve or deny)"
        ]
        created = client.post("/agents/definitions", json=ui_agent(**fields, write_policy={"add_transform": "auto"}))
        assert created.status_code == 201, created.text
        assert created.json()["definition"]["toolsets"] == []
        assert created.json()["effective"]["write_policy"] == {"add_transform": "auto"}  # additive: stays auto


async def test_an_invalid_definition_is_refused_with_every_problem(world):
    body = ui_agent(
        input_builder="finding_triage",  # a built-in agent's hook
        prompt_template="{content}",  # not filled for text input
        toolsets=[{"server": "nemesis", "tools": ["no_such_tool"]}],
    )
    with as_caller(who(world.carol, "carol", *EDITOR)) as client:
        response = client.post("/agents/definitions", json=body)
        bad_field = client.post("/agents/definitions", json={**ui_agent(), "temperature": -1, "model": ""})
        not_object = client.post("/agents/definitions", json=["x"])
    assert response.status_code == 422
    problems = response.json()["problems"]
    assert len(problems) == 3, problems
    assert any("finding_triage" in p for p in problems) and any("{content}" in p for p in problems)
    assert any("no_such_tool" in p for p in problems)
    assert "can't be saved" in response.json()["detail"]
    assert bad_field.status_code == 422 and len(bad_field.json()["problems"]) == 2
    assert not_object.status_code == 422
    assert await run_count(world.conn) == 0
    cur = await world.conn.execute("SELECT count(*) FROM agent_definitions WHERE name = 'notes'")
    assert (await cur.fetchone())[0] == 0


async def test_writing_a_definition_needs_settings_manage(world):
    with as_caller(who(world.carol, "carol", *OPERATOR)) as client:
        assert client.post("/agents/definitions", json=ui_agent()).status_code == 403
        assert client.put("/agents/definitions/translator", json={}).status_code == 403
        assert client.delete("/agents/definitions/translator").status_code == 403
        assert client.post("/agents/definitions/translator/reset").status_code == 403
        assert client.post("/agents/definitions/translator/resume").status_code == 403


async def test_naming_a_service_account_needs_users_manage(world):
    triggered = ui_agent(
        "auto-notes",
        input_kind="finding_id",
        input_builder="finding_summary",
        prompt_template="{summary}",
        service_account="triage-agent",
        triggers=[{"type": "finding"}],
    )
    with as_caller(who(world.carol, "carol", *EDITOR)) as client:
        refused = client.post("/agents/definitions", json=triggered)
    assert refused.status_code == 403 and "users:Manage" in refused.json()["detail"]
    with as_caller(who(world.carol, "carol", *EDITOR, Permission.USERS_MANAGE)) as client:
        assert client.post("/agents/definitions", json=triggered).status_code == 201
    # Keeping the account it has, or editing a built-in that keeps its own, needs no more than settings:Manage
    with as_caller(who(world.carol, "carol", *EDITOR)) as client:
        kept = client.put("/agents/definitions/auto-notes", json={**triggered, "description": "edited"})
        assert kept.status_code == 200
        validator = client.get("/agents/definitions/finding-validator").json()["definition"]
        assert client.put("/agents/definitions/finding-validator", json=validator).status_code == 200
        moved = client.put("/agents/definitions/auto-notes", json={**triggered, "service_account": "other-svc"})
    assert moved.status_code == 403


async def test_editing_a_built_in_keeps_it_built_in_and_reset_restores_its_seed(world):
    editor = who(world.carol, "carol", *EDITOR)
    with as_caller(editor) as client:
        stored = client.get("/agents/definitions/translator").json()["definition"]
        edited = client.put("/agents/definitions/translator", json={**stored, "system_prompt": "Be terse."})
        assert edited.status_code == 200, edited.text
        assert edited.json()["definition"]["builtin"] is True
        assert edited.json()["definition"]["updated_by"] == "agents-test-carol"
        assert client.put("/agents/definitions/translator", json={**stored, "name": "other"}).status_code == 422
        assert client.put("/agents/definitions/nope", json=ui_agent("nope")).status_code == 404
        reset_view = client.post("/agents/definitions/translator/reset")
    assert reset_view.status_code == 200
    seed = next(s for s in world.seeds if s.name == "translator")
    assert reset_view.json()["definition"]["system_prompt"] == seed.system_prompt
    assert reset_view.json()["definition"]["updated_by"] is None


async def test_reset_is_for_built_ins_only(world):
    await store_definition(world.conn, definition("mine"))
    with as_caller(who(world.carol, "carol", *EDITOR)) as client:
        assert client.post("/agents/definitions/mine/reset").status_code == 409
        assert client.post("/agents/definitions/nope/reset").status_code == 404


async def test_a_built_in_cannot_be_deleted_and_a_ui_defined_one_can(world):
    await store_definition(world.conn, definition("mine"))
    with as_caller(who(world.carol, "carol", *EDITOR)) as client:
        refused = client.delete("/agents/definitions/translator")
        assert refused.status_code == 409 and "built in" in refused.json()["detail"]
        assert client.delete("/agents/definitions/mine").json() == {"deleted": "mine"}
        assert client.delete("/agents/definitions/mine").status_code == 404
    assert await definitions.load(world.conn, "translator") is not None
    assert await definitions.load(world.conn, "mine") is None


async def test_resume_clears_the_pause_and_restarts_the_breakers_count(world):
    await world.conn.execute(
        "UPDATE agent_definitions SET paused_reason = 'Paused after 5 failed runs in a row', "
        "updated_at = CURRENT_TIMESTAMP - interval '1 day' WHERE name = 'translator'"
    )
    with as_caller(who(world.carol, "carol", *EDITOR)) as client:
        response = client.post("/agents/definitions/translator/resume")
        again = client.post("/agents/definitions/translator/resume")
        missing = client.post("/agents/definitions/nope/resume")
    assert response.status_code == 200 and response.json()["resumed"] is True
    assert response.json()["status"]["paused_reason"] is None
    assert again.json()["resumed"] is False and missing.status_code == 404
    cur = await world.conn.execute(
        "SELECT updated_at > CURRENT_TIMESTAMP - interval '1 minute', updated_by FROM agent_definitions "
        "WHERE name = 'translator'"
    )
    # the breaker counts runs since updated_at; a resume is not an edit (the built-in still follows its seed)
    assert await cur.fetchone() == (True, None)


# --- the global pause ----------------------------------------------------------------------------------------------


async def test_the_switch_pauses_every_agent_for_claims_and_dispatch_and_either_source_pauses(world):
    with as_caller(who(world.alice, "alice")) as client:
        assert client.get("/agents/pause").json()["paused"] is False
    with as_caller(who(world.carol, "carol", *EDITOR)) as client:
        switched = client.put("/agents/pause", json={"paused": True, "reason": "Provider outage"})
        assert client.put("/agents/pause", json={"paused": "maybe"}).status_code == 422
    assert switched.status_code == 200
    assert switched.json()["paused"] is True and switched.json()["reason"] == "All agents are paused: Provider outage"
    assert switched.json()["switch"]["updated_by"] == "agents-test-carol" and switched.json()["setting"] is False

    # Starting still queues (the run waits); the worker claims nothing, the dispatcher starts nothing
    with as_caller(who(world.alice, "alice")) as client:
        assert (
            client.post("/agents/text-summarizer/runs", json={"input": {"object_id": str(world.file_a)}}).status_code
            == 201
        )
        view = client.get("/agents/definitions/text-summarizer").json()
    assert view["status"]["global_pause"] == "All agents are paused: Provider outage"
    assert view["status"]["runnable"] is False

    async def never(_run):
        raise AssertionError("no run is executed while paused")

    worker = Worker(connect, never, world.cfg, tick_seconds=3600)
    async with connect() as conn:
        assert await worker.claim(conn, 10) == []
    await store_definition(
        world.conn,
        definition(
            "auto",
            input_kind="finding_id",
            input_builder="finding_summary",
            prompt_template="{summary}",
            service_account="triage-agent",
            triggers=[{"type": "finding"}],
        ),
    )
    dispatcher = Dispatcher(connect, world.cfg, tick_seconds=3600)
    assert await dispatcher.dispatch_once() == {}
    assert "Provider outage" in dispatcher.dispatch_status("auto").reason

    # Off again: the run is claimed. With AGENTS_PAUSED set, every agent stays paused whatever the switch says
    with as_caller(who(world.carol, "carol", *EDITOR)) as client:
        off = client.put("/agents/pause", json={"paused": False, "reason": "ignored when off"}).json()
    assert off["paused"] is False and off["switch"]["reason"] is None
    async with connect() as conn:
        assert len(await worker.claim(conn, 10)) == 1
        by_setting = await limits.global_pause(conn, settings(agents_paused=True))
    assert by_setting.paused and by_setting.describe() == "All agents are paused (AGENTS_PAUSED)"


# --- starting a run ------------------------------------------------------------------------------------------------


async def test_a_file_agent_starts_as_the_caller_in_the_files_project(world):
    with as_caller(who(world.alice, "alice", active_project_id=PROJECT_A)) as client:
        response = client.post(
            "/agents/translator/runs", json={"input": {"object_id": str(world.file_a), "target_language": "German"}}
        )
    assert response.status_code == 201, response.text
    assert response.json()["status"] == "queued" and response.json()["done"] is False
    row = await run_row(world.conn, UUID(response.json()["run_id"]))
    assert row[:8] == (
        "translator",
        "agents-test-alice",
        world.alice,
        None,
        PROJECT_A,
        world.file_a,
        None,
        {"target_language": "German"},
    )
    assert row[8:] == ("queued", 0, "manual")


async def test_a_run_through_a_project_limited_token_records_the_limit(world):
    with as_caller(who(world.bob, "bob", token_project_ids=(PROJECT_B,))) as client:
        response = client.post("/agents/text-summarizer/runs", json={"input": {"object_id": str(world.file_b)}})
    assert response.status_code == 201, response.text
    row = await run_row(world.conn, UUID(response.json()["run_id"]))
    assert (row[3], row[4]) == ([PROJECT_B], PROJECT_B)


async def test_a_file_or_finding_the_caller_cannot_see_is_not_found_and_nothing_is_created(world):
    with as_caller(who(world.alice, "alice")) as client:
        file_b = client.post("/agents/text-summarizer/runs", json={"input": {"object_id": str(world.file_b)}})
        finding_b = client.post("/agents/finding-validator/runs", json={"input": {"finding_id": world.finding_b}})
        missing = client.post("/agents/finding-validator/runs", json={"input": {"finding_id": 10**9}})
    assert (file_b.status_code, finding_b.status_code, missing.status_code) == (404, 404, 404)
    assert file_b.json()["detail"] == f"File {world.file_b} not found"
    # bob sees project B, but not through a token limited to A, nor while working in A
    for limited in ({"token_project_ids": (PROJECT_A,)}, {"active_project_id": PROJECT_A}):
        with as_caller(who(world.bob, "bob", **limited)) as client:
            hidden = client.post("/agents/text-summarizer/runs", json={"input": {"object_id": str(world.file_b)}})
        assert hidden.status_code == 404
    # in B without the permission that opens the item there: the same answer
    blind = who(
        world.bob,
        "bob",
        project_permissions={
            PROJECT_A: frozenset(p.value for p in OPERATOR),
            PROJECT_B: frozenset({RUN.value, TRIAGE.value, "files:List", "findings:List"}),
        },
    )
    with as_caller(blind) as client:
        file_b = client.post("/agents/text-summarizer/runs", json={"input": {"object_id": str(world.file_b)}})
        finding_b = client.post("/agents/finding-validator/runs", json={"input": {"finding_id": world.finding_b}})
    assert (file_b.status_code, finding_b.status_code) == (404, 404)
    assert await run_count(world.conn) == 0


async def test_a_finding_agent_starts_in_the_findings_project(world):
    with as_caller(who(world.bob, "bob")) as client:
        response = client.post("/agents/finding-validator/runs", json={"input": {"finding_id": world.finding_b}})
    assert response.status_code == 201
    row = await run_row(world.conn, UUID(response.json()["run_id"]))
    assert (row[1], row[4], row[6], row[7]) == (
        "agents-test-bob",
        PROJECT_B,
        world.finding_b,
        {"finding_id": world.finding_b},
    )


async def test_an_agent_the_caller_may_only_run_in_another_project_is_refused(world):
    """bob runs analysis agents in B and only reads in A: a file of A is his to open, not to analyse."""
    bob = who(
        world.bob,
        "bob",
        project_permissions={
            PROJECT_A: frozenset({"files:View", "findings:View"}),
            PROJECT_B: frozenset(p.value for p in OPERATOR),
        },
    )
    with as_caller(bob) as client:
        in_a = client.post("/agents/text-summarizer/runs", json={"input": {"object_id": str(world.file_a)}})
        triage_a = client.post("/agents/finding-validator/runs", json={"input": {"finding_id": world.finding_a}})
        old_route = client.post("/agents/text_summarizer", json={"object_id": str(world.file_a)})
        in_b = client.post("/agents/text-summarizer/runs", json={"input": {"object_id": str(world.file_b)}})
    assert (in_a.status_code, triage_a.status_code, old_route.status_code) == (403, 403, 403)
    assert "Missing permission: assistants:RunAnalysis" in in_a.json()["detail"]
    assert "Missing permission: assistants:RunTriage" in triage_a.json()["detail"]
    assert in_b.status_code == 201
    assert await run_count(world.conn) == 1


async def test_a_run_about_no_file_or_finding_works_in_the_callers_working_project(world):
    """A source or text names no project: the run works in the active one, or in the only one where the caller may
    run the agent; with a choice, the request must say (422)."""
    await store_definition(world.conn, definition("by-source", input_kind="source", prompt_template="{source}"))
    await store_definition(world.conn, definition("by-text", input_kind="text", prompt_template="{text}"))
    source = {"input": {"source": "host://dc01"}}
    text = {"input": {"text": "hello"}}
    with as_caller(who(world.alice, "alice")) as client:  # alice is in A only
        alices = client.post("/agents/by-source/runs", json=source)
    with as_caller(who(world.bob, "bob")) as client:  # bob could mean A or B
        no_project = client.post("/agents/by-source/runs", json=source)
        no_project_text = client.post("/agents/by-text/runs", json=text)
    with as_caller(who(world.bob, "bob", active_project_id=PROJECT_B)) as client:
        in_b = client.post("/agents/by-text/runs", json=text)
    with as_caller(who(world.bob, "bob", token_project_ids=(PROJECT_B,))) as client:
        tokens = client.post("/agents/by-source/runs", json=source)
    with as_caller(who(world.alice, "alice", active_project_id=PROJECT_B)) as client:
        not_hers = client.post("/agents/by-source/runs", json=source)
    assert (await run_row(world.conn, UUID(alices.json()["run_id"])))[4:8] == (
        PROJECT_A,
        None,
        None,
        {"source": "host://dc01"},
    )
    for refused in (no_project, no_project_text):
        assert refused.status_code == 422 and "X-Nemesis-Project" in refused.json()["detail"]
    assert (await run_row(world.conn, UUID(in_b.json()["run_id"])))[4] == PROJECT_B
    assert (await run_row(world.conn, UUID(tokens.json()["run_id"])))[3:5] == ([PROJECT_B], PROJECT_B)
    assert not_hers.status_code == 403
    assert await run_count(world.conn) == 3


async def test_the_working_project_is_one_where_the_agents_own_permission_is_held(world):
    """bob may triage in A and B but run analysis agents only in B: an analysis agent's run needs no project named."""
    await store_definition(world.conn, definition("by-text", input_kind="text", prompt_template="{text}"))
    bob = who(
        world.bob,
        "bob",
        project_permissions={PROJECT_A: frozenset({TRIAGE.value}), PROJECT_B: frozenset({TRIAGE.value, RUN.value})},
    )
    with as_caller(bob) as client:
        response = client.post("/agents/by-text/runs", json={"input": {"text": "hello"}})
    assert response.status_code == 201, response.text
    assert (await run_row(world.conn, UUID(response.json()["run_id"])))[4] == PROJECT_B


async def test_a_report_starts_with_its_data_and_its_run_permission(world):
    report = {"input": {"report_data": {"summary": {"files": 3}}, "report_type": "system", "max_tokens": 100}}
    with as_caller(who(world.carol, "carol", RUN, Permission.REPORTS_VIEW, active_project_id=PROJECT_A)) as client:
        refused = client.post("/agents/report-synthesizer/runs", json=report)
    assert refused.status_code == 403 and "reports:Generate" in refused.json()["detail"]
    # Held in B only: no use in A
    elsewhere = who(
        world.carol,
        "carol",
        project_permissions={PROJECT_A: frozenset({RUN.value}), PROJECT_B: frozenset({"reports:Generate"})},
        active_project_id=PROJECT_A,
    )
    with as_caller(elsewhere) as client:
        assert client.post("/agents/report-synthesizer/runs", json=report).status_code == 403
    assert await run_count(world.conn) == 0
    reporter = who(world.carol, "carol", RUN, Permission.REPORTS_GENERATE, active_project_id=PROJECT_B)
    with as_caller(reporter) as client:
        started = client.post("/agents/report-synthesizer/runs", json=report)
    assert started.status_code == 201
    row = await run_row(world.conn, UUID(started.json()["run_id"]))
    assert row[4] == PROJECT_B
    assert row[7] == {"report_data": {"summary": {"files": 3}}, "report_type": "system", "max_tokens": 100}


@pytest.mark.parametrize(
    ("agent", "run_input", "says"),
    [
        ("text-summarizer", {}, "needs input.object_id"),
        ("text-summarizer", {"object_id": "not-a-uuid"}, "file's ID"),
        ("text-summarizer", {"object_id": "00000000-0000-0000-0000-000000000001", "text": "x"}, "not text"),
        ("finding-validator", {"finding_id": "12"}, "finding's number"),
        ("finding-validator", {"finding_id": True}, "finding's number"),
        ("finding-validator", {"finding_id": 0}, "finding's number"),
        (
            "translator",
            {"object_id": "00000000-0000-0000-0000-000000000001", "target_language": " "},
            "target_language",
        ),
        ("report-synthesizer", {"report_data": {}}, "non-empty object"),
        ("report-synthesizer", {"report_data": {"a": 1}, "report_type": "weekly"}, "report_type"),
        ("report-synthesizer", {"report_data": {"a": 1}, "max_tokens": 0}, "max_tokens"),
    ],
)
async def test_the_input_must_be_what_the_agents_input_kind_takes(world, agent, run_input, says):
    with as_caller(who(world.carol, "carol", *OPERATOR, Permission.REPORTS_GENERATE)) as client:
        response = client.post(f"/agents/{agent}/runs", json={"input": run_input})
    assert response.status_code == 422 and says in response.json()["detail"], response.text
    assert await run_count(world.conn) == 0


async def test_text_and_source_input_is_checked(world, monkeypatch):
    await store_definition(world.conn, definition("by-source", input_kind="source", prompt_template="{source}"))
    await store_definition(world.conn, definition("by-text", input_kind="text", prompt_template="{text}"))
    monkeypatch.setattr(agents_main, "_max_text_bytes", lambda: 10)
    with as_caller(who(world.alice, "alice", active_project_id=PROJECT_A)) as client:
        assert client.post("/agents/by-text/runs", json={"input": {"text": "x" * 11}}).status_code == 422
        assert client.post("/agents/by-text/runs", json={"input": {"text": "   "}}).status_code == 422
        assert client.post("/agents/by-source/runs", json={"input": {"source": ""}}).status_code == 422
        assert client.post("/agents/by-source/runs", json={"input": {"source": 5}}).status_code == 422
        assert client.post("/agents/by-text/runs", json={"input": {"text": "ok"}, "extra": 1}).status_code == 422
        assert (
            client.post("/agents/by-text/runs", json={"input": {"text": "ok"}, "wait_seconds": 61}).status_code == 422
        )
    assert await run_count(world.conn) == 0


WRITES = [
    ("credential-analyzer", Permission.FINDINGS_CREATE, "findings:Create"),
    ("credential-analyzer", Permission.FILES_ADD_TRANSFORM, "files:AddTransform"),
    ("text-summarizer", Permission.FILES_ADD_TRANSFORM, "files:AddTransform"),
    ("translator", Permission.FILES_ADD_TRANSFORM, "files:AddTransform"),
    ("finding-validator", Permission.FINDINGS_TRIAGE, "findings:Triage"),
]


@pytest.mark.parametrize(("agent", "lacking", "named"), WRITES)
async def test_an_agent_whose_writes_need_a_permission_the_caller_lacks_is_refused_up_front(
    world, agent, lacking, named
):
    run_input = {"finding_id": world.finding_a} if agent == "finding-validator" else {"object_id": str(world.file_a)}
    caller = who(world.alice, "alice", *(set(OPERATOR) - {lacking}))
    with as_caller(caller) as client:
        response = client.post(f"/agents/{agent}/runs", json={"input": run_input})
    assert response.status_code == 403
    assert named in response.json()["detail"] and "Missing permission" in response.json()["detail"]
    assert await run_count(world.conn) == 0


@pytest.mark.parametrize(("agent", "lacking", "named"), WRITES)
async def test_a_write_permission_held_in_another_project_does_not_count(world, agent, lacking, named):
    """bob holds everything in B; in A, where the item is, everything but what the agent's writes need."""
    run_input = {"finding_id": world.finding_a} if agent == "finding-validator" else {"object_id": str(world.file_a)}
    bob = who(
        world.bob,
        "bob",
        project_permissions={
            PROJECT_A: frozenset(p.value for p in set(OPERATOR) - {lacking}),
            PROJECT_B: frozenset(p.value for p in OPERATOR),
        },
    )
    with as_caller(bob) as client:
        response = client.post(f"/agents/{agent}/runs", json={"input": run_input})
    assert response.status_code == 403 and f"Missing permission: {named}" in response.json()["detail"]
    assert await run_count(world.conn) == 0


async def test_the_old_file_routes_apply_the_refusal_too(world):
    caller = who(world.alice, "alice", *(set(OPERATOR) - {Permission.FINDINGS_CREATE}))
    with as_caller(caller) as client:
        response = client.post("/agents/llm_credential_analysis", json={"object_id": str(world.file_a)})
        allowed = client.post("/agents/text_summarizer", json={"object_id": str(world.file_a)})
        hidden = client.post("/agents/text_summarizer", json={"object_id": str(world.file_b)})
    assert response.status_code == 403 and "findings:Create" in response.json()["detail"]
    assert allowed.status_code == 200 and hidden.status_code == 404
    assert await run_count(world.conn) == 1
    assert (await run_row(world.conn, UUID(allowed.json()["run_id"])))[4:6] == (PROJECT_A, world.file_a)


async def test_a_disabled_or_paused_agent_takes_no_run(world):
    await world.conn.execute("UPDATE agent_definitions SET enabled = FALSE WHERE name = 'translator'")
    await world.conn.execute(
        "UPDATE agent_definitions SET paused_reason = 'Budget spent' WHERE name = 'text-summarizer'"
    )
    body = {"input": {"object_id": str(world.file_a)}}
    with as_caller(who(world.alice, "alice")) as client:
        disabled = client.post("/agents/translator/runs", json=body)
        paused = client.post("/agents/text-summarizer/runs", json=body)
    assert (disabled.status_code, paused.status_code) == (409, 409)
    assert "Budget spent" in paused.json()["detail"]
    # Without the permission the answer is the refusal, whatever the agent's state
    with as_caller(who(world.alice, "alice", TRIAGE, Permission.FILES_VIEW)) as client:
        assert client.post("/agents/translator/runs", json=body).status_code == 403
    assert await run_count(world.conn) == 0


async def test_a_closed_project_takes_no_run(world):
    """A project being expunged is fenced by the schema: the route's permission checks pass, the insert does not."""
    await close_project(world.conn, PROJECT_A)
    with as_caller(who(world.alice, "alice")) as client, pytest.raises(psycopg.Error):
        client.post("/agents/text-summarizer/runs", json={"input": {"object_id": str(world.file_a)}})
    assert await run_count(world.conn) == 0


async def test_wait_seconds_answers_with_the_run_id_when_it_is_still_going(world):
    with as_caller(who(world.alice, "alice")) as client:
        response = client.post(
            "/agents/text-summarizer/runs", json={"input": {"object_id": str(world.file_a)}, "wait_seconds": 0.3}
        )
    assert response.status_code == 201
    assert response.json()["status"] == "queued" and response.json()["done"] is False
    assert "output" not in response.json()


# --- runs: list, detail, cancel, re-run ----------------------------------------------------------------------------


async def start(client, agent="text-summarizer", **run_input) -> UUID:
    response = client.post(f"/agents/{agent}/runs", json={"input": run_input})
    assert response.status_code == 201, response.text
    return UUID(response.json()["run_id"])


async def test_who_sees_which_runs(world):
    """A run is seen by whoever could start it: they hold its agent's run_permission in the run's project."""
    await store_definition(world.conn, definition("by-text", input_kind="text", prompt_template="{text}"))
    with as_caller(who(world.alice, "alice")) as client:
        in_a = await start(client, object_id=str(world.file_a))
        text_a = await start(client, "by-text", text="hello")
    with as_caller(who(world.bob, "bob")) as client:
        in_b = await start(client, object_id=str(world.file_b))
        triage_b = await start(client, "finding-validator", finding_id=world.finding_b)
    with as_caller(who(world.bob, "bob", token_project_ids=(PROJECT_B,))) as client:
        text_b = await start(client, "by-text", text="hi")  # through a limited token

    def seen(principal, **query):
        with as_caller(principal) as client:
            response = client.get("/agent-runs", params=query)
        assert response.status_code == 200
        return {UUID(r["id"]) for r in response.json()["runs"]}

    alice, bob, carol = who(world.alice, "alice"), who(world.bob, "bob"), who(world.carol, "carol")
    assert seen(alice) == {in_a, text_a}
    assert seen(bob) == {in_a, text_a, in_b, triage_b, text_b}
    assert seen(who(world.bob, "bob", active_project_id=PROJECT_B)) == {in_b, triage_b, text_b}
    assert seen(who(world.bob, "bob", token_project_ids=(PROJECT_B,))) == {in_b, triage_b, text_b}
    assert seen(carol) == {in_a, text_a, in_b, triage_b, text_b}
    assert seen(who(world.carol, "carol", token_project_ids=(PROJECT_A,))) == {in_a, text_a}
    # only the runs of the agents the caller may run, where they may run them
    analyst = who(world.carol, "carol", RUN, Permission.FILES_VIEW)
    triager = who(
        world.carol,
        "carol",
        project_permissions={PROJECT_A: frozenset({RUN.value}), PROJECT_B: frozenset({TRIAGE.value, "findings:View"})},
    )
    assert seen(analyst) == {in_a, text_a, in_b, text_b}
    assert seen(triager) == {text_a, triage_b}
    # filters
    assert seen(carol, agent="by-text") == {text_a, text_b}
    assert seen(carol, object_id=str(world.file_b)) == {in_b}
    assert seen(carol, finding_id=world.finding_b) == {triage_b}
    assert seen(carol, status="queued", agent="text-summarizer") == {in_a, in_b}
    assert seen(carol, status="running") == set()

    with as_caller(alice) as client:
        detail = client.get(f"/agent-runs/{in_a}")
        hidden = client.get(f"/agent-runs/{in_b}")
        listed = client.get("/agent-runs").json()["runs"][0]
        bad_status = client.get("/agent-runs", params={"status": "nope"})
    assert detail.status_code == 200 and detail.json()["definition_snapshot"]["name"] == "text-summarizer"
    assert detail.json()["project_id"] == str(PROJECT_A)
    assert isinstance(detail.json()["tool_calls"], list)  # the approval page lists them
    assert "definition_snapshot" not in listed and "output" not in listed and "input" not in listed
    assert hidden.status_code == 404 and bad_status.status_code == 422
    with as_caller(triager) as client:
        assert client.get(f"/agent-runs/{in_a}").status_code == 404
        assert client.get(f"/agent-runs/{triage_b}").status_code == 200
        assert client.get(f"/agent-runs/{in_b}").status_code == 404

    await world.conn.execute("UPDATE agent_runs SET status = 'succeeded' WHERE id IN (%s, %s)", (in_b, triage_b))
    revoked = who(world.bob, "bob", RUN, TRIAGE)
    assert seen(revoked) == {text_a, text_b}
    with as_caller(revoked) as client:
        assert client.get(f"/agent-runs/{in_b}").status_code == 404
        assert client.get(f"/agent-runs/{triage_b}").status_code == 404


async def test_the_runs_list_pages(world):
    with as_caller(who(world.alice, "alice")) as client:
        ids = [await start(client, object_id=str(world.file_a)) for _ in range(3)]
        first = client.get("/agent-runs", params={"limit": 2}).json()
        rest = client.get("/agent-runs", params={"limit": 2, "offset": 2}).json()
        assert client.get("/agent-runs", params={"limit": 201}).status_code == 422
    assert first["has_more"] is True and len(first["runs"]) == 2
    assert rest["has_more"] is False and len(rest["runs"]) == 1
    assert {UUID(r["id"]) for r in first["runs"] + rest["runs"]} == set(ids)


async def test_cancel_needs_sight_of_the_run_and_the_agents_run_permission(world):
    await store_definition(world.conn, definition("by-text", input_kind="text", prompt_template="{text}"))
    with as_caller(who(world.bob, "bob")) as client:
        in_b = await start(client, object_id=str(world.file_b))
        in_a = await start(client, object_id=str(world.file_a))
    with as_caller(who(world.alice, "alice", active_project_id=PROJECT_A)) as client:
        text_run = await start(client, "by-text", text="hello")
    with as_caller(who(world.alice, "alice")) as client:
        assert client.post(f"/agent-runs/{in_b}/cancel").status_code == 404
        assert client.get(f"/agent-runs/{in_a}").json()["can_cancel"] is True
        cancelled = client.post(f"/agent-runs/{in_a}/cancel")
        again = client.post(f"/agent-runs/{in_a}/cancel")
        assert client.get(f"/agent-runs/{in_a}").json()["can_cancel"] is False  # it has ended
    assert cancelled.status_code == 200 and cancelled.json() == {
        "run_id": str(in_a),
        "status": "cancelled",
        "was": "queued",
    }
    assert again.status_code == 409
    # The permission held only in another project: the run is not even seen
    elsewhere = who(
        world.bob,
        "bob",
        project_permissions={PROJECT_A: frozenset({TRIAGE.value}), PROJECT_B: frozenset({RUN.value})},
    )
    with as_caller(elsewhere) as client:
        assert client.post(f"/agent-runs/{text_run}/cancel").status_code == 404
    # The agent now needs another permission than the run recorded: seen (by its record), not cancelled
    await world.conn.execute("UPDATE agent_definitions SET run_permission = %s WHERE name = 'by-text'", (TRIAGE.value,))
    with as_caller(who(world.alice, "alice", RUN, Permission.FILES_VIEW)) as client:
        assert client.get(f"/agent-runs/{text_run}").json()["can_cancel"] is False
        refused = client.post(f"/agent-runs/{text_run}/cancel")
    assert refused.status_code == 403 and "Missing permission: assistants:RunTriage" in refused.json()["detail"]
    status = await world.conn.execute("SELECT status FROM agent_runs WHERE id = %s", (text_run,))
    assert (await status.fetchone())[0] == "queued"


async def test_rerun_acts_as_the_rerunner_with_the_same_input_and_project(world):
    with as_caller(who(world.alice, "alice")) as client:
        original = await start(client, "translator", object_id=str(world.file_a), target_language="French")
    with as_caller(who(world.bob, "bob", active_project_id=PROJECT_A)) as client:
        response = client.post(f"/agent-runs/{original}/rerun")
    assert response.status_code == 201
    new_id = UUID(response.json()["run_id"])
    assert response.json()["rerun_of"] == str(original) and new_id != original
    row = await run_row(world.conn, new_id)
    assert row[:8] == (
        "translator",
        "agents-test-bob",
        world.bob,
        None,
        PROJECT_A,
        world.file_a,
        None,
        {"target_language": "French"},
    )


async def test_rerun_needs_sight_and_is_refused_up_front_like_a_start(world):
    with as_caller(who(world.bob, "bob")) as client:
        in_b = await start(client, "credential-analyzer", object_id=str(world.file_b))
        in_a = await start(client, "credential-analyzer", object_id=str(world.file_a))
    with as_caller(who(world.alice, "alice")) as client:
        assert client.post(f"/agent-runs/{in_b}/rerun").status_code == 404
    with as_caller(who(world.bob, "bob", active_project_id=PROJECT_B)) as client:
        assert client.post(f"/agent-runs/{in_a}/rerun").status_code == 404  # working in B
    with as_caller(who(world.alice, "alice")) as client:
        assert client.get(f"/agent-runs/{in_a}").json()["can_rerun"] is True
    lacking = who(world.alice, "alice", *(set(OPERATOR) - {Permission.FINDINGS_CREATE}))
    with as_caller(lacking) as client:
        assert client.get(f"/agent-runs/{in_a}").json()["can_rerun"] is False
        refused = client.post(f"/agent-runs/{in_a}/rerun")
    assert refused.status_code == 403 and "findings:Create" in refused.json()["detail"]
    # findings:Create held in B is no use for a run in A
    elsewhere = who(
        world.bob,
        "bob",
        project_permissions={
            PROJECT_A: frozenset(p.value for p in set(OPERATOR) - {Permission.FINDINGS_CREATE}),
            PROJECT_B: frozenset(p.value for p in OPERATOR),
        },
    )
    with as_caller(elsewhere) as client:
        assert client.get(f"/agent-runs/{in_a}").json()["can_rerun"] is False
        assert client.post(f"/agent-runs/{in_a}/rerun").status_code == 403
    await world.conn.execute("UPDATE agent_definitions SET enabled = FALSE WHERE name = 'credential-analyzer'")
    with as_caller(who(world.alice, "alice")) as client:
        detail = client.get(f"/agent-runs/{in_a}").json()
        assert detail["can_rerun"] is False  # while it is disabled, saying so
        assert detail["rerun_waits"].endswith("is disabled")
        assert client.post(f"/agent-runs/{in_a}/rerun").status_code == 409
    assert await run_count(world.conn) == 2


async def test_a_test_runs_cancel_follows_its_draft_and_it_offers_no_rerun(world):
    """A test run's agent is the editor's draft it ran (its snapshot), not the stored definition of the same name."""
    await store_definition(world.conn, definition("by-text", input_kind="text", prompt_template="{text}"))
    with as_caller(who(world.alice, "alice", active_project_id=PROJECT_A)) as client:
        run = await start(client, "by-text", text="hello")
    # The draft needed RUN_TRIAGE; the stored definition of that name needs RUN_ANALYSIS
    await world.conn.execute(
        "UPDATE agent_runs SET trigger_type = 'test', "
        "definition_snapshot = jsonb_set(definition_snapshot, '{run_permission}', to_jsonb(%s::text)) WHERE id = %s",
        (TRIAGE.value, run),
    )
    # Holding only what the draft needs: offered the cancel (not a re-run), and it cancels
    triager = who(world.alice, "alice", TRIAGE, Permission.FILES_VIEW)
    with as_caller(triager) as client:
        detail = client.get(f"/agent-runs/{run}")
        rerun = client.post(f"/agent-runs/{run}/rerun")
        assert detail.status_code == 200
        assert (detail.json()["can_cancel"], detail.json()["can_rerun"], detail.json()["rerun_waits"]) == (
            True,
            False,
            None,
        )
        assert rerun.status_code == 409
        assert client.post(f"/agent-runs/{run}/cancel").status_code == 200
    # Holding only what the stored definition needs: the run isn't theirs to see
    with as_caller(who(world.alice, "alice", RUN, Permission.FILES_VIEW)) as client:
        assert client.get(f"/agent-runs/{run}").status_code == 404
