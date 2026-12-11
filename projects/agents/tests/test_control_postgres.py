"""The control surface's routes (plan §11) against a real Postgres with two projects (pg_support.py says how to run
them): the definitions (read, create, edit, delete, reset, resume), the global pause, starting a run for each input
kind with the up-front refusal, and the runs list, detail, cancel and re-run with who sees which run."""

from contextlib import contextmanager
from types import SimpleNamespace
from uuid import UUID

import agents.main as agents_main
import pytest
import pytest_asyncio
from agents import definitions, limits
from agents.dispatcher import Dispatcher
from agents.worker import Worker
from common.auth.permissions import Permission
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
    connect,
    definition,
    needs_postgres,
    reset,
    settings,
    store_definition,
)

pytestmark = [needs_postgres, pytest.mark.asyncio]

# What an Operator holds (agents:Run and the writes the file agents make)
OPERATOR = (
    Permission.AGENTS_RUN,
    Permission.FILES_READ,
    Permission.FINDINGS_READ,
    Permission.FINDINGS_TRIAGE,
    Permission.FINDINGS_CREATE,
    Permission.TRANSFORMS_CREATE,
)
EDITOR = (*OPERATOR, Permission.SETTINGS_MANAGE)


def who(
    user_id: UUID,
    name: str,
    *permissions: Permission,
    access_all: bool = False,
    token_projects: tuple[str, ...] | None = None,
    active_project: str | None = None,
) -> Principal:
    granted = {p.value for p in permissions or OPERATOR}
    if access_all:
        granted.add(Permission.PROJECTS_ACCESS_ALL.value)
    return Principal(
        user_id=user_id,
        username=f"agents-test-{name}",
        kind="user",
        role="test",
        permissions=frozenset(granted),
        credential=TokenKind.API if token_projects is not None else TokenKind.SESSION,
        credential_id="test",
        token_projects=token_projects,
        active_project=active_project,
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
            "carol": await add_user(conn, "carol", access_all=True),
        }
        file_a, file_b = await add_file(conn, PROJECT_A), await add_file(conn, PROJECT_B)
        finding_a, finding_b = await add_finding(conn, file_a), await add_finding(conn, file_b)
        cfg = settings()
        monkeypatch.setattr(agents_main, "_connect", connect)
        monkeypatch.setattr(agents_main, "get_postgres_connection_str", lambda: DSN)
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
        "SELECT agent_name, started_by, principal_user_id, token_projects, project, object_id, finding_id, input, "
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
    with as_caller(who(world.alice, "alice", Permission.AGENTS_RUN)) as client:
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
    assert summarizer["effective"]["write_permissions"] == ["transforms:Create"]
    assert summarizer["spend"]["source"] == "ledger" and summarizer["spend"]["spent"] == pytest.approx(0.75)
    assert summarizer["status"] == {
        "enabled": True,
        "paused_reason": None,
        "global_pause": None,
        "runnable": True,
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
            "status, finished_at) VALUES (%s, '{}', 'manual', 'x', %s, %s, CURRENT_TIMESTAMP - %s::interval)",
            (defn.name, world.alice, status, ago),
        )
    await world.conn.execute(
        "INSERT INTO agent_runs (agent_name, definition_snapshot, trigger_type, started_by, principal_user_id) "
        "VALUES (%s, '{}', 'manual', 'x', %s)",
        (defn.name, world.alice),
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
    with as_caller(who(world.alice, "alice", active_project=PROJECT_A)) as client:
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


async def test_a_file_or_finding_the_caller_cannot_see_is_not_found_and_nothing_is_created(world):
    with as_caller(who(world.alice, "alice")) as client:
        file_b = client.post("/agents/text-summarizer/runs", json={"input": {"object_id": str(world.file_b)}})
        finding_b = client.post("/agents/finding-validator/runs", json={"input": {"finding_id": world.finding_b}})
        missing = client.post("/agents/finding-validator/runs", json={"input": {"finding_id": 10**9}})
    assert (file_b.status_code, finding_b.status_code, missing.status_code) == (404, 404, 404)
    assert file_b.json()["detail"] == f"File {world.file_b} not found"
    # bob sees project B, but not through a token limited to A
    with as_caller(who(world.bob, "bob", token_projects=(PROJECT_A,))) as client:
        assert (
            client.post("/agents/text-summarizer/runs", json={"input": {"object_id": str(world.file_b)}}).status_code
            == 404
        )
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


async def test_a_source_needs_the_active_project_and_text_takes_it_when_there_is_one(world):
    await store_definition(world.conn, definition("by-source", input_kind="source", prompt_template="{source}"))
    await store_definition(world.conn, definition("by-text", input_kind="text", prompt_template="{text}"))
    source = {"input": {"source": "host://dc01"}}
    with as_caller(who(world.alice, "alice")) as client:
        no_project = client.post("/agents/by-source/runs", json=source)
        text = client.post("/agents/by-text/runs", json={"input": {"text": "hello"}})
    assert no_project.status_code == 422 and "active project" in no_project.json()["detail"]
    assert (await run_row(world.conn, UUID(text.json()["run_id"])))[4] is None  # no project
    with as_caller(who(world.alice, "alice", active_project=PROJECT_A)) as client:
        in_a = client.post("/agents/by-source/runs", json=source)
        text_in_a = client.post("/agents/by-text/runs", json={"input": {"text": "hello"}})
    with as_caller(who(world.alice, "alice", active_project=PROJECT_B)) as client:
        not_hers = client.post("/agents/by-source/runs", json=source)
    assert (await run_row(world.conn, UUID(in_a.json()["run_id"])))[4:8] == (
        PROJECT_A,
        None,
        None,
        {"source": "host://dc01"},
    )
    assert (await run_row(world.conn, UUID(text_in_a.json()["run_id"])))[4] == PROJECT_A
    assert not_hers.status_code == 403
    assert await run_count(world.conn) == 3


async def test_a_report_starts_with_its_data_and_its_run_permission(world):
    report = {"input": {"report_data": {"summary": {"files": 3}}, "report_type": "system", "max_tokens": 100}}
    with as_caller(who(world.carol, "carol", Permission.AGENTS_RUN, access_all=True)) as client:
        refused = client.post("/agents/report-synthesizer/runs", json=report)
    assert refused.status_code == 403 and "reports:Read" in refused.json()["detail"]
    with as_caller(
        who(world.carol, "carol", Permission.AGENTS_RUN, Permission.REPORTS_READ, access_all=True)
    ) as client:
        started = client.post("/agents/report-synthesizer/runs", json=report)
    assert started.status_code == 201
    row = await run_row(world.conn, UUID(started.json()["run_id"]))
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
    with as_caller(who(world.carol, "carol", *OPERATOR, Permission.REPORTS_READ, access_all=True)) as client:
        response = client.post(f"/agents/{agent}/runs", json={"input": run_input})
    assert response.status_code == 422 and says in response.json()["detail"], response.text
    assert await run_count(world.conn) == 0


async def test_text_and_source_input_is_checked(world, monkeypatch):
    await store_definition(world.conn, definition("by-source", input_kind="source", prompt_template="{source}"))
    await store_definition(world.conn, definition("by-text", input_kind="text", prompt_template="{text}"))
    monkeypatch.setattr(agents_main, "_max_text_bytes", lambda: 10)
    with as_caller(who(world.alice, "alice", active_project=PROJECT_A)) as client:
        assert client.post("/agents/by-text/runs", json={"input": {"text": "x" * 11}}).status_code == 422
        assert client.post("/agents/by-text/runs", json={"input": {"text": "   "}}).status_code == 422
        assert client.post("/agents/by-source/runs", json={"input": {"source": ""}}).status_code == 422
        assert client.post("/agents/by-source/runs", json={"input": {"source": 5}}).status_code == 422
        assert client.post("/agents/by-text/runs", json={"input": {"text": "ok"}, "extra": 1}).status_code == 422
        assert (
            client.post("/agents/by-text/runs", json={"input": {"text": "ok"}, "wait_seconds": 61}).status_code == 422
        )
    assert await run_count(world.conn) == 0


@pytest.mark.parametrize(
    ("agent", "lacking", "named"),
    [
        ("credential-analyzer", Permission.FINDINGS_CREATE, "findings:Create"),
        ("credential-analyzer", Permission.TRANSFORMS_CREATE, "transforms:Create"),
        ("text-summarizer", Permission.TRANSFORMS_CREATE, "transforms:Create"),
        ("translator", Permission.TRANSFORMS_CREATE, "transforms:Create"),
        ("finding-validator", Permission.FINDINGS_TRIAGE, "findings:Triage"),
    ],
)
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


async def test_the_old_file_routes_apply_the_refusal_too(world):
    caller = who(world.alice, "alice", *(set(OPERATOR) - {Permission.FINDINGS_CREATE}))
    with as_caller(caller) as client:
        response = client.post("/agents/llm_credential_analysis", json={"object_id": str(world.file_a)})
        allowed = client.post("/agents/text_summarizer", json={"object_id": str(world.file_a)})
    assert response.status_code == 403 and "findings:Create" in response.json()["detail"]
    assert allowed.status_code == 200
    assert await run_count(world.conn) == 1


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
    await store_definition(world.conn, definition("by-text", input_kind="text", prompt_template="{text}"))
    with as_caller(who(world.alice, "alice")) as client:
        in_a = await start(client, object_id=str(world.file_a))
        alices_report = await start(client, "by-text", text="hello")  # no project
    with as_caller(who(world.bob, "bob")) as client:
        in_b = await start(client, object_id=str(world.file_b))
    with as_caller(who(world.bob, "bob", token_projects=(PROJECT_B,))) as client:
        bobs_limited = await start(client, "by-text", text="hi")  # no project, through a limited token

    def seen(principal, **query):
        with as_caller(principal) as client:
            response = client.get("/agent-runs", params=query)
        assert response.status_code == 200
        return {UUID(r["id"]) for r in response.json()["runs"]}

    alice, bob, carol = who(world.alice, "alice"), who(world.bob, "bob"), who(world.carol, "carol", access_all=True)
    assert seen(alice) == {in_a, alices_report}
    assert seen(bob) == {in_a, in_b, bobs_limited}
    assert seen(who(world.bob, "bob", active_project=PROJECT_B)) == {in_b, bobs_limited}
    # a token limited to projects sees no run without one, not even its own
    assert seen(who(world.bob, "bob", token_projects=(PROJECT_B,))) == {in_b}
    assert seen(carol) == {in_a, in_b, alices_report, bobs_limited}
    assert seen(who(world.carol, "carol", access_all=True, token_projects=(PROJECT_A,))) == {in_a}
    # filters
    assert seen(carol, agent="by-text") == {alices_report, bobs_limited}
    assert seen(carol, object_id=str(world.file_b)) == {in_b}
    assert seen(carol, status="queued", agent="text-summarizer") == {in_a, in_b}
    assert seen(carol, status="running") == set()

    with as_caller(alice) as client:
        detail = client.get(f"/agent-runs/{in_a}")
        hidden = client.get(f"/agent-runs/{in_b}")
        listed = client.get("/agent-runs").json()["runs"][0]
        bad_status = client.get("/agent-runs", params={"status": "nope"})
    assert detail.status_code == 200 and detail.json()["definition_snapshot"]["name"] == "text-summarizer"
    assert "definition_snapshot" not in listed and "output" not in listed and "input" not in listed
    assert hidden.status_code == 404 and bad_status.status_code == 422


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
    with as_caller(who(world.bob, "bob")) as client:
        in_b = await start(client, object_id=str(world.file_b))
        in_a = await start(client, object_id=str(world.file_a))
    with as_caller(who(world.alice, "alice")) as client:
        assert client.post(f"/agent-runs/{in_b}/cancel").status_code == 404
        cancelled = client.post(f"/agent-runs/{in_a}/cancel")
        again = client.post(f"/agent-runs/{in_a}/cancel")
    assert cancelled.status_code == 200 and cancelled.json() == {
        "run_id": str(in_a),
        "status": "cancelled",
        "was": "queued",
    }
    assert again.status_code == 409
    # a report run: its agent's run_permission is reports:Read
    report = {"input": {"report_data": {"a": 1}}}
    reporter = who(world.carol, "carol", Permission.AGENTS_RUN, Permission.REPORTS_READ, access_all=True)
    with as_caller(reporter) as client:
        report_run = UUID(client.post("/agents/report-synthesizer/runs", json=report).json()["run_id"])
    with as_caller(who(world.carol, "carol", Permission.AGENTS_RUN, access_all=True)) as client:
        refused = client.post(f"/agent-runs/{report_run}/cancel")
    assert refused.status_code == 403 and "reports:Read" in refused.json()["detail"]
    status = await world.conn.execute("SELECT status FROM agent_runs WHERE id = %s", (report_run,))
    assert (await status.fetchone())[0] == "queued"


async def test_rerun_acts_as_the_rerunner_with_the_same_input_and_project(world):
    with as_caller(who(world.alice, "alice")) as client:
        original = await start(client, "translator", object_id=str(world.file_a), target_language="French")
    with as_caller(who(world.bob, "bob")) as client:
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
    lacking = who(world.alice, "alice", *(set(OPERATOR) - {Permission.FINDINGS_CREATE}))
    with as_caller(lacking) as client:
        refused = client.post(f"/agent-runs/{in_a}/rerun")
    assert refused.status_code == 403 and "findings:Create" in refused.json()["detail"]
    await world.conn.execute("UPDATE agent_definitions SET enabled = FALSE WHERE name = 'credential-analyzer'")
    with as_caller(who(world.alice, "alice")) as client:
        assert client.post(f"/agent-runs/{in_a}/rerun").status_code == 409
    assert await run_count(world.conn) == 2
