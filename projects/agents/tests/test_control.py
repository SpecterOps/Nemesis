"""The control surface's rules that need no database: the permissions each output handler's writes need, the up-front
refusal (per project), the project a run works in, who may name a service account, what an editor's definition may carry, the global pause's two sources, and a
start that waits for its run."""

from contextlib import asynccontextmanager
from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID

import agents.main as agents_main
import pytest
from agents import control, hooks, limits
from agents.definitions import AgentDefinition, DefinitionError, load_seed_files
from common.auth.permissions import SYSTEM_PERMISSIONS, Permission
from common.auth.principal import Principal
from common.auth.tokens import TokenKind
from fastapi import HTTPException, Request
from fastapi.testclient import TestClient

SEEDS = {seed.name: seed for seed in load_seed_files()}


ALPHA, BETA = UUID(int=0xA), UUID(int=0xB)

RUN, TRIAGE = Permission.ASSISTANTS_RUN_ANALYSIS, Permission.ASSISTANTS_RUN_TRIAGE
ADD_TRANSFORM, CREATE_FINDING = Permission.FILES_ADD_TRANSFORM, Permission.FINDINGS_CREATE


def principal(*permissions: Permission, also: dict[UUID, set[Permission]] | None = None, **overrides) -> Principal:
    """A caller holding PERMISSIONS: the system ones through their roles, the others in project ALPHA; and ALSO's in
    the other projects it names."""
    system = {p.value for p in permissions if p in SYSTEM_PERMISSIONS}
    in_projects = {ALPHA: frozenset(p.value for p in permissions if p not in SYSTEM_PERMISSIONS)}
    for project_id, held in (also or {}).items():
        in_projects[project_id] = frozenset(p.value for p in held)
    values = {
        "user_id": UUID(int=1),
        "username": "tester",
        "kind": "user",
        "roles": ("Test",),
        "permissions": frozenset(system),
        "credential": TokenKind.SESSION,
        "credential_id": "x",
        "project_permissions": {k: v for k, v in in_projects.items() if v},
    }
    return Principal(**{**values, **overrides})


def test_each_output_handler_names_the_permissions_its_writes_need():
    assert {name: sorted(p.value for p in hooks.handler_permissions(name)) for name in hooks.OUTPUT_HANDLERS} == {
        "none": [],
        "transform": ["files:AddTransform"],
        "findings": ["findings:Create"],
        "triage": ["findings:Triage"],
        "translation": ["files:AddTransform"],
        "credential_analysis": ["files:AddTransform", "findings:Create"],
    }
    assert hooks.handler_permissions("no-such-handler") == frozenset()


@pytest.mark.parametrize(
    ("agent", "held", "missing"),
    [
        ("credential-analyzer", {RUN, ADD_TRANSFORM}, ["findings:Create"]),
        ("credential-analyzer", {RUN}, ["files:AddTransform", "findings:Create"]),
        ("credential-analyzer", {RUN, ADD_TRANSFORM, CREATE_FINDING}, []),
        ("text-summarizer", {RUN}, ["files:AddTransform"]),
        ("finding-validator", {TRIAGE}, ["findings:Triage"]),
        ("report-synthesizer", {Permission.REPORTS_GENERATE}, []),
    ],
)
def test_missing_write_permissions(agent, held, missing):
    assert control.missing_write_permissions(SEEDS[agent], principal(*held), ALPHA) == missing


def test_write_permissions_held_in_another_project_do_not_count():
    caller = principal(RUN, also={BETA: {RUN, ADD_TRANSFORM, CREATE_FINDING}})
    analyzer = SEEDS["credential-analyzer"]
    assert control.missing_write_permissions(analyzer, caller, ALPHA) == ["files:AddTransform", "findings:Create"]
    assert control.missing_write_permissions(analyzer, caller, BETA) == []
    assert control.missing_write_permissions(analyzer, caller, UUID(int=0xC)) == [
        "files:AddTransform",
        "findings:Create",
    ]


def test_the_refusal_names_the_run_permission_first_then_the_writes():
    analyzer = SEEDS["credential-analyzer"]
    nothing = control.run_refusal(analyzer, principal(), ALPHA)
    assert nothing is not None and "Missing permission: assistants:RunAnalysis" in nothing
    writes = control.run_refusal(analyzer, principal(RUN), ALPHA)
    assert writes is not None and "Missing permission: files:AddTransform, findings:Create" in writes
    held = principal(RUN, CREATE_FINDING, ADD_TRANSFORM)
    assert control.run_refusal(analyzer, held, ALPHA) is None
    report = SEEDS["report-synthesizer"]
    assert "reports:Generate" in (control.run_refusal(report, principal(RUN), ALPHA) or "")
    assert control.run_refusal(report, principal(Permission.REPORTS_GENERATE), ALPHA) is None
    # Triage has its own permission: running the file agents doesn't give it, and the other way round
    validator = SEEDS["finding-validator"]
    assert "assistants:RunTriage" in (control.run_refusal(validator, principal(RUN), ALPHA) or "")
    assert control.run_refusal(validator, principal(TRIAGE, Permission.FINDINGS_TRIAGE), ALPHA) is None
    assert "assistants:RunAnalysis" in (control.run_refusal(analyzer, principal(TRIAGE), ALPHA) or "")


def test_the_refusal_is_about_the_runs_project():
    """Holding everything in one project starts nothing in another: there the same caller is refused, and where the
    AI assistants are off (no assistants permission counts there) too."""
    summarizer = SEEDS["text-summarizer"]
    caller = principal(RUN, ADD_TRANSFORM, also={BETA: {ADD_TRANSFORM}})
    assert control.run_refusal(summarizer, caller, ALPHA) is None
    refused = control.run_refusal(summarizer, caller, BETA)  # e.g. BETA has the assistants switched off
    assert refused is not None and "Missing permission: assistants:RunAnalysis" in refused
    assert control.run_refusal(summarizer, caller, UUID(int=0xC)) is not None  # a project they aren't in at all
    # A token limited to BETA can't use what the account holds in ALPHA
    limited = principal(RUN, ADD_TRANSFORM, token_project_ids=(BETA,))
    assert control.run_refusal(summarizer, limited, ALPHA) is not None
    # Nor a request that works in BETA
    elsewhere = principal(RUN, ADD_TRANSFORM, also={BETA: {RUN}}, active_project_id=BETA)
    assert control.run_refusal(summarizer, elsewhere, ALPHA) is not None


def test_a_system_permission_starts_no_agent():
    """settings:Manage edits the agents; it runs none of them."""
    admin = principal(Permission.SETTINGS_MANAGE, Permission.USERS_MANAGE)
    assert control.run_refusal(SEEDS["translator"], admin, ALPHA) is not None


@pytest.mark.parametrize(
    ("permission", "project", "allowed"),
    [
        ("assistants:RunAnalysis", ALPHA, True),
        ("assistants:RunAnalysis", BETA, False),  # held in ALPHA only
        ("assistants:RunTriage", ALPHA, False),  # another permission
        ("assistants:RunTriage", BETA, True),
        ("agents:Run", ALPHA, False),  # what an old snapshot recorded: no longer a permission
        ("", ALPHA, False),
        (None, ALPHA, False),
    ],
)
def test_may_cancel_needs_the_agents_run_permission_in_the_runs_project(permission, project, allowed):
    caller = principal(RUN, also={BETA: {TRIAGE}})
    assert control.may_cancel(caller, project, permission) is allowed


def _run_row(status: str = "queued", project_id: UUID | None = ALPHA, recorded: str | None = RUN.value) -> dict:
    return {"status": status, "project_id": project_id, "definition_snapshot": {"run_permission": recorded}}


def test_run_actions_offer_what_the_cancel_and_rerun_routes_allow():
    summarizer = SEEDS["text-summarizer"]  # assistants:RunAnalysis, writes a transform
    able = principal(RUN, ADD_TRANSFORM)
    assert control.run_actions(_run_row(), summarizer, able) == {
        "can_cancel": True,
        "can_rerun": True,
        "rerun_waits": None,
    }
    assert control.run_actions(_run_row("running"), summarizer, able)["can_cancel"] is True
    # Ended: nothing to cancel, still re-runnable
    assert control.run_actions(_run_row("failed"), summarizer, able) == {
        "can_cancel": False,
        "can_rerun": True,
        "rerun_waits": None,
    }
    # Without what its writes need: cancelled, not re-run
    assert control.run_actions(_run_row(), summarizer, principal(RUN)) == {
        "can_cancel": True,
        "can_rerun": False,
        "rerun_waits": None,
    }
    # Seen with the other run permission: neither
    assert control.run_actions(_run_row(), summarizer, principal(TRIAGE, ADD_TRANSFORM)) == {
        "can_cancel": False,
        "can_rerun": False,
        "rerun_waits": None,
    }
    # The permissions held in another project than the run's
    assert control.run_actions(_run_row(project_id=BETA), summarizer, able) == {
        "can_cancel": False,
        "can_rerun": False,
        "rerun_waits": None,
    }
    assert control.run_actions(_run_row(project_id=None), summarizer, able) == {
        "can_cancel": False,
        "can_rerun": False,
        "rerun_waits": None,
    }


@pytest.mark.parametrize("trigger_type", ["test", "chat"])
def test_run_actions_offer_no_rerun_for_a_test_run_or_chat_turn(trigger_type):
    """The rerun route refuses both (409): the page must not offer it, though a queued one can still be cancelled."""
    summarizer = SEEDS["text-summarizer"]
    row = {**_run_row(), "trigger_type": trigger_type}
    assert control.run_actions(row, summarizer, principal(RUN, ADD_TRANSFORM)) == {
        "can_cancel": True,
        "can_rerun": False,
        "rerun_waits": None,
    }


def test_run_actions_follow_the_agents_state_and_its_current_definition():
    summarizer = SEEDS["text-summarizer"]
    able = principal(RUN, ADD_TRANSFORM)
    disabled = summarizer.model_copy(update={"enabled": False})
    paused = summarizer.model_copy(update={"paused_reason": "budget spent"})
    # Disabled or paused: not re-run, and why, for who may start it
    assert control.run_actions(_run_row(), disabled, able) == {
        "can_cancel": True,
        "can_rerun": False,
        "rerun_waits": f"{summarizer.display_name} is disabled",
    }
    assert control.run_actions(_run_row(), paused, able)["can_rerun"] is False
    assert (
        control.run_actions(_run_row(), paused, able)["rerun_waits"]
        == f"{summarizer.display_name} is paused: budget spent"
    )
    # Who may not start it hears nothing of its state
    assert control.run_actions(_run_row(), paused, principal(RUN))["rerun_waits"] is None
    # The definition now needs another permission than the run recorded: the definition's counts
    triage_now = summarizer.model_copy(update={"run_permission": TRIAGE.value})
    assert control.run_actions(_run_row(), triage_now, able) == {
        "can_cancel": False,
        "can_rerun": False,
        "rerun_waits": None,
    }
    # The agent gone (or no longer valid): cancelled with the recorded permission, never re-run
    assert control.run_actions(_run_row(), None, able) == {"can_cancel": True, "can_rerun": False, "rerun_waits": None}
    assert control.run_actions(_run_row(recorded="agents:Run"), None, able)["can_cancel"] is False


# --- the project a run about no file or finding works in --------------------------------------------------------------


def test_the_working_project_is_the_active_project():
    caller = principal(RUN, also={BETA: {RUN}}, active_project_id=BETA)
    assert agents_main.working_project(caller, RUN) == BETA


def test_without_an_active_project_it_is_the_one_project_where_the_permission_is_held():
    caller = principal(RUN, also={BETA: {Permission.FILES_VIEW}})  # an API token: no header
    assert agents_main.working_project(caller, RUN) == ALPHA
    # A token limited to one of two leaves one
    both = principal(RUN, also={BETA: {RUN}}, token_project_ids=(BETA,))
    assert agents_main.working_project(both, RUN) == BETA


@pytest.mark.parametrize("also", [{BETA: {RUN}}, None])
def test_a_choice_of_projects_or_none_is_refused(also):
    caller = principal(RUN, also=also) if also else principal(Permission.FILES_VIEW)
    with pytest.raises(HTTPException) as refused:
        agents_main.working_project(caller, RUN)
    assert refused.value.status_code == 422 and "X-Nemesis-Project" in refused.value.detail


def test_not_runnable_says_why():
    seed = SEEDS["translator"]
    assert control.not_runnable(seed) is None
    assert "disabled" in (control.not_runnable(seed.model_copy(update={"enabled": False})) or "")
    assert "paused: spent" in (control.not_runnable(seed.model_copy(update={"paused_reason": "spent"})) or "")


@pytest.mark.parametrize(
    ("stored", "wanted", "refused"),
    [
        (None, None, False),
        ("triage-agent", "triage-agent", False),
        ("triage-agent", "TRIAGE-agent", False),  # usernames are matched without case, as the dispatcher does
        ("triage-agent", None, False),  # removing it gives no one more
        (None, "triage-agent", True),
        ("triage-agent", "admin-svc", True),
    ],
)
def test_naming_a_service_account_needs_users_manage(stored, wanted, refused):
    editor = principal(Permission.SETTINGS_MANAGE)
    answer = control.service_account_refusal(editor, stored, wanted)
    assert (answer is not None) is refused
    if refused:
        assert "users:Manage" in answer
    admin = principal(Permission.SETTINGS_MANAGE, Permission.USERS_MANAGE)
    assert control.service_account_refusal(admin, stored, wanted) is None


def test_an_editors_definition_ignores_what_the_runtime_keeps():
    body = {
        "name": "notes",
        "display_name": "Notes",
        "input_kind": "text",
        "builtin": True,
        "paused_reason": "x",
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z",
        "updated_by": "someone",
    }
    defn = control.editor_definition(body)
    assert (defn.builtin, defn.paused_reason, defn.updated_by, defn.created_at) == (False, None, None, None)
    assert control.editor_definition({k: v for k, v in body.items() if k != "name"}, "notes").name == "notes"
    with pytest.raises(DefinitionError, match="doesn't match"):
        control.editor_definition(body, "other")
    with pytest.raises(DefinitionError, match="JSON object"):
        control.editor_definition([body])
    # A built-in row is checked as one: its own hooks pass
    validator = SEEDS["finding-validator"].model_dump(mode="json")
    assert control.editor_definition(validator, "finding-validator", builtin=True).builtin is True
    with pytest.raises(DefinitionError, match="built-in agents only"):
        control.editor_definition(validator, "finding-validator")


def test_parse_run_input_keeps_only_what_the_run_stores():
    summarizer = SEEDS["text-summarizer"]
    parsed = control.parse_run_input(summarizer, {"object_id": str(UUID(int=3))}, 100)
    assert parsed == control.RunInput({}, object_id=UUID(int=3))
    translator = SEEDS["translator"]
    parsed = control.parse_run_input(translator, {"object_id": str(UUID(int=3)), "target_language": "German"}, 100)
    assert parsed.input == {"target_language": "German"}
    with pytest.raises(control.RunInputError, match="must be an object"):
        control.parse_run_input(summarizer, ["x"], 100)
    text = AgentDefinition.model_validate({"name": "t", "display_name": "T", "input_kind": "text"})
    assert control.parse_run_input(text, {"text": "héllo"}, 6).input == {"text": "héllo"}
    with pytest.raises(control.RunInputError, match="AGENT_MAX_TEXT_BYTES"):
        control.parse_run_input(text, {"text": "héllo"}, 5)  # bytes, not characters


def test_the_global_pause_is_either_source():
    assert not limits.GlobalPause(setting=False, switch=False).paused
    assert limits.GlobalPause(setting=False, switch=False).describe() is None
    by_setting = limits.GlobalPause(setting=True, switch=False)
    assert by_setting.paused and "AGENTS_PAUSED" in (by_setting.describe() or "")
    by_switch = limits.GlobalPause(setting=False, switch=True, reason="outage")
    assert by_switch.paused and by_switch.describe() == "All agents are paused: outage"
    assert limits.GlobalPause(setting=False, switch=True).describe() == "All agents are paused"


def test_a_start_answer():
    run_id = UUID(int=4)
    assert control.start_answer(run_id, None) == {"run_id": str(run_id), "status": None, "done": False}
    assert control.start_answer(run_id, {"status": "running"}) == {
        "run_id": str(run_id),
        "status": "running",
        "done": False,
    }
    finished = {"status": "failed", "output": None, "error_kind": "model", "error": "bad", "usage": {"requests": 1}}
    assert control.start_answer(run_id, finished)["error"] == "bad"


# --- a start that waits for its run --------------------------------------------------------------------------------


@pytest.fixture
def started(monkeypatch):
    """The start route with its database stood in for: the run's states, in order, as runs.get_run returns them."""
    states: list[dict | None] = []

    @asynccontextmanager
    async def connect():
        yield MagicMock()

    async def get_run(_conn, _principal, _run_id):
        return states.pop(0) if len(states) > 1 else states[0]

    async def definition(name):
        return SEEDS[name]

    async def target(_defn, raw, _principal):
        return control.RunInput({}, object_id=UUID(raw["object_id"])), ALPHA

    monkeypatch.setattr(agents_main, "_connect", connect)
    monkeypatch.setattr(agents_main.runs, "get_run", get_run)
    monkeypatch.setattr(agents_main, "_definition", definition)
    monkeypatch.setattr(agents_main, "_run_target", target)
    monkeypatch.setattr(agents_main, "start_run", AsyncMock(return_value=UUID(int=5)))
    monkeypatch.setattr(control, "WAIT_POLL_SECONDS", 0)
    return states


def call_start(body):
    app = agents_main.app

    def fake_authenticator(request: Request) -> None:
        request.state.principal = principal(RUN, ADD_TRANSFORM)

    app.dependency_overrides[agents_main.authenticator] = fake_authenticator
    try:
        return TestClient(app).post("/agents/text-summarizer/runs", json=body)
    finally:
        app.dependency_overrides.clear()


def test_wait_seconds_answers_with_the_output_once_the_run_ends(started):
    row = {"id": UUID(int=5), "status": "queued", "output": None, "error_kind": None, "error": None, "usage": {}}
    started += [row, {**row, "status": "running"}, {**row, "status": "succeeded", "output": {"summary": "s"}}]
    response = call_start({"input": {"object_id": str(UUID(int=3))}, "wait_seconds": 5})
    assert response.status_code == 201
    assert response.json() == {
        "run_id": str(UUID(int=5)),
        "status": "succeeded",
        "done": True,
        "output": {"summary": "s"},
        "error_kind": None,
        "error": None,
        "usage": {},
    }
    agents_main.start_run.assert_awaited_once()  # ty: ignore[unresolved-attribute]
    assert agents_main.start_run.await_args.kwargs["project_id"] == ALPHA  # ty: ignore[unresolved-attribute]


def test_wait_seconds_answers_with_the_run_id_when_time_is_up(started):
    started.append({"id": UUID(int=5), "status": "running"})
    response = call_start({"input": {"object_id": str(UUID(int=3))}, "wait_seconds": 0.05})
    assert response.json() == {"run_id": str(UUID(int=5)), "status": "running", "done": False}


def test_without_wait_seconds_the_answer_is_at_once(started):
    response = call_start({"input": {"object_id": str(UUID(int=3))}})
    assert response.json() == {"run_id": str(UUID(int=5)), "status": "queued", "done": False}
    assert started == []  # never read


def test_the_dispatch_status_is_shown_as_the_dispatcher_last_saw_it():
    from agents.dispatcher import DispatchStatus

    when = datetime(2026, 12, 9, tzinfo=UTC)
    shown = control._dispatch(DispatchStatus("a", False, "The service account 'x' is disabled", 0, when))
    assert shown == {
        "can_dispatch": False,
        "reason": "The service account 'x' is disabled",
        "created": 0,
        "checked_at": when.isoformat(),
    }
    assert control._dispatch(None) is None
