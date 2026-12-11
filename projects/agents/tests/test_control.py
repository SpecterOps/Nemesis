"""The control surface's rules that need no database: the permissions each output handler's writes need, the up-front
refusal, who may name a service account, what an editor's definition may carry, the global pause's two sources, and a
start that waits for its run."""

from contextlib import asynccontextmanager
from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID

import agents.main as agents_main
import pytest
from agents import control, hooks, limits
from agents.definitions import AgentDefinition, DefinitionError, load_seed_files
from common.auth.permissions import Permission
from common.auth.principal import Principal
from common.auth.tokens import TokenKind
from fastapi import Request
from fastapi.testclient import TestClient

SEEDS = {seed.name: seed for seed in load_seed_files()}


def principal(*permissions: Permission, **overrides) -> Principal:
    values = {
        "user_id": UUID(int=1),
        "username": "tester",
        "kind": "user",
        "role": "Test",
        "permissions": frozenset(p.value for p in permissions),
        "credential": TokenKind.SESSION,
        "credential_id": "x",
    }
    return Principal(**{**values, **overrides})


def test_each_output_handler_names_the_permissions_its_writes_need():
    assert {name: sorted(p.value for p in hooks.handler_permissions(name)) for name in hooks.OUTPUT_HANDLERS} == {
        "none": [],
        "transform": ["transforms:Create"],
        "findings": ["findings:Create"],
        "triage": ["findings:Triage"],
        "translation": ["transforms:Create"],
        "credential_analysis": ["findings:Create", "transforms:Create"],
    }
    assert hooks.handler_permissions("no-such-handler") == frozenset()


@pytest.mark.parametrize(
    ("agent", "held", "missing"),
    [
        ("credential-analyzer", {Permission.AGENTS_RUN, Permission.TRANSFORMS_CREATE}, ["findings:Create"]),
        ("credential-analyzer", {Permission.AGENTS_RUN}, ["findings:Create", "transforms:Create"]),
        ("text-summarizer", {Permission.AGENTS_RUN}, ["transforms:Create"]),
        ("finding-validator", {Permission.AGENTS_RUN}, ["findings:Triage"]),
        ("report-synthesizer", {Permission.REPORTS_READ}, []),
    ],
)
def test_missing_write_permissions(agent, held, missing):
    assert control.missing_write_permissions(SEEDS[agent], principal(*held)) == missing


def test_the_refusal_names_the_run_permission_first_then_the_writes():
    analyzer = SEEDS["credential-analyzer"]
    nothing = control.run_refusal(analyzer, principal())
    assert nothing is not None and "Missing permission: agents:Run" in nothing
    writes = control.run_refusal(analyzer, principal(Permission.AGENTS_RUN))
    assert writes is not None and "Missing permission: findings:Create, transforms:Create" in writes
    held = principal(Permission.AGENTS_RUN, Permission.FINDINGS_CREATE, Permission.TRANSFORMS_CREATE)
    assert control.run_refusal(analyzer, held) is None
    report = SEEDS["report-synthesizer"]
    assert "reports:Read" in (control.run_refusal(report, principal(Permission.AGENTS_RUN)) or "")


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
    admin = principal(Permission.SETTINGS_MANAGE, Permission.USERS_MANAGE, Permission.PROJECTS_ACCESS_ALL)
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

    async def definition(name, _principal):
        return SEEDS[name]

    async def target(_defn, raw, _principal):
        return control.RunInput({}, object_id=UUID(raw["object_id"])), "alpha"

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
        request.state.principal = principal(Permission.AGENTS_RUN, Permission.TRANSFORMS_CREATE)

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
    shown = control._dispatch(DispatchStatus("a", False, "The service account 'x' has no role", 0, when))
    assert shown == {
        "can_dispatch": False,
        "reason": "The service account 'x' has no role",
        "created": 0,
        "checked_at": when.isoformat(),
    }
    assert control._dispatch(None) is None
