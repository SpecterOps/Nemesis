"""The runner against a real Postgres with two projects (pg_support.py says how to run them): the builder access check
(security: every refusal makes no model call and reads nothing), the input builders, the output handler, and the
handlers. (The worker running runs through the runner is in test_runner_worker_postgres.py.)"""

import re
from uuid import UUID, uuid4

import pytest
from agents import hooks, limits, runs, task_io
from agents.hooks import HookContext
from agents.run_access import RunRefused, check_run_access, project_limit, required_permissions
from agents.runner import Runner
from pg_support import (
    DSN,
    EVERYTHING,
    PROJECT_A,
    PROJECT_B,
    PROJECT_NAMES,
    add_account,
    add_finding,
    add_role,
    add_user,
    close_project,
    connect,
    definition,
    grant,
    needs_postgres,
    owner,
    revoke,
    set_tool,
    settings,
)
from runner_support import FakeKeys, Model, claimed

pytestmark = [needs_postgres, pytest.mark.asyncio]

FILE_AGENT = {
    "input_kind": "object_id",
    "input_builder": "file_text",
    "prompt_template": "File {file_path} ({mime_type}) of {project}:\n{content}",
}
# The transform handler writes with add_transform, which needs a policy
TRANSFORMING = {"output_handler": "transform", "write_policy": {"add_transform": "auto"}}
FINDING_AGENT = {
    "input_kind": "finding_id",
    "input_builder": "finding_summary",
    "prompt_template": "{finding_name} [{category}/{severity}] in {file_path}\n{summary}",
}


@pytest.fixture(autouse=True)
def leased(monkeypatch):
    """These runs were not claimed by a worker: they are always still the worker's (the worker tests, in
    test_runner_worker_postgres.py, use the real lease)."""

    async def mine(_conn, _run_id, _worker_id):
        return True

    monkeypatch.setattr(runs, "still_mine", mine)


def runner_for(model: Model, **cfg) -> Runner:
    cfg_settings = settings(**cfg)
    ctx = HookContext(connect=connect, conninfo=DSN or "", storage=object(), settings=cfg_settings)
    return Runner(connect, cfg_settings, FakeKeys(), ctx, model_factory=model.factory)


def file_run(user: UUID, **fields):
    defn = definition("summ", **FILE_AGENT)
    return claimed(defn, principal_user_id=user, **fields)


def finding_run(user: UUID, **fields):
    defn = definition("triage", **FINDING_AGENT)
    return claimed(defn, principal_user_id=user, **fields)


def triage_run(user: UUID, **fields):
    """A finding run of an agent that triages: assistants:RunTriage, and its triage row needs findings:Triage."""
    defn = definition("validator", run_permission="assistants:RunTriage", **FINDING_AGENT)
    object.__setattr__(defn, "output_handler", "triage")
    return claimed(defn, principal_user_id=user, **fields)


# What the worker's claim reads with the run (here the runs are built by hand)
NAMED = {"project_name": "agents-test-alpha"}


# --- the access check, row by row ---


async def refused(world, reads, run, message):
    before = list(reads)
    model = Model()
    outcome = await runner_for(model).execute(run)
    assert (outcome.status, outcome.error_kind) == (runs.FAILED, limits.INTERNAL)
    assert message in outcome.error
    assert model.calls == 0  # no model call
    assert reads == before  # and nothing was read
    assert outcome.usage["requests"] == 0


async def allowed(world, reads, run):
    model = Model(lambda n, info: "fine")
    outcome = await runner_for(model).execute(run)
    assert (outcome.status, outcome.output, model.calls) == (runs.SUCCEEDED, "fine", 1), outcome.error
    return model


async def test_the_principals_own_project_is_allowed(world, reads):
    model = await allowed(world, reads, file_run(world.alice, project_id=PROJECT_A, object_id=world.file_a, **NAMED))
    assert reads == [world.file_a]
    prompt = model.prompts()[0]
    assert re.search(r"File <untrusted-data-\w+>\n/a/secret.txt\n</untrusted-data-\w+> \(", prompt)  # the path, wrapped
    assert f") of {PROJECT_NAMES[PROJECT_A]}:\n" in prompt  # the project's name, from the file's project, is not


async def test_another_project_is_refused(world, reads):
    run = file_run(world.alice, project_id=PROJECT_B, object_id=world.file_b)  # alice holds nothing in B
    await refused(world, reads, run, "lacks assistants:RunAnalysis, files:View in the run's project")


async def test_a_token_limited_to_projects_is_refused_outside_its_limit(world, reads):
    run = file_run(world.bob, project_id=PROJECT_B, object_id=world.file_b, token_project_ids=(PROJECT_A,))
    await refused(world, reads, run, "lacks assistants:RunAnalysis")  # bob holds it in B; his token may not reach B
    # inside the limit he is fine, and without a limit he reaches B
    await allowed(
        world,
        reads,
        file_run(world.bob, project_id=PROJECT_A, object_id=world.file_a, token_project_ids=(PROJECT_A,)),
    )
    await allowed(world, reads, file_run(world.bob, project_id=PROJECT_B, object_id=world.file_b))


async def test_a_run_whose_project_differs_from_the_objects_is_refused(world, reads):
    run = file_run(world.bob, project_id=PROJECT_A, object_id=world.file_b)  # bob may open both, the run says A
    await refused(world, reads, run, "project is not the project of its file")


async def test_a_disabled_user_is_refused(world, reads):
    run = file_run(world.dave, project_id=PROJECT_A, object_id=world.file_a)  # holds everything in A, but disabled
    await refused(world, reads, run, "is disabled")


async def test_a_principal_that_no_longer_resolves_is_refused(world, reads):
    run = file_run(uuid4(), project_id=PROJECT_A, object_id=world.file_a)
    await refused(world, reads, run, "no longer exists")


async def test_an_object_that_does_not_exist_is_refused(world, reads):
    run = file_run(world.alice, project_id=PROJECT_A, object_id=uuid4())
    await refused(world, reads, run, "file does not exist")


async def test_a_user_with_every_project_is_allowed_in_each_and_a_token_limit_still_narrows(world, reads):
    await allowed(world, reads, file_run(world.carol, project_id=PROJECT_B, object_id=world.file_b))
    run = file_run(world.carol, project_id=PROJECT_B, object_id=world.file_b, token_project_ids=(PROJECT_A,))
    await refused(world, reads, run, "lacks assistants:RunAnalysis")


async def test_a_service_account_runs_only_in_the_projects_it_was_given(world, reads):
    triage = await add_account(world.conn, "triage", projects=(PROJECT_A,), permissions=EVERYTHING)
    await allowed(world, reads, file_run(triage, project_id=PROJECT_A, object_id=world.file_a))
    run = file_run(triage, project_id=PROJECT_B, object_id=world.file_b)
    await refused(world, reads, run, "lacks assistants:RunAnalysis")


async def test_an_account_without_a_grant_runs_nowhere(world, reads):
    nobody = await add_account(world.conn, "nogrant")
    await refused(world, reads, file_run(nobody, project_id=PROJECT_A, object_id=world.file_a), "lacks ")


async def test_the_run_permission_is_needed_in_the_runs_project_and_not_elsewhere(world, reads):
    """The Agent role runs triage, not analyses; and holding a permission in another project doesn't count."""
    agent = await add_account(world.conn, "agent", projects=(PROJECT_A,))  # the Agent role: no assistants:RunAnalysis
    run = file_run(agent, project_id=PROJECT_A, object_id=world.file_a)
    await refused(world, reads, run, "lacks assistants:RunAnalysis in the run's project")
    # ... but it may triage a finding there
    async with connect() as conn:
        await check_run_access(conn, triage_run(agent, project_id=PROJECT_A, finding_id=world.finding_a))
        with pytest.raises(RunRefused, match="lacks assistants:RunTriage"):  # and only there
            await check_run_access(conn, triage_run(agent, project_id=PROJECT_B, finding_id=world.finding_b))
    # A person who may run analyses in B only
    erin = await add_user(world.conn, "erin", projects=(PROJECT_B,))
    viewer = await add_role(world.conn, "viewer", ["files:View", "files:List"])
    await grant(world.conn, erin, viewer, PROJECT_A)
    run = file_run(erin, project_id=PROJECT_A, object_id=world.file_a)
    await refused(world, reads, run, "lacks assistants:RunAnalysis in the run's project")


async def test_the_view_permission_is_needed_in_the_runs_project(world, reads):
    frank = await add_user(world.conn, "frank", projects=(PROJECT_A,), permissions=["assistants:RunAnalysis"])
    run = file_run(frank, project_id=PROJECT_A, object_id=world.file_a)
    await refused(world, reads, run, "lacks files:View in the run's project")
    gina = await add_user(world.conn, "gina", projects=(PROJECT_A,), permissions=["assistants:RunTriage"])
    run = triage_run(gina, project_id=PROJECT_A, finding_id=world.finding_a)
    await refused(world, reads, run, "lacks findings:Triage, findings:View in the run's project")


async def test_what_the_output_handler_writes_with_is_needed_in_the_runs_project(world, reads, stored):
    defn = definition("writer", **TRANSFORMING, **FILE_AGENT)
    reader = await add_user(
        world.conn, "reader", projects=(PROJECT_A,), permissions=["assistants:RunAnalysis", "files:View"]
    )
    run = claimed(defn, principal_user_id=reader, project_id=PROJECT_A, object_id=world.file_a)
    await refused(world, reads, run, "lacks files:AddTransform in the run's project")
    assert stored.calls == []
    await allowed(
        world, reads, claimed(defn, principal_user_id=world.alice, project_id=PROJECT_A, object_id=world.file_a)
    )


async def test_no_run_where_the_ai_assistants_are_switched_off(world, reads):
    run = file_run(world.alice, project_id=PROJECT_A, object_id=world.file_a)
    await set_tool(world.conn, PROJECT_A, "assistants", False)
    await refused(world, reads, run, "AI assistants are switched off")
    await set_tool(world.conn, PROJECT_A, "assistants", True)
    await allowed(world, reads, run)
    await set_tool(world.conn, None, "assistants", False)  # for the deployment
    await refused(world, reads, run, "AI assistants are switched off")
    await set_tool(world.conn, None, "assistants", True)
    # Another tool's switch takes only that tool's permissions
    await set_tool(world.conn, PROJECT_A, "files", False)
    await refused(world, reads, run, "lacks files:View in the run's project")


async def test_no_run_in_a_closed_project(world, reads):
    run = file_run(world.alice, project_id=PROJECT_A, object_id=world.file_a)
    await close_project(world.conn, PROJECT_A)
    await refused(world, reads, run, "the project is closed")


async def test_a_finding_in_the_principals_project_is_allowed(world, reads):
    run = finding_run(world.alice, project_id=PROJECT_A, finding_id=world.finding_a)
    model = await allowed(world, reads, run)
    prompt = model.prompts()[0]
    assert "[credential/7]" in prompt  # the category and severity are not wrapped
    assert re.search(r"<untrusted-data-\w+>\npassword=hunter2\n</untrusted-data-\w+>", prompt)
    assert re.search(r"<untrusted-data-\w+>\n/a/secret.txt\n</untrusted-data-\w+>", prompt)


async def test_a_finding_in_another_project_is_refused(world, reads):
    run = finding_run(world.alice, project_id=PROJECT_B, finding_id=world.finding_b)
    await refused(world, reads, run, "lacks assistants:RunAnalysis, findings:View in the run's project")


async def test_a_finding_whose_project_differs_from_the_runs_is_refused(world, reads):
    run = finding_run(world.bob, project_id=PROJECT_A, finding_id=world.finding_b)
    await refused(world, reads, run, "project is not the project of its finding")


async def test_a_finding_that_does_not_exist_is_refused(world, reads):
    await refused(
        world, reads, finding_run(world.alice, project_id=PROJECT_A, finding_id=987654321), "finding does not exist"
    )


async def test_a_finding_and_a_file_that_do_not_belong_together_are_refused(world, reads):
    run = finding_run(world.bob, project_id=PROJECT_A, finding_id=world.finding_a, object_id=world.file_b)
    await refused(world, reads, run, "not the file of its finding")


async def test_a_run_about_no_object_needs_its_run_permission_in_its_project(world, reads):
    defn = definition("srcs", input_kind="source", prompt_template="{source} in {project}")

    def source_run(user, project_id):
        return claimed(defn, principal_user_id=user, project_id=project_id, input={"source": "s"}, **NAMED)

    await refused(world, reads, source_run(world.alice, PROJECT_B), "lacks assistants:RunAnalysis in the run's project")
    model = Model()
    outcome = await runner_for(model).execute(source_run(world.alice, PROJECT_A))
    assert (outcome.status, model.calls) == (runs.SUCCEEDED, 1)
    assert f"in {PROJECT_NAMES[PROJECT_A]}" in model.prompts()[0]  # {project} is the project's name
    text = definition("plain", prompt_template="{text}")
    gone = claimed(text, principal_user_id=world.dave, project_id=PROJECT_A, input={"text": "x"})
    await refused(world, reads, gone, "is disabled")


async def test_a_user_whose_grant_is_revoked_is_refused_at_the_next_attempt(world, reads):
    erin = await add_account(world.conn, "erin", kind="user")
    role = await add_role(world.conn, "erin-role", EVERYTHING)
    grant_id = await grant(world.conn, erin, role, PROJECT_A)
    run = file_run(erin, project_id=PROJECT_A, object_id=world.file_a)
    await allowed(world, reads, run)
    await revoke(world.conn, grant_id)
    await refused(world, reads, run, "lacks assistants:RunAnalysis, files:View in the run's project")


def test_the_project_limit_is_the_runs_project_when_the_token_reaches_it():
    assert project_limit(None, PROJECT_A) == (PROJECT_A,)
    assert project_limit((PROJECT_A, PROJECT_B), PROJECT_A) == (PROJECT_A,)
    assert project_limit((PROJECT_A,), PROJECT_B) == ()


def test_what_a_run_needs_is_its_run_permission_its_writes_and_what_opens_its_object():
    summ = definition("summ", **TRANSFORMING, **FILE_AGENT)
    assert [p.value for p in required_permissions(summ, on_file=True)] == [
        "assistants:RunAnalysis",
        "files:AddTransform",
        "files:View",
    ]
    triage = definition("triage", run_permission="assistants:RunTriage", **FINDING_AGENT)
    assert [p.value for p in required_permissions(triage, on_finding=True)] == [
        "assistants:RunTriage",
        "findings:View",
    ]
    assert [p.value for p in required_permissions(triage)] == ["assistants:RunTriage"]


async def test_check_run_access_raises_run_refused(world):
    async with connect() as conn:
        with pytest.raises(RunRefused):
            await check_run_access(conn, file_run(world.alice, project_id=PROJECT_B, object_id=world.file_b))
        await check_run_access(conn, file_run(world.alice, project_id=PROJECT_A, object_id=world.file_a))


# --- the input builders ---


async def test_file_text_without_text_skips_the_run_without_a_call(world, monkeypatch):
    async def empty(*_args):
        return ""

    monkeypatch.setattr(task_io, "read_text_content", empty)
    model = Model()
    outcome = await runner_for(model).execute(file_run(world.alice, project_id=PROJECT_A, object_id=world.file_a))
    assert (outcome.status, outcome.error, model.calls) == (runs.SKIPPED, "No text content found in the file", 0)


async def test_finding_summary_falls_back_to_raw_data_and_skips_a_finding_with_neither(world, reads):
    plain = await add_finding(world.conn, world.file_a, summary=None)
    await owner(world.conn).execute("UPDATE findings SET raw_data = '{}' WHERE finding_id = %s", (plain,))
    outcome = await runner_for(Model()).execute(finding_run(world.alice, project_id=PROJECT_A, finding_id=plain))
    assert (outcome.status, outcome.error) == (runs.SKIPPED, "No summary available")  # raw_data is {}: nothing
    await owner(world.conn).execute(
        'UPDATE findings SET raw_data = \'{"match": "AKIA123"}\' WHERE finding_id = %s', (plain,)
    )
    model = Model()
    outcome = await runner_for(model).execute(finding_run(world.alice, project_id=PROJECT_A, finding_id=plain))
    assert outcome.status == runs.SUCCEEDED and "AKIA123" in model.prompts()[0]


async def test_a_builder_reads_the_runs_ids_and_not_the_ones_in_its_input(world, reads):
    run = file_run(world.alice, project_id=PROJECT_A, object_id=world.file_a, input={"object_id": str(world.file_b)})
    await allowed(world, reads, run)
    assert reads == [world.file_a]


async def test_file_text_is_wrapped_as_untrusted_data(world, reads):
    run = file_run(world.alice, project_id=PROJECT_A, object_id=world.file_a)
    model = await allowed(world, reads, run)
    assert re.search(r"<untrusted-data-\w+>\nthe file text\n</untrusted-data-\w+>", model.prompts()[0])


# --- the generic handlers ---


async def test_the_transform_handler_writes_the_output_as_a_markdown_transform(world, reads, stored):
    defn = definition(
        "text-summarizer",
        transform_type="text_summary",
        transform_title="Text Summary",
        **TRANSFORMING,
        **FILE_AGENT,
    )
    outcome = await runner_for(Model(lambda n, info: "# Summary")).execute(
        claimed(defn, principal_user_id=world.alice, project_id=PROJECT_A, object_id=world.file_a)
    )
    assert outcome.status == runs.SUCCEEDED
    # web-api stores it under agent:text-summarizer:text_summary: it replaces the agent's earlier one
    assert stored.calls == [
        (
            "add_transform",
            {
                "object_id": str(world.file_a),
                "type": "text_summary",
                "title": "Text Summary",
                "file_name": "text_summary.md",
                "variant": None,
                "display": "markdown",
                "text": "# Summary",
            },
        )
    ]
    assert outcome.tool_calls[-1] == {
        "handler": "transform",
        "transform_type": "text_summary",
        "object_id": str(world.file_a),
        "status": "executed",
        "action_id": 101,
        "transform_id": 101,
    }
    assert outcome.tool_calls[0]["by"] == "handler" and outcome.tool_calls[0]["tool"] == "add_transform"


async def test_the_transform_handler_defaults_and_uses_the_target_language_as_the_variant(world, reads, stored):
    defn = definition("translator", **TRANSFORMING, **FILE_AGENT)
    schema = {"type": "object", "properties": {"translated_text": {"type": "string"}}, "required": ["translated_text"]}
    defn = defn.model_copy(update={"output_schema": schema})
    outcome = await runner_for(Model(lambda n, info: {"translated_text": "Bonjour"})).execute(
        claimed(
            defn,
            principal_user_id=world.alice,
            project_id=PROJECT_A,
            object_id=world.file_a,
            input={"target_language": "French"},
        )
    )
    assert outcome.status == runs.SUCCEEDED
    [arguments] = stored.of("add_transform")
    assert (arguments["type"], arguments["text"]) == ("translator", "Bonjour")  # the name, and the one text field
    assert (arguments["file_name"], arguments["title"], arguments["variant"]) == (
        "translator_french.md",
        "Translator (French)",
        "french",
    )


async def test_a_run_about_no_file_can_not_use_the_transform_handler(world, reads, stored):
    # (a definition is refused at save, but a stored snapshot is checked again by the handler)
    defn = definition("odd", prompt_template="{text}")
    object.__setattr__(defn, "output_handler", "transform")
    outcome = await runner_for(Model()).execute(
        claimed(defn, principal_user_id=world.alice, project_id=PROJECT_A, input={"text": "x"})
    )
    assert (outcome.status, outcome.error_kind) == (runs.FAILED, limits.TOOL)
    assert stored.calls == []


async def test_the_findings_handler_is_a_placeholder_for_now(world, reads):
    assert hooks.is_placeholder(hooks.OUTPUT_HANDLERS["findings"])
    assert not hooks.is_placeholder(hooks.OUTPUT_HANDLERS["transform"])
