"""The five built-in agents, ported onto the runtime, against a real Postgres (pg_support.py says how to run them) with
Pydantic AI function models: what each writes compared with what the agent it replaces wrote, and the unhappy paths
(model unavailable, malformed output, no text, storage down). Also the finding-validator's triage, its trigger across
two projects, its failure rows (the contract alerting reads), recovery, and the runtime's start and stop.

The handlers write through web-api's MCP write tools (triage_finding, add_transform, create_finding), here a stand-in
(runner_support.FakeWrites) that keeps each call's arguments: what is checked is that the arguments carry what the old
direct writes stored. That those arguments become the same rows is web-api's side
(web_api/tests/mcp/test_mcp_integration_agent_runs.py, "the built-in handlers' calls"). The failure handler's
not_triaged row is still a direct write, checked as a row."""

import asyncio
import re
from typing import Any
from unittest.mock import MagicMock
from uuid import UUID, uuid4

import pytest
from agents import definitions, limits, runs, task_io
from agents.builtin import hooks as builtin
from agents.definitions import AgentDefinition, Chunking, load_seed_files
from agents.dispatcher import Dispatcher
from agents.hooks import HookContext
from agents.runner import Runner
from agents.runtime import build_runtime
from agents.worker import RunOutcome, Worker
from pg_support import (
    DSN,
    PROJECT_A,
    PROJECT_B,
    PROJECT_NAMES,
    add_account,
    add_finding,
    close_project,
    connect,
    needs_postgres,
    owner,
    settings,
)
from pydantic_ai.exceptions import ModelHTTPError, UsageLimitExceeded
from runner_support import FakeKeys, FakeWrites, Model, claimed

pytestmark = [needs_postgres, pytest.mark.asyncio]

SEEDS = {d.name: d for d in load_seed_files()}
TRIAGE = {"decision": "true_positive", "explanation": "A live AWS key.", "confidence": 0.9}


class FakeStorage:
    """Uploads kept in memory; deletions recorded."""

    def __init__(self):
        self.objects: dict[UUID, bytes] = {}
        self.deleted: list[UUID] = []
        self.projects: dict[UUID, UUID] = {}  # the project each upload was stored in
        self.deleted_in: list[UUID] = []  # the project each deletion named

    async def upload(self, data: bytes, *, project_id: UUID) -> UUID:
        object_id = uuid4()
        self.objects[object_id] = data
        self.projects[object_id] = project_id
        return object_id

    async def delete_object(self, object_id: UUID, *, project_id: UUID) -> None:
        self.deleted.append(object_id)
        self.deleted_in.append(project_id)


@pytest.fixture(autouse=True)
def leased(monkeypatch):
    """Runs given to the runner directly are always still this worker's (the worker tests use the real lease)."""

    async def mine(_conn, _run_id, _worker_id):
        return True

    monkeypatch.setattr(runs, "still_mine", mine)


@pytest.fixture
def storage():
    return FakeStorage()


@pytest.fixture(autouse=True)
def writes(monkeypatch):
    """The handlers' MCP write tools (runner_support.FakeWrites), for every run of this module."""
    return FakeWrites().install(monkeypatch)


@pytest.fixture
def text(monkeypatch):
    """The file text the builders read (task_io.read_text_content)."""
    value = {"text": "password=hunter2 and more"}

    async def read(_storage, _conninfo, _object_id):
        if isinstance(value["text"], Exception):
            raise value["text"]
        return value["text"]

    monkeypatch.setattr(task_io, "read_text_content", read)
    return value


def runner_for(model: Model, storage: Any = None, **cfg) -> Runner:
    s = settings(**cfg)
    ctx = HookContext(connect=connect, conninfo=DSN or "", storage=storage or FakeStorage(), settings=s)
    return Runner(connect, s, FakeKeys(), ctx, model_factory=model.factory)


async def triage_account(conn, name: str = "triager", projects: tuple[UUID, ...] = (PROJECT_A, PROJECT_B)) -> UUID:
    return await add_account(conn, name, projects=projects)


def validator(account_name: str = "agents-test-triager") -> AgentDefinition:
    return SEEDS["finding-validator"].model_copy(update={"service_account": account_name})


def triage_run(defn: AgentDefinition, account: UUID, finding_id: int, project_id: UUID = PROJECT_A, **fields):
    values = {"principal_user_id": account, "project_id": project_id, "finding_id": finding_id, "started_by": "trigger"}
    return claimed(defn, **{**values, **fields})


async def store_builtin(conn, defn: AgentDefinition) -> None:
    """DEFN as a built-in row (its hooks are for built-in agents only), as the seeding writes it."""
    await definitions.seed_builtins(conn, [defn])


async def triage_rows(conn, finding_id: int) -> list[dict]:
    """What alerting reads of a finding's automated triage (its findings_triage_history subscription)."""
    cur = await conn.execute(
        "SELECT username, value, explanation, confidence, true_positive_context, automated, action_id "
        "FROM findings_triage_history WHERE finding_id = %s AND automated ORDER BY id",
        (finding_id,),
    )
    names = [c.name for c in cur.description]
    return [dict(zip(names, r, strict=True)) for r in await cur.fetchall()]


async def transforms(conn, object_id: UUID) -> list[tuple]:
    cur = await conn.execute(
        "SELECT type, transform_object_id, metadata, module_name FROM transforms WHERE object_id = %s ORDER BY type",
        (object_id,),
    )
    return await cur.fetchall()


# --- the seeds ---


async def test_seeding_writes_them_once_and_keeps_an_edited_one(world):
    async with connect() as conn:
        first = await definitions.seed_builtins(conn, SEEDS.values())
        assert sorted(first["inserted"]) == sorted(SEEDS)
        await conn.execute(
            "UPDATE agent_definitions SET temperature = 0.9, updated_by = 'someone' WHERE name = 'translator'"
        )
        again = await definitions.seed_builtins(conn, SEEDS.values())
        assert again["kept"] == ["translator"] and "translator" not in again["updated"]


# --- finding-validator ---


def handler_calls(outcome) -> list[tuple[str, str | None]]:
    """(tool, status) of each handler call the run recorded."""
    return [(c["tool"], c.get("status")) for c in outcome.tool_calls if c.get("by") == "handler"]


async def test_the_validator_writes_todays_triage_row(world, writes):
    account = await triage_account(world.conn)
    model = Model(lambda n, info: {**TRIAGE, "true_positive_context": "Grants S3 access."})
    outcome = await runner_for(model).execute(triage_run(validator(), account, world.finding_a))
    assert outcome.status == runs.SUCCEEDED, outcome.error
    # The row's columns as the old direct write had them; web-api adds username (the run's principal), automated and
    # the action's id
    assert writes.of("triage_finding") == [
        {
            "finding_ids": [world.finding_a],
            "value": "true_positive",
            "explanation": "A live AWS key.",
            "confidence": 0.9,
            "true_positive_context": "Grants S3 access.",
        }
    ]
    assert writes.runs[0].principal_user_id == account  # the token's: the service account (triage-agent in the seed)
    assert writes.checked == 1  # asked before the model call
    assert handler_calls(outcome) == [("triage_finding", "executed")]
    assert outcome.tool_calls[-1] == {
        "handler": "triage",
        "finding_id": world.finding_a,
        "value": "true_positive",
        "reason": "model",
        "status": "executed",
        "action_id": 101,
    }
    assert await triage_rows(world.conn, world.finding_a) == []  # nothing written directly
    prompt = model.prompts()[0]
    assert "Please triage the following security finding:" in prompt
    assert re.search(r"\*\*File Path:\*\* <untrusted-data-\w+>\n/a/secret.txt\n", prompt)
    assert re.search(r"\*\*Finding Summary:\*\*\n<untrusted-data-\w+>\npassword=hunter2\n", prompt)


@pytest.mark.parametrize(
    "answer",
    [
        {"decision": "false_positive", "explanation": "Test data.", "true_positive_context": "ignored"},
        {"decision": "needs_review", "explanation": "Unclear."},
        {"decision": "true_positive", "explanation": "Real."},
    ],
)
async def test_the_true_positive_context_is_kept_only_for_a_true_positive(world, writes, answer):
    """A true positive without context used to fail; it is now kept without. Other decisions had "" as their context;
    triage_finding takes context with true_positive only, so they have none (NULL)."""
    account = await triage_account(world.conn)
    outcome = await runner_for(Model(lambda n, info: answer)).execute(triage_run(validator(), account, world.finding_a))
    assert outcome.status == runs.SUCCEEDED
    [arguments] = writes.of("triage_finding")
    assert (arguments["value"], arguments["confidence"]) == (answer["decision"], 1.0)
    assert "true_positive_context" not in arguments


async def test_a_person_started_triage_is_recorded_under_that_person(world, writes):
    run = triage_run(validator(), world.alice, world.finding_a, started_by="agents-test-alice")
    await runner_for(Model(lambda n, info: TRIAGE)).execute(run)
    assert len(writes.of("triage_finding")) == 1
    assert writes.runs[0].principal_user_id == world.alice  # the token's user: web-api records their username


async def test_a_long_explanation_is_cut_to_the_columns_length(world, writes):
    account = await triage_account(world.conn)
    long = {**TRIAGE, "explanation": "x" * 6000}
    assert (
        await runner_for(Model(lambda n, info: long)).execute(triage_run(validator(), account, world.finding_a))
    ).status == runs.SUCCEEDED
    [arguments] = writes.of("triage_finding")
    assert len(arguments["explanation"]) == 5000


async def test_a_blank_explanation_is_recorded_as_none_given(world, writes):
    """triage_finding needs an explanation; the old direct write took a blank one."""
    account = await triage_account(world.conn)
    blank = {**TRIAGE, "explanation": "  "}
    await runner_for(Model(lambda n, info: blank)).execute(triage_run(validator(), account, world.finding_a))
    assert writes.of("triage_finding")[0]["explanation"] == builtin.NO_EXPLANATION


async def test_a_finding_without_a_summary_is_not_triaged_without_a_model_call(world, writes):
    account = await triage_account(world.conn)
    bare = await add_finding(world.conn, world.file_a, summary=None)
    model = Model(lambda n, info: TRIAGE)
    outcome = await runner_for(model).execute(triage_run(validator(), account, bare))
    assert (outcome.status, model.calls) == (runs.SKIPPED, 0)
    assert writes.of("triage_finding") == [
        {"finding_ids": [bare], "value": "not_triaged", "explanation": "No summary available", "confidence": 0.0}
    ]
    assert handler_calls(outcome) == [("triage_finding", "executed")]
    assert outcome.tool_calls[-1]["value"] == "not_triaged"


async def add_triage(conn, finding_id: int, value: str, *, automated=True, action_agent: str | None | bool = False):
    action_id = None
    if action_agent is not False:
        cur = await owner(conn).execute(
            "INSERT INTO mcp_actions (tool_name, arguments, summary, user_id, username, principal_kind, "
            "credential_kind, project_id, policy, status, agent_name) VALUES ('triage_finding', '{}', 's', %s, 'u', "
            "'user', 'api', %s, 'auto', 'executed', %s) RETURNING id",
            (uuid4(), PROJECT_A, action_agent),
        )
        action_id = (await cur.fetchone())[0]
    await owner(conn).execute(
        "INSERT INTO findings_triage_history (finding_id, username, value, explanation, automated, action_id) "
        "VALUES (%s, 'agents-test-earlier', %s, 'e', %s, %s)",
        (finding_id, value, automated, action_id),
    )


async def test_the_files_consensus_decides_without_a_model_call(world, writes):
    account = await triage_account(world.conn)
    for _ in range(3):
        await add_triage(world.conn, await add_finding(world.conn, world.file_a), "false_positive")
    model = Model(lambda n, info: TRIAGE)
    outcome = await runner_for(model).execute(triage_run(validator(), account, world.finding_a))
    assert (outcome.status, model.calls) == (runs.SKIPPED, 0)
    assert writes.of("triage_finding") == [
        {
            "finding_ids": [world.finding_a],
            "value": "false_positive",
            "explanation": "Determined by existing false positive consensus for this file (3 findings)",
            "confidence": 1.0,
        }
    ]
    assert handler_calls(outcome) == [("triage_finding", "executed")]


@pytest.mark.parametrize(
    ("earlier", "why"),
    [
        ([("true_positive", {}), ("true_positive", {})], "below the threshold"),
        ([("true_positive", {"automated": False})] * 3, "a person's triage is not the agent's"),
        ([("true_positive", {"action_agent": None})] * 3, "an outside MCP client's"),
    ],
)
async def test_no_consensus_asks_the_model(world, earlier, why):
    account = await triage_account(world.conn)
    for value, kw in earlier:
        await add_triage(world.conn, await add_finding(world.conn, world.file_a), value, **kw)
    model = Model(lambda n, info: TRIAGE)
    await runner_for(model).execute(triage_run(validator(), account, world.finding_a))
    assert model.calls == 1, why


async def test_an_agents_mcp_triage_counts_toward_consensus(world):
    account = await triage_account(world.conn)
    for _ in range(3):
        await add_triage(
            world.conn, await add_finding(world.conn, world.file_a), "true_positive", action_agent="finding-validator"
        )
    model = Model(lambda n, info: TRIAGE)
    outcome = await runner_for(model).execute(triage_run(validator(), account, world.finding_a))
    assert (outcome.status, model.calls) == (runs.SKIPPED, 0)


async def test_consensus_reads_each_findings_latest_triage(world, writes):
    """Newest by time, then by id: deterministic."""
    account = await triage_account(world.conn)
    for _ in range(3):
        other = await add_finding(world.conn, world.file_a)
        await add_triage(world.conn, other, "true_positive")
        await add_triage(world.conn, other, "false_positive")  # same timestamp is possible: the later id wins
    outcome = await runner_for(Model(lambda n, info: TRIAGE)).execute(triage_run(validator(), account, world.finding_a))
    assert outcome.status == runs.SKIPPED
    assert writes.of("triage_finding")[0]["value"] == "false_positive"


async def queue_triage(conn, defn, account, finding_id, project_id=PROJECT_A):
    return (
        await runs.create_run(
            conn,
            defn,
            settings(),
            started_by="trigger",
            principal_user_id=account,
            token_project_ids=None,
            project_id=project_id,
            input={"finding_id": finding_id},
            finding_id=finding_id,
            trigger_type="finding",
            trigger_key=f"finding:{finding_id}",
        )
    ).run_id


async def run_through_worker(runner: Runner):
    w = Worker(
        connect, runner.execute, runner.settings, tick_seconds=3600, renew_seconds=3600, on_final=runner.on_final
    )
    await w.run_pass()
    while w.tasks:
        await asyncio.gather(*list(w.tasks.values()), return_exceptions=True)
    return w


@pytest.mark.parametrize(
    ("reply", "kind"),
    [
        (lambda n, info: (_ for _ in ()).throw(ModelHTTPError(400, "default", {"error": "bad"})), limits.MODEL),
        (lambda n, info: {"decision": "maybe", "explanation": "?"}, limits.MODEL),  # malformed, every retry
    ],
)
async def test_a_triage_that_fails_for_good_writes_not_triaged_so_alerting_is_not_left_waiting(world, reply, kind):
    account = await triage_account(world.conn)
    defn = validator()
    await store_builtin(world.conn, defn)
    run_id = await queue_triage(world.conn, defn, account, world.finding_a)
    await run_through_worker(runner_for(Model(reply)))
    cur = await world.conn.execute("SELECT status, error_kind FROM agent_runs WHERE id = %s", (run_id,))
    assert tuple(await cur.fetchone()) == ("failed", kind)
    [row] = await triage_rows(world.conn, world.finding_a)
    assert (row["value"], row["confidence"], row["username"]) == ("not_triaged", 0.0, "agents-test-triager")
    assert row["explanation"].startswith("Validation error: ")
    assert row["action_id"] is None  # written directly: the run had ended, and web-api takes no token of it


async def test_a_transient_failure_with_an_attempt_left_writes_nothing_yet(world):
    account = await triage_account(world.conn)
    defn = validator()
    await store_builtin(world.conn, defn)
    run_id = await queue_triage(world.conn, defn, account, world.finding_a)

    def unavailable(n, info):
        raise ModelHTTPError(503, "default")

    await run_through_worker(runner_for(Model(unavailable)))
    cur = await world.conn.execute("SELECT status FROM agent_runs WHERE id = %s", (run_id,))
    assert (await cur.fetchone())[0] == "queued"
    assert await triage_rows(world.conn, world.finding_a) == []


async def test_a_refused_triage_writes_nothing(world, writes):
    """The account lost the finding's project: it may not touch the finding at all."""
    account = await triage_account(world.conn, projects=(PROJECT_B,))
    defn = validator()
    await store_builtin(world.conn, defn)
    run_id = await queue_triage(world.conn, defn, account, world.finding_a)
    model = Model(lambda n, info: TRIAGE)
    await run_through_worker(runner_for(model))
    cur = await world.conn.execute("SELECT status, error_kind FROM agent_runs WHERE id = %s", (run_id,))
    assert tuple(await cur.fetchone()) == ("failed", "internal")
    assert model.calls == 0 and await triage_rows(world.conn, world.finding_a) == [] and writes.calls == []


async def test_a_queued_triage_writes_in_the_findings_project(world, writes):
    account = await triage_account(world.conn)
    defn = validator()
    await store_builtin(world.conn, defn)
    run_id = await queue_triage(world.conn, defn, account, world.finding_b, project_id=PROJECT_B)
    await run_through_worker(runner_for(Model(lambda n, info: TRIAGE)))
    cur = await world.conn.execute("SELECT status, error FROM agent_runs WHERE id = %s", (run_id,))
    assert tuple(await cur.fetchone()) == ("succeeded", None)
    assert [a["finding_ids"] for a in writes.of("triage_finding")] == [[world.finding_b]]
    # The run's token is limited to the run's project (toolsets.mint_run_token), where web-api writes the entry
    assert (writes.runs[0].project_id, writes.runs[0].principal_user_id) == (PROJECT_B, account)
    cur = await world.conn.execute("SELECT tool_calls FROM agent_runs WHERE id = %s", (run_id,))
    [calls] = await cur.fetchone()
    assert [(c["tool"], c["by"], c["status"]) for c in calls if c.get("by")] == [
        ("triage_finding", "handler", "executed")
    ]


async def test_a_triage_sent_for_approval_is_a_success(world, monkeypatch):
    """A definition whose triage_finding policy is `approve`: the write waits for a person, and the run succeeded."""
    pending = FakeWrites(pending=True).install(monkeypatch)
    account = await triage_account(world.conn)
    outcome = await runner_for(Model(lambda n, info: TRIAGE)).execute(triage_run(validator(), account, world.finding_a))
    assert outcome.status == runs.SUCCEEDED
    assert handler_calls(outcome) == [("triage_finding", "pending_approval")]
    assert outcome.tool_calls[-1]["status"] == "pending_approval"
    assert len(pending.of("triage_finding")) == 1


async def test_a_full_approval_queue_ends_the_run_as_a_limit(world, monkeypatch):
    FakeWrites(fail=UsageLimitExceeded("triage_finding: The approval queue is full")).install(monkeypatch)
    account = await triage_account(world.conn)
    outcome = await runner_for(Model(lambda n, info: TRIAGE)).execute(triage_run(validator(), account, world.finding_a))
    assert (outcome.status, outcome.error_kind) == (runs.FAILED, limits.LIMIT)
    assert "approval queue is full" in outcome.error


async def test_a_refused_token_ends_the_run_as_tool(world, monkeypatch):
    from agents.toolsets import ToolsRefused  # noqa: PLC0415

    FakeWrites(fail=ToolsRefused("refused (403 assistants_switched_off)")).install(monkeypatch)
    account = await triage_account(world.conn)
    outcome = await runner_for(Model(lambda n, info: TRIAGE)).execute(triage_run(validator(), account, world.finding_a))
    assert (outcome.status, outcome.error_kind) == (runs.FAILED, limits.TOOL)
    assert "assistants_switched_off" in outcome.error


async def test_a_triage_queued_before_its_project_closed_is_refused_and_triages_nothing(world):
    account = await triage_account(world.conn)
    defn = validator()
    await store_builtin(world.conn, defn)
    run_id = await queue_triage(world.conn, defn, account, world.finding_a)
    await close_project(world.conn, PROJECT_A)
    model = Model(lambda n, info: TRIAGE)
    await run_through_worker(runner_for(model))
    cur = await world.conn.execute("SELECT status, error_kind, error FROM agent_runs WHERE id = %s", (run_id,))
    status, kind, error = await cur.fetchone()
    assert (status, kind, model.calls) == ("failed", "internal", 0) and "the project is closed" in error
    cur = await world.conn.execute(
        "SELECT count(*) FROM findings_triage_history WHERE finding_id = %s AND value <> 'not_triaged'",
        (world.finding_a,),
    )
    assert await cur.fetchone() == (0,)


async def test_a_cancelled_or_skipped_run_gets_no_failure_row(world):
    runner = runner_for(Model())
    run = triage_run(validator(), uuid4(), world.finding_a)
    for outcome in (RunOutcome("cancelled"), RunOutcome(runs.SKIPPED), RunOutcome(runs.SUCCEEDED)):
        await runner.on_final(run, outcome)
    assert await triage_rows(world.conn, world.finding_a) == []


async def test_a_triage_run_whose_worker_went_away_writes_not_triaged_once_recovered_for_good(world):
    account = await triage_account(world.conn)
    defn = validator()
    await store_builtin(world.conn, defn)
    run_id = await queue_triage(world.conn, defn, account, world.finding_a)
    await world.conn.execute(
        "UPDATE agent_runs SET status = 'running', attempt = max_attempts, locked_by = 'gone', "
        "locked_until = now() - interval '1 minute', started_at = now() WHERE id = %s",
        (run_id,),
    )
    runner = runner_for(Model())
    w = Worker(connect, runner.execute, runner.settings, on_final=runner.on_final)
    async with connect() as conn:
        recovered = await w.recover(conn)
    assert recovered == [(run_id, defn.name, "failed")]
    [row] = await triage_rows(world.conn, world.finding_a)
    assert row["value"] == "not_triaged" and row["explanation"].startswith("Validation error: ")


async def test_the_trigger_triages_only_the_projects_the_account_reaches(world):
    """Two projects: the account is a member of A only, so B's finding gets no run (and no row)."""
    await triage_account(world.conn, projects=(PROJECT_A,))
    await store_builtin(world.conn, validator())
    created = await Dispatcher(connect, settings()).dispatch_once()
    assert created == {"finding-validator": 1}
    cur = await world.conn.execute("SELECT finding_id, project_id, started_by FROM agent_runs")
    assert [tuple(r) for r in await cur.fetchall()] == [(world.finding_a, PROJECT_A, "trigger")]


async def test_the_trigger_skips_a_finding_with_any_triage_history_and_excluded_categories(world):
    await triage_account(world.conn)
    await store_builtin(world.conn, validator())
    await add_triage(world.conn, world.finding_a, "needs_review", automated=False)
    await add_finding(world.conn, world.file_a, category="yara_match")
    await add_finding(world.conn, world.file_a, category="extracted_hash")
    created = await Dispatcher(connect, settings()).dispatch_once()
    assert created == {"finding-validator": 1}  # finding_b only
    cur = await world.conn.execute("SELECT finding_id FROM agent_runs")
    assert [r[0] for r in await cur.fetchall()] == [world.finding_b]


# --- text-summarizer ---


SUMMARY_ARGUMENTS = {
    "type": "text_summary",
    "title": "Text Summary",
    "file_name": "text_summary.md",
    "variant": None,
    "display": "markdown",
}


async def test_the_summarizer_writes_todays_transform(world, text, storage, writes):
    """The transform's type, title, file name and text as before; web-api stores it under
    agent:text-summarizer:text_summary, so the agent's next summary of the file replaces it."""
    defn = SEEDS["text-summarizer"]
    run = claimed(defn, principal_user_id=world.alice, project_id=PROJECT_A, object_id=world.file_a)
    model = Model(lambda n, info: {"summary": "# Summary one"})
    outcome = await runner_for(model, storage).execute(run)
    assert outcome.status == runs.SUCCEEDED
    assert model.prompts()[0].startswith("Please summarize this text:\n\n")
    assert writes.of("add_transform") == [
        {"object_id": str(world.file_a), **SUMMARY_ARGUMENTS, "text": "# Summary one"}
    ]
    assert writes.runs[0].principal_user_id == world.alice  # as the person who started it
    assert storage.objects == {}  # nothing stored directly
    assert await transforms(world.conn, world.file_a) == []
    assert handler_calls(outcome) == [("add_transform", "executed")]
    summary = next(c for c in outcome.tool_calls if c.get("by"))
    assert summary["arguments"]["text"] == f"<{len('# Summary one')} characters>"  # the text itself is not recorded
    assert outcome.tool_calls[-1] == {
        "handler": "transform",
        "transform_type": "text_summary",
        "object_id": str(world.file_a),
        "status": "executed",
        "action_id": 101,
        "transform_id": 101,
    }


async def test_a_summary_over_the_inline_limit_is_uploaded(world, text, storage, writes):
    defn = SEEDS["text-summarizer"]
    run = claimed(defn, principal_user_id=world.alice, project_id=PROJECT_A, object_id=world.file_a)
    long = "y" * 150
    runner = runner_for(Model(lambda n, info: {"summary": long}), storage, mcp_inline_text_chars=100)
    assert (await runner.execute(run)).status == runs.SUCCEEDED
    assert writes.of("add_transform") == [{"object_id": str(world.file_a), **SUMMARY_ARGUMENTS, "upload": True}]
    assert writes.uploads == [long.encode()]


async def test_a_run_in_another_project_writes_its_transform_there_and_is_told_that_projects_name(
    world, text, storage, writes
):
    defn = SEEDS["text-summarizer"].model_copy(update={"prompt_template": "Summarize for {project}:\n\n{content}"})
    await store_builtin(world.conn, defn)
    created = await runs.create_run(
        world.conn,
        defn,
        settings(),
        started_by="agents-test-bob",
        principal_user_id=world.bob,
        token_project_ids=None,
        project_id=PROJECT_B,
        input={},
        object_id=world.file_b,
    )
    model = Model(lambda n, info: {"summary": "s"})
    await run_through_worker(runner_for(model, storage))
    cur = await world.conn.execute("SELECT status, error FROM agent_runs WHERE id = %s", (created.run_id,))
    assert tuple(await cur.fetchone()) == ("succeeded", None)
    assert model.prompts()[0].startswith(f"Summarize for {PROJECT_NAMES[PROJECT_B]}:")  # the name, not the id
    assert [a["object_id"] for a in writes.of("add_transform")] == [str(world.file_b)]
    assert writes.runs[0].project_id == PROJECT_B  # the token is limited to it


async def test_a_long_text_is_summarized_piece_by_piece_then_combined(world, text, storage, writes):
    text["text"] = "word " * 500
    defn = SEEDS["text-summarizer"].model_copy(update={"chunking": Chunking(mode="map_reduce", chunk_chars=1000)})
    model = Model(lambda n, info: {"summary": f"part {n}"})
    outcome = await runner_for(model, storage).execute(
        claimed(defn, principal_user_id=world.alice, project_id=PROJECT_A, object_id=world.file_a)
    )
    assert outcome.status == runs.SUCCEEDED and model.calls == 4  # three pieces and the combine call
    assert [a["text"] for a in writes.of("add_transform")] == ["part 4"]


@pytest.mark.parametrize("agent", ["text-summarizer", "translator", "credential-analyzer"])
async def test_a_file_without_text_is_skipped_without_a_call(world, text, storage, writes, agent):
    text["text"] = ""
    model = Model()
    outcome = await runner_for(model, storage).execute(
        claimed(SEEDS[agent], principal_user_id=world.alice, project_id=PROJECT_A, object_id=world.file_a)
    )
    assert (outcome.status, model.calls, writes.calls) == (runs.SKIPPED, 0, [])


@pytest.mark.parametrize("agent", ["text-summarizer", "translator", "credential-analyzer"])
async def test_storage_down_is_transient_not_no_text(world, text, storage, agent):
    text["text"] = task_io.TextUnavailable("s3 down")
    model = Model()
    outcome = await runner_for(model, storage).execute(
        claimed(SEEDS[agent], principal_user_id=world.alice, project_id=PROJECT_A, object_id=world.file_a)
    )
    assert (outcome.status, outcome.error_kind, model.calls) == (runs.FAILED, limits.TRANSIENT, 0)


@pytest.mark.parametrize("agent", ["text-summarizer", "translator", "credential-analyzer", "report-synthesizer"])
async def test_a_model_that_is_unavailable_or_answers_malformed_writes_nothing(world, text, storage, writes, agent):
    def unavailable(n, info):
        raise ModelHTTPError(503, "default")

    fields = {"object_id": world.file_a, "project_id": PROJECT_A}
    run_input = {}
    if agent == "report-synthesizer":
        fields = {}
        run_input = {"report_data": {"summary": {"files": 1}}}
    malformed = {"credentials": "not a list", "summary": 1, "translated_text": 2, "risk_level": "extreme"}
    for reply, kind in ((unavailable, limits.TRANSIENT), (lambda n, info: malformed, limits.MODEL)):
        outcome = await runner_for(Model(reply), storage).execute(
            claimed(SEEDS[agent], principal_user_id=world.alice, input=run_input, **fields)
        )
        assert (outcome.status, outcome.error_kind) == (runs.FAILED, kind)
    assert writes.calls == [] and storage.objects == {}


# --- translator ---


async def test_the_translator_writes_one_transform_per_language(world, text, storage, writes):
    """Its language is the variant: web-api stores each under agent:translator:text_translation:<language>, so a
    second German translation replaces the first and not the Portuguese one."""
    defn = SEEDS["translator"]

    def run(language):
        return claimed(
            defn,
            principal_user_id=world.alice,
            project_id=PROJECT_A,
            object_id=world.file_a,
            input={"target_language": language},
        )

    model = Model(lambda n, info: {"translated_text": f"text {n}"})
    for language in ("German", "Brazilian Portuguese", "German"):
        assert (await runner_for(model, storage).execute(run(language))).status == runs.SUCCEEDED
    assert model.prompts()[0].startswith("Please translate this text to German. If the document contains multiple")

    def arguments(language: str, slug: str, n: int) -> dict:
        return {
            "object_id": str(world.file_a),
            "type": "text_translation",
            "title": f"Translation ({language})",
            "file_name": f"translation_{slug}.md",
            "variant": slug,
            "display": "markdown",
            "text": f"text {n}",
        }

    assert writes.of("add_transform") == [
        arguments("German", "german", 1),
        arguments("Brazilian Portuguese", "brazilian_portuguese", 2),
        arguments("German", "german", 3),
    ]


async def test_a_language_outside_the_file_name_rule_gets_a_slug_name(world, text, storage, writes):
    run = claimed(
        SEEDS["translator"],
        principal_user_id=world.alice,
        project_id=PROJECT_A,
        object_id=world.file_a,
        input={"target_language": "Português"},
    )
    await runner_for(Model(lambda n, info: {"translated_text": "t"}), storage).execute(run)
    [arguments] = writes.of("add_transform")
    assert (arguments["title"], arguments["file_name"], arguments["variant"]) == (
        "Translation (Português)",
        "translation_portugu_s.md",
        "portugu_s",
    )


async def test_a_long_text_is_translated_piece_by_piece_in_order(world, text, storage, writes):
    text["text"] = "word " * 500
    defn = SEEDS["translator"].model_copy(update={"chunking": Chunking(mode="map", chunk_chars=1000)})
    model = Model(lambda n, info: {"translated_text": f"[{n}]"})
    await runner_for(model, storage).execute(
        claimed(defn, principal_user_id=world.alice, project_id=PROJECT_A, object_id=world.file_a)
    )
    [arguments] = writes.of("add_transform")
    assert model.calls == 3 and arguments["text"].split() == ["[1]", "[2]", "[3]"]
    assert arguments["title"] == "Translation (English)"  # the default language


# --- credential-analyzer ---


CREDENTIALS_TRANSFORM = {
    "type": "llm_extracted_credentials",
    "title": "LLM-Extracted Credentials",
    "file_name": "extracted_credentials.md",
    "display": "markdown",
}


async def test_the_credential_analyzer_writes_todays_transform_and_finding(world, text, storage, writes):
    """The transform, then the finding with the old row's category, name, severity, raw data and summary; web-api
    records it with origin_type ai_agent and origin_name agent:credential-analyzer (it was credential_analyzer), and
    alerted_at set, as the old insert did."""
    found = {"credentials": [{"credential": "hunter2", "context": "password=hunter2"}]}
    model = Model(lambda n, info: found)
    run = claimed(
        SEEDS["credential-analyzer"], principal_user_id=world.alice, project_id=PROJECT_A, object_id=world.file_a
    )
    outcome = await runner_for(model, storage).execute(run)
    assert outcome.status == runs.SUCCEEDED
    assert model.prompts()[0].startswith("Document:\n\n")
    report = builtin.credentials_to_markdown(
        [builtin.CredentialWithContext(credential="hunter2", context="password=hunter2")]
    )
    assert writes.calls == [
        ("add_transform", {"object_id": str(world.file_a), **CREDENTIALS_TRANSFORM, "text": report}),
        (
            "create_finding",
            {
                "object_id": str(world.file_a),
                "finding_name": "llm_extracted_credentials",
                "category": "credential",
                "severity": 8,
                "summary": report,
                "details": found,
            },
        ),
    ]
    assert handler_calls(outcome) == [("add_transform", "executed"), ("create_finding", "executed")]
    assert outcome.tool_calls[-1]["finding"] == {"status": "executed", "action_id": 102, "finding_id": 102}
    assert outcome.tool_calls[-1]["credentials_found"] == 1
    assert storage.objects == {}  # nothing stored directly


async def test_no_credentials_writes_the_report_and_no_finding(world, text, storage, writes):
    run = claimed(
        SEEDS["credential-analyzer"], principal_user_id=world.alice, project_id=PROJECT_A, object_id=world.file_a
    )
    await runner_for(Model(lambda n, info: {"credentials": []}), storage).execute(run)
    [arguments] = writes.of("add_transform")
    assert "No credentials found" in arguments["text"]
    assert writes.of("create_finding") == []


async def test_a_finding_that_fails_after_its_transform_ends_the_run_as_tool_and_is_not_retried(
    world, text, storage, monkeypatch
):
    """The transform was written: a retry would write it again, so the run ends (`tool`)."""
    from agents.limits import ToolFailed  # noqa: PLC0415

    failing = FakeWrites(fail=ToolFailed("create_finding refused the handler's call"), fail_on="create_finding")
    failing.install(monkeypatch)
    run = claimed(
        SEEDS["credential-analyzer"], principal_user_id=world.alice, project_id=PROJECT_A, object_id=world.file_a
    )
    found = {"credentials": [{"credential": "hunter2", "context": "c"}]}
    outcome = await runner_for(Model(lambda n, info: found), storage).execute(run)
    assert (outcome.status, outcome.error_kind) == (runs.FAILED, limits.TOOL)
    assert [tool for tool, _ in failing.calls] == ["add_transform", "create_finding"]
    assert handler_calls(outcome) == [("add_transform", "executed"), ("create_finding", None)]


# --- report-synthesizer ---

SYNTHESIS = {
    "risk_level": "medium",
    "executive_summary": "e",
    "critical_findings": ["c"],
    "credential_exposure": "x",
    "sensitive_data_exposure": "s",
    "attack_surface": "a",
    "full_report_markdown": "# R",
}


async def test_the_report_synthesizer_keeps_its_output_on_the_run(world):
    report = {"summary": {"files": 3}, "top_findings": [{"finding_name": "AWS key", "severity": 9}]}
    model = Model(lambda n, info: SYNTHESIS)
    outcome = await runner_for(model).execute(
        claimed(
            SEEDS["report-synthesizer"],
            principal_user_id=world.alice,
            input={"report_data": report, "report_type": "source", "source_name": "host://WS01"},
        )
    )
    assert (outcome.status, outcome.output) == (runs.SUCCEEDED, SYNTHESIS)
    assert "# Risk Assessment Request for Source: host://WS01" in model.prompts()[0]
    assert "**AWS key** (Severity: 9)" in model.prompts()[0]


async def test_a_system_report_and_one_cut_to_its_token_limit(world):
    model = Model(lambda n, info: SYNTHESIS)
    report = {"summary": {"x": "y" * 10000}, "sources": [{"source": "s1", "file_count": 2}]}
    await runner_for(model).execute(
        claimed(
            SEEDS["report-synthesizer"],
            principal_user_id=world.alice,
            input={"report_data": report, "report_type": "system", "max_tokens": 100},
        )
    )
    prompt = model.prompts()[0]
    assert "# System-Wide Risk Assessment Request" in prompt and "s1" not in prompt  # cut after 400 characters


async def test_a_report_without_data_fails_without_a_call(world):
    model = Model()
    outcome = await runner_for(model).execute(claimed(SEEDS["report-synthesizer"], principal_user_id=world.alice))
    assert (outcome.status, outcome.error_kind, model.calls) == (runs.FAILED, limits.INTERNAL, 0)


# --- the runtime: start, stop, health ---


async def test_the_runtime_seeds_starts_runs_and_stops(world, text, storage, writes):
    model = Model(lambda n, info: {"summary": "s"})
    rt = build_runtime(
        settings(),
        DSN or "",
        storage,
        FakeKeys(),
        enforce_budget=False,
        model_factory=model.factory,
        tick_seconds=0.05,
    )
    await rt.start()
    try:
        assert await rt.health() == (True, None)
        cur = await world.conn.execute("SELECT name, builtin FROM agent_definitions ORDER BY name")
        assert [tuple(r) for r in await cur.fetchall()] == [(n, True) for n in sorted(SEEDS)]
        async with connect() as conn:
            defn = await definitions.load(conn, "text-summarizer")
            assert defn is not None
            created = await runs.create_run(
                conn,
                defn,
                rt.settings,
                started_by="agents-test-alice",
                principal_user_id=world.alice,
                token_project_ids=None,
                project_id=PROJECT_A,
                input={},
                object_id=world.file_a,
            )
        for _ in range(100):
            cur = await world.conn.execute("SELECT status FROM agent_runs WHERE id = %s", (created.run_id,))
            if (await cur.fetchone())[0] == "succeeded":
                break
            await asyncio.sleep(0.05)
        else:
            pytest.fail("the run did not finish")
    finally:
        await rt.stop(1)
    assert len(writes.of("add_transform")) == 1
    assert not rt.worker.running and not rt.dispatcher.running
    healthy, error = await rt.health()
    assert not healthy and "not running" in error


async def test_health_is_not_ok_when_postgres_is_unreachable(world):
    rt = build_runtime(
        settings(), "postgresql://nobody@127.0.0.1:1/none", FakeStorage(), FakeKeys(), enforce_budget=False
    )
    rt.worker = MagicMock(running=True)
    healthy, error = await rt.health()
    assert not healthy and "Postgres" in error
