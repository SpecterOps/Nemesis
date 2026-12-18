"""The five built-in agents, ported onto the runtime, against a real Postgres (pg_support.py says how to run them) with
Pydantic AI function models: what each writes compared with what the agent it replaces wrote, and the unhappy paths
(model unavailable, malformed output, no text, storage down). Also the finding-validator's triage rows (the contract
alerting reads), its trigger across two projects, recovery, and the runtime's start and stop."""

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
    PROJECT_A,
    PROJECT_B,
    PROJECT_NAMES,
    SERVICE_DSN,
    add_account,
    add_finding,
    close_project,
    connect,
    needs_postgres,
    settings,
    setup,
    sql,
)
from pydantic_ai.exceptions import ModelHTTPError
from runner_support import FakeKeys, Model, claimed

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
    ctx = HookContext(connect=connect, conninfo=SERVICE_DSN or "", storage=storage or FakeStorage(), settings=s)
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


async def test_the_validator_writes_todays_triage_row(world):
    account = await triage_account(world.conn)
    model = Model(lambda n, info: {**TRIAGE, "true_positive_context": "Grants S3 access."})
    outcome = await runner_for(model).execute(triage_run(validator(), account, world.finding_a))
    assert outcome.status == runs.SUCCEEDED, outcome.error
    assert await triage_rows(world.conn, world.finding_a) == [
        {
            "username": "agents-test-triager",  # the service account (triage-agent in the seed)
            "value": "true_positive",
            "explanation": "A live AWS key.",
            "confidence": 0.9,
            "true_positive_context": "Grants S3 access.",
            "automated": True,
            "action_id": None,
        }
    ]
    cur = await world.conn.execute(
        "SELECT triage_id IS NOT NULL FROM findings WHERE finding_id = %s", (world.finding_a,)
    )
    assert (await cur.fetchone())[0]  # the trigger keeps findings.triage_id current
    prompt = model.prompts()[0]
    assert "Please triage the following security finding:" in prompt
    assert re.search(r"\*\*File Path:\*\* <untrusted-data-\w+>\n/a/secret.txt\n", prompt)
    assert re.search(r"\*\*Finding Summary:\*\*\n<untrusted-data-\w+>\npassword=hunter2\n", prompt)


@pytest.mark.parametrize(
    ("answer", "context"),
    [
        ({"decision": "false_positive", "explanation": "Test data.", "true_positive_context": "ignored"}, ""),
        ({"decision": "needs_review", "explanation": "Unclear."}, ""),
        ({"decision": "true_positive", "explanation": "Real."}, None),
    ],
)
async def test_the_true_positive_context_is_kept_only_for_a_true_positive(world, answer, context):
    """As before: "" for other decisions. A true positive without context used to fail; it is now kept without."""
    account = await triage_account(world.conn)
    outcome = await runner_for(Model(lambda n, info: answer)).execute(triage_run(validator(), account, world.finding_a))
    assert outcome.status == runs.SUCCEEDED
    [row] = await triage_rows(world.conn, world.finding_a)
    assert (row["value"], row["confidence"], row["true_positive_context"]) == (answer["decision"], 1.0, context)


async def test_a_person_started_triage_is_recorded_under_that_person(world):
    run = triage_run(validator(), world.alice, world.finding_a, started_by="agents-test-alice")
    await runner_for(Model(lambda n, info: TRIAGE)).execute(run)
    [row] = await triage_rows(world.conn, world.finding_a)
    assert row["username"] == "agents-test-alice"


async def test_a_long_explanation_is_cut_to_the_columns_length(world):
    account = await triage_account(world.conn)
    long = {**TRIAGE, "explanation": "x" * 6000}
    assert (
        await runner_for(Model(lambda n, info: long)).execute(triage_run(validator(), account, world.finding_a))
    ).status == runs.SUCCEEDED
    [row] = await triage_rows(world.conn, world.finding_a)
    assert len(row["explanation"]) <= 5000


async def test_a_finding_without_a_summary_is_not_triaged_without_a_model_call(world):
    account = await triage_account(world.conn)
    bare = await add_finding(world.conn, world.file_a, summary=None)
    model = Model(lambda n, info: TRIAGE)
    outcome = await runner_for(model).execute(triage_run(validator(), account, bare))
    assert (outcome.status, model.calls) == (runs.SKIPPED, 0)
    assert outcome.tool_calls[0]["value"] == "not_triaged"
    [row] = await triage_rows(world.conn, bare)
    assert (row["value"], row["explanation"], row["confidence"], row["true_positive_context"]) == (
        "not_triaged",
        "No summary available",
        0.0,
        None,
    )


@setup
async def add_triage(conn, finding_id: int, value: str, *, automated=True, action_agent: str | None | bool = False):
    action_id = None
    if action_agent is not False:
        cur = await conn.execute(
            "INSERT INTO mcp_actions (tool_name, arguments, summary, user_id, username, principal_kind, "
            "credential_kind, project_id, policy, status, agent_name) VALUES ('triage_finding', '{}', 's', %s, 'u', "
            "'user', 'api', %s, 'auto', 'executed', %s) RETURNING id",
            (uuid4(), PROJECT_A, action_agent),
        )
        action_id = (await cur.fetchone())[0]
    await conn.execute(
        "INSERT INTO findings_triage_history (finding_id, username, value, explanation, automated, action_id) "
        "VALUES (%s, 'agents-test-earlier', %s, 'e', %s, %s)",
        (finding_id, value, automated, action_id),
    )


async def test_the_files_consensus_decides_without_a_model_call(world):
    account = await triage_account(world.conn)
    for _ in range(3):
        await add_triage(world.conn, await add_finding(world.conn, world.file_a), "false_positive")
    model = Model(lambda n, info: TRIAGE)
    outcome = await runner_for(model).execute(triage_run(validator(), account, world.finding_a))
    assert (outcome.status, model.calls) == (runs.SKIPPED, 0)
    [row] = await triage_rows(world.conn, world.finding_a)
    assert (row["value"], row["confidence"]) == ("false_positive", 1.0)
    assert row["explanation"] == "Determined by existing false positive consensus for this file (3 findings)"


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


async def test_consensus_reads_each_findings_latest_triage(world):
    """Newest by time, then by id: deterministic."""
    account = await triage_account(world.conn)
    for _ in range(3):
        other = await add_finding(world.conn, world.file_a)
        await add_triage(world.conn, other, "true_positive")
        await add_triage(world.conn, other, "false_positive")  # same timestamp is possible: the later id wins
    outcome = await runner_for(Model(lambda n, info: TRIAGE)).execute(triage_run(validator(), account, world.finding_a))
    assert outcome.status == runs.SKIPPED
    [row] = await triage_rows(world.conn, world.finding_a)
    assert row["value"] == "false_positive"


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


async def test_a_refused_triage_writes_nothing(world):
    """The account lost the finding's project: it may not touch the finding at all."""
    account = await triage_account(world.conn, projects=(PROJECT_B,))
    defn = validator()
    await store_builtin(world.conn, defn)
    run_id = await queue_triage(world.conn, defn, account, world.finding_a)
    model = Model(lambda n, info: TRIAGE)
    await run_through_worker(runner_for(model))
    cur = await world.conn.execute("SELECT status, error_kind FROM agent_runs WHERE id = %s", (run_id,))
    assert tuple(await cur.fetchone()) == ("failed", "internal")
    assert model.calls == 0 and await triage_rows(world.conn, world.finding_a) == []


async def test_a_queued_triage_lands_its_row_in_the_findings_project(world):
    account = await triage_account(world.conn)
    defn = validator()
    await store_builtin(world.conn, defn)
    run_id = await queue_triage(world.conn, defn, account, world.finding_b, project_id=PROJECT_B)
    await run_through_worker(runner_for(Model(lambda n, info: TRIAGE)))
    cur = await world.conn.execute("SELECT status, error FROM agent_runs WHERE id = %s", (run_id,))
    assert tuple(await cur.fetchone()) == ("succeeded", None)
    cur = await world.conn.execute(
        "SELECT finding_id, project_id, value, username FROM findings_triage_history WHERE automated"
    )
    assert [tuple(r) for r in await cur.fetchall()] == [
        (world.finding_b, PROJECT_B, "true_positive", "agents-test-triager")
    ]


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


async def test_the_summarizer_writes_todays_transform_and_replaces_its_earlier_one(world, text, storage):
    defn = SEEDS["text-summarizer"]
    run = claimed(defn, principal_user_id=world.alice, project_id=PROJECT_A, object_id=world.file_a)
    model = Model(lambda n, info: {"summary": "# Summary one"})
    assert (await runner_for(model, storage).execute(run)).status == runs.SUCCEEDED
    assert model.prompts()[0].startswith("Please summarize this text:\n\n")
    [(kind, first, metadata, module)] = await transforms(world.conn, world.file_a)
    assert (kind, module) == ("text_summary", "agents:text-summarizer:text_summary")
    assert metadata == {
        "file_name": "text_summary.md",
        "display_type_in_dashboard": "markdown",
        "display_title": "Text Summary",
        "default_display": True,
    }
    assert storage.objects[first] == b"# Summary one"
    assert storage.projects[first] == PROJECT_A  # stored in the run's project
    cur = await world.conn.execute("SELECT project_id FROM transforms WHERE object_id = %s", (world.file_a,))
    assert await cur.fetchone() == (PROJECT_A,)

    await runner_for(Model(lambda n, info: {"summary": "# Summary two"}), storage).execute(run)
    [(_, second, _, _)] = await transforms(world.conn, world.file_a)  # one, not two
    assert storage.objects[second] == b"# Summary two" and storage.deleted == [first]
    assert storage.projects[second] == PROJECT_A and storage.deleted_in == [PROJECT_A]


async def test_a_run_in_another_project_stores_its_transform_there_and_is_told_that_projects_name(world, text, storage):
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
    [(_, oid, _, _)] = await transforms(world.conn, world.file_b)
    assert storage.projects == {oid: PROJECT_B} and await transforms(world.conn, world.file_a) == []


async def test_a_long_text_is_summarized_piece_by_piece_then_combined(world, text, storage):
    text["text"] = "word " * 500
    defn = SEEDS["text-summarizer"].model_copy(update={"chunking": Chunking(mode="map_reduce", chunk_chars=1000)})
    model = Model(lambda n, info: {"summary": f"part {n}"})
    outcome = await runner_for(model, storage).execute(
        claimed(defn, principal_user_id=world.alice, project_id=PROJECT_A, object_id=world.file_a)
    )
    assert outcome.status == runs.SUCCEEDED and model.calls == 4  # three pieces and the combine call
    [(_, oid, _, _)] = await transforms(world.conn, world.file_a)
    assert storage.objects[oid] == b"part 4"


@pytest.mark.parametrize("agent", ["text-summarizer", "translator", "credential-analyzer"])
async def test_a_file_without_text_is_skipped_without_a_call(world, text, storage, agent):
    text["text"] = ""
    model = Model()
    outcome = await runner_for(model, storage).execute(
        claimed(SEEDS[agent], principal_user_id=world.alice, project_id=PROJECT_A, object_id=world.file_a)
    )
    assert (outcome.status, model.calls, await transforms(world.conn, world.file_a)) == (runs.SKIPPED, 0, [])


@pytest.mark.parametrize("agent", ["text-summarizer", "translator", "credential-analyzer"])
async def test_storage_down_is_transient_not_no_text(world, text, storage, agent):
    text["text"] = task_io.TextUnavailable("s3 down")
    model = Model()
    outcome = await runner_for(model, storage).execute(
        claimed(SEEDS[agent], principal_user_id=world.alice, project_id=PROJECT_A, object_id=world.file_a)
    )
    assert (outcome.status, outcome.error_kind, model.calls) == (runs.FAILED, limits.TRANSIENT, 0)


@pytest.mark.parametrize("agent", ["text-summarizer", "translator", "credential-analyzer", "report-synthesizer"])
async def test_a_model_that_is_unavailable_or_answers_malformed_writes_nothing(world, text, storage, agent):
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
    assert await transforms(world.conn, world.file_a) == [] and storage.objects == {}


# --- translator ---


async def test_the_translator_writes_one_transform_per_language(world, text, storage):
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
    rows = await transforms(world.conn, world.file_a)
    by_module = {module: (kind, metadata, storage.objects[oid]) for kind, oid, metadata, module in rows}
    assert by_module == {
        "agents:translator:text_translation:german": (
            "text_translation",
            {
                "file_name": "translation_german.md",
                "display_type_in_dashboard": "markdown",
                "display_title": "Translation (German)",
                "default_display": True,
            },
            b"text 3",  # the second German translation replaced the first
        ),
        "agents:translator:text_translation:brazilian_portuguese": (
            "text_translation",
            {
                "file_name": "translation_brazilian_portuguese.md",
                "display_type_in_dashboard": "markdown",
                "display_title": "Translation (Brazilian Portuguese)",
                "default_display": True,
            },
            b"text 2",
        ),
    }


async def test_a_long_text_is_translated_piece_by_piece_in_order(world, text, storage):
    text["text"] = "word " * 500
    defn = SEEDS["translator"].model_copy(update={"chunking": Chunking(mode="map", chunk_chars=1000)})
    model = Model(lambda n, info: {"translated_text": f"[{n}]"})
    await runner_for(model, storage).execute(
        claimed(defn, principal_user_id=world.alice, project_id=PROJECT_A, object_id=world.file_a)
    )
    [(_, oid, metadata, _)] = await transforms(world.conn, world.file_a)
    assert model.calls == 3 and storage.objects[oid].decode().split() == ["[1]", "[2]", "[3]"]
    assert metadata["display_title"] == "Translation (English)"  # the default language


# --- credential-analyzer ---


async def llm_findings(conn, object_id):
    cur = await conn.execute(
        "SELECT category, finding_name, origin_type, origin_name, severity, raw_data, data FROM findings "
        "WHERE object_id = %s AND finding_name = 'llm_extracted_credentials'",
        (object_id,),
    )
    return await cur.fetchall()


async def test_the_credential_analyzer_writes_todays_transform_and_finding(world, text, storage):
    found = {"credentials": [{"credential": "hunter2", "context": "password=hunter2"}]}
    model = Model(lambda n, info: found)
    run = claimed(
        SEEDS["credential-analyzer"], principal_user_id=world.alice, project_id=PROJECT_A, object_id=world.file_a
    )
    try:
        assert (await runner_for(model, storage).execute(run)).status == runs.SUCCEEDED
        assert model.prompts()[0].startswith("Document:\n\n")
        [(kind, oid, metadata, module)] = await transforms(world.conn, world.file_a)
        assert (kind, module) == ("llm_extracted_credentials", "agents:credential-analyzer:llm_extracted_credentials")
        assert metadata["file_name"] == "extracted_credentials.md"
        assert metadata["display_title"] == "LLM-Extracted Credentials"
        report = storage.objects[oid].decode()
        assert report == builtin.credentials_to_markdown(
            [builtin.CredentialWithContext(credential="hunter2", context="password=hunter2")]
        )
        assert storage.projects == {oid: PROJECT_A}
        [finding] = await llm_findings(world.conn, world.file_a)
        cur = await world.conn.execute(
            "SELECT project_id FROM findings WHERE object_id = %s AND finding_name = 'llm_extracted_credentials'",
            (world.file_a,),
        )
        assert await cur.fetchone() == (PROJECT_A,)  # the finding is the run's project's
        assert finding[:5] == ("credential", "llm_extracted_credentials", "ai_agent", "credential_analyzer", 8)
        assert finding[5] == found
        assert finding[6] == [{"type": "finding_summary", "object_id": None, "metadata": {"summary": report}}]
        # Already claimed for alerting: a re-enrichment of the file must not alert it again (its triage alerts it)
        cur = await world.conn.execute(
            "SELECT alerted_at IS NOT NULL FROM findings WHERE object_id = %s AND finding_name = 'llm_extracted_credentials'",
            (world.file_a,),
        )
        assert await cur.fetchone() == (True,)

        # Again: the transform is replaced, and the same finding is not added twice
        await runner_for(model, storage).execute(run)
        assert len(await transforms(world.conn, world.file_a)) == 1
        assert len(await llm_findings(world.conn, world.file_a)) == 1
    finally:
        await sql(world.conn, "DELETE FROM findings WHERE origin_name = 'credential_analyzer'")


async def test_no_credentials_writes_the_report_and_no_finding(world, text, storage):
    run = claimed(
        SEEDS["credential-analyzer"], principal_user_id=world.alice, project_id=PROJECT_A, object_id=world.file_a
    )
    await runner_for(Model(lambda n, info: {"credentials": []}), storage).execute(run)
    [(_, oid, _, _)] = await transforms(world.conn, world.file_a)
    assert b"No credentials found" in storage.objects[oid]
    assert await llm_findings(world.conn, world.file_a) == []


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


async def test_the_runtime_seeds_starts_runs_and_stops(world, text, storage):
    model = Model(lambda n, info: {"summary": "s"})
    rt = build_runtime(
        settings(),
        SERVICE_DSN or "",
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
