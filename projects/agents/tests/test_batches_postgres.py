"""Batch runs (plan §7.1, §11, §13) against a real Postgres with two projects (pg_support.py says how to run them): the
selection as the starter in one project (where they hold the agent's permissions), the preview and its worst-case
spend, create, skipping what is done, the size cap, pacing under the claim, the computed status, cancel, a closed
project, and who sees which batch."""

from contextlib import contextmanager
from types import SimpleNamespace
from uuid import UUID, uuid4

import agents.main as agents_main
import psycopg
import pytest
import pytest_asyncio
from agents import batches, definitions, limits, runs
from agents.dispatcher import Dispatcher
from agents.worker import RunOutcome, Worker
from common.auth.principal import Principal
from fastapi import Request
from fastapi.testclient import TestClient
from pg_support import (
    PROJECT_A,
    PROJECT_B,
    SERVICE_DSN,
    add_finding,
    add_user,
    close_project,
    connect,
    definition,
    needs_postgres,
    principal,
    reset,
    settings,
    setup,
    sql,
    store_definition,
)
from psycopg.types.json import Jsonb

pytestmark = [needs_postgres, pytest.mark.asyncio]

RUN, TRIAGE = "assistants:RunAnalysis", "assistants:RunTriage"
FILE_AGENT, FINDING_AGENT = "file-notes", "finding-notes"
# The projects each person of the world holds their permissions in
MEMBER_OF = {"alice": (PROJECT_A,), "bob": (PROJECT_A, PROJECT_B), "carol": (PROJECT_A, PROJECT_B)}


def who(
    user_id: UUID,
    name: str,
    *permissions: str,
    projects: tuple[UUID, ...] | None = None,
    token_project_ids: tuple[UUID, ...] | None = None,
    active_project_id: UUID | None = PROJECT_A,
) -> Principal:
    """NAME's request: every tool permission (or PERMISSIONS) in each of their projects (or PROJECTS)."""
    return principal(
        user_id,
        name,
        projects=MEMBER_OF[name] if projects is None else projects,
        permissions=permissions or None,
        token_project_ids=token_project_ids,
        active_project_id=active_project_id,
    )


@setup
async def add_file(
    conn,
    project_id: UUID,
    path: str = "/data/a.txt",
    *,
    source: str = "agents-test-host1",
    extension: str | None = ".txt",
    mime_type: str = "text/plain",
    tags: tuple[str, ...] = (),
) -> UUID:
    object_id = uuid4()
    await conn.execute(
        "INSERT INTO files_enriched (object_id, agent_id, source, project_id, timestamp, path, file_name, "
        "extension, size, magic_type, mime_type, is_plaintext, is_container, hashes, file_tags) VALUES "
        "(%s, 'agent', %s, %s, now(), %s, %s, %s, 1, 'text', %s, true, false, '{}', %s)",
        (object_id, source, project_id, path, path.rsplit("/", 1)[-1], extension, mime_type, list(tags)),
    )
    return object_id


@pytest_asyncio.fixture
async def world(monkeypatch):
    """Two projects; alice in A, bob in A and B, carol everywhere; files and findings in each project; a file agent and
    a finding agent (no writes); the built-ins seeded; the routes reading this database; LiteLLM prices mocked."""
    async with connect() as conn:
        await reset(conn)
        seeds = definitions.load_seed_files()
        await definitions.seed_builtins(conn, seeds)
        await store_definition(
            conn, definition(FILE_AGENT, input_kind="object_id", prompt_template="{content}", model="cheap")
        )
        await store_definition(conn, definition(FINDING_AGENT, input_kind="finding_id"))
        users = {
            "alice": await add_user(conn, "alice", projects=(PROJECT_A,)),
            "bob": await add_user(conn, "bob", projects=(PROJECT_A, PROJECT_B)),
            "carol": await add_user(conn, "carol", everywhere=True),
        }
        files_a = [
            await add_file(conn, PROJECT_A, "/c/users/x/notes.txt", tags=("interesting",)),
            await add_file(conn, PROJECT_A, "/c/users/x/keys.TXT", extension=".TXT"),
            await add_file(conn, PROJECT_A, "/c/windows/setup.xml", extension=".xml", mime_type="text/xml"),
            await add_file(conn, PROJECT_A, "/d/other.txt", source="agents-test-host2"),
        ]
        files_b = [await add_file(conn, PROJECT_B, "/c/users/y/notes.txt"), await add_file(conn, PROJECT_B, "/b.txt")]
        findings_a = [
            await add_finding(conn, files_a[0], category="credential", severity=8),
            await add_finding(conn, files_a[1], category="pii", severity=3),
            await add_finding(conn, files_a[1], category="credential", severity=5, triaged=True),
        ]
        findings_b = [await add_finding(conn, files_b[0], category="credential", severity=9)]
        cfg = settings()
        monkeypatch.setattr(agents_main, "_connect", connect)
        monkeypatch.setattr(agents_main, "get_postgres_connection_str", lambda: SERVICE_DSN)
        monkeypatch.setattr(
            agents_main,
            "runtime",
            SimpleNamespace(settings=cfg, seeds=seeds, dispatcher=Dispatcher(connect, cfg), keys=None),
        )
        prices: list[str] = []

        async def price(model: str) -> batches.Price:
            prices.append(model)
            return batches.Price(0.000002)

        monkeypatch.setattr(agents_main, "_model_price", price)
        yield SimpleNamespace(
            conn=conn,
            cfg=cfg,
            files_a=files_a,
            files_b=files_b,
            findings_a=findings_a,
            findings_b=findings_b,
            prices=prices,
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


def start(principal: Principal, agent: str = FILE_AGENT, **body):
    with as_caller(principal) as client:
        return client.post(f"/agents/{agent}/batches", json=body)


async def counts(conn) -> tuple[int, int]:
    cur = await conn.execute("SELECT (SELECT count(*) FROM agent_runs), (SELECT count(*) FROM agent_batches)")
    row = await cur.fetchone()
    return row[0], row[1]


async def batch_runs(conn, batch_id) -> list[tuple]:
    cur = await conn.execute(
        "SELECT object_id, finding_id, trigger_type, trigger_key, priority, started_by, principal_user_id, "
        "token_project_ids, project_id, status, input FROM agent_runs WHERE batch_id = %s ORDER BY trigger_key",
        (batch_id,),
    )
    return await cur.fetchall()


async def succeed(run):
    return RunOutcome(runs.SUCCEEDED, output={})


def worker(cfg=None, **values) -> Worker:
    return Worker(connect, succeed, cfg or settings(**values), tick_seconds=3600)


# --- the selection: as the starter, in one project --------------------------------------------------------


async def test_a_file_batch_runs_as_the_starter_in_their_active_project(world):
    caller = who(world.bob, "bob", active_project_id=PROJECT_A)
    response = start(caller, selection={}, input={"target_language": "German"})
    assert response.status_code == 201, response.text
    body = response.json()
    assert (body["total"], body["matched"], body["skipped_done"], body["not_visible"]) == (4, 4, 0, 0)
    assert body["project_id"] == str(PROJECT_A) and body["status"] == "running"
    rows = await batch_runs(world.conn, UUID(body["batch_id"]))
    assert {r[0] for r in rows} == set(world.files_a)  # nothing of B's, though bob is in B too
    for row in rows:
        object_id, finding_id, trigger_type, key, priority = row[:5]
        assert finding_id is None and trigger_type == "batch" and priority == runs.PRIORITY_BATCH
        assert key == f"batch:{body['batch_id']}:{object_id}"
        assert row[5:10] == ("agents-test-bob", world.bob, None, PROJECT_A, "queued")
        assert row[10] == {"target_language": "German"}
    cur = await world.conn.execute(
        "SELECT agent_name, started_by, principal_user_id, token_project_ids, project_id, selection, total, status "
        "FROM agent_batches WHERE id = %s",
        (UUID(body["batch_id"]),),
    )
    assert await cur.fetchone() == (
        FILE_AGENT,
        "agents-test-bob",
        world.bob,
        None,
        PROJECT_A,
        {"rerun": False},
        4,
        "running",
    )
    # In B, only B's
    response = start(who(world.bob, "bob", active_project_id=PROJECT_B), selection={})
    assert response.json()["total"] == 2


@pytest.mark.parametrize(
    ("selection", "picks"),
    [
        ({"source": "agents-test-host2"}, [3]),
        ({"path_prefix": "/c/users/"}, [0, 1]),
        ({"extensions": ["txt"]}, [0, 1, 3]),  # without the dot, any case
        ({"extensions": [".XML"]}, [2]),
        ({"mime_types": ["TEXT/XML"]}, [2]),
        ({"tags": ["interesting", "other"]}, [0]),
        ({"has_findings": True}, [0, 1]),
        ({"has_findings": False}, [2, 3]),
        ({"path_prefix": "/c/", "extensions": ["txt"], "has_findings": True}, [0, 1]),
        ({"path_prefix": "/nowhere"}, []),
    ],
)
async def test_file_selection_uses_the_file_trigger_words(world, selection, picks):
    with as_caller(who(world.alice, "alice")) as client:
        response = client.post(f"/agents/{FILE_AGENT}/batches", json={"selection": selection, "dry_run": True})
    assert response.status_code == 200, response.text
    assert response.json()["matched"] == len(picks)
    if picks:
        created = start(who(world.alice, "alice"), selection=selection).json()
        rows = await batch_runs(world.conn, UUID(created["batch_id"]))
        assert {r[0] for r in rows} == {world.files_a[i] for i in picks}


@pytest.mark.parametrize(
    ("selection", "picks"),
    [
        ({}, [0, 1, 2]),
        ({"categories": ["credential"]}, [0, 2]),
        ({"min_severity": 5}, [0, 2]),
        ({"untriaged_only": True}, [0, 1]),
        ({"triage_values": ["true_positive"]}, [2]),
        ({"categories": ["credential"], "untriaged_only": True}, [0]),
        ({"source": "agents-test-nowhere"}, []),
    ],
)
async def test_finding_selection_uses_the_finding_trigger_words(world, selection, picks):
    preview = start(who(world.bob, "bob"), FINDING_AGENT, selection=selection, dry_run=True)
    assert preview.status_code == 200, preview.text
    assert preview.json()["matched"] == len(picks)
    if picks:
        created = start(who(world.bob, "bob"), FINDING_AGENT, selection=selection).json()
        rows = await batch_runs(world.conn, UUID(created["batch_id"]))
        assert sorted(r[1] for r in rows) == sorted(world.findings_a[i] for i in picks)
        assert all(r[10] == {"finding_id": r[1]} and r[0] is None for r in rows)


async def test_explicit_ids_from_another_project_or_unseen_are_left_out_and_counted(world):
    alice = who(world.alice, "alice")
    ids = [str(world.files_a[0]), str(world.files_a[0]), str(world.files_b[0]), str(uuid4())]
    preview = start(alice, selection={"object_ids": ids}, dry_run=True).json()
    assert (preview["matched"], preview["not_visible"], preview["would_create"]) == (1, 2, 1)
    created = start(alice, selection={"object_ids": ids}).json()
    assert created["total"] == 1 and created["not_visible"] == 2
    assert [r[0] for r in await batch_runs(world.conn, UUID(created["batch_id"]))] == [world.files_a[0]]
    # bob sees B, but his active project is A: B's file is left out for him too
    bob = start(who(world.bob, "bob"), selection={"object_ids": [str(world.files_b[0])]}, dry_run=True).json()
    assert (bob["matched"], bob["not_visible"]) == (0, 1)
    # Findings the same way
    finding_ids = [world.findings_a[0], world.findings_b[0]]
    found = start(alice, FINDING_AGENT, selection={"finding_ids": finding_ids}, dry_run=True).json()
    assert (found["matched"], found["not_visible"]) == (1, 1)


async def test_the_batch_works_in_one_project_where_the_caller_holds_the_permissions(world):
    before = await counts(world.conn)
    # carol may run the agent in two projects and names neither
    response = start(who(world.carol, "carol", active_project_id=None), selection={})
    assert response.status_code == 422 and "name the project" in response.json()["detail"]
    # alice holds nothing in B
    assert start(who(world.alice, "alice", active_project_id=PROJECT_B), selection={}).status_code == 403
    # bob's token is limited to A: B is outside it, though he may run the agent there
    limited = who(world.bob, "bob", token_project_ids=(PROJECT_A,), active_project_id=PROJECT_B)
    assert start(limited, selection={}).status_code == 403
    assert start(limited, selection={}, dry_run=True).status_code == 403
    assert await counts(world.conn) == before
    # Inside it, the batch and its runs keep the token's limit
    inside = start(who(world.bob, "bob", token_project_ids=(PROJECT_A,), active_project_id=PROJECT_A), selection={})
    assert inside.status_code == 201
    batch_id = UUID(inside.json()["batch_id"])
    assert {tuple(r[7]) for r in await batch_runs(world.conn, batch_id)} == {(PROJECT_A,)}
    cur = await world.conn.execute("SELECT token_project_ids, project_id FROM agent_batches WHERE id = %s", (batch_id,))
    assert await cur.fetchone() == ([PROJECT_A], PROJECT_A)
    # With no project named, the one project where the caller may run the agent: alice's A; bob's B through a token
    # limited to it
    alone = start(who(world.alice, "alice", active_project_id=None), selection={"extensions": ["xml"]})
    assert alone.status_code == 201 and alone.json()["project_id"] == str(PROJECT_A)
    through = start(who(world.bob, "bob", token_project_ids=(PROJECT_B,), active_project_id=None), selection={})
    assert through.status_code == 201 and (through.json()["project_id"], through.json()["total"]) == (str(PROJECT_B), 2)


async def test_permissions_held_in_another_project_do_not_count(world):
    """The agent's run permission, and the one that opens its items, are needed in the batch's own project."""
    everything = principal(world.bob, "bob").project_permissions[PROJECT_A]
    for missing, agent in ((RUN, FILE_AGENT), ("files:View", FILE_AGENT), ("findings:View", FINDING_AGENT)):
        split = principal(
            world.bob,
            "bob",
            project_permissions={PROJECT_A: everything - {missing}, PROJECT_B: everything},
            active_project_id=PROJECT_A,
        )
        for dry_run in (True, False):
            response = start(split, agent, selection={}, dry_run=dry_run)
            assert response.status_code == 403 and missing in response.json()["detail"], (missing, response.text)
    assert await counts(world.conn) == (0, 0)
    # In B, where he holds them all, it starts
    assert start(who(world.bob, "bob", active_project_id=PROJECT_B), selection={}).status_code == 201


@pytest.mark.parametrize(("kind", "template"), [("text", "{text}"), ("source", "{source}"), ("report_data", "")])
async def test_agents_that_take_neither_a_file_nor_a_finding_cannot_be_batched(world, kind, template):
    await store_definition(
        world.conn, definition(f"takes-{kind.replace('_', '-')}", input_kind=kind, prompt_template=template)
    )
    response = start(who(world.alice, "alice"), f"takes-{kind.replace('_', '-')}", selection={}, dry_run=True)
    assert response.status_code == 422 and "can run as a batch" in response.json()["detail"]
    assert await counts(world.conn) == (0, 0)


@pytest.mark.parametrize(
    ("agent", "body", "says"),
    [
        (FILE_AGENT, {"selection": {"object_ids": [str(uuid4())], "source": "x"}}, "leave out source"),
        (FILE_AGENT, {"selection": {"categories": ["pii"]}}, "selection.categories"),
        (FILE_AGENT, {"selection": {"object_ids": []}}, "selection.object_ids"),
        (FILE_AGENT, {"selection": {"object_ids": ["nope"]}}, "selection.object_ids"),
        (FINDING_AGENT, {"selection": {"min_severity": 11}}, "selection.min_severity"),
        (FINDING_AGENT, {"selection": {"triage_values": ["maybe"]}}, "selection.triage_values"),
        (FINDING_AGENT, {"selection": {}, "input": {"target_language": "German"}}, "takes nothing"),
        (FILE_AGENT, {"selection": {}, "input": {"object_id": str(uuid4())}}, "not object_id"),
    ],
)
async def test_a_bad_selection_or_input_is_refused(world, agent, body, says):
    response = start(who(world.alice, "alice"), agent, **body)
    assert response.status_code == 422 and says in str(response.json()["detail"])
    assert await counts(world.conn) == (0, 0)


async def test_unknown_request_fields_are_refused(world):
    with as_caller(who(world.alice, "alice")) as client:
        assert client.post(f"/agents/{FILE_AGENT}/batches", json={"selection": {}, "wait": 1}).status_code == 422


# --- refusals before anything is created -------------------------------------------------------------------------


async def test_the_up_front_refusal_and_the_disabled_check_create_nothing(world):
    # text-summarizer writes a transform as the caller: without files:AddTransform, refused, naming it
    reader = who(world.alice, "alice", RUN, "files:View")
    response = start(reader, "text-summarizer", selection={})
    assert response.status_code == 403 and "files:AddTransform" in response.json()["detail"]
    assert start(reader, "text-summarizer", selection={}, dry_run=True).status_code == 403
    # An agent's own run_permission
    assert start(reader, selection={}, dry_run=True).status_code == 200
    await world.conn.execute("UPDATE agent_definitions SET run_permission = %s WHERE name = %s", (TRIAGE, FILE_AGENT))
    response = start(reader, selection={})
    assert response.status_code == 403 and TRIAGE in response.json()["detail"]
    await world.conn.execute(
        "UPDATE agent_definitions SET run_permission = %s, enabled = false WHERE name = %s", (RUN, FILE_AGENT)
    )
    assert start(who(world.alice, "alice"), selection={}).status_code == 409
    assert start(who(world.alice, "alice"), "no-such-agent", selection={}).status_code == 404
    assert await counts(world.conn) == (0, 0)
    # With the permission, the summarizer batches
    assert start(who(world.alice, "alice"), "text-summarizer", selection={}).status_code == 201


# --- preview, create, done items, the cap, repeats ---------------------------------------------------------------


async def test_the_preview_count_is_what_create_makes_and_writes_nothing(world):
    alice = who(world.alice, "alice")
    for agent, selection in ((FILE_AGENT, {"extensions": ["txt"]}), (FINDING_AGENT, {"categories": ["credential"]})):
        preview = start(alice, agent, selection=selection, dry_run=True)
        assert preview.status_code == 200
        body = preview.json()
        assert body["dry_run"] is True and body["over_limit"] is False and body["max_batch_size"] == 1000
        before = await counts(world.conn)
        created = start(alice, agent, selection=selection).json()
        assert created["total"] == body["would_create"] > 0
        runs_after, batches_after = await counts(world.conn)
        assert (runs_after - before[0], batches_after - before[1]) == (body["would_create"], 1)


async def test_the_preview_prices_the_worst_case_from_litellm(world, monkeypatch):
    body = start(who(world.alice, "alice"), selection={}, dry_run=True).json()
    tokens = world.cfg.agent_max_total_tokens
    assert body["worst_case"] == {
        "model": "cheap",
        "tokens_per_run": tokens,
        "tokens": 4 * tokens,
        "price_per_token": 0.000002,
        "price": pytest.approx(4 * tokens * 0.000002),
        "currency": "USD",
        "price_unavailable": None,
    }
    assert world.prices == ["cheap"]
    # The agent's own limit counts
    await world.conn.execute(
        "UPDATE agent_definitions SET limits = %s WHERE name = %s", (Jsonb({"max_total_tokens": 5000}), FILE_AGENT)
    )
    assert start(who(world.alice, "alice"), selection={}, dry_run=True).json()["worst_case"]["tokens"] == 20000

    async def unknown(model):
        return batches.Price(
            None, "LiteLLM's model prices need its admin key (LITELLM_ADMIN_KEY), which is not configured"
        )

    monkeypatch.setattr(agents_main, "_model_price", unknown)
    response = start(who(world.alice, "alice"), selection={}, dry_run=True)
    assert response.status_code == 200
    worst = response.json()["worst_case"]
    assert worst["tokens"] == 20000 and worst["price"] is None and "admin key" in worst["price_unavailable"]
    # Nothing to run: no lookup, nothing to pay
    world.prices.clear()
    monkeypatch.setattr(agents_main, "_model_price", lambda model: pytest.fail("looked up"))
    worst = start(who(world.alice, "alice"), selection={"path_prefix": "/x"}, dry_run=True).json()["worst_case"]
    assert (worst["tokens"], worst["price"]) == (0, 0.0)


async def test_items_with_a_succeeded_run_are_skipped_unless_rerun(world):
    alice = who(world.alice, "alice")
    defn = await definitions.load(world.conn, FILE_AGENT)
    for object_id, status in ((world.files_a[0], "succeeded"), (world.files_a[1], "failed")):
        created = await runs.create_run(
            world.conn,
            defn,
            world.cfg,
            started_by="x",
            principal_user_id=world.alice,
            token_project_ids=None,
            project_id=PROJECT_A,
            input={},
            object_id=object_id,
        )
        await world.conn.execute("UPDATE agent_runs SET status = %s WHERE id = %s", (status, created.run_id))
    preview = start(alice, selection={}, dry_run=True).json()
    assert (preview["matched"], preview["skipped_done"], preview["would_create"]) == (4, 1, 3)
    created = start(alice, selection={}).json()
    assert created["total"] == 3
    assert world.files_a[0] not in {r[0] for r in await batch_runs(world.conn, UUID(created["batch_id"]))}
    rerun = start(alice, selection={}, rerun=True, dry_run=True).json()
    assert (rerun["skipped_done"], rerun["would_create"]) == (0, 4)
    created = start(alice, selection={}, rerun=True).json()
    assert created["total"] == 4
    cur = await world.conn.execute("SELECT selection FROM agent_batches WHERE id = %s", (UUID(created["batch_id"]),))
    assert (await cur.fetchone())[0] == {"rerun": True}


async def test_over_the_size_cap_is_refused_and_creates_nothing(world, monkeypatch):
    agents_main.runtime.settings = settings(agent_max_batch_size=3)
    alice = who(world.alice, "alice")
    preview = start(alice, selection={}, dry_run=True).json()
    assert (preview["would_create"], preview["max_batch_size"], preview["over_limit"]) == (4, 3, True)
    response = start(alice, selection={})
    assert response.status_code == 422
    body = response.json()
    assert "AGENT_MAX_BATCH_SIZE" in body["detail"] and body["would_create"] == 4 and body["over_limit"] is True
    assert await counts(world.conn) == (0, 0)
    # Narrowed under the cap, it goes
    assert start(alice, selection={"extensions": ["txt"]}).json()["total"] == 3


async def test_nothing_to_run_is_refused(world):
    response = start(who(world.alice, "alice"), selection={"path_prefix": "/nowhere"})
    assert response.status_code == 422 and "Nothing to run" in response.json()["detail"]
    assert response.json()["would_create"] == 0
    assert await counts(world.conn) == (0, 0)


async def test_the_same_request_twice_makes_two_batches_and_an_item_once_in_each(world):
    alice = who(world.alice, "alice")
    ids = [str(world.files_a[0])] * 3 + [str(world.files_a[1])]
    first = start(alice, selection={"object_ids": ids}).json()
    second = start(alice, selection={"object_ids": ids}).json()
    assert first["batch_id"] != second["batch_id"] and first["total"] == second["total"] == 2
    for batch in (first, second):
        rows = await batch_runs(world.conn, UUID(batch["batch_id"]))
        assert sorted(r[0] for r in rows) == sorted(world.files_a[:2])
    cur = await world.conn.execute(
        "SELECT batch_id, object_id, count(*) FROM agent_runs GROUP BY batch_id, object_id HAVING count(*) > 1"
    )
    assert await cur.fetchall() == []


# --- pace -------------------------------------------------------------------------------------------------------


async def test_batch_runs_stay_under_max_concurrent_runs(world):
    await world.conn.execute(
        "UPDATE agent_definitions SET limits = %s WHERE name = %s", (Jsonb({"max_concurrent_runs": 2}), FILE_AGENT)
    )
    assert start(who(world.alice, "alice"), selection={}).json()["total"] == 4
    w = worker()
    async with connect() as c:
        assert len(await w.claim(c, 10)) == 2
        assert await w.claim(c, 10) == []
    cur = await world.conn.execute("SELECT count(*) FROM agent_runs WHERE status = 'running'")
    assert (await cur.fetchone())[0] == 2


async def test_a_batch_of_a_thousand_does_not_starve_triage(world):
    """Priority orders the claim: a triggered run queued after a full batch is claimed first, of the same agent and
    of another agent."""
    await sql(
        world.conn,
        "INSERT INTO files_enriched (object_id, agent_id, source, project_id, timestamp, path, file_name, "
        "extension, size, magic_type, mime_type, is_plaintext, is_container, hashes) "
        "SELECT gen_random_uuid(), 'agent', 'agents-test-bulk', %s, now(), '/bulk/' || i, 'f' || i, '.bin', 1, "
        "'data', 'application/octet-stream', false, false, '{}' FROM generate_series(1, 996) i",
        (PROJECT_A,),
    )
    created = start(who(world.alice, "alice"), selection={}).json()
    assert created["total"] == 1000
    validator = await definitions.load(world.conn, "finding-validator")
    triage = await runs.create_run(
        world.conn,
        validator,
        world.cfg,
        started_by="trigger",
        principal_user_id=world.carol,
        token_project_ids=None,
        project_id=PROJECT_A,
        input={"finding_id": world.findings_a[0]},
        finding_id=world.findings_a[0],
        trigger_type="finding",
        trigger_key=f"finding:{world.findings_a[0]}",
    )
    file_agent = await definitions.load(world.conn, FILE_AGENT)
    same_agent = await runs.create_run(
        world.conn,
        file_agent,
        world.cfg,
        started_by="trigger",
        principal_user_id=world.carol,
        token_project_ids=None,
        project_id=PROJECT_A,
        input={},
        object_id=world.files_a[0],
        trigger_type="file",
        trigger_key=f"file:{world.files_a[0]}",
    )
    async with connect() as c:
        claimed = await worker().claim(c, 2)
    assert {run.id for run in claimed} == {triage.run_id, same_agent.run_id}


async def test_the_hourly_cap_ignores_batch_runs(world):
    await world.conn.execute(
        "UPDATE agent_definitions SET limits = %s WHERE name = %s", (Jsonb({"max_runs_per_hour": 2}), FINDING_AGENT)
    )
    assert start(who(world.alice, "alice"), FINDING_AGENT, selection={}).json()["total"] == 3
    defn = await definitions.load(world.conn, FINDING_AGENT)
    assert await limits.hourly_allowance(world.conn, defn, world.cfg, "finding") == 2
    assert await limits.hourly_allowance(world.conn, defn, world.cfg, "batch") is None


# --- status, cancel ----------------------------------------------------------------------------------------------


def detail(principal, batch_id):
    with as_caller(principal) as client:
        return client.get(f"/agent-batches/{batch_id}")


async def test_status_runs_completes_and_counts_from_its_runs(world):
    alice = who(world.alice, "alice")
    batch_id = start(alice, selection={}).json()["batch_id"]
    body = detail(alice, batch_id).json()
    assert body["status"] == "running" and body["stopped_reason"] is None
    assert body["runs"] == {
        "queued": 4,
        "running": 0,
        "succeeded": 0,
        "failed": 0,
        "cancelled": 0,
        "budget_exceeded": 0,
        "skipped": 0,
    }
    assert body["failures"] == [] and body["total"] == 4 and body["can_cancel"] is True
    ids = [
        r[0]
        for r in await (
            await world.conn.execute("SELECT id FROM agent_runs WHERE batch_id = %s ORDER BY id", (UUID(batch_id),))
        ).fetchall()
    ]
    for run_id, status, kind in zip(
        ids, ("succeeded", "failed", "budget_exceeded", "skipped"), (None, "model", None, None), strict=True
    ):
        await world.conn.execute(
            "UPDATE agent_runs SET status = %s, error_kind = %s, error = %s, finished_at = now() WHERE id = %s",
            (status, kind, "bad output" if kind else None, run_id),
        )
    body = detail(alice, batch_id).json()
    assert body["status"] == "completed" and body["can_cancel"] is False
    assert body["runs"]["succeeded"] == body["runs"]["failed"] == body["runs"]["budget_exceeded"] == 1
    failures = {f["run_id"]: f for f in body["failures"]}
    assert set(failures) == {str(ids[1]), str(ids[2])}
    assert failures[str(ids[1])]["error_kind"] == "model" and failures[str(ids[1])]["error"] == "bad output"
    assert detail(who(world.alice, "alice", RUN), batch_id).json()["failures"] == []
    with as_caller(alice) as client:
        assert client.post(f"/agent-batches/{batch_id}/cancel").status_code == 409


async def test_a_paused_agent_leaves_the_batch_stopped_until_it_is_resumed(world):
    alice = who(world.alice, "alice")
    batch_id = start(alice, selection={}).json()["batch_id"]
    await limits.pause(world.conn, FILE_AGENT, "Paused after 5 failed runs in a row")
    body = detail(alice, batch_id).json()
    assert body["status"] == "stopped" and "5 failed runs" in body["stopped_reason"]
    assert body["can_cancel"] is True  # a stopped batch can be cancelled
    async with connect() as c:
        assert await worker().claim(c, 10) == []  # its runs wait
    with as_caller(alice) as client:
        assert client.get("/agent-batches", params={"status": "stopped"}).json()["batches"][0]["id"] == batch_id
        assert client.get("/agent-batches", params={"status": "running"}).json()["batches"] == []
    assert await limits.resume(world.conn, FILE_AGENT)
    assert detail(alice, batch_id).json()["status"] == "running"
    # The global pause and a disabled agent stop it the same way
    await limits.set_global_pause(world.conn, world.cfg, paused=True, reason="outage", username="x")
    body = detail(alice, batch_id).json()
    assert body["status"] == "stopped" and "outage" in body["stopped_reason"]
    await limits.set_global_pause(world.conn, world.cfg, paused=False, reason=None, username="x")
    await world.conn.execute("UPDATE agent_definitions SET enabled = false WHERE name = %s", (FILE_AGENT,))
    assert detail(alice, batch_id).json()["stopped_reason"] == "The agent is disabled"
    await world.conn.execute("UPDATE agent_definitions SET enabled = true WHERE name = %s", (FILE_AGENT,))
    async with connect() as c:
        assert len(await worker().claim(c, 10)) == 2  # resumed: claimed again
    assert detail(alice, batch_id).json()["status"] == "running"


async def test_cancel_stops_queued_runs_only(world):
    alice = who(world.alice, "alice")
    batch_id = start(alice, selection={}).json()["batch_id"]
    async with connect() as c:
        [claimed] = await worker().claim(c, 1)
    with as_caller(alice) as client:
        response = client.post(f"/agent-batches/{batch_id}/cancel")
        assert response.status_code == 200, response.text
        assert response.json() == {"batch_id": batch_id, "status": "cancelled", "cancelled_runs": 3, "still_running": 1}
        assert client.post(f"/agent-batches/{batch_id}/cancel").status_code == 409
    cur = await world.conn.execute("SELECT id, status FROM agent_runs WHERE batch_id = %s", (UUID(batch_id),))
    statuses = dict(await cur.fetchall())
    assert statuses.pop(claimed.id) == "running"
    assert set(statuses.values()) == {"cancelled"}
    body = detail(alice, batch_id).json()
    assert body["status"] == "cancelled" and body["runs"]["running"] == 1 and body["runs"]["cancelled"] == 3
    assert body["can_cancel"] is False
    async with connect() as c:
        assert await worker().claim(c, 10) == []  # nothing of it is claimed again


async def test_cancel_needs_sight_of_the_batch_and_the_agents_run_permission(world):
    batch_id = start(who(world.bob, "bob", active_project_id=PROJECT_B), selection={}).json()["batch_id"]
    with as_caller(who(world.alice, "alice")) as client:
        assert client.post(f"/agent-batches/{batch_id}/cancel").status_code == 404
        assert client.post(f"/agent-batches/{uuid4()}/cancel").status_code == 404
    # Holding the agent's run permission in another project only: unseen too
    elsewhere = principal(world.bob, "bob", project_permissions={PROJECT_A: frozenset({RUN}), PROJECT_B: frozenset()})
    with as_caller(elsewhere) as client:
        assert client.post(f"/agent-batches/{batch_id}/cancel").status_code == 404
    # Seen with either run permission in the batch's project; cancelled only with the agent's
    triager = who(world.bob, "bob", TRIAGE, active_project_id=PROJECT_B)
    seen = detail(triager, batch_id)
    assert seen.status_code == 200 and seen.json()["can_cancel"] is False
    assert detail(who(world.bob, "bob", RUN, active_project_id=PROJECT_B), batch_id).json()["can_cancel"] is True
    with as_caller(triager) as client:
        response = client.post(f"/agent-batches/{batch_id}/cancel")
        assert response.status_code == 403 and RUN in response.json()["detail"]
    await world.conn.execute("UPDATE agent_definitions SET run_permission = %s WHERE name = %s", (TRIAGE, FILE_AGENT))
    with as_caller(who(world.bob, "bob", RUN, active_project_id=PROJECT_B)) as client:
        assert client.get(f"/agent-batches/{batch_id}").json()["can_cancel"] is False
        response = client.post(f"/agent-batches/{batch_id}/cancel")
        assert response.status_code == 403 and TRIAGE in response.json()["detail"]
    # The agent deleted: its runs' snapshot's permission counts
    await world.conn.execute("DELETE FROM agent_definitions WHERE name = %s", (FILE_AGENT,))
    with as_caller(triager) as client:
        assert client.get(f"/agent-batches/{batch_id}").json()["can_cancel"] is False
        assert client.post(f"/agent-batches/{batch_id}/cancel").status_code == 403
    with as_caller(who(world.bob, "bob", RUN, active_project_id=PROJECT_B)) as client:
        assert client.get(f"/agent-batches/{batch_id}").json()["can_cancel"] is True
        assert client.post(f"/agent-batches/{batch_id}/cancel").status_code == 200
    cur = await world.conn.execute("SELECT count(*) FROM agent_runs WHERE status = 'queued'")
    assert (await cur.fetchone())[0] == 0


async def test_a_closed_project_takes_no_new_batch_and_its_batches_can_still_be_cancelled(world):
    alice = who(world.alice, "alice")
    existing = start(alice, selection={"extensions": ["xml"]}).json()["batch_id"]
    await close_project(world.conn, PROJECT_A)
    before = await counts(world.conn)
    defn = await definitions.load(world.conn, FILE_AGENT)
    selection = batches.parse_selection(defn, {})
    assert (await batches.preview(world.conn, defn, world.cfg, PROJECT_A, selection)).would_create == 4
    with pytest.raises(psycopg.Error) as refused:
        await batches.create(world.conn, defn, world.cfg, alice, PROJECT_A, selection, input={})
    assert refused.value.sqlstate == "NM001"
    assert await counts(world.conn) == before  # neither the batch nor a run of it
    result = await batches.cancel(world.conn, alice, UUID(existing))
    assert len(result.cancelled) == 1 and result.still_running == 0
    # The other project is untouched
    bob = who(world.bob, "bob", active_project_id=PROJECT_B)
    created = await batches.create(world.conn, defn, world.cfg, bob, PROJECT_B, selection, input={})
    assert created.total == 2


async def test_a_deleted_agents_batch_shows_stopped(world):
    alice = who(world.alice, "alice")
    batch_id = start(alice, selection={}).json()["batch_id"]
    await world.conn.execute("DELETE FROM agent_definitions WHERE name = %s", (FILE_AGENT,))
    body = detail(alice, batch_id).json()
    assert (body["status"], body["stopped_reason"]) == ("stopped", "The agent was deleted")


# --- who sees which batch ----------------------------------------------------------------------------------------


async def test_who_sees_which_batch(world):
    in_a = start(who(world.bob, "bob", active_project_id=PROJECT_A), selection={}).json()["batch_id"]
    in_b = start(who(world.bob, "bob", active_project_id=PROJECT_B), FINDING_AGENT, selection={}).json()["batch_id"]

    def listed(principal, **params):
        with as_caller(principal) as client:
            response = client.get("/agent-batches", params=params)
        assert response.status_code == 200
        return [b["id"] for b in response.json()["batches"]]

    assert listed(who(world.alice, "alice", active_project_id=None)) == [in_a]
    assert detail(who(world.alice, "alice"), in_b).status_code == 404
    assert detail(who(world.alice, "alice"), in_a).status_code == 200
    # bob sees both without an active project, and the active project's in the web interface
    assert listed(who(world.bob, "bob", active_project_id=None)) == [in_b, in_a]
    assert listed(who(world.bob, "bob", active_project_id=PROJECT_A)) == [in_a]
    # carol (every project) sees both, but not through a token limited to A
    assert listed(who(world.carol, "carol", active_project_id=None)) == [in_b, in_a]
    limited = who(world.carol, "carol", token_project_ids=(PROJECT_A,), active_project_id=None)
    assert listed(limited) == [in_a]
    assert detail(limited, in_b).status_code == 404
    # Either run permission in the batch's project shows it, whichever its agent needs
    triager = who(world.bob, "bob", TRIAGE, projects=(PROJECT_B,), active_project_id=None)
    assert listed(triager) == [in_b]
    assert detail(triager, in_a).status_code == 404
    mixed = principal(
        world.bob, "bob", project_permissions={PROJECT_A: frozenset({TRIAGE}), PROJECT_B: frozenset({RUN})}
    )
    assert listed(mixed) == [in_b, in_a]
    # Opening the project's files and findings is not enough
    reader = who(world.bob, "bob", "files:View", "findings:View", active_project_id=None)
    with as_caller(reader) as client:
        assert client.get("/agent-batches").status_code == 403
        assert client.get(f"/agent-batches/{in_a}").status_code == 403
    # Filters and paging
    bob = who(world.bob, "bob", active_project_id=None)
    assert listed(bob, agent=FINDING_AGENT) == [in_b]
    assert listed(bob, status="completed") == []
    with as_caller(bob) as client:
        page = client.get("/agent-batches", params={"limit": 1}).json()
        assert page["has_more"] is True and len(page["batches"]) == 1
        assert client.get("/agent-batches", params={"status": "done"}).status_code == 422
    body = detail(bob, in_a).json()
    assert (
        body["agent_name"] == FILE_AGENT
        and body["project_id"] == str(PROJECT_A)
        and body["started_by"] == "agents-test-bob"
    )


# --- pricing from LiteLLM (mocked transport: no real call) --------------------------------------------------------


def _llm(**values):
    from agents.settings import LlmSettings  # noqa: PLC0415

    return LlmSettings(**values)


def _transport(handler):
    import httpx  # noqa: PLC0415

    return lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_model_price_reads_the_dearest_token_of_the_alias():
    import httpx  # noqa: PLC0415

    seen = {}

    def handler(request):
        seen["url"], seen["key"] = str(request.url), request.headers.get("x-litellm-api-key")
        return httpx.Response(
            200,
            json={
                "data": [
                    {
                        "model_name": "default",
                        "model_info": {"input_cost_per_token": 1e-6, "output_cost_per_token": 5e-6},
                    },
                    {
                        "model_name": "default",
                        "model_info": {"input_cost_per_token": 2e-6, "output_cost_per_token": None},
                    },
                    {"model_name": "other", "model_info": {"output_cost_per_token": 1.0}},
                ]
            },
        )

    price = await batches.model_price(
        "default", _llm(litellm_admin_key="sk-admin", litellm_api_url="http://l:4000/"), _transport(handler)
    )
    assert price == batches.Price(5e-6)
    assert seen == {"url": "http://l:4000/model/info", "key": "Bearer sk-admin"}


async def test_model_price_is_unknown_with_a_reason_and_never_fails():
    import httpx  # noqa: PLC0415

    def boom(request):
        raise httpx.ConnectError("refused")

    no_admin = await batches.model_price(
        "default", _llm(litellm_admin_key=None), _transport(lambda r: pytest.fail("called"))
    )
    assert no_admin.per_token is None and "LITELLM_ADMIN_KEY" in no_admin.unavailable
    admin = _llm(litellm_admin_key="sk-admin")
    down = await batches.model_price("default", admin, _transport(boom))
    assert down.per_token is None and "ConnectError" in down.unavailable
    refused = await batches.model_price("default", admin, _transport(lambda r: httpx.Response(401, json={})))
    assert refused.per_token is None and "401" in refused.unavailable
    garbage = await batches.model_price("default", admin, _transport(lambda r: httpx.Response(200, text="<html>")))
    assert garbage.per_token is None and garbage.unavailable
    missing = await batches.model_price("default", admin, _transport(lambda r: httpx.Response(200, json={"data": []})))
    assert missing.per_token is None and "no price" in missing.unavailable
