"""The runtime's side of web-api's run_agent tool against a real Postgres, as nemesis_agents (pg_support.py says how to
run them): a start whose delegated token names an agent run makes that run the parent (one level deeper), refused past
AGENT_MAX_DEPTH, for a parent of another user or project, or one that has ended (unless the header names an approved
run_agent action of that run, user, project and agent that web-api is running: a forged one is ignored); a parent can't
be named in the request; and GET /agents/available, the `agents` reference topic's source."""

from dataclasses import replace
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from agents.main import APPROVED_ACTION_HEADER
from common.auth.permissions import Permission
from common.auth.tokens import TokenKind
from pg_support import PROJECT_A, PROJECT_B, definition, needs_postgres, owner, store_definition
from psycopg.types.json import Jsonb
from test_control_postgres import as_caller, run_count, who, world  # noqa: F401  (world: the fixture)

pytestmark = [needs_postgres, pytest.mark.asyncio]

TEXT_AGENT = "by-text"


async def parent_run(w, user: str = "alice", project: UUID = PROJECT_A, status="running", depth=0) -> UUID:
    """An agent run (the caller of run_agent) acting as USER in PROJECT."""
    cur = await w.conn.execute(
        "INSERT INTO agent_runs (agent_name, definition_snapshot, trigger_type, started_by, principal_user_id, "
        "token_project_ids, project_id, status, depth) VALUES ('investigator', %s, 'manual', %s, %s, %s, %s, %s, %s) "
        "RETURNING id",
        (Jsonb({}), user, getattr(w, user), [project], project, status, depth),
    )
    return (await cur.fetchone())[0]


def as_run(w, run_id: UUID, user: str = "alice", project: UUID = PROJECT_A, **overrides):
    """The principal of the delegated token web-api mints for an agent run's run_agent call: the run's user, limited to
    its project, naming the run."""
    base = who(getattr(w, user), user, token_project_ids=(project,), active_project_id=project)
    return replace(base, credential=TokenKind.DELEGATED, agent_run_id=run_id, **overrides)


async def lineage(w, run_id) -> tuple:
    cur = await w.conn.execute(
        "SELECT parent_run_id, depth, principal_user_id FROM agent_runs WHERE id = %s", (run_id,)
    )
    return await cur.fetchone()


@pytest_asyncio.fixture
async def text_agent(world):  # noqa: F811
    await store_definition(world.conn, definition(TEXT_AGENT, input_kind="text", prompt_template="{text}"))


async def test_a_run_started_by_an_agent_run_is_its_child_one_level_deeper(world, text_agent):  # noqa: F811
    parent = await parent_run(world, depth=1)
    with as_caller(as_run(world, parent)) as client:
        response = client.post(f"/agents/{TEXT_AGENT}/runs", json={"input": {"text": "hello"}})
    assert response.status_code == 201, response.text
    child = UUID(response.json()["run_id"])
    assert await lineage(world, child) == (parent, 2, world.alice)


async def test_a_file_run_started_by_an_agent_run_is_its_child_too(world):  # noqa: F811
    parent = await parent_run(world)
    with as_caller(as_run(world, parent)) as client:
        response = client.post("/agents/text-summarizer/runs", json={"input": {"object_id": str(world.file_a)}})
    assert response.status_code == 201, response.text
    assert await lineage(world, UUID(response.json()["run_id"])) == (parent, 1, world.alice)


async def test_a_person_start_has_no_parent(world, text_agent):  # noqa: F811
    with as_caller(who(world.alice, "alice", active_project_id=PROJECT_A)) as client:
        response = client.post(f"/agents/{TEXT_AGENT}/runs", json={"input": {"text": "hello"}})
    assert await lineage(world, UUID(response.json()["run_id"])) == (None, 0, world.alice)


async def test_a_run_at_agent_max_depth_cannot_launch_another(world, text_agent):  # noqa: F811
    assert world.cfg.agent_max_depth == 2
    parent = await parent_run(world, depth=2)
    before = await run_count(world.conn)
    with as_caller(as_run(world, parent)) as client:
        response = client.post(f"/agents/{TEXT_AGENT}/runs", json={"input": {"text": "hello"}})
    assert response.status_code == 409
    assert "depth 2" in response.json()["detail"] and "AGENT_MAX_DEPTH 2" in response.json()["detail"]
    assert await run_count(world.conn) == before


async def approved_action(
    w,
    parent: UUID,
    *,
    user: str = "alice",
    project: UUID = PROJECT_A,
    tool: str = "run_agent",
    agent: str = TEXT_AGENT,
    status: str = "pending",
    decided: bool = True,
) -> int:
    """An MCP action as web-api records it (as the owner: nemesis_agents can't write mcp_actions). By default a
    run_agent of PARENT's, approved and running now: pending with decided_at set, as web-api's claim leaves it."""
    cur = await owner(w.conn).execute(
        "INSERT INTO mcp_actions (tool_name, arguments, summary, user_id, username, principal_kind, credential_kind, "
        "project_id, policy, status, agent_name, agent_run_id, decided_by_user_id, decided_by, decided_at, expires_at) "
        "VALUES (%s, %s, 's', %s, %s, 'user', 'delegated', %s, 'approve', %s, 'investigator', %s, %s, %s, "
        "CASE WHEN %s THEN now() END, now() + interval '1 hour') RETURNING id",
        (
            tool,
            Jsonb({"agent": agent, "input": {"text": "hello"}, "wait_seconds": 0}),
            getattr(w, user),
            user,
            project,
            status,
            parent,
            w.carol if decided else None,
            "carol" if decided else None,
            decided,
        ),
    )
    return (await cur.fetchone())[0]


async def start_with_header(w, parent: UUID, header: str) -> object:
    with as_caller(as_run(w, parent)) as client:
        return client.post(
            f"/agents/{TEXT_AGENT}/runs", json={"input": {"text": "hello"}}, headers={APPROVED_ACTION_HEADER: header}
        )


async def test_a_parent_that_has_ended_launches_nothing(world, text_agent):  # noqa: F811
    parent = await parent_run(world, status="succeeded")
    before = await run_count(world.conn)
    with as_caller(as_run(world, parent)) as client:
        refused = client.post(f"/agents/{TEXT_AGENT}/runs", json={"input": {"text": "hello"}})
    assert refused.status_code == 409 and "no longer running (succeeded)" in refused.json()["detail"]
    assert await run_count(world.conn) == before


async def test_an_approved_run_agent_action_of_the_parent_starts_the_child_after_the_parent_ended(
    world,  # noqa: F811
    text_agent,
):
    parent = await parent_run(world, status="succeeded")
    action_id = await approved_action(world, parent)
    approved = await start_with_header(world, parent, str(action_id))
    assert approved.status_code == 201, approved.text
    assert await lineage(world, UUID(approved.json()["run_id"])) == (parent, 1, world.alice)


FORGED = {
    "no-such-action": None,
    "not-a-number": "abc",
    "another-runs-action": {"of_another_run": True},
    "another-users-action": {"user": "bob"},
    "another-projects-action": {"project": PROJECT_B},
    "not-run_agent": {"tool": "tag_file"},
    "another-agent": {"agent": "translator"},
    "not-yet-approved": {"decided": False},
    "rejected": {"status": "rejected"},
    "executed": {"status": "executed"},
    "expired": {"status": "expired"},
}


@pytest.mark.parametrize("case", FORGED.values(), ids=list(FORGED))
async def test_a_header_that_names_no_approved_run_agent_action_of_the_parent_is_ignored(
    world,  # noqa: F811
    text_agent,
    case,
):
    """The header is not believed: the agents service asks the database (agents.approved_run_agent_action). One that
    names no such action counts for nothing, so the ended parent is refused as without it."""
    parent = await parent_run(world, status="succeeded")
    if case is None:
        header = "9223372036854775807"
    elif isinstance(case, str):
        header = case
    else:
        fields = dict(case)
        owner_run = await parent_run(world, status="running") if fields.pop("of_another_run", False) else parent
        header = str(await approved_action(world, owner_run, **fields))
    before = await run_count(world.conn)
    response = await start_with_header(world, parent, header)
    assert response.status_code == 409 and "no longer running (succeeded)" in response.json()["detail"]
    assert await run_count(world.conn) == before


@pytest.mark.parametrize(
    ("parent_of", "parent_in", "says"),
    [
        ("bob", PROJECT_A, "acts as another user"),
        ("alice", PROJECT_B, "only in its own project"),
    ],
    ids=["another-user", "another-project"],
)
async def test_a_token_naming_another_users_or_projects_run_is_refused(
    world,  # noqa: F811
    text_agent,
    parent_of,
    parent_in,
    says,
):
    parent = await parent_run(world, parent_of, parent_in)
    before = await run_count(world.conn)
    with as_caller(as_run(world, parent)) as client:  # alice, limited to A
        response = client.post(
            f"/agents/{TEXT_AGENT}/runs", json={"input": {"text": "hello"}}, headers={APPROVED_ACTION_HEADER: "1"}
        )
    assert response.status_code == 403 and says in response.json()["detail"]
    assert await run_count(world.conn) == before


async def test_a_token_reaching_more_than_the_parents_project_is_refused(world, text_agent):  # noqa: F811
    parent = await parent_run(world, "bob", PROJECT_A)
    wide = as_run(world, parent, "bob", token_project_ids=(PROJECT_A, PROJECT_B))
    with as_caller(wide) as client:
        response = client.post(f"/agents/{TEXT_AGENT}/runs", json={"input": {"text": "hello"}})
    assert response.status_code == 403 and "only in its own project" in response.json()["detail"]


async def test_a_parent_that_is_gone_is_refused(world, text_agent):  # noqa: F811
    with as_caller(as_run(world, uuid4())) as client:
        response = client.post(f"/agents/{TEXT_AGENT}/runs", json={"input": {"text": "hello"}})
    assert response.status_code == 403 and "no longer exists" in response.json()["detail"]


async def test_a_file_in_another_project_than_the_parents_is_not_found(world):  # noqa: F811
    parent = await parent_run(world, "bob", PROJECT_A)
    with as_caller(as_run(world, parent, "bob")) as client:
        response = client.post("/agents/text-summarizer/runs", json={"input": {"object_id": str(world.file_b)}})
    assert response.status_code == 404


async def test_a_parent_cannot_be_named_in_the_request(world, text_agent):  # noqa: F811
    parent = await parent_run(world)
    before = await run_count(world.conn)
    with as_caller(who(world.alice, "alice", active_project_id=PROJECT_A)) as client:
        in_body = client.post(
            f"/agents/{TEXT_AGENT}/runs", json={"input": {"text": "hi"}, "parent_run_id": str(parent), "depth": 0}
        )
        in_input = client.post(
            f"/agents/{TEXT_AGENT}/runs", json={"input": {"text": "hi", "parent_run_id": str(parent)}}
        )
    assert in_body.status_code == 422 and in_input.status_code == 422
    assert await run_count(world.conn) == before


async def test_the_agents_run_permission_still_applies_to_a_child(world):  # noqa: F811
    """alice holds only assistants:RunAnalysis in A: the finding validator (assistants:RunTriage) is refused."""
    parent = await parent_run(world)
    caller = as_run(
        world,
        parent,
        project_permissions={
            PROJECT_A: frozenset({Permission.ASSISTANTS_RUN_ANALYSIS.value, Permission.FINDINGS_VIEW.value})
        },
    )
    with as_caller(caller) as client:
        response = client.post("/agents/finding-validator/runs", json={"input": {"finding_id": world.finding_a}})
    assert response.status_code == 403 and "Missing permission: assistants:RunTriage" in response.json()["detail"]


# --- GET /agents/available ------------------------------------------------------------------------------------------


async def test_available_lists_the_enabled_agents_with_their_input_and_where_the_caller_may_run_them(world):  # noqa: F811
    await world.conn.execute("UPDATE agent_definitions SET enabled = FALSE WHERE name = 'translator'")
    await world.conn.execute("UPDATE agent_definitions SET paused_reason = 'spent' WHERE name = 'credential-analyzer'")
    analysis_only = {
        PROJECT_A: frozenset(
            p.value
            for p in (
                Permission.ASSISTANTS_RUN_ANALYSIS,
                Permission.FILES_VIEW,
                Permission.FILES_ADD_TRANSFORM,
                Permission.FINDINGS_CREATE,
            )
        ),
        PROJECT_B: frozenset(
            {Permission.ASSISTANTS_RUN_TRIAGE.value, Permission.FINDINGS_VIEW.value, Permission.FINDINGS_TRIAGE.value}
        ),
    }
    with as_caller(who(world.bob, "bob", project_permissions=analysis_only, active_project_id=PROJECT_A)) as client:
        response = client.get("/agents/available")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["working_project_id"] == str(PROJECT_A)
    found = {a["name"]: a for a in body["agents"]}
    assert "translator" not in found  # disabled
    summarizer = found["text-summarizer"]
    assert summarizer["input_kind"] == "object_id" and "object_id" in summarizer["input"]["required"]
    assert summarizer["run_permission"] == "assistants:RunAnalysis" and summarizer["paused"] is False
    assert summarizer["may_run_here"] is True and summarizer["refusal"] is None
    assert summarizer["runnable_in"] == [str(PROJECT_A)]
    validator = found["finding-validator"]
    assert validator["may_run_here"] is False and "assistants:RunTriage" in validator["refusal"]
    assert validator["runnable_in"] == []  # B is out of reach while the request works in A
    paused = found["credential-analyzer"]
    assert paused["paused"] is True and paused["may_run_here"] is False and "paused" in paused["refusal"]


async def test_available_without_a_working_project_lists_where_but_not_here(world):  # noqa: F811
    with as_caller(who(world.bob, "bob")) as client:
        body = client.get("/agents/available").json()
    assert body["working_project_id"] is None
    summarizer = next(a for a in body["agents"] if a["name"] == "text-summarizer")
    assert "may_run_here" not in summarizer and set(summarizer["runnable_in"]) == {str(PROJECT_A), str(PROJECT_B)}


async def test_available_needs_an_assistants_run_permission(world):  # noqa: F811
    with as_caller(who(world.alice, "alice", Permission.FILES_VIEW)) as client:
        assert client.get("/agents/available").status_code == 403
