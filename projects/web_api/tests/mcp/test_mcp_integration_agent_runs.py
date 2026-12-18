"""Agent runs calling the MCP route with the delegated token the agents service mints for a run attempt, against the
real `auth` and agent tables.

Nothing is faked between the HTTP request and the database: the route's McpAuth runs the MCP Authenticator
(audience web-api) over auth.delegated_tokens, then checks the token's run in agent_runs and agent_definitions (as
the owner, as web_api does), and the tool reads as the run's principal under row-level security. The tokens are
minted with common.auth.store.mint_delegated_token, as the agents service's toolsets.mint_run_token does.

The agent's definition decides what the run sees and what its writes do (its allowlist and write policy, through
common.agent_policy): the last part of this file.

Needs the database variables of mcp_pg.py.
"""

import json
import uuid
from contextlib import contextmanager
from datetime import timedelta

import common.auth.deps as auth_deps
import mcp_pg
import psycopg
import pytest
from common.auth import store
from common.auth.deps import Authenticator
from common.auth.principal import Principal
from common.auth.tokens import AGENTS_AUDIENCE, WEB_API_AUDIENCE, TokenKind, new_token, token_hash
from fastapi import FastAPI
from fastapi.testclient import TestClient
from mcp_helpers import BASE_URL, NEMESIS_URL, call, headers, result, rpc, tool_names
from mcp_pg import OWNER_URL, needs_postgres
from psycopg.types.json import Jsonb
from web_api.mcp import actions as mcp_actions
from web_api.mcp import caller as mcp_caller
from web_api.mcp.server import create_mcp

pytestmark = needs_postgres


@pytest.fixture(autouse=True)
def _no_dapr_publish(monkeypatch):
    """An executed write publishes mcp_action_decided through Dapr, which these tests don't run: record nothing."""

    async def publish(action):
        return None

    monkeypatch.setattr(mcp_actions, "publish_decided", publish)


@pytest.fixture(scope="module")
def pg():
    with mcp_pg.harness() as h:
        yield h


def sql(query, params=()):
    with psycopg.connect(OWNER_URL, autocommit=True) as conn:
        cur = conn.execute(query, params)
        return cur.fetchall() if cur.description else []


@contextmanager
def owner_pool():
    """A stand-in for web_api.db.get_db_pool(): connections as the database owner."""

    class Pool:
        @contextmanager
        def connection(self):
            with psycopg.connect(OWNER_URL, autocommit=True) as conn:
                yield conn

    yield Pool()


# The allowlist an agent of these tests has unless a test defines another: reads only
READS = ("search_files", "get_file")


class Runs:
    """An agent definition and runs of it in the seeded world, with tokens minted for them; removed afterwards."""

    def __init__(self, pg):
        self.pg = pg
        self.agent = f"mcpit-agent-{pg.world.tag}-{uuid.uuid4().hex[:4]}"
        sql(
            "INSERT INTO agent_definitions (name, display_name, input_kind, toolsets) "
            "VALUES (%s, 'Test agent', 'text', %s)",
            (self.agent, Jsonb([{"server": "nemesis", "tools": list(READS)}])),
        )

    def define(
        self,
        tools: tuple[str, ...],
        write_policy: dict[str, str] | None = None,
        input_builder: str = "none",
        allow_auto: bool = False,
        output_handler: str = "none",
    ) -> None:
        """Store the agent's allowlist on the nemesis server, its write policy and its output handler (as the agents
        service saves them)."""
        sql(
            "UPDATE agent_definitions SET toolsets = %s, write_policy = %s, input_builder = %s, "
            "allow_auto_after_untrusted_read = %s, output_handler = %s WHERE name = %s",
            (
                Jsonb([{"server": "nemesis", "tools": list(tools)}] if tools else []),
                Jsonb(write_policy or {}),
                input_builder,
                allow_auto,
                output_handler,
                self.agent,
            ),
        )

    def run(
        self,
        user: str = "a",
        project=None,
        status: str = "running",
        trigger_type: str = "manual",
        snapshot: dict | None = None,
        agent: str | None = None,
    ) -> uuid.UUID:
        """A run of the agent (or of AGENT: a test run's draft may have no stored definition), with SNAPSHOT."""
        project_id = project or self.pg.world.a.id
        ((run_id,),) = sql(
            "INSERT INTO agent_runs (agent_name, definition_snapshot, trigger_type, started_by, principal_user_id, "
            "project_id, status) VALUES (%s, %s, %s, 'mcpit', %s, %s, %s) RETURNING id",
            (agent or self.agent, Jsonb(snapshot or {}), trigger_type, self.pg.world.users[user], project_id, status),
        )
        return run_id

    def token(
        self,
        run_id: uuid.UUID | None,
        user: str = "a",
        project=None,
        audience: str = WEB_API_AUDIENCE,
        projects: tuple | None = None,
    ) -> str:
        """A delegated token as the agents service mints one: USER, limited to PROJECT (A), naming RUN_ID."""
        project_id = project or self.pg.world.a.id
        principal = Principal(
            user_id=self.pg.world.users[user],
            username=f"mcpit-{user}-{self.pg.world.tag}",
            kind="user",
            roles=(),
            permissions=frozenset(),
            credential=TokenKind.DELEGATED,
            credential_id="",
            token_project_ids=projects if projects is not None else (project_id,),
        )
        with psycopg.connect(OWNER_URL, autocommit=True) as conn:
            return store.mint_delegated_token(conn, principal, audience, timedelta(minutes=5), agent_run_id=run_id)

    def set_run(self, run_id, status):
        sql("UPDATE agent_runs SET status = %s WHERE id = %s", (status, run_id))

    def set_agent(self, **values):
        for column, value in values.items():
            assert column in {"enabled", "paused_reason"}
            sql(f"UPDATE agent_definitions SET {column} = %s WHERE name = %s", (value, self.agent))  # noqa: S608

    def teardown(self):
        # the agent's actions stay (a triage entry may point at one) and go with the world's projects; each test's agent
        # has a name of its own
        # their tokens go with them; a test run's draft may carry a name of its own (the agent's, with a suffix)
        sql("DELETE FROM agent_runs WHERE agent_name LIKE %s", (self.agent + "%",))
        sql("DELETE FROM agent_definitions WHERE name = %s", (self.agent,))
        sql("DELETE FROM agent_global_pause")
        sql(
            "UPDATE auth.project_tools SET enabled = TRUE WHERE tool = 'assistants' AND project_id = ANY(%s)",
            ([p.id for p in self.pg.world.projects],),
        )


@pytest.fixture
def runs(pg):
    r = Runs(pg)
    try:
        yield r
    finally:
        r.teardown()


@pytest.fixture
def seen(monkeypatch):
    """The Caller McpAuth binds for each request it lets through."""
    callers: list[mcp_caller.Caller] = []
    real = mcp_caller._bound

    def bound(found):
        callers.append(found)
        return real(found)

    monkeypatch.setattr(mcp_caller, "_bound", bound)
    return callers


@contextmanager
def route(monkeypatch, *, write_tools: bool):
    """An MCP route as web_api builds it: the MCP Authenticator (audience web-api) over the real auth tables, and the
    run check on the owner's connection. WRITE_TOOLS: as with MCP_ENABLE_WRITE_TOOLS on."""
    monkeypatch.setattr(auth_deps, "resolve_token", store.resolve_token)
    monkeypatch.setattr(auth_deps, "load_project_permissions", store.load_project_permissions)
    authenticator = Authenticator(lambda: psycopg.connect(OWNER_URL, autocommit=True), audience=WEB_API_AUDIENCE)
    with owner_pool() as pool:
        monkeypatch.setattr(mcp_caller, "_owner_pool", lambda: pool)
        server = create_mcp(NEMESIS_URL, authenticator.resolve, enable_write_tools=write_tools)
        app = FastAPI(root_path="/api", lifespan=lambda _app: server.run())
        app.router.routes.append(server.route())
        with TestClient(app, base_url=BASE_URL) as c:
            yield c


@pytest.fixture
def client(pg, runs, seen, monkeypatch):
    with route(monkeypatch, write_tools=False) as c:
        yield c


@pytest.fixture
def writes(pg, runs, seen, monkeypatch):
    """The route with write tools on."""
    with route(monkeypatch, write_tools=True) as c:
        yield c


def post(client, token, body):
    return client.post("/mcp", json=body, headers=headers(token), follow_redirects=False)


def search_files(client, token) -> mcp_pg.Out:
    response = post(client, token, call("search_files", {"limit": 200}))
    assert response.status_code == 200, response.text
    return mcp_pg.Out(result(response)["content"][0]["text"], False)


# --- accepted ------------------------------------------------------------------------------------------------------


def test_a_running_runs_token_is_accepted_and_the_caller_names_the_agent_and_run(client, runs, seen):
    run_id = runs.run()
    response = post(client, runs.token(run_id), rpc("tools/list"))
    assert response.status_code == 200
    assert "search_files" in tool_names(response)
    (who,) = seen
    assert (who.agent_name, who.agent_run_id) == (runs.agent, run_id)
    assert who.principal.user_id == runs.pg.world.users["a"] and who.principal.credential is TokenKind.DELEGATED
    assert who.principal.agent_run_id == run_id and who.is_agent_run


def test_headers_cannot_name_another_agent_or_run(client, runs, seen):
    run_id = runs.run()
    other = runs.run()
    response = client.post(
        "/mcp",
        json=rpc("tools/list"),
        headers=headers(
            runs.token(run_id), **{"X-Nemesis-Client": "agent-other", "X-Nemesis-Agent": "other", "X-Run": str(other)}
        ),
    )
    assert response.status_code == 200
    (who,) = seen
    assert (who.agent_name, who.agent_run_id, who.client_label) == (runs.agent, run_id, "agent-other")


def test_an_external_callers_token_is_not_an_agent_run(client, runs, pg, seen):
    api = new_token(TokenKind.API)
    sql(
        "INSERT INTO auth.api_tokens (token_sha256, user_id, name) VALUES (%s, %s, 'mcpit-ext')",
        (token_hash(api), pg.world.users["a"]),
    )
    try:
        assert post(client, api, rpc("tools/list")).status_code == 200
        (who,) = seen
        assert who.agent_name is None and who.agent_run_id is None and not who.is_agent_run
    finally:
        sql("DELETE FROM auth.api_tokens WHERE token_sha256 = %s", (token_hash(api),))


def test_a_run_token_sees_only_the_runs_project(client, runs, pg):
    """lead_ab leads A and B: with an API token they see both; their run in A sees only A's files."""
    w = pg.world
    api = new_token(TokenKind.API)
    sql(
        "INSERT INTO auth.api_tokens (token_sha256, user_id, name) VALUES (%s, %s, 'mcpit-run')",
        (token_hash(api), w.users["lead_ab"]),
    )
    try:
        both = search_files(client, api)
        assert {r["project_id"] for r in both.rows} == {str(w.a.id), str(w.b.id)}
        run_id = runs.run("lead_ab")
        out = search_files(client, runs.token(run_id, "lead_ab"))
        assert out.total == len(out.rows) > 0
        assert {r["project_id"] for r in out.rows} == {str(w.a.id)}
        for marker in w.b.markers():
            assert marker not in out.text
        # naming the other project as the active project does not widen it
        response = client.post(
            "/mcp",
            json=call("search_files", {"limit": 5}),
            headers=headers(runs.token(run_id, "lead_ab"), **{"X-Nemesis-Project": str(w.b.id)}),
        )
        assert response.status_code == 403 and response.json() == {"detail": "project_access_ended"}
    finally:
        sql("DELETE FROM auth.api_tokens WHERE token_sha256 = %s", (token_hash(api),))


# --- refused -------------------------------------------------------------------------------------------------------


def refused(client, token, reason):
    for body in (rpc("tools/list"), call("search_files", {"limit": 1})):
        response = post(client, token, body)
        assert response.status_code == 403, response.text
        assert response.json() == {"detail": reason}


def test_a_run_that_does_not_exist(client, runs):
    run_id = runs.run()
    token = runs.token(run_id)
    # deleting the run deletes its tokens (the foreign key's cascade): the token no longer resolves at all
    sql("DELETE FROM agent_runs WHERE id = %s", (run_id,))
    assert post(client, token, rpc("tools/list")).status_code == 401


def test_a_run_unknown_to_agent_runs_is_refused_by_the_run_check(runs, pg):
    """check_agent_run itself, for a token that names a run with no row (the foreign key keeps one from being stored,
    so the check sees it only if a run is deleted between the token lookup and the check)."""
    principal = Principal(
        user_id=pg.world.users["a"],
        username="x",
        kind="user",
        roles=(),
        permissions=frozenset(),
        credential=TokenKind.DELEGATED,
        credential_id="",
        token_project_ids=(pg.world.a.id,),
        agent_run_id=uuid.uuid4(),
    )
    with psycopg.connect(OWNER_URL, autocommit=True) as conn, pytest.raises(mcp_caller.AgentRunRefused) as e:
        mcp_caller.check_agent_run(conn, principal)
    assert e.value.reason == "agent_run_not_found"


@pytest.mark.parametrize("status", ["queued", "succeeded", "failed", "cancelled"])
def test_a_run_that_is_not_running(client, runs, status):
    run_id = runs.run(status=status)
    refused(client, runs.token(run_id), "agent_run_not_running")


def test_a_run_that_ends_stops_its_token_at_the_next_call(client, runs):
    run_id = runs.run()
    token = runs.token(run_id)
    assert post(client, token, rpc("tools/list")).status_code == 200
    runs.set_run(run_id, "cancelled")
    refused(client, token, "agent_run_not_running")


def test_a_disabled_agent(client, runs):
    run_id = runs.run()
    runs.set_agent(enabled=False)
    refused(client, runs.token(run_id), "agent_disabled")


def test_a_paused_agent(client, runs):
    run_id = runs.run()
    runs.set_agent(paused_reason="3 consecutive failed runs")
    refused(client, runs.token(run_id), "agent_paused")


def test_agents_paused_globally(client, runs):
    run_id = runs.run()
    sql("INSERT INTO agent_global_pause (id, paused, reason) VALUES (1, TRUE, 'mcpit')")
    refused(client, runs.token(run_id), "agents_paused")


def test_assistants_switched_off_in_the_runs_project(client, runs, pg):
    run_id = runs.run()
    token = runs.token(run_id)
    sql("UPDATE auth.project_tools SET enabled = FALSE WHERE tool = 'assistants' AND project_id = %s", (pg.world.a.id,))
    refused(client, token, "assistants_switched_off")


def test_assistants_switched_off_elsewhere_does_not_matter(client, runs, pg):
    run_id = runs.run()
    sql("UPDATE auth.project_tools SET enabled = FALSE WHERE tool = 'assistants' AND project_id = %s", (pg.world.b.id,))
    assert post(client, runs.token(run_id), rpc("tools/list")).status_code == 200


def test_a_token_whose_user_is_not_the_runs_principal(client, runs):
    run_id = runs.run("a")
    refused(client, runs.token(run_id, user="mgr"), "agent_run_principal_mismatch")


def test_a_token_reaching_more_than_the_runs_project(client, runs, pg):
    run_id = runs.run("lead_ab")
    token = runs.token(run_id, "lead_ab", projects=(pg.world.a.id, pg.world.b.id))
    refused(client, token, "agent_run_project_mismatch")


def test_a_web_api_token_naming_no_run(client, runs):
    refused(client, runs.token(None), "delegated_token_without_agent_run")


def test_a_token_minted_for_the_agents_service_is_not_accepted(client, runs):
    run_id = runs.run()
    response = post(client, runs.token(run_id, audience=AGENTS_AUDIENCE), rpc("tools/list"))
    assert response.status_code == 401


def test_a_run_token_on_a_rest_route_gets_401(test_client, runs, monkeypatch):
    """web_api's REST app: its Authenticator has no audience, so it takes no delegated token."""
    import web_api.auth.deps as web_auth  # noqa: PLC0415

    monkeypatch.setattr(auth_deps, "resolve_token", store.resolve_token)
    monkeypatch.setattr(auth_deps, "load_project_permissions", store.load_project_permissions)
    run_id = runs.run()
    token = runs.token(run_id)
    with owner_pool() as pool:
        monkeypatch.setattr(web_auth, "get_db_pool", lambda: pool)
        object_id = runs.pg.world.a.oid("notes")
        for path in ("/auth/me", f"/files/{object_id}/project"):
            response = test_client.get(path, headers={"Authorization": f"Bearer {token}"})
            assert response.status_code == 401, (path, response.text)
            assert response.headers["WWW-Authenticate"] == "Bearer"


# --- the agent's allowlist and write policy (common.agent_policy, read from its definition) ---------------------------

# The Agent role (the built-in agents' service account's): no files:RunEnrichment
AGENT_TOOLS = (
    "search_files",
    "read_file",
    "get_action",
    "tag_file",
    "triage_finding",
    "create_finding",
    "run_enrichment",
)
AGENT_POLICY = {"tag_file": "auto", "triage_finding": "auto", "create_finding": "deny", "run_enrichment": "auto"}


@contextmanager
def api_token(user: str, pg):
    """An outside caller's API token for USER."""
    token = new_token(TokenKind.API)
    sql(
        "INSERT INTO auth.api_tokens (token_sha256, user_id, name) VALUES (%s, %s, 'mcpit-ext')",
        (token_hash(token), pg.world.users[user]),
    )
    try:
        yield token
    finally:
        sql("DELETE FROM auth.api_tokens WHERE token_sha256 = %s", (token_hash(token),))


def answer(response) -> tuple[str, bool]:
    found = result(response)
    return "".join(block["text"] for block in found["content"]), bool(found.get("isError"))


def actions_of(agent: str) -> list[dict]:
    with psycopg.connect(OWNER_URL, autocommit=True) as conn:
        cur = conn.execute(
            "SELECT tool_name, status, policy, agent_name, agent_run_id, username FROM mcp_actions "
            "WHERE agent_name = %s ORDER BY id",
            (agent,),
        )
        names = [c.name for c in cur.description]
        return [dict(zip(names, row, strict=True)) for row in cur.fetchall()]


def test_an_agent_run_lists_its_allowlist_its_principal_may_call_without_denied_writes(writes, runs, pg):
    runs.define(AGENT_TOOLS, AGENT_POLICY, input_builder="none")
    run_id = runs.run()
    with mcp_pg.regranted(pg.world, "a", "Agent"):
        listed = tool_names(post(writes, runs.token(run_id), rpc("tools/list")))
        # read_file is a content tool: triage_finding is approve, still listed; create_finding is deny; the Agent
        # role has no files:RunEnrichment
        assert listed == {"search_files", "read_file", "get_action", "tag_file", "triage_finding"}
        # the same user's own token: everything their permissions allow, allowlist or not
        with api_token("a", pg) as token:
            external = tool_names(post(writes, token, rpc("tools/list")))
    assert {"browse", "search_findings", "get_finding", "create_finding", "triage_finding", "tag_file"} <= external
    assert "run_enrichment" not in external


def test_an_agent_with_only_reads_sees_no_write_tool(writes, runs):
    run_id = runs.run()
    listed = tool_names(post(writes, runs.token(run_id), rpc("tools/list")))
    assert listed == set(READS)


OUTSIDE_WRITES = {"get_action", "tag_file", "triage_finding", "create_finding", "add_transform", "run_enrichment"}


@pytest.mark.parametrize("write_tools", [False, True])
def test_write_tools_off_or_on_an_agent_run_gets_what_its_definition_allows(runs, pg, seen, monkeypatch, write_tools):
    """MCP_ENABLE_WRITE_TOOLS governs outside clients only: an agent run lists and calls the write tools (and
    get_action) its definition allows either way, within its principal's permissions and its write policy."""
    runs.define(AGENT_TOOLS, AGENT_POLICY)
    run_id = runs.run()
    tag = f"mcpit-agent-off-{pg.world.tag}-{write_tools}"
    oid = pg.world.a.oid("notes")
    with route(monkeypatch, write_tools=write_tools) as c, mcp_pg.regranted(pg.world, "a", "Agent"):
        listed = tool_names(post(c, runs.token(run_id), rpc("tools/list")))
        text, error = answer(post(c, runs.token(run_id), call("tag_file", {"object_id": oid, "add": [tag]})))
    assert listed == {"search_files", "read_file", "get_action", "tag_file", "triage_finding"}
    assert not error, text
    assert tag in sql("SELECT file_tags FROM files_enriched WHERE object_id = %s", (oid,))[0][0]


@pytest.mark.parametrize("write_tools", [False, True])
def test_write_tools_off_or_on_an_outside_client(runs, pg, seen, monkeypatch, write_tools):
    """Outside clients see and call no write tool, nor get_action, with the setting off, exactly as before."""
    oid = pg.world.a.oid("notes")
    with route(monkeypatch, write_tools=write_tools) as c, api_token("a", pg) as token:
        listed = tool_names(post(c, token, rpc("tools/list")))
        text, error = answer(post(c, token, call("tag_file", {"object_id": oid, "add": ["x"]})))
        overview, _ = answer(post(c, token, call("get_overview")))
    if write_tools:
        assert {"get_action", "tag_file", "triage_finding"} <= listed and not error, text
        assert "write_tools: yes" in overview
    else:
        assert not OUTSIDE_WRITES & listed
        assert error and text == "Unknown tool: tag_file"
        assert "write_tools: no" in overview


def test_with_write_tools_off_a_person_approves_an_agents_queued_write(client, runs, pg):
    """The approval queue works for an agent's writes with the setting off (an outside client's would be refused)."""
    import asyncio  # noqa: PLC0415
    from dataclasses import replace  # noqa: PLC0415

    sent = []

    async def send(event):
        sent.append(event)

    runs.define(("triage_finding",), {"triage_finding": "approve"})
    run_id = runs.run()
    fid = pg.world.a.findings["vuln"]
    arguments = {"finding_ids": [fid], "value": "needs_review", "explanation": "approve me off"}
    text, error = answer(post(client, runs.token(run_id), call("triage_finding", arguments)))
    assert not error and json.loads(text)["status"] == "pending_approval", text
    action_id = json.loads(text)["action_id"]
    approver = replace(mcp_pg.principals(pg.world)["mgr"], credential=TokenKind.SESSION)
    patch = pytest.MonkeyPatch()
    patch.setattr(mcp_actions, "_send", send)
    try:
        done = asyncio.run(mcp_actions.decide(action_id, approver, approve=True, note=None))
    finally:
        patch.undo()
    assert done.status == "executed", done.error
    assert triage_rows(fid)[-1]["explanation"] == "approve me off"


def test_a_tool_outside_the_allowlist_is_refused_as_unknown(writes, runs, pg):
    runs.define(AGENT_TOOLS, AGENT_POLICY)
    run_id = runs.run()
    token = runs.token(run_id)
    # the principal may browse and search findings, the agent may not
    for name, arguments in (("browse", {}), ("search_findings", {"limit": 1})):
        text, error = answer(post(writes, token, call(name, arguments)))
        assert error and text == f"Unknown tool: {name}"
    # and a write outside the allowlist the principal could make
    text, error = answer(post(writes, token, call("start_decompile", {"object_id": pg.world.a.oid("exe")})))
    assert error and text == "Unknown tool: start_decompile"
    assert actions_of(runs.agent) == []


def test_an_allowlisted_tool_the_principal_may_not_call_is_refused_as_unknown(writes, runs, pg):
    runs.define(AGENT_TOOLS, AGENT_POLICY)
    run_id = runs.run()
    with mcp_pg.regranted(pg.world, "a", "Agent"):
        text, error = answer(
            post(
                writes,
                runs.token(run_id),
                call("run_enrichment", {"object_id": pg.world.a.oid("notes"), "module_name": "module_one"}),
            )
        )
    assert error and text == "Unknown tool: run_enrichment"
    assert actions_of(runs.agent) == []


def test_auto_runs_at_once_and_records_the_agent(writes, runs, pg):
    runs.define(("tag_file",), {"tag_file": "auto"})
    run_id = runs.run()
    tag = f"mcpit-agent-tag-{pg.world.tag}"
    oid = pg.world.a.oid("notes")
    text, error = answer(post(writes, runs.token(run_id), call("tag_file", {"object_id": oid, "add": [tag]})))
    assert not error, text
    assert tag in sql("SELECT file_tags FROM files_enriched WHERE object_id = %s", (oid,))[0][0]
    (row,) = actions_of(runs.agent)
    assert (row["tool_name"], row["status"], row["policy"], row["agent_run_id"]) == (
        "tag_file",
        "executed",
        "auto",
        run_id,
    )
    assert row["username"] == f"mcpit-a-{pg.world.tag}"  # the run's principal, with no prefix


def test_removing_tags_waits_even_for_an_agent_with_tag_file_auto(writes, runs, pg):
    runs.define(("tag_file",), {"tag_file": "auto"})
    run_id = runs.run()
    out = post(writes, runs.token(run_id), call("tag_file", {"object_id": pg.world.a.oid("notes"), "remove": ["x"]}))
    text, error = answer(out)
    assert not error and json.loads(text)["status"] == "pending_approval"
    (row,) = actions_of(runs.agent)
    assert (row["status"], row["policy"]) == ("pending", "approve")


def test_approve_queues_the_write_with_the_agent_and_run(writes, runs, pg):
    runs.define(("triage_finding",), {"triage_finding": "approve"})
    run_id = runs.run()
    fid = pg.world.a.findings["vuln"]
    before = sql("SELECT count(*) FROM findings_triage_history WHERE finding_id = %s", (fid,))[0][0]
    text, error = answer(
        post(
            writes,
            runs.token(run_id),
            call("triage_finding", {"finding_ids": [fid], "value": "needs_review", "explanation": "look"}),
        )
    )
    assert not error and json.loads(text)["status"] == "pending_approval"
    (row,) = actions_of(runs.agent)
    assert (row["status"], row["policy"], row["agent_name"], row["agent_run_id"]) == (
        "pending", "approve", runs.agent, run_id
    )  # fmt: skip
    assert sql("SELECT count(*) FROM findings_triage_history WHERE finding_id = %s", (fid,))[0][0] == before


def test_deny_is_not_listed_and_refused(writes, runs, pg):
    runs.define(("search_files", "create_finding"), {"create_finding": "deny"})
    run_id = runs.run()
    token = runs.token(run_id)
    assert "create_finding" not in tool_names(post(writes, token, rpc("tools/list")))
    arguments = {
        "object_id": pg.world.a.oid("notes"),
        "finding_name": "agent_denied",
        "category": "misc",
        "severity": 1,
        "summary": "x",
    }
    text, error = answer(post(writes, token, call("create_finding", arguments)))
    assert error and "does not allow create_finding" in text
    assert [r["status"] for r in actions_of(runs.agent)] == ["denied"]
    assert sql("SELECT count(*) FROM findings WHERE finding_name = 'agent_denied'")[0][0] == 0


def triage(writes, runs, run_id, fid):
    return answer(
        post(
            writes,
            runs.token(run_id),
            call("triage_finding", {"finding_ids": [fid], "value": "needs_review", "explanation": "agent"}),
        )
    )


def test_the_untrusted_read_rule_turns_auto_into_approve(writes, runs, pg):
    """An agent with a content tool (or an input builder) and triage_finding auto gets approve; tag_file keeps auto."""
    runs.define(("read_file", "triage_finding", "tag_file"), {"triage_finding": "auto", "tag_file": "auto"})
    run_id = runs.run()
    text, error = triage(writes, runs, run_id, pg.world.a.findings["vuln"])
    assert not error and json.loads(text)["status"] == "pending_approval"
    tag = f"mcpit-untrusted-{pg.world.tag}"
    text, error = answer(
        post(writes, runs.token(run_id), call("tag_file", {"object_id": pg.world.a.oid("notes"), "add": [tag]}))
    )
    assert not error, text
    assert [(r["tool_name"], r["policy"]) for r in actions_of(runs.agent)] == [
        ("triage_finding", "approve"),
        ("tag_file", "auto"),
    ]

    # an input builder alone counts too
    runs.define(("triage_finding",), {"triage_finding": "auto"}, input_builder="finding_summary")
    text, error = triage(writes, runs, runs.run(), pg.world.a.findings["vuln"])
    assert not error and json.loads(text)["status"] == "pending_approval"


def test_the_override_keeps_auto_after_untrusted_read(writes, runs, pg):
    runs.define(("read_file", "triage_finding"), {"triage_finding": "auto"}, "finding_summary", allow_auto=True)
    run_id = runs.run()
    fid = pg.world.a.findings["vuln"]
    text, error = triage(writes, runs, run_id, fid)
    assert not error, text
    (row,) = actions_of(runs.agent)
    assert (row["status"], row["policy"]) == ("executed", "auto")
    (automated,) = sql(
        "SELECT automated FROM findings_triage_history WHERE finding_id = %s AND explanation = 'agent'", (fid,)
    )[0]
    assert automated is True


def test_an_agents_finding_is_written_under_its_namespace(writes, runs, pg):
    runs.define(("create_finding",), {"create_finding": "auto"})
    run_id = runs.run()
    name = f"agent_found_{pg.world.tag}"
    arguments = {
        "object_id": pg.world.a.oid("notes"),
        "finding_name": name,
        "category": "misc",
        "severity": 1,
        "summary": "x",
    }
    text, error = answer(post(writes, runs.token(run_id), call("create_finding", arguments)))
    assert not error, text
    ((origin,),) = sql("SELECT origin_name FROM findings WHERE finding_name = %s", (name,))
    assert origin == f"agent:{runs.agent}"


def test_an_edit_to_the_definition_applies_at_the_runs_next_request(writes, runs, pg):
    runs.define(("search_files", "tag_file"), {"tag_file": "auto"})
    run_id = runs.run()
    token = runs.token(run_id)
    assert "tag_file" in tool_names(post(writes, token, rpc("tools/list")))
    runs.define(("search_files", "tag_file"), {"tag_file": "deny"})
    assert "tag_file" not in tool_names(post(writes, token, rpc("tools/list")))
    runs.define(("search_files",))
    text, error = answer(post(writes, token, call("tag_file", {"object_id": pg.world.a.oid("notes"), "add": ["x"]})))
    assert error and text == "Unknown tool: tag_file"


def test_the_run_check_carries_the_definitions_policy(runs, pg):
    """check_agent_run reads the policy columns with the run (owner connection), as common.agent_policy builds it."""
    runs.define(("read_file", "triage_finding", "add_transform"), {"triage_finding": "auto", "add_transform": "auto"})
    run_id = runs.run()
    principal = Principal(
        user_id=pg.world.users["a"],
        username="x",
        kind="user",
        roles=(),
        permissions=frozenset(),
        credential=TokenKind.DELEGATED,
        credential_id="",
        token_project_ids=(pg.world.a.id,),
        agent_run_id=run_id,
    )
    with psycopg.connect(OWNER_URL, autocommit=True) as conn:
        found = mcp_caller.check_agent_run(conn, principal)
    assert found.policy.tools == {"read_file", "triage_finding", "add_transform"}
    assert dict(found.policy.write_policy) == {"triage_finding": "approve", "add_transform": "auto"}
    assert found.policy.receives_untrusted_content


# --- a built-in agent's output handler (no toolsets: the tools its handler writes with, never offered to the model) ---


def triage_rows(fid: int) -> list[dict]:
    with psycopg.connect(OWNER_URL, autocommit=True) as conn:
        cur = conn.execute(
            "SELECT value, explanation, confidence, true_positive_context, automated, username, action_id "
            "FROM findings_triage_history WHERE finding_id = %s ORDER BY id",
            (fid,),
        )
        names = [c.name for c in cur.description]
        return [dict(zip(names, row, strict=True)) for row in cur.fetchall()]


def as_finding_validator(runs) -> None:
    """The built-in finding-validator's definition as seeded."""
    runs.define(
        (), {"triage_finding": "auto"}, input_builder="finding_summary", allow_auto=True, output_handler="triage"
    )


def test_a_handlers_tool_is_allowed_for_the_runs_token_only_by_its_output_handler(writes, runs, pg):
    fid = pg.world.a.findings["vuln"]
    arguments = {"finding_ids": [fid], "value": "needs_review", "explanation": "e", "confidence": 0.5}
    runs.define((), {"triage_finding": "auto"}, input_builder="finding_summary", allow_auto=True)
    run_id = runs.run()
    token = runs.token(run_id)
    assert tool_names(post(writes, token, rpc("tools/list"))) == set()
    text, error = answer(post(writes, token, call("triage_finding", arguments)))
    assert error and text == "Unknown tool: triage_finding"
    as_finding_validator(runs)
    assert tool_names(post(writes, token, rpc("tools/list"))) == {"triage_finding"}
    text, error = answer(post(writes, token, call("triage_finding", arguments)))
    assert not error, text


def test_the_triage_handlers_calls_write_todays_rows(writes, runs, pg):
    """The finding-validator's calls (agents/builtin/hooks.py write_triage): the model's decision, and not_triaged for
    a finding with no summary; under the run's principal, automated, with the action's id."""
    as_finding_validator(runs)
    run_id = runs.run()
    token = runs.token(run_id)
    fid = pg.world.a.findings["vuln"]
    decided = {
        "finding_ids": [fid],
        "value": "true_positive",
        "explanation": "A live AWS key.",
        "confidence": 0.9,
        "true_positive_context": "Grants S3 access.",
    }
    none = {"finding_ids": [fid], "value": "not_triaged", "explanation": "No summary available", "confidence": 0.0}
    for arguments in (decided, none):
        text, error = answer(post(writes, token, call("triage_finding", arguments)))
        assert not error and text.startswith("status: executed"), text
    rows = triage_rows(fid)[-2:]
    assert [(r["value"], r["explanation"], r["true_positive_context"]) for r in rows] == [
        ("true_positive", "A live AWS key.", "Grants S3 access."),
        ("not_triaged", "No summary available", None),
    ]
    assert [round(r["confidence"], 2) for r in rows] == [0.9, 0.0]
    assert all(r["automated"] and r["username"] == f"mcpit-a-{pg.world.tag}" and r["action_id"] for r in rows)
    assert [(a["tool_name"], a["status"], a["policy"], a["agent_run_id"]) for a in actions_of(runs.agent)] == [
        ("triage_finding", "executed", "auto", run_id),
        ("triage_finding", "executed", "auto", run_id),
    ]


def test_the_credential_handlers_finding_is_written_under_the_agents_namespace(writes, runs, pg):
    """The credential-analyzer's create_finding call (agents/builtin/hooks.py credential_analysis)."""
    runs.define(
        (),
        {"add_transform": "auto", "create_finding": "auto"},
        input_builder="file_text",
        allow_auto=True,
        output_handler="credential_analysis",
    )
    run_id = runs.run()
    assert tool_names(post(writes, runs.token(run_id), rpc("tools/list"))) == {"add_transform", "create_finding"}
    oid = pg.world.a.oid("notes")
    arguments = {
        "object_id": oid,
        "finding_name": "llm_extracted_credentials",
        "category": "credential",
        "severity": 8,
        "summary": "# Credentials\n\n- hunter2",
        "details": {"credentials": [{"credential": "hunter2", "context": "password=hunter2"}]},
    }
    text, error = answer(post(writes, runs.token(run_id), call("create_finding", arguments)))
    assert not error, text
    ((category, severity, origin_type, origin_name, alerted),) = sql(
        "SELECT category, severity, origin_type, origin_name, alerted_at IS NOT NULL FROM findings "
        "WHERE object_id = %s AND finding_name = 'llm_extracted_credentials' AND origin_name = %s",
        (oid, f"agent:{runs.agent}"),
    )
    assert (category, severity, origin_type, origin_name, alerted) == (
        "credential",
        8,
        "ai_agent",
        f"agent:{runs.agent}",
        True,
    )


def test_get_overview_says_write_tools_only_for_an_agent_with_some(writes, runs):
    runs.define(("get_overview", "search_files"))
    run_id = runs.run()
    text, error = answer(post(writes, runs.token(run_id), call("get_overview")))
    assert not error and "write_tools: no" in text, text
    runs.define(("get_overview", "tag_file"), {"tag_file": "auto"})
    text, error = answer(post(writes, runs.token(run_id), call("get_overview")))
    assert not error and "write_tools: yes" in text, text


# --- test runs: the editor's draft, no write runs without approval ----------------------------------------------


def draft(tools, write_policy, output_handler="none"):
    """A test run's snapshot: the draft as the agents service stores it (it already has no auto there; these tests give
    auto too to show web_api doesn't rely on that)."""
    return {
        "toolsets": [{"server": "nemesis", "tools": list(tools)}],
        "write_policy": write_policy,
        "input_builder": "none",
        "allow_auto_after_untrusted_read": True,
        "output_handler": output_handler,
    }


def test_a_test_run_writes_nothing_without_approval_even_where_the_stored_agent_is_auto(writes, runs, pg):
    runs.define(("tag_file",), {"tag_file": "auto"})  # the stored definition would tag at once
    run_id = runs.run(trigger_type="test", snapshot=draft(("tag_file",), {"tag_file": "auto"}))
    tag = f"mcpit-test-run-{pg.world.tag}"
    oid = pg.world.a.oid("notes")
    text, error = answer(post(writes, runs.token(run_id), call("tag_file", {"object_id": oid, "add": [tag]})))
    assert not error and json.loads(text)["status"] == "pending_approval", text
    assert tag not in (sql("SELECT file_tags FROM files_enriched WHERE object_id = %s", (oid,))[0][0] or [])
    (row,) = actions_of(runs.agent)
    assert (row["status"], row["policy"], row["agent_run_id"]) == ("pending", "approve", run_id)


def test_a_test_runs_denied_write_is_refused_as_for_the_agent_itself(writes, runs, pg):
    """deny stays deny: not offered, and a call is refused (recorded denied) exactly as for the saved agent, even when
    the stored definition of the same name says auto."""
    runs.define(("search_files", "tag_file"), {"tag_file": "auto"})
    run_id = runs.run(trigger_type="test", snapshot=draft(("search_files", "tag_file"), {"tag_file": "deny"}))
    token = runs.token(run_id)
    assert "tag_file" not in tool_names(post(writes, token, rpc("tools/list")))
    oid = pg.world.a.oid("notes")
    tag = f"mcpit-denied-{pg.world.tag}"
    text, error = answer(post(writes, token, call("tag_file", {"object_id": oid, "add": [tag]})))
    assert error and "does not allow tag_file" in text, text
    assert [r["status"] for r in actions_of(runs.agent)] == ["denied"]
    assert tag not in (sql("SELECT file_tags FROM files_enriched WHERE object_id = %s", (oid,))[0][0] or [])


def test_a_test_runs_write_without_a_policy_is_denied(writes, runs, pg):
    run_id = runs.run(trigger_type="test", snapshot=draft(("search_files", "tag_file"), {}))
    assert "tag_file" not in tool_names(post(writes, runs.token(run_id), rpc("tools/list")))


def test_a_test_runs_approve_stays_approve(writes, runs, pg):
    runs.define(("triage_finding",), {"triage_finding": "auto"})
    run_id = runs.run(trigger_type="test", snapshot=draft(("triage_finding",), {"triage_finding": "approve"}))
    fid = pg.world.a.findings["vuln"]
    before = sql("SELECT count(*) FROM findings_triage_history WHERE finding_id = %s", (fid,))[0][0]
    arguments = {"finding_ids": [fid], "value": "needs_review", "explanation": "test run"}
    text, error = answer(post(writes, runs.token(run_id), call("triage_finding", arguments)))
    assert not error and json.loads(text)["status"] == "pending_approval", text
    (row,) = actions_of(runs.agent)
    assert (row["status"], row["policy"], row["agent_run_id"]) == ("pending", "approve", run_id)
    assert sql("SELECT count(*) FROM findings_triage_history WHERE finding_id = %s", (fid,))[0][0] == before


def test_a_test_run_may_use_only_its_drafts_allowlist(writes, runs, pg):
    # the stored definition allows triage_finding (auto); the draft does not
    runs.define(("search_files", "triage_finding"), {"triage_finding": "auto"})
    run_id = runs.run(trigger_type="test", snapshot=draft(("search_files",), {}))
    token = runs.token(run_id)
    names = tool_names(post(writes, token, rpc("tools/list")))
    assert "search_files" in names and "triage_finding" not in names
    fid = pg.world.a.findings["vuln"]
    arguments = {"finding_ids": [fid], "value": "needs_review", "explanation": "x"}
    text, error = answer(post(writes, token, call("triage_finding", arguments)))
    assert error and text == "Unknown tool: triage_finding"
    assert actions_of(runs.agent) == []


def test_a_test_run_is_not_held_by_its_stored_definitions_enabled_or_pause_but_by_the_global_pause(client, runs, pg):
    runs.set_agent(enabled=False, paused_reason="breaker")
    run_id = runs.run(trigger_type="test", snapshot=draft(("search_files",), {}))
    token = runs.token(run_id)
    assert post(client, token, rpc("tools/list")).status_code == 200
    # an unsaved draft: no stored definition of its name
    unsaved = runs.run(trigger_type="test", snapshot=draft(("search_files",), {}), agent=runs.agent + "-draft")
    assert post(client, runs.token(unsaved), rpc("tools/list")).status_code == 200
    sql("INSERT INTO agent_global_pause (id, paused, reason) VALUES (1, TRUE, 'outage')")
    response = post(client, token, rpc("tools/list"))
    assert response.status_code == 403 and response.json()["detail"] == "agents_paused"
