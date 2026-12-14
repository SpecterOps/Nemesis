"""Agent runs calling the MCP route with the delegated token the agents service mints for a run attempt, against the
real `auth` and agent tables.

Nothing is faked between the HTTP request and the database: the route's McpAuth runs the MCP Authenticator
(audience web-api) over auth.delegated_tokens, then checks the token's run in agent_runs and agent_definitions (as
the owner, as web_api does), and the tool reads as the run's principal under row-level security. The tokens are
minted with common.auth.store.mint_delegated_token, as the agents service's toolsets.mint_run_token does.

Needs the database variables of mcp_pg.py.
"""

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
from web_api.mcp import caller as mcp_caller
from web_api.mcp.server import create_mcp

pytestmark = needs_postgres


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


class Runs:
    """An agent definition and runs of it in the seeded world, with tokens minted for them; removed afterwards."""

    def __init__(self, pg):
        self.pg = pg
        self.agent = f"mcpit-agent-{pg.world.tag}-{uuid.uuid4().hex[:4]}"
        sql(
            "INSERT INTO agent_definitions (name, display_name, input_kind) VALUES (%s, 'Test agent', 'text')",
            (self.agent,),
        )

    def run(self, user: str = "a", project=None, status: str = "running") -> uuid.UUID:
        project_id = project or self.pg.world.a.id
        ((run_id,),) = sql(
            "INSERT INTO agent_runs (agent_name, definition_snapshot, trigger_type, started_by, principal_user_id, "
            "project_id, status) VALUES (%s, %s, 'manual', 'mcpit', %s, %s, %s) RETURNING id",
            (self.agent, Jsonb({}), self.pg.world.users[user], project_id, status),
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
        sql("DELETE FROM agent_runs WHERE agent_name = %s", (self.agent,))  # their tokens go with them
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


@pytest.fixture
def client(pg, runs, seen, monkeypatch):
    """An MCP route as web_api builds it: the MCP Authenticator (audience web-api) over the real auth tables, and the
    run check on the owner's connection."""
    monkeypatch.setattr(auth_deps, "resolve_token", store.resolve_token)
    monkeypatch.setattr(auth_deps, "load_project_permissions", store.load_project_permissions)
    authenticator = Authenticator(lambda: psycopg.connect(OWNER_URL, autocommit=True), audience=WEB_API_AUDIENCE)
    with owner_pool() as pool:
        monkeypatch.setattr(mcp_caller, "_owner_pool", lambda: pool)
        server = create_mcp(NEMESIS_URL, authenticator.resolve)
        app = FastAPI(root_path="/api", lifespan=lambda _app: server.run())
        app.router.routes.append(server.route())
        with TestClient(app, base_url=BASE_URL) as c:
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
