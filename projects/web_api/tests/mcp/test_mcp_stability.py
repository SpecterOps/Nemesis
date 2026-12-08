"""Two properties of the MCP route that no single tool owns: the tool list does not depend on the enrichment service,
and an expired token is refused like any other bad credential."""

from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

from auth_helpers import make_principal
from common.auth import store
from common.auth.deps import Authenticator
from common.auth.permissions import Permission
from common.auth.tokens import TokenKind, new_token, token_hash
from fastapi import FastAPI
from fastapi.testclient import TestClient
from mcp.server.mcpserver.exceptions import ToolError
from mcp_helpers import BASE_URL, NEMESIS_URL, Tokens, build_app, call, headers, result, rpc, text_of
from web_api.mcp import reference
from web_api.mcp.server import create_mcp

EVERYTHING = make_principal(*Permission, username="admin")


def listing_bytes(client, token) -> bytes:
    response = client.post("/mcp", json=rpc("tools/list"), headers=headers(token))
    result(response)
    return response.content


def test_the_tool_list_is_the_same_whether_or_not_the_enrichment_service_answers(monkeypatch):
    tokens = Tokens().install(monkeypatch)
    token = tokens.issue(EVERYTHING)

    async def up():
        return ["yara", "pe_analysis"]

    async def down():
        raise ToolError("The enrichment service is not available right now; try again later.")

    app, _ = build_app()
    with TestClient(app, base_url=BASE_URL) as client:
        monkeypatch.setattr(reference, "_fetch_enrichment_modules", up)
        reachable = listing_bytes(client, token)
        monkeypatch.setattr(reference, "_fetch_enrichment_modules", down)
        unreachable = listing_bytes(client, token)
        # the service being down changes answers, not definitions
        text, error = text_of(
            client.post("/mcp", json=call("get_reference", {"topic": "enrichment_modules"}), headers=headers(token))
        )
        assert error and "not available" in text
    assert reachable == unreachable


class ExpiringTokenDb:
    """A stand-in for the auth tables: one API token that expired a minute ago. It answers the way the real lookup
    does, which filters on `expires_at` in SQL, so the test also checks that the SQL does."""

    def __init__(self, token: str, expires_at: datetime):
        self.hash = token_hash(token)
        self.expires_at = expires_at
        self.statements: list[str] = []

    @contextmanager
    def connection(self):
        db = self

        class Cursor:
            row = None

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def execute(self, sql, params=None):
                db.statements.append(sql)
                valid = "expires_at > now()" in sql and db.expires_at > datetime.now(UTC)
                self.row = None if not valid else (_ for _ in ()).throw(AssertionError("expired token resolved"))

            def fetchone(self):
                return self.row

        class Conn:
            def cursor(self):
                return Cursor()

        yield Conn()


def test_an_expired_api_token_gets_401_with_a_bearer_challenge_through_the_real_resolver():
    token = new_token(TokenKind.API)
    db = ExpiringTokenDb(token, datetime.now(UTC) - timedelta(minutes=1))
    server = create_mcp(NEMESIS_URL, Authenticator(db.connection).resolve)
    app = FastAPI(root_path="/api", lifespan=lambda _app: server.run())
    app.router.routes.append(server.route())
    with TestClient(app, base_url=BASE_URL) as client:
        for body in (rpc("tools/list"), call("get_reference", {"topic": "guide"})):
            response = client.post("/mcp", json=body, headers=headers(token), follow_redirects=False)
            assert response.status_code == 401
            assert response.headers["WWW-Authenticate"] == "Bearer"
    # the real lookup ran (not a stub) and its SQL refuses an expired token
    assert db.statements and all("expires_at > now()" in s for s in db.statements)
    assert store._API_TOKEN_SQL in db.statements


def test_the_tool_list_is_the_same_whether_or_not_the_decompiler_service_answers(monkeypatch):
    tokens = Tokens().install(monkeypatch)
    token = tokens.issue(EVERYTHING)

    async def up():
        return [{"name": "ilspy", "display_name": "ILSpy", "formats": ["pe"], "available": True}]

    async def down():
        raise ToolError("The decompiler service isn't reachable. Try again shortly.")

    app, _ = build_app()
    with TestClient(app, base_url=BASE_URL) as client:
        monkeypatch.setattr(reference, "_fetch_decompilers", up)
        reachable = listing_bytes(client, token)
        monkeypatch.setattr(reference, "_fetch_decompilers", down)
        unreachable = listing_bytes(client, token)
        text, error = text_of(
            client.post("/mcp", json=call("get_reference", {"topic": "decompilers"}), headers=headers(token))
        )
        assert error and "isn't reachable" in text
    assert reachable == unreachable
