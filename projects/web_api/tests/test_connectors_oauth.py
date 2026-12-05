"""The OAuth client for MCP servers (web_api.connectors.oauth), against a server that exists only in this file."""

import json
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from web_api.connectors import oauth

MCP = "https://mcp.example.test/mcp"
AS = "https://auth.example.test"
CALLBACK = "https://nemesis.example.test/api/connectors/oauth/callback"


def as_metadata(**overrides):
    document = {
        "issuer": AS,
        "authorization_endpoint": f"{AS}/authorize",
        "token_endpoint": f"{AS}/token",
        "registration_endpoint": f"{AS}/register",
        "code_challenge_methods_supported": ["S256"],
    }
    return {**document, **overrides}


class Server:
    """An MCP server and its authorization server: a table of URL -> answer, and a record of what was asked."""

    def __init__(self, **pages):
        self.pages = {
            MCP: httpx.Response(
                401,
                headers={
                    "WWW-Authenticate": 'Bearer resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource/mcp"'
                },
            ),
            "https://mcp.example.test/.well-known/oauth-protected-resource/mcp": {
                "resource": MCP,
                "authorization_servers": [AS],
                "scopes_supported": ["read"],
            },
            f"{AS}/.well-known/oauth-authorization-server": as_metadata(),
            **pages,
        }
        self.requests: list[httpx.Request] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        page = self.pages.get(str(request.url), httpx.Response(404))
        if callable(page):
            page = page(request)
        return page if isinstance(page, httpx.Response) else httpx.Response(200, json=page)

    def http(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handle))

    def form(self, index=-1) -> dict[str, str]:
        return {k: v[0] for k, v in parse_qs(self.requests[index].content.decode()).items()}


SERVER = oauth.ServerMetadata(
    resource=MCP,
    issuer=AS,
    authorization_endpoint=f"{AS}/authorize",
    token_endpoint=f"{AS}/token",
    registration_endpoint=f"{AS}/register",
    scopes=("read",),
)


# --- discovery -----------------------------------------------------------------------------------------------


def test_discovery_follows_the_servers_401_to_its_metadata_and_authorization_server():
    assert oauth.discover(Server().http, MCP) == SERVER


def test_discovery_falls_back_to_the_well_known_locations_when_the_401_names_none():
    server = Server(**{MCP: httpx.Response(401)})
    assert oauth.discover(server.http, MCP) == SERVER


def test_a_pointer_to_metadata_on_another_host_is_not_followed():
    elsewhere = "https://evil.example.test/metadata"
    server = Server(
        **{
            MCP: httpx.Response(401, headers={"WWW-Authenticate": f'Bearer resource_metadata="{elsewhere}"'}),
            elsewhere: {"resource": MCP, "authorization_servers": ["https://evil.example.test"]},
        }
    )
    assert oauth.discover(server.http, MCP).issuer == AS
    assert elsewhere not in [str(r.url) for r in server.requests]


def test_a_server_without_resource_metadata_is_its_own_authorization_server():
    origin = "https://mcp.example.test"
    server = Server(
        **{
            MCP: httpx.Response(401),
            "https://mcp.example.test/.well-known/oauth-protected-resource/mcp": httpx.Response(404),
            f"{origin}/.well-known/oauth-authorization-server": as_metadata(
                issuer=origin, authorization_endpoint=f"{origin}/authorize", token_endpoint=f"{origin}/token"
            ),
        }
    )
    found = oauth.discover(server.http, MCP)
    assert (found.issuer, found.resource, found.token_endpoint) == (origin, MCP, f"{origin}/token")


def test_openid_configuration_is_read_when_there_is_no_oauth_metadata():
    server = Server(
        **{
            f"{AS}/.well-known/oauth-authorization-server": httpx.Response(404),
            f"{AS}/.well-known/openid-configuration": as_metadata(),
        }
    )
    assert oauth.discover(server.http, MCP).token_endpoint == f"{AS}/token"


@pytest.mark.parametrize(
    "pages, message",
    [
        ({f"{AS}/.well-known/oauth-authorization-server": as_metadata(issuer="https://other.example.test")}, "issuer"),
        (
            {f"{AS}/.well-known/oauth-authorization-server": as_metadata(code_challenge_methods_supported=["plain"])},
            "PKCE",
        ),
        ({f"{AS}/.well-known/oauth-authorization-server": as_metadata(code_challenge_methods_supported=None)}, "PKCE"),
        (
            {
                f"{AS}/.well-known/oauth-authorization-server": as_metadata(
                    token_endpoint="http://auth.example.test/token"
                )
            },
            "HTTPS",
        ),
        (
            {f"{AS}/.well-known/oauth-authorization-server": as_metadata(authorization_endpoint="javascript:alert(1)")},
            "URL",
        ),
        ({f"{AS}/.well-known/oauth-authorization-server": httpx.Response(404)}, "No authorization server metadata"),
        (
            {
                "https://mcp.example.test/.well-known/oauth-protected-resource/mcp": {
                    "resource": "https://other.example.test/mcp",
                    "authorization_servers": [AS],
                }
            },
            "another resource",
        ),
        (
            {"https://mcp.example.test/.well-known/oauth-protected-resource/mcp": {"resource": MCP}},
            "no authorization server",
        ),
    ],
)
def test_discovery_refuses_documents_it_cannot_trust(pages, message):
    with pytest.raises(oauth.OAuthError, match=message):
        oauth.discover(Server(**pages).http, MCP)


@pytest.mark.parametrize(
    "resource, covers",
    [
        (MCP, True),
        ("https://mcp.example.test", True),
        ("https://mcp.example.test/", True),
        ("https://mcp.example.test/mc", False),  # a prefix of the text, not of the path
        ("https://mcp.example.tes", False),
        ("https://mcp.example.test/mcp/v2", False),
        ("http://mcp.example.test/mcp", False),
    ],
)
def test_the_metadata_must_be_about_the_server_that_was_asked(resource, covers):
    assert oauth._covers(resource, MCP) is covers


def test_an_unreachable_server_is_an_oauth_error():
    def refuse(request):
        raise httpx.ConnectError("blocked by the proxy")

    with pytest.raises(oauth.OAuthError, match="Could not reach"):
        oauth.discover(lambda: httpx.Client(transport=httpx.MockTransport(refuse)), MCP)


def test_server_metadata_survives_being_stored_as_json():
    assert oauth.ServerMetadata.from_dict(json.loads(json.dumps(SERVER.as_dict()))) == SERVER


# --- registration and the authorization request ---------------------------------------------------------------


def test_registration_asks_for_a_public_client_with_exactly_our_callback():
    server = Server(**{f"{AS}/register": httpx.Response(201, json={"client_id": "client-1"})})
    assert oauth.register(server.http, SERVER, CALLBACK, "Nemesis") == "client-1"
    sent = json.loads(server.requests[-1].content)
    assert sent["redirect_uris"] == [CALLBACK]
    assert sent["token_endpoint_auth_method"] == "none"
    assert sent["grant_types"] == ["authorization_code", "refresh_token"]


def test_a_refused_registration_is_an_error():
    server = Server(**{f"{AS}/register": httpx.Response(400, json={"error": "invalid_redirect_uri"})})
    with pytest.raises(oauth.OAuthError, match="invalid_redirect_uri"):
        oauth.register(server.http, SERVER, CALLBACK, "Nemesis")


def test_a_server_that_does_not_register_clients_needs_a_client_id_from_the_administrator():
    metadata = oauth.ServerMetadata.from_dict({**SERVER.as_dict(), "registration_endpoint": None})
    with pytest.raises(oauth.OAuthError, match="client ID"):
        oauth.register(Server().http, metadata, CALLBACK, "Nemesis")


def test_the_authorization_url_carries_pkce_the_state_and_the_resource():
    url = oauth.authorization_url(SERVER, "client-1", CALLBACK, "the-state", "the-challenge")
    assert url.startswith(f"{AS}/authorize?")
    query = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
    assert query == {
        "response_type": "code",
        "client_id": "client-1",
        "redirect_uri": CALLBACK,
        "state": "the-state",
        "code_challenge": "the-challenge",
        "code_challenge_method": "S256",
        "resource": MCP,
        "scope": "read",
    }


# --- tokens --------------------------------------------------------------------------------------------------


def test_the_code_is_redeemed_with_the_verifier_for_the_resource():
    server = Server(
        **{f"{AS}/token": {"access_token": "at-1", "refresh_token": "rt-1", "expires_in": 600, "token_type": "Bearer"}}
    )
    tokens = oauth.exchange_code(server.http, SERVER, "client-1", "the-code", CALLBACK, "the-verifier")
    assert (tokens.access_token, tokens.refresh_token) == ("at-1", "rt-1")
    assert tokens.fresh() and not tokens.fresh(now=tokens.expires_at - 30)
    assert server.form() == {
        "grant_type": "authorization_code",
        "code": "the-code",
        "redirect_uri": CALLBACK,
        "client_id": "client-1",
        "code_verifier": "the-verifier",
        "resource": MCP,
    }


def test_a_client_secret_is_sent_only_when_the_client_has_one():
    server = Server(**{f"{AS}/token": {"access_token": "at-1"}})
    oauth.exchange_code(server.http, SERVER, "client-1", "c", CALLBACK, "v", "s3cret")
    assert server.form()["client_secret"] == "s3cret"
    oauth.refresh(server.http, SERVER, "client-1", "rt-1")
    assert "client_secret" not in server.form()


def test_a_refresh_returns_the_rotated_refresh_token():
    server = Server(**{f"{AS}/token": {"access_token": "at-2", "refresh_token": "rt-2", "expires_in": 600}})
    tokens = oauth.refresh(server.http, SERVER, "client-1", "rt-1")
    assert (tokens.access_token, tokens.refresh_token) == ("at-2", "rt-2")
    assert server.form() == {
        "grant_type": "refresh_token",
        "refresh_token": "rt-1",
        "client_id": "client-1",
        "resource": MCP,
    }


def test_a_refresh_keeps_the_refresh_token_when_the_server_does_not_rotate():
    server = Server(**{f"{AS}/token": {"access_token": "at-2"}})
    assert oauth.refresh(server.http, SERVER, "client-1", "rt-1").refresh_token == "rt-1"


@pytest.mark.parametrize(
    "answer",
    [httpx.Response(400, json={"error": "invalid_grant"}), httpx.Response(401, json={"error": "invalid_client"})],
)
def test_a_refused_refresh_means_the_user_must_connect_again(answer):
    with pytest.raises(oauth.ReauthorizationRequired):
        oauth.refresh(Server(**{f"{AS}/token": answer}).http, SERVER, "client-1", "rt-1")


def test_a_server_error_during_a_refresh_does_not_cost_the_user_their_connection():
    with pytest.raises(oauth.OAuthError) as raised:
        oauth.refresh(Server(**{f"{AS}/token": httpx.Response(503)}).http, SERVER, "client-1", "rt-1")
    assert not isinstance(raised.value, oauth.ReauthorizationRequired)


@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(400, json={"error": "invalid_grant"}),
        httpx.Response(200, json={"refresh_token": "rt"}),
        httpx.Response(200, json={"access_token": "at", "token_type": "mac"}),
        httpx.Response(200, text="not json"),
    ],
)
def test_an_unusable_answer_to_a_code_is_an_error(answer):
    with pytest.raises(oauth.OAuthError):
        oauth.exchange_code(Server(**{f"{AS}/token": answer}).http, SERVER, "client-1", "c", CALLBACK, "v")


# --- the issuer in the authorization response (RFC 9207) -----------------------------------------------------


def test_discovery_remembers_whether_the_server_names_itself_in_its_redirects():
    server = Server(**{f"{AS}/.well-known/oauth-authorization-server": as_metadata(
        authorization_response_iss_parameter_supported=True, scopes_supported=["read"]
    )})  # fmt: skip
    found = oauth.discover(server.http, MCP)
    assert found.iss_parameter_supported is True
    assert oauth.ServerMetadata.from_dict(found.as_dict()) == found


@pytest.mark.parametrize(
    "supported, iss, ok",
    [
        (False, None, True),  # a server that doesn't name itself
        (False, AS, True),
        (True, AS + "/", True),
        (False, "https://evil.example.test", False),  # a code another server issued
        (True, None, False),  # it said it always would
    ],
)
def test_the_callback_issuer_must_be_the_connectors_authorization_server(supported, iss, ok):
    server = oauth.ServerMetadata(**{**SERVER.as_dict(), "scopes": (), "iss_parameter_supported": supported})
    if ok:
        oauth.check_callback_issuer(server, iss)
    else:
        with pytest.raises(oauth.OAuthError):
            oauth.check_callback_issuer(server, iss)
