"""An OAuth 2.1 client for MCP servers, as the MCP authorization specification describes it.

    server = discover(http, "https://mcp.example.test/mcp")       # which authorization server protects it
    client_id = register(http, server, redirect_uri, "Nemesis")   # once per connector (RFC 7591)
    url = authorization_url(server, client_id, redirect_uri, state, challenge)   # send the user's browser here
    tokens = exchange_code(http, server, client_id, code, redirect_uri, verifier)
    tokens = refresh(http, server, client_id, tokens.refresh_token)

Written against the specifications: OAuth 2.1 (authorization code with PKCE, public clients), RFC 9728 (protected
resource metadata), RFC 8414 (authorization server metadata), RFC 7591 (dynamic client registration) and RFC 8707
(resource indicators).

Every URL here comes from the connector an administrator set up, or from documents that server returned. `http` is
the caller's HTTP client factory: web-api's goes through the egress proxy, whose allow-list decides which hosts can
be reached at all.
"""

import re
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import urlencode, urlsplit, urlunsplit

import httpx

HttpClient = Callable[[], httpx.Client]

MAX_DOCUMENT_BYTES = 256 * 1024
# Refresh a little before the access token runs out, so one handed to an agent outlives the call it is used for
EXPIRY_MARGIN_SECONDS = 60
DEFAULT_ACCESS_LIFETIME_SECONDS = 300


class OAuthError(Exception):
    """The server could not be used, or refused. The message is for the log and for the administrator."""


class ReauthorizationRequired(OAuthError):
    """The stored grant no longer works (revoked, expired, or its refresh token was used twice): the user must
    connect again."""


@dataclass(frozen=True)
class ServerMetadata:
    """What a client needs to know about the authorization server that protects one resource."""

    resource: str  # the identifier to request tokens for (RFC 8707)
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    registration_endpoint: str | None = None
    scopes: tuple[str, ...] = ()
    # The server names itself in the redirect back to the client (RFC 9207), so a code can't come from another one
    iss_parameter_supported: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {**asdict(self), "scopes": list(self.scopes)}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ServerMetadata":
        return cls(
            resource=data["resource"],
            issuer=data["issuer"],
            authorization_endpoint=data["authorization_endpoint"],
            token_endpoint=data["token_endpoint"],
            registration_endpoint=data.get("registration_endpoint"),
            scopes=tuple(data.get("scopes") or ()),
            iss_parameter_supported=bool(data.get("iss_parameter_supported", False)),
        )


@dataclass(frozen=True)
class TokenSet:
    access_token: str
    refresh_token: str | None
    expires_at: float  # seconds since the epoch

    def fresh(self, now: float | None = None) -> bool:
        return (now if now is not None else time.time()) < self.expires_at - EXPIRY_MARGIN_SECONDS


# --- reading the server's documents --------------------------------------------------------------------------


def _checked_url(value: Any, what: str, *, allow_http: bool) -> str:
    parts = urlsplit(value) if isinstance(value, str) else None
    if parts is None or not parts.netloc or parts.scheme not in ("https", "http") or parts.fragment:
        raise OAuthError(f"The server's {what} is not a usable URL")
    if parts.scheme == "http" and not allow_http:
        raise OAuthError(f"The server's {what} is not HTTPS")
    return value


def _get_json(http: HttpClient, url: str) -> dict[str, Any] | None:
    """The JSON object at URL; None when there is none there (404 and the like)."""
    try:
        with http() as client:
            response = client.get(url, headers={"Accept": "application/json"})
    except httpx.HTTPError as e:
        raise OAuthError(f"Could not reach {url}: {e}") from e
    if response.status_code != 200 or len(response.content) > MAX_DOCUMENT_BYTES:
        return None
    try:
        document = response.json()
    except ValueError:
        return None
    return document if isinstance(document, dict) else None


def _well_known(url: str, name: str) -> list[str]:
    """Where a /.well-known/NAME document for URL may be: with the URL's path after the well-known part (RFC 8414,
    RFC 9728), then at the host's root."""
    parts = urlsplit(url)
    path = parts.path.rstrip("/")
    candidates = [urlunsplit((parts.scheme, parts.netloc, f"/.well-known/{name}{path}", "", ""))]
    if path:
        candidates.append(urlunsplit((parts.scheme, parts.netloc, f"/.well-known/{name}", "", "")))
    return candidates


_RESOURCE_METADATA = re.compile(r'resource_metadata\s*=\s*"([^"]+)"', re.IGNORECASE)


def _resource_metadata_url(http: HttpClient, resource_url: str) -> str | None:
    """Where the server says its metadata is: the WWW-Authenticate header of its 401 to an unauthenticated request."""
    try:
        with http() as client:
            response = client.get(resource_url, headers={"Accept": "application/json, text/event-stream"})
    except httpx.HTTPError as e:
        raise OAuthError(f"Could not reach {resource_url}: {e}") from e
    match = _RESOURCE_METADATA.search(response.headers.get("WWW-Authenticate", ""))
    return match.group(1) if match else None


def _same_origin(a: str, b: str) -> bool:
    pa, pb = urlsplit(a), urlsplit(b)
    return (pa.scheme, pa.netloc.lower()) == (pb.scheme, pb.netloc.lower())


def _covers(resource: str, url: str) -> bool:
    """Whether URL is the resource RESOURCE names, or lies under it: same origin, and its path at or below."""
    if not _same_origin(resource, url):
        return False
    base, path = urlsplit(resource).path.rstrip("/"), urlsplit(url).path.rstrip("/")
    return path == base or path.startswith(base + "/")


def discover(http: HttpClient, resource_url: str) -> ServerMetadata:
    """Find the authorization server that protects the MCP server at RESOURCE_URL, and how to use it."""
    allow_http = urlsplit(resource_url).scheme == "http"  # a development server; an HTTPS one stays HTTPS throughout

    resource_document = None
    advertised = _resource_metadata_url(http, resource_url)
    # The server's metadata lives on the server itself: a pointer elsewhere is not followed
    locations = [advertised] if advertised and _same_origin(advertised, resource_url) else []
    locations += _well_known(resource_url, "oauth-protected-resource")
    for location in locations:
        resource_document = _get_json(http, location)
        if resource_document is not None:
            break

    if resource_document is not None:
        servers = resource_document.get("authorization_servers")
        if not isinstance(servers, list) or not servers:
            raise OAuthError("The server's metadata names no authorization server")
        issuer = _checked_url(servers[0], "authorization server", allow_http=allow_http)
        resource = resource_document.get("resource")
        # The document must be about the resource that was asked for (RFC 9728 section 3.3)
        if not isinstance(resource, str) or not _covers(resource, resource_url):
            raise OAuthError("The server's metadata describes another resource")
        resource_scopes = resource_document.get("scopes_supported")
    else:
        # Older servers are their own authorization server
        parts = urlsplit(resource_url)
        issuer, resource, resource_scopes = urlunsplit((parts.scheme, parts.netloc, "", "", "")), resource_url, None

    document = None
    for name in ("oauth-authorization-server", "openid-configuration"):
        for location in _well_known(issuer, name):
            document = _get_json(http, location)
            if document is not None:
                break
        if document is not None:
            break
    if document is None:
        raise OAuthError(f"No authorization server metadata was found for {issuer}")
    # The document must be about the issuer that was asked: otherwise another server's endpoints would be trusted
    if str(document.get("issuer", "")).rstrip("/") != issuer.rstrip("/"):
        raise OAuthError("The authorization server's metadata names another issuer")
    methods = document.get("code_challenge_methods_supported")
    if not isinstance(methods, list) or "S256" not in methods:
        raise OAuthError("The authorization server does not offer PKCE with S256")
    registration = document.get("registration_endpoint")
    scopes = resource_scopes if isinstance(resource_scopes, list) else document.get("scopes_supported")
    return ServerMetadata(
        resource=resource,
        issuer=issuer.rstrip("/"),
        authorization_endpoint=_checked_url(
            document.get("authorization_endpoint"), "authorization endpoint", allow_http=allow_http
        ),
        token_endpoint=_checked_url(document.get("token_endpoint"), "token endpoint", allow_http=allow_http),
        registration_endpoint=(
            _checked_url(registration, "registration endpoint", allow_http=allow_http) if registration else None
        ),
        scopes=tuple(s for s in scopes if isinstance(s, str)) if isinstance(scopes, list) else (),
        iss_parameter_supported=document.get("authorization_response_iss_parameter_supported") is True,
    )


def check_callback_issuer(server: ServerMetadata, iss: str | None) -> None:
    """Refuse an authorization response that another authorization server sent (RFC 9207): one naming another issuer,
    or none from a server that said it always names itself."""
    if iss:
        if iss.rstrip("/") != server.issuer.rstrip("/"):
            raise OAuthError("The authorization response came from another authorization server")
    elif server.iss_parameter_supported:
        raise OAuthError("The authorization response did not name its authorization server")


# --- registration and the authorization code flow ------------------------------------------------------------


def _post(http: HttpClient, url: str, *, what: str, **kwargs: Any) -> tuple[int, dict[str, Any]]:
    try:
        with http() as client:
            response = client.post(url, headers={"Accept": "application/json"}, **kwargs)
    except httpx.HTTPError as e:
        raise OAuthError(f"The {what} failed: {e}") from e
    try:
        body = response.json()
    except ValueError:
        body = None
    return response.status_code, body if isinstance(body, dict) else {}


def register(http: HttpClient, server: ServerMetadata, redirect_uri: str, client_name: str) -> str:
    """Register Nemesis as a public client of the authorization server (RFC 7591); returns the client ID."""
    if not server.registration_endpoint:
        raise OAuthError(
            "The authorization server does not register clients by itself: register Nemesis there and set the "
            "connector's client ID"
        )
    status, body = _post(
        http,
        server.registration_endpoint,
        what="client registration",
        json={
            "client_name": client_name,
            "redirect_uris": [redirect_uri],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",  # a public client: PKCE is what binds a code to it
        },
    )
    client_id = body.get("client_id")
    if status not in (200, 201) or not isinstance(client_id, str) or not client_id:
        raise OAuthError(f"The authorization server refused the registration (HTTP {status}, {body.get('error')})")
    return client_id


def authorization_url(
    server: ServerMetadata, client_id: str, redirect_uri: str, state: str, code_challenge: str
) -> str:
    """Where to send the user's browser to approve the connection."""
    query = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "resource": server.resource,
    }
    if server.scopes:
        query["scope"] = " ".join(server.scopes)
    endpoint = server.authorization_endpoint
    return f"{endpoint}{'&' if '?' in endpoint else '?'}{urlencode(query)}"


def _token_request(
    http: HttpClient,
    server: ServerMetadata,
    form: dict[str, str],
    client_secret: str | None = None,
    previous_refresh_token: str | None = None,
) -> TokenSet:
    if client_secret:
        # A client the administrator registered by hand may have a secret; one registered here never does
        form = {**form, "client_secret": client_secret}
    status, body = _post(http, server.token_endpoint, what="token request", data=form)
    access_token = body.get("access_token")
    if status != 200 or not isinstance(access_token, str) or not access_token:
        error = body.get("error")
        if form["grant_type"] == "refresh_token" and (error == "invalid_grant" or status in (400, 401)):
            raise ReauthorizationRequired(f"The authorization server no longer accepts the stored grant ({error})")
        raise OAuthError(f"The authorization server refused the token request (HTTP {status}, {error})")
    if str(body.get("token_type", "bearer")).lower() != "bearer":
        raise OAuthError("The authorization server issued a token that is not a bearer token")
    try:
        lifetime = float(body.get("expires_in", DEFAULT_ACCESS_LIFETIME_SECONDS))
    except (TypeError, ValueError):
        lifetime = DEFAULT_ACCESS_LIFETIME_SECONDS
    refresh_token = body.get("refresh_token")
    return TokenSet(
        access_token=access_token,
        # A server that does not rotate refresh tokens sends none back: the one used stays valid
        refresh_token=refresh_token if isinstance(refresh_token, str) and refresh_token else previous_refresh_token,
        expires_at=time.time() + max(lifetime, 0),
    )


def exchange_code(
    http: HttpClient,
    server: ServerMetadata,
    client_id: str,
    code: str,
    redirect_uri: str,
    code_verifier: str,
    client_secret: str | None = None,
) -> TokenSet:
    """Redeem the authorization code the user's browser came back with."""
    return _token_request(
        http,
        server,
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": client_id,
            "code_verifier": code_verifier,
            "resource": server.resource,
        },
        client_secret,
    )


def refresh(
    http: HttpClient, server: ServerMetadata, client_id: str, refresh_token: str, client_secret: str | None = None
) -> TokenSet:
    """A new access token (and, from a server that rotates them, a new refresh token: the old one is then spent)."""
    return _token_request(
        http,
        server,
        {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": client_id,
            "resource": server.resource,
        },
        client_secret,
        previous_refresh_token=refresh_token,
    )
