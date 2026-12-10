"""Connectors: MCP servers the chatbot can use as the user who is asking.

An administrator (settings:Manage) adds a connector. Each user (connectors:Manage) then connects their own account on
that server:
by approving access there (`mcp_oauth`), or by storing a token of theirs (`static_bearer`). When that user talks to
the chatbot, it gets the server's tools with that user's credential, so the server applies that user's access.
"""

import secrets
from urllib.parse import quote, urlsplit
from uuid import UUID

import httpx
from common.auth.deps import public, require
from common.auth.permissions import Permission
from common.auth.principal import Principal
from common.auth.tokens import TokenKind
from common.logger import get_logger
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from web_api.auth.deps import CurrentPrincipal
from web_api.connectors import service
from web_api.connectors.models import (
    ConnectorResponse,
    ConnectRequest,
    ConnectResponse,
    CreateConnectorRequest,
    UpdateConnectorRequest,
)
from web_api.db import get_db_pool
from web_api.settings import get_settings

router = APIRouter()
logger = get_logger(__name__)

STATE_COOKIE = "nemesis_connector_state"
HTTP_TIMEOUT_SECONDS = 10.0

_ANY_USER = [Depends(require())]
_MANAGE = [Depends(require(Permission.SETTINGS_MANAGE))]
# A connection is the user's own credential, used by the chatbot as them
_CONNECT = [Depends(require(Permission.CONNECTORS_MANAGE))]


def http_client() -> httpx.Client:
    """For every request to a connector's servers: through the egress proxy when one is set (its allow-list decides
    which hosts can be reached), never following redirects, and never using this process's own proxy settings."""
    return httpx.Client(
        proxy=get_settings().connectors_proxy_url or None,
        trust_env=False,
        follow_redirects=False,
        timeout=HTTP_TIMEOUT_SECONDS,
    )


def _interactive(principal: Principal) -> None:
    """403 unless the caller signed in themselves: an API token must not be able to add places for credentials to
    go, or to attach its owner's accounts elsewhere."""
    if principal.credential is not TokenKind.SESSION:
        raise HTTPException(status_code=403, detail="Sign in to do this: API tokens can't manage connectors")


def _cookie_scope() -> tuple[str, bool]:
    """The state cookie is sent only to the callbacks, and only over HTTPS when Nemesis is served over it."""
    parts = urlsplit(f"{get_settings().nemesis_url.rstrip('/')}/{service.CALLBACK_PATH}")
    return parts.path, parts.scheme == "https"


# --- the connectors ------------------------------------------------------------------------------------------


@router.get(
    "/connectors",
    tags=["connectors"],
    summary="List connectors",
    description="The connectors, each with whether you have connected to it. Switched-off ones are listed only for "
    "holders of connectors:Manage.",
    response_model=list[ConnectorResponse],
    dependencies=_ANY_USER,
)
def list_connectors(principal: CurrentPrincipal) -> list[dict]:
    with get_db_pool().connection() as conn:
        return service.list_connectors(
            conn, principal.user_id, include_disabled=principal.has(Permission.SETTINGS_MANAGE)
        )


@router.post(
    "/connectors",
    tags=["connectors"],
    summary="Add a connector",
    description="The server's host must also be on the egress proxy's connectors allow-list.",
    response_model=ConnectorResponse,
    status_code=201,
    dependencies=_MANAGE,
)
def create_connector(body: CreateConnectorRequest, principal: CurrentPrincipal) -> dict:
    _interactive(principal)
    with get_db_pool().connection() as conn:
        return service.create_connector(conn, principal.user_id, **body.model_dump())


@router.patch(
    "/connectors/{connector_id}",
    tags=["connectors"],
    summary="Change a connector",
    response_model=ConnectorResponse,
    dependencies=_MANAGE,
)
def update_connector(connector_id: UUID, body: UpdateConnectorRequest, principal: CurrentPrincipal) -> dict:
    _interactive(principal)
    with get_db_pool().connection() as conn:
        return service.update_connector(conn, principal.user_id, connector_id, body.model_dump(exclude_unset=True))


@router.delete(
    "/connectors/{connector_id}",
    tags=["connectors"],
    summary="Delete a connector",
    description="Also removes every user's stored credential for it.",
    status_code=204,
    dependencies=_MANAGE,
)
def delete_connector(connector_id: UUID, principal: CurrentPrincipal) -> Response:
    _interactive(principal)
    with get_db_pool().connection() as conn:
        service.delete_connector(conn, connector_id)
    return Response(status_code=204)


# --- the caller's own connections ----------------------------------------------------------------------------


@router.post(
    "/connectors/{connector_id}/connect",
    tags=["connectors"],
    summary="Connect your account to a connector",
    description="For a `static_bearer` connector, send your token. For an `mcp_oauth` connector, send nothing and "
    "open the returned `authorization_url` in the same browser.",
    response_model=ConnectResponse,
    dependencies=_CONNECT,
)
def connect(connector_id: UUID, body: ConnectRequest, principal: CurrentPrincipal, response: Response) -> dict:
    _interactive(principal)
    response.headers["Cache-Control"] = "no-store"
    if body.token is not None:
        with get_db_pool().connection() as conn:
            service.connect_with_token(conn, principal.user_id, connector_id, body.token)
        return {"connected": True, "authorization_url": None}
    url, state = service.start_oauth(
        get_db_pool().connection, http_client, principal.user_id, connector_id, get_settings().nemesis_url
    )
    path, secure = _cookie_scope()
    # Ties the connection to the browser that started it: someone sent a callback link has no cookie to match, so
    # their approval at the server can't end up attached to another person's Nemesis account
    response.set_cookie(
        STATE_COOKIE,
        state,
        max_age=int(service.LOGIN_TTL.total_seconds()),
        path=path,
        secure=secure,
        httponly=True,
        samesite="lax",
    )
    return {"connected": False, "authorization_url": url}


def _to_account_page(fragment: str) -> RedirectResponse:
    """Back to the Connections settings with the outcome in the fragment (which browsers don't send to any server)."""
    response = RedirectResponse(f"{get_settings().nemesis_url}settings/connections#{fragment}", status_code=302)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@router.get(
    "/connectors/oauth/callback/{connector_name}",
    tags=["connectors"],
    summary="Finish connecting to a connector",
    description="Where a connector's authorization server sends the browser back. Redirects to the Connections settings.",
    status_code=302,
    response_class=RedirectResponse,
)
@public  # the browser arrives by navigation, without a token: the state says whose connection this is
def oauth_callback(
    request: Request, connector_name: str, state: str = "", code: str = "", error: str = "", iss: str = ""
) -> RedirectResponse:
    path, secure = _cookie_scope()

    def finish(fragment: str) -> RedirectResponse:
        response = _to_account_page(fragment)
        # With the attributes it was set with: a browser keeps a Secure cookie that a removal without Secure names
        response.delete_cookie(STATE_COOKIE, path=path, secure=secure, httponly=True, samesite="lax")
        return response

    cookie = request.cookies.get(STATE_COOKIE, "")
    if not state or not cookie or not secrets.compare_digest(cookie.encode(), state.encode()):
        logger.warning("Connector callback without the browser's own state")
        return finish("connector_error=expired")
    try:
        # Spent in a transaction of its own: whatever happens next, the state can't be used again
        with get_db_pool().connection() as conn:
            login = service.take_login(conn, state)
        if error or not code:
            raise service.ConnectFailed("denied", f"The server answered with an error: {error[:100]!r}")
        if login is None:
            raise service.ConnectFailed("expired", "Unknown, used or expired state")
        name = service.complete_oauth(
            get_db_pool().connection,
            http_client,
            login,
            code=code,
            iss=iss or None,
            connector_name=connector_name,
            nemesis_url=get_settings().nemesis_url,
        )
    except service.ConnectFailed as e:
        logger.warning("A connection was not completed", reason=e.reason, detail=type(e).__name__)
        return finish(f"connector_error={e.reason}")
    return finish(f"connector={quote(name, safe='')}")


@router.delete(
    "/connectors/{connector_id}/connection",
    tags=["connectors"],
    summary="Disconnect your account from a connector",
    description="Removes your stored credential. Access you approved at the server itself is revoked there.",
    status_code=204,
    dependencies=_ANY_USER,
)
def disconnect(connector_id: UUID, principal: CurrentPrincipal) -> Response:
    with get_db_pool().connection() as conn:
        service.disconnect(conn, principal.user_id, connector_id)
    return Response(status_code=204)


# --- for the chatbot -----------------------------------------------------------------------------------------


def connections_for(principal: Principal) -> list[dict[str, str]]:
    """What the agents service needs to reach each connector PRINCIPAL has connected: name, URL and a bearer token
    good for the next minutes. Each in transactions of its own, so a renewed token is kept whatever the others do."""
    with get_db_pool().connection() as conn:
        ids = service.connected_ids(conn, principal.user_id)
    connections = []
    for connector_id in ids:
        connection = service.usable_connection(get_db_pool().connection, http_client, principal.user_id, connector_id)
        if connection is not None:
            connections.append(connection)
    return connections
