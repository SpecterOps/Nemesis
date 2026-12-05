"""Connectors, and each user's connection to them.

A connector is an MCP server an administrator has set up. A user connects their own account on that server to it;
what is stored is that user's credential, sealed (web_api.connectors.sealing), and it is only ever used for requests
that user started. Functions take a psycopg connection (one transaction per call) and raise HTTPException for what
the caller did wrong.
"""

import secrets
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

from common.auth.oidc import new_pkce
from common.auth.tokens import token_hash
from common.logger import get_logger
from fastapi import HTTPException
from psycopg.errors import UniqueViolation
from psycopg.types.json import Jsonb
from web_api.connectors import oauth
from web_api.connectors.sealing import SealError, seal, unseal
from web_api.settings import get_settings

logger = get_logger(__name__)

MCP_OAUTH, STATIC_BEARER = "mcp_oauth", "static_bearer"
LOGIN_TTL = timedelta(minutes=10)
CALLBACK_PATH = "api/connectors/oauth/callback"
CLIENT_NAME = "Nemesis"


def redirect_uri(nemesis_url: str, connector_name: str) -> str:
    """Where a connector's authorization server sends the browser back. One per connector: a code meant for one
    connector's server can't be taken to another's token endpoint, and a server that registered Nemesis for one
    connector refuses to send its codes to another's callback."""
    return f"{nemesis_url.rstrip('/')}/{CALLBACK_PATH}/{connector_name}"


def plaintext_refused(url: str) -> bool:
    """Whether URL is an http:// address Nemesis must not send credentials to (NEMESIS_ALLOW_HTTP_AUTH)."""
    return urlsplit(url).scheme != "https" and not get_settings().nemesis_allow_http_auth


class ConnectFailed(Exception):
    """A connection could not be completed. `reason` is what the page is told; the message is for the log."""

    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason = reason


# --- connectors ----------------------------------------------------------------------------------------------

_COLUMNS = "c.id, c.name, c.kind, c.url, c.description, c.enabled"


def _row(row: tuple) -> dict[str, Any]:
    return {
        "id": row[0],
        "name": row[1],
        "kind": row[2],
        "url": row[3],
        "description": row[4],
        "enabled": row[5],
        "connected": row[6] is not None,
        "connected_at": row[6],
    }


def list_connectors(conn: Any, user_id: UUID, *, include_disabled: bool) -> list[dict[str, Any]]:
    """The connectors, each with whether USER_ID has connected to it."""
    with conn.cursor() as cur:
        cur.execute(
            f"""
            SELECT {_COLUMNS}, uc.connected_at
            FROM auth.connectors c
            LEFT JOIN auth.user_connections uc ON uc.connector_id = c.id AND uc.user_id = %s
            WHERE c.enabled OR %s
            ORDER BY c.name
            """,
            (user_id, include_disabled),
        )
        return [_row(row) for row in cur.fetchall()]


def _get(cur: Any, user_id: UUID, connector_id: UUID) -> dict[str, Any]:
    cur.execute(
        f"""
        SELECT {_COLUMNS}, uc.connected_at
        FROM auth.connectors c
        LEFT JOIN auth.user_connections uc ON uc.connector_id = c.id AND uc.user_id = %s
        WHERE c.id = %s
        """,
        (user_id, connector_id),
    )
    row = cur.fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="No such connector")
    return _row(row)


def create_connector(
    conn: Any,
    user_id: UUID,
    *,
    name: str,
    kind: str,
    url: str,
    description: str,
    enabled: bool,
    client_id: str | None,
    client_secret: str | None,
    issuer: str | None,
) -> dict[str, Any]:
    if kind != MCP_OAUTH and (client_id or client_secret or issuer):
        raise HTTPException(status_code=422, detail="Only mcp_oauth connectors have a client ID, secret or issuer")
    if client_secret and not client_id:
        raise HTTPException(status_code=422, detail="A client secret needs its client ID")
    if client_id and not issuer:
        # Otherwise the MCP server's metadata decides where the client's secret and users' codes are sent
        raise HTTPException(
            status_code=422, detail="A client registered by hand needs its authorization server's issuer"
        )
    if issuer and not client_id:
        raise HTTPException(status_code=422, detail="An issuer is only set together with a client ID")
    for what, value in (("URL", url), ("issuer", issuer)):
        if value and plaintext_refused(value):
            # Users' tokens (and a client secret) would cross the network readable to anyone on the path
            raise HTTPException(status_code=422, detail=f"The connector's {what} must be https://")
    # The server's metadata is read when the first user connects; a client registered by hand is recorded now
    oauth_state = Jsonb({"client_id": client_id, "issuer": issuer.rstrip("/")}) if client_id and issuer else None
    try:
        sealed_secret = seal({"client_secret": client_secret}) if client_secret else None
    except SealError as e:
        raise HTTPException(status_code=503, detail=str(e)) from e
    with conn.cursor() as cur:
        try:
            with conn.transaction():
                cur.execute(
                    """
                    INSERT INTO auth.connectors (name, kind, url, description, enabled, oauth, oauth_client_secret)
                    VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING id
                    """,
                    (name, kind, url, description, enabled, oauth_state, sealed_secret),
                )
                (connector_id,) = cur.fetchone()
        except UniqueViolation as e:
            raise HTTPException(status_code=409, detail="A connector with that name exists") from e
        logger.info("Connector created", connector=name, kind=kind, by=str(user_id))
        return _get(cur, user_id, connector_id)


def update_connector(conn: Any, user_id: UUID, connector_id: UUID, changes: dict[str, Any]) -> dict[str, Any]:
    """Change a connector's description or switch it on or off. Its URL and kind are fixed: users' credentials were
    issued for that server, so another server is another connector."""
    with conn.cursor() as cur:
        if changes:
            cur.execute(
                """
                UPDATE auth.connectors
                SET description = COALESCE(%s, description), enabled = COALESCE(%s, enabled)
                WHERE id = %s
                """,
                (changes.get("description"), changes.get("enabled"), connector_id),
            )
        return _get(cur, user_id, connector_id)


def delete_connector(conn: Any, connector_id: UUID) -> None:
    """Remove a connector, and with it every user's stored credential for it."""
    with conn.cursor() as cur:
        cur.execute("DELETE FROM auth.connectors WHERE id = %s RETURNING name", (connector_id,))
        row = cur.fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="No such connector")
    logger.info("Connector deleted", connector=row[0])


# --- connecting ----------------------------------------------------------------------------------------------


def _store(cur: Any, user_id: UUID, connector_id: UUID, secret: dict[str, Any]) -> None:
    cur.execute(
        """
        INSERT INTO auth.user_connections (user_id, connector_id, secret) VALUES (%s, %s, %s)
        ON CONFLICT (user_id, connector_id) DO UPDATE SET secret = EXCLUDED.secret, connected_at = now()
        """,
        (user_id, connector_id, seal(secret)),
    )


def _usable(cur: Any, user_id: UUID, connector_id: UUID, kind: str) -> dict[str, Any]:
    connector = _get(cur, user_id, connector_id)
    if not connector["enabled"]:
        raise HTTPException(status_code=409, detail="This connector is switched off")
    if connector["kind"] != kind:
        raise HTTPException(
            status_code=422,
            detail="This connector takes a token of yours"
            if connector["kind"] == STATIC_BEARER
            else "This connector is connected by approving access at the server, not with a token",
        )
    return connector


def connect_with_token(conn: Any, user_id: UUID, connector_id: UUID, token: str) -> None:
    """Store the caller's own token for a static_bearer connector."""
    with conn.cursor() as cur:
        if plaintext_refused(_usable(cur, user_id, connector_id, STATIC_BEARER)["url"]):
            raise HTTPException(status_code=409, detail="This connector's URL is not https://")
        try:
            _store(cur, user_id, connector_id, {"token": token})
        except SealError as e:
            raise HTTPException(status_code=503, detail=str(e)) from e


def _client_secret(sealed: Any) -> str | None:
    return unseal(sealed)["client_secret"] if sealed is not None else None


def _oauth_client(
    cur: Any, http: oauth.HttpClient, connector_id: UUID, url: str, callback: str
) -> tuple[oauth.ServerMetadata, str, str | None]:
    """The connector's authorization server, and the client Nemesis is there: found and registered the first time,
    remembered after. The row is locked, so two users connecting at once register one client."""
    cur.execute("SELECT oauth, oauth_client_secret FROM auth.connectors WHERE id = %s FOR UPDATE", (connector_id,))
    state, sealed_secret = cur.fetchone()
    state = dict(state or {})
    secret = _client_secret(sealed_secret)
    # Registered for another address of Nemesis (NEMESIS_URL changed): the server would refuse the redirect
    if state.get("server") and state.get("client_id") and state.get("redirect_uri") == callback:
        return oauth.ServerMetadata.from_dict(state["server"]), state["client_id"], secret

    server = oauth.discover(http, url)
    by_hand = bool(state.get("client_id")) and not state.get("registered")
    if by_hand and server.issuer.rstrip("/") != str(state.get("issuer") or "").rstrip("/"):
        # The MCP server points at another authorization server than the one the client was registered with: its
        # secret and the users' codes would go there
        raise oauth.OAuthError(f"The server names the authorization server {server.issuer}, not {state.get('issuer')}")
    client_id = state["client_id"] if by_hand else oauth.register(http, server, callback, CLIENT_NAME)
    state = {"server": server.as_dict(), "client_id": client_id, "redirect_uri": callback, "registered": not by_hand}
    if by_hand:
        state["issuer"] = server.issuer
    cur.execute("UPDATE auth.connectors SET oauth = %s WHERE id = %s", (Jsonb(state), connector_id))
    return server, client_id, secret


def start_oauth(
    conn: Any, http: oauth.HttpClient, user_id: UUID, connector_id: UUID, nemesis_url: str
) -> tuple[str, str]:
    """Begin connecting to an mcp_oauth connector. Returns the URL to send the browser to, and the state to remember
    in its cookie."""
    with conn.cursor() as cur:
        connector = _usable(cur, user_id, connector_id, MCP_OAUTH)
        if plaintext_refused(connector["url"]):
            raise HTTPException(status_code=409, detail="This connector's URL is not https://")
        callback = redirect_uri(nemesis_url, connector["name"])
        try:
            seal({})  # refuse now, not after the user has approved, when credentials can't be stored
            server, client_id, _ = _oauth_client(cur, http, connector_id, connector["url"], callback)
        except SealError as e:
            raise HTTPException(status_code=503, detail=str(e)) from e
        except oauth.OAuthError as e:
            logger.warning("A connector's server could not be used", connector=connector["name"], detail=str(e))
            raise HTTPException(status_code=502, detail=f"The connector's server could not be used: {e}") from e
        state, pkce = secrets.token_urlsafe(32), new_pkce()
        cur.execute("DELETE FROM auth.connector_logins WHERE expires_at < now()")
        cur.execute(
            """
            INSERT INTO auth.connector_logins (state_sha256, user_id, connector_id, code_verifier, expires_at)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (token_hash(state), user_id, connector_id, pkce.verifier, datetime.now(UTC) + LOGIN_TTL),
        )
    return oauth.authorization_url(server, client_id, callback, state, pkce.challenge), state


def take_login(conn: Any, state: str) -> tuple[UUID, UUID, str] | None:
    """Who was connecting to what for STATE, and the PKCE verifier. Spent by asking: a state works once."""
    with conn.cursor() as cur:
        cur.execute(
            """
            DELETE FROM auth.connector_logins WHERE state_sha256 = %s
            RETURNING user_id, connector_id, code_verifier, expires_at > now()
            """,
            (token_hash(state),),
        )
        row = cur.fetchone()
    if row is None or not row[3]:
        return None
    return row[0], row[1], row[2]


def _tokens_secret(tokens: oauth.TokenSet) -> dict[str, Any]:
    return {
        "access_token": tokens.access_token,
        "refresh_token": tokens.refresh_token,
        "expires_at": tokens.expires_at,
    }


def complete_oauth(
    conn: Any,
    http: oauth.HttpClient,
    login: tuple[UUID, UUID, str],
    *,
    code: str,
    iss: str | None,
    connector_name: str,
    nemesis_url: str,
) -> str:
    """Finish a connection at CONNECTOR_NAME's callback: redeem the code for LOGIN (what take_login returned, in a
    transaction that has ended: a failure here must not give the state back) and store the user's tokens. ISS is the
    issuer the authorization server named in the redirect, if it did. Returns the connector's name."""
    user_id, connector_id, verifier = login
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT c.name, c.oauth, c.oauth_client_secret
            FROM auth.connectors c JOIN auth.users u ON u.id = %s AND NOT u.disabled
            WHERE c.id = %s AND c.enabled AND c.kind = %s
            """,
            (user_id, connector_id, MCP_OAUTH),
        )
        row = cur.fetchone()
        if row is None or not (row[1] or {}).get("server"):
            raise ConnectFailed("unavailable", "The connector or the user is gone or switched off")
        name, client, sealed_secret = row
        if name != connector_name:
            # The state was issued for another connector: its server's code doesn't belong at this callback
            raise ConnectFailed("expired", f"A connection to {name} came back to {connector_name!r}'s callback")
        server = oauth.ServerMetadata.from_dict(client["server"])
        try:
            oauth.check_callback_issuer(server, iss)
            tokens = oauth.exchange_code(
                http,
                server,
                client["client_id"],
                code,
                redirect_uri(nemesis_url, name),
                verifier,
                _client_secret(sealed_secret),
            )
            _store(cur, user_id, connector_id, _tokens_secret(tokens))
        except (oauth.OAuthError, SealError) as e:
            raise ConnectFailed("failed", f"{name}: {e}") from e
    logger.info("User connected to a connector", connector=name, user_id=str(user_id))
    return name


def disconnect(conn: Any, user_id: UUID, connector_id: UUID) -> None:
    """Forget the caller's credential for a connector."""
    with conn.cursor() as cur:
        cur.execute(
            "DELETE FROM auth.user_connections WHERE user_id = %s AND connector_id = %s", (user_id, connector_id)
        )


# --- using a connection --------------------------------------------------------------------------------------


def connected_ids(conn: Any, user_id: UUID) -> list[UUID]:
    """The enabled connectors USER_ID has connected to."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT c.id FROM auth.user_connections uc JOIN auth.connectors c ON c.id = uc.connector_id
            WHERE uc.user_id = %s AND c.enabled ORDER BY c.name
            """,
            (user_id,),
        )
        return [row[0] for row in cur.fetchall()]


def usable_connection(conn: Any, http: oauth.HttpClient, user_id: UUID, connector_id: UUID) -> dict[str, str] | None:
    """What an agent needs to call a connector as USER_ID: its name, its URL and a bearer token that is good now.

    Call it in a transaction of its own. The user's row is locked while an expired access token is renewed: servers
    that rotate refresh tokens treat a second use of one as theft and revoke the whole grant, so two requests of the
    same user must not both renew. None when there is nothing usable (the reason is logged); a grant the server no
    longer accepts is removed, and the user connects again.
    """
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT c.name, c.kind, c.url, c.oauth, c.oauth_client_secret, uc.secret
            FROM auth.user_connections uc JOIN auth.connectors c ON c.id = uc.connector_id
            WHERE uc.user_id = %s AND uc.connector_id = %s AND c.enabled
            FOR UPDATE OF uc
            """,
            (user_id, connector_id),
        )
        row = cur.fetchone()
        if row is None:
            return None
        name, kind, url, client, sealed_secret, sealed = row
        if plaintext_refused(url):
            logger.warning("A connector at an http:// URL is not used", connector=name)
            return None
        try:
            secret = unseal(sealed)
            if kind == STATIC_BEARER:
                return {"name": name, "url": url, "token": secret["token"]}
            tokens = oauth.TokenSet(secret["access_token"], secret.get("refresh_token"), secret["expires_at"])
            if not tokens.fresh():
                if not tokens.refresh_token:
                    raise oauth.ReauthorizationRequired(
                        "The access token ran out and the server gave no way to renew it"
                    )
                tokens = oauth.refresh(
                    http,
                    oauth.ServerMetadata.from_dict(client["server"]),
                    client["client_id"],
                    tokens.refresh_token,
                    _client_secret(sealed_secret),
                )
                cur.execute(
                    "UPDATE auth.user_connections SET secret = %s WHERE user_id = %s AND connector_id = %s",
                    (seal(_tokens_secret(tokens)), user_id, connector_id),
                )
        except oauth.ReauthorizationRequired as e:
            logger.warning("A connection must be made again", connector=name, user_id=str(user_id), detail=str(e))
            cur.execute(
                "DELETE FROM auth.user_connections WHERE user_id = %s AND connector_id = %s", (user_id, connector_id)
            )
            return None
        except (oauth.OAuthError, SealError, KeyError, TypeError) as e:
            logger.warning("A connection can't be used right now", connector=name, user_id=str(user_id), detail=str(e))
            return None
        return {"name": name, "url": url, "token": tokens.access_token}
