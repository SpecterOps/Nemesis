"""Signing in to the operations tools (Grafana, RabbitMQ, LiteLLM, Phoenix; Hasura's console in development) with a Nemesis account.

The tools know nothing of Nemesis users and show every project's data, so the proxy lets a request through only
when web-api says so (Traefik's forwardAuth calls GET /auth/operations/check for every request to them):

- A browser can't add the session token to a navigation, so a signed-in user holding `system:Operate` first gets a
  cookie (POST /auth/operations, which the web interface calls before it opens a tool). The cookie is sent only to
  the tools' paths, stored here as a hash, and ends with the session it came from.
- Scripts send an API token in the Authorization header instead (not to RabbitMQ: its UI's own login uses that header,
  so the proxy forwards only the cookie there).

A browser without the cookie is sent to the web interface's /operations page, which signs the user in if needed,
gets the cookie and returns to the tool.
"""

import secrets
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, urlsplit

from common.auth.deps import public, require
from common.auth.permissions import Permission
from common.auth.principal import Principal
from common.auth.tokens import TokenKind, token_hash
from common.logger import get_logger
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from web_api.auth.deps import CurrentPrincipal, authenticator
from web_api.db import get_db_pool
from web_api.settings import get_settings

router = APIRouter()
logger = get_logger(__name__)

COOKIE = "nemesis_operations"
# The tools' paths at the proxy; the cookie is set once for each (a cookie has one path)
PATHS = ("/grafana", "/hasura", "/llm", "/phoenix", "/rabbitmq")

_OPEN_SQL = """
    INSERT INTO auth.operations_passes (token_sha256, session_sha256, expires_at)
    SELECT %s, s.token_sha256, s.expires_at FROM auth.sessions s
    WHERE s.token_sha256 = %s AND s.expires_at > now()
    RETURNING expires_at
"""

# The pass, its session and its user are still valid, and the user's system roles (now) hold the permission
_CHECK_SQL = """
    SELECT 1
    FROM auth.operations_passes p
    JOIN auth.sessions s ON s.token_sha256 = p.session_sha256
    JOIN auth.users u ON u.id = s.user_id
    WHERE p.token_sha256 = %s AND p.expires_at > now() AND s.expires_at > now() AND NOT u.disabled
      AND EXISTS (SELECT 1 FROM auth.user_permissions up WHERE up.user_id = u.id AND up.permission = %s)
"""


def open_pass(conn: Any, session_sha256: str) -> tuple[str, datetime] | None:
    """A new pass for the session (replacing its earlier one): the cookie value and when it expires, or None when
    the session has ended."""
    token = secrets.token_urlsafe(32)
    with conn.cursor() as cur:
        cur.execute(
            "DELETE FROM auth.operations_passes WHERE expires_at < now() OR session_sha256 = %s", (session_sha256,)
        )
        cur.execute(_OPEN_SQL, (token_hash(token), session_sha256))
        row = cur.fetchone()
    # In UTC: psycopg gives the connection's time zone, and a cookie's expiry must be GMT
    return (token, row[0].astimezone(UTC)) if row is not None else None


def pass_is_valid(conn: Any, token: str) -> bool:
    with conn.cursor() as cur:
        cur.execute(_CHECK_SQL, (token_hash(token), Permission.SYSTEM_OPERATE.value))
        return cur.fetchone() is not None


def tool_path(uri: str) -> str | None:
    """URI when it is a path under one of the tools (where the /operations page may send the browser back to)."""
    if not uri.startswith("/") or uri.startswith("//") or "\\" in uri:
        return None
    path = urlsplit(uri).path
    if "/../" in f"{path}/" or "/./" in f"{path}/":
        return None
    return uri if any(path == p or path.startswith(f"{p}/") for p in PATHS) else None


def _may_operate(principal: Principal) -> bool:
    # A token limited to some projects must not reach tools that show all of them
    return principal.has(Permission.SYSTEM_OPERATE) and principal.token_project_ids is None


def _allowed(request: Request) -> bool:
    cookie = request.cookies.get(COOKIE)
    if cookie:
        with get_db_pool().connection() as conn:
            if pass_is_valid(conn, cookie):
                return True
    if request.headers.get("Authorization", "").lower().startswith("bearer "):
        try:
            return _may_operate(authenticator.resolve(request))
        except HTTPException:
            return False
    return False


def _is_navigation(request: Request) -> bool:
    method = request.headers.get("X-Forwarded-Method", request.method).upper()
    return method in ("GET", "HEAD") and (
        request.headers.get("Sec-Fetch-Mode") == "navigate" or "text/html" in request.headers.get("Accept", "")
    )


@router.get("/auth/operations/check", tags=["auth"], summary="Whether a request may reach the operations tools")
@public
def check(request: Request) -> Response:
    """The proxy's forwardAuth check (Traefik forwards the request's headers): 204 lets the request through. A
    browser opening a tool without a pass is sent to the web interface to get one; anything else gets 401."""
    if _allowed(request):
        return Response(status_code=204)
    target = tool_path(request.headers.get("X-Forwarded-Uri", ""))
    if target is not None and _is_navigation(request):
        response = RedirectResponse(f"{get_settings().nemesis_url}operations?next={quote(target)}", status_code=302)
        response.headers["Cache-Control"] = "no-store"
        return response
    return Response(status_code=401, headers={"WWW-Authenticate": "Bearer", "Cache-Control": "no-store"})


@router.post(
    "/auth/operations",
    tags=["auth"],
    summary="Open the operations tools in this browser",
    description="Sets the cookie the proxy asks for on the operations tools' paths. It ends with the session.",
    status_code=204,
    dependencies=[Depends(require(Permission.SYSTEM_OPERATE))],
)
def open_operations(principal: CurrentPrincipal) -> Response:
    if principal.credential is not TokenKind.SESSION:
        # Scripts send their API token to the tools directly; a cookie is for browsers
        raise HTTPException(status_code=403, detail="Only a signed-in browser can open the operations tools")
    with get_db_pool().connection() as conn:
        opened = open_pass(conn, principal.credential_id)
    if opened is None:
        raise HTTPException(status_code=401, detail="Authentication required")
    token, expires_at = opened
    secure = urlsplit(get_settings().nemesis_url).scheme == "https"
    response = Response(status_code=204)
    for path in PATHS:
        response.set_cookie(
            COOKIE, token, expires=expires_at, path=path, secure=secure, httponly=True, samesite="strict"
        )
    logger.info("Operations tools opened", user_id=str(principal.user_id))
    return response
