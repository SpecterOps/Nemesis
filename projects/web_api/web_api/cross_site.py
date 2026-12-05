"""Reject browser requests that another site triggered (CSRF / cross-site navigation).

The API authenticates with a bearer token a browser never adds by itself, so this is defense in depth: should a
credential the browser sends on its own ever reach the API, a request another site makes it send (a form POST to
/api/files, a link to /api/reports/system/pdf) is still refused. Browsers label every request with where it came
from (`Sec-Fetch-Site`, and `Origin` on most non-GET requests); requests from the Nemesis UI itself are
`same-origin`, typed URLs and bookmarks are `none`. API clients (the CLI, C2 connectors, scripts, Dapr and health
checks) send neither header, so they are unaffected.

The one exception is the sign-in callbacks: an identity provider or a connector's authorization server on another
site sends the browser back there by a plain navigation. Those handlers check their own state cookie, PKCE and
nonce, so a link another site makes the browser follow can't finish anybody's sign-in.
"""

import re
from urllib.parse import urlsplit

from starlette.types import ASGIApp, Receive, Scope, Send

# Sec-Fetch-Site values that mean "a page on another site (or sibling subdomain) caused this"
_FOREIGN_SITES = {"cross-site", "same-site"}
_BODY = b'{"detail":"Cross-site requests to the Nemesis API are not allowed"}'
# Where another site's sign-in page sends the browser back (paths after /api). Keep in step with the exceptions in
# infra/traefik/config/cross-site.yml and k8s/helm/nemesis/templates/ingress/ingressroute.yaml.
_CALLBACKS = re.compile(r"^/(auth/oidc/callback|connectors/oauth/callback/[a-z0-9][a-z0-9_-]*)$")


def _header(scope: Scope, name: bytes) -> str | None:
    for key, value in scope.get("headers", []):
        if key == name:
            return value.decode("latin-1")
    return None


def is_sign_in_callback(scope: Scope) -> bool:
    """A browser coming back to a sign-in callback: a GET that loads a page (not a script, frame or fetch)."""
    if scope["type"] != "http" or scope.get("method") not in ("GET", "HEAD"):
        return False
    if _header(scope, b"sec-fetch-mode") != "navigate" or _header(scope, b"sec-fetch-dest") != "document":
        return False
    path, root = scope.get("path", ""), scope.get("root_path", "")
    if root and path.startswith(root + "/"):
        path = path[len(root) :]
    return _CALLBACKS.match(path) is not None


def is_cross_site_request(scope: Scope) -> bool:
    """True when the browser says another site initiated this request."""
    fetch_site = _header(scope, b"sec-fetch-site")
    if fetch_site is not None:
        return fetch_site.strip().lower() in _FOREIGN_SITES

    # Older browsers: fall back to comparing Origin with the host the request was sent to
    origin = _header(scope, b"origin")
    if origin is None:
        return False  # not a browser cross-origin request (CLI, services, simple same-origin GETs)
    if origin.strip().lower() == "null":
        return True  # sandboxed/opaque origins (data: URLs, sandboxed iframes, some redirects)
    host = _header(scope, b"x-forwarded-host") or _header(scope, b"host") or ""
    host = host.split(",")[0].strip().lower()
    # Scheme the client used (Traefik terminates TLS and says so in X-Forwarded-Proto)
    scheme = (_header(scope, b"x-forwarded-proto") or scope.get("scheme") or "http").split(",")[0].strip().lower()
    scheme = {"ws": "http", "wss": "https"}.get(scheme, scheme)
    parsed = urlsplit(origin.strip())
    return parsed.netloc.lower() != host or parsed.scheme.lower() != scheme


class CrossSiteRequestBlocker:
    """ASGI middleware answering cross-site HTTP requests with 403 and refusing such websockets."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket") or not is_cross_site_request(scope) or is_sign_in_callback(scope):
            await self.app(scope, receive, send)
            return

        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return

        await send(
            {
                "type": "http.response.start",
                "status": 403,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(_BODY)).encode())],
            }
        )
        await send({"type": "http.response.body", "body": _BODY})
