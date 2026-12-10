"""FastAPI dependencies: every route is authenticated unless it is marked otherwise, and declares what it needs.

    authenticator = Authenticator(lambda: pool.connection())
    app = FastAPI(dependencies=[Depends(authenticator), Depends(bind_caller)])

    @app.get("/files/{id}", dependencies=[Depends(require(Permission.FILES_VIEW))])   # a user with the permission
    @app.get("/projects/{name}/grants", dependencies=[Depends(require_in_project(Permission.PROJECT_VIEW))])
    @app.get("/auth/me", dependencies=[Depends(require())])                           # any authenticated user
    @app.get("/healthz") + @public                                                    # nobody
    @dapr_app.subscribe(...) + @internal                                              # the service's Dapr sidecar

The app-level dependency rejects a request without a valid token before anything else runs, so a route added without
a marker is still closed to anonymous callers. `unprotected_routes(app)` lists routes that declare nothing; a test in
each service asserts it is empty, so a new route can't ship without stating who may call it.
"""

import hmac
import os
from collections.abc import Callable, Generator
from contextlib import AbstractContextManager, contextmanager
from contextvars import ContextVar
from dataclasses import replace
from typing import Any
from urllib.parse import unquote

from common.auth.permissions import Permission
from common.auth.principal import ExternalIdentity, Principal
from common.auth.store import load_project_permissions, resolve_identity, resolve_token
from common.auth.tokens import TokenKind, token_kind
from common.dapr_auth import DAPR_API_TOKEN_HEADER
from fastapi import FastAPI, HTTPException, Request
from fastapi.routing import APIRoute

# The token the Dapr sidecar presents to its app (Dapr's APP_API_TOKEN), in the dapr-api-token header
APP_API_TOKEN_ENV = "APP_API_TOKEN"
# Routes Dapr's FastAPI extension registers itself (the subscription list the sidecar reads)
INTERNAL_PATH_PREFIXES = ("/dapr/",)

_PUBLIC = "__nemesis_public__"
_INTERNAL = "__nemesis_internal__"
_REQUIRES = "__nemesis_requires__"
_REQUIRES_ANY = "__nemesis_requires_any__"
_ANY_PROJECT = "__nemesis_any_project__"

_UNAUTHENTICATED = HTTPException(
    status_code=401, detail="Authentication required", headers={"WWW-Authenticate": "Bearer"}
)


_NO_ACTIVE_PROJECT = HTTPException(
    status_code=400, detail="Choose a project to work in: the web interface names it in X-Nemesis-Project"
)

# The request names an active project the caller no longer has access to (a grant ended or was revoked, the project
# ended, a tool was switched off everywhere they had it): the web interface goes back to choosing a project. The
# same answer for a project they never had: it tells them nothing about it.
PROJECT_ACCESS_ENDED = "project_access_ended"
_PROJECT_ACCESS_ENDED = HTTPException(status_code=403, detail=PROJECT_ACCESS_ENDED)


def public[F: Callable[..., Any]](endpoint: F) -> F:
    """Mark a route's function as callable without authentication. Put it directly above the function."""
    setattr(endpoint, _PUBLIC, True)
    return endpoint


def any_project[F: Callable[..., Any]](endpoint: F) -> F:
    """Mark a route's function as one the web interface may call without naming an active project: it reads or
    changes no project's data (accounts, projects, settings, system state). Every other route refuses a browser
    session that names none (see Authenticator). The active project is ignored here when one is named: a route about
    a project (/projects/{name}) acts on the project it names."""
    setattr(endpoint, _ANY_PROJECT, True)
    return endpoint


def any_project_routes(router: Any) -> None:
    """Mark every route of ROUTER with any_project: for a router that holds no project data at all."""
    for route in router.routes:
        any_project(route.endpoint)


def _is_any_project(route: Any) -> bool:
    return bool(getattr(getattr(route, "endpoint", None), _ANY_PROJECT, False))


def internal[F: Callable[..., Any]](endpoint: F) -> F:
    """Mark a route's function as callable only by the service's own Dapr sidecar."""
    setattr(endpoint, _INTERNAL, True)
    return endpoint


# The project the web interface works in (URL-encoded: project names aren't limited to ASCII). Without it a request
# reaches all of the caller's projects.
ACTIVE_PROJECT_HEADER = "X-Nemesis-Project"


def active_project(request: Request) -> str | None:
    """The project the request names in ACTIVE_PROJECT_HEADER, or None."""
    value = request.headers.get(ACTIVE_PROJECT_HEADER, "")
    return unquote(value).strip() or None


def bearer_token(request: Request) -> str | None:
    scheme, _, value = request.headers.get("Authorization", "").partition(" ")
    value = value.strip()
    return value if scheme.lower() == "bearer" and value else None


def _is_internal(route: Any) -> bool:
    return getattr(getattr(route, "endpoint", None), _INTERNAL, False) or str(getattr(route, "path", "")).startswith(
        INTERNAL_PATH_PREFIXES
    )


def _is_public(route: Any) -> bool:
    return bool(getattr(getattr(route, "endpoint", None), _PUBLIC, False))


def _check_sidecar(request: Request) -> None:
    expected = os.environ.get(APP_API_TOKEN_ENV, "")
    presented = request.headers.get(DAPR_API_TOKEN_HEADER, "")
    # Closed when the token isn't configured: an internal route never falls back to open
    if not expected or not hmac.compare_digest(presented.encode(), expected.encode()):
        raise _UNAUTHENTICATED


def require_sidecar(request: Request) -> None:
    """A route dependency that admits only the service's own Dapr sidecar (the app token, APP_API_TOKEN, in the
    dapr-api-token header), for a service without the Authenticator. Unset, it admits nobody."""
    _check_sidecar(request)


class Authenticator:
    """The app-level dependency: resolves the bearer token to a Principal on `request.state.principal`.

    `connection` returns a context manager yielding a psycopg connection that can read the auth schema. It is called
    per request, in a worker thread (the dependency is synchronous on purpose: the lookup is blocking I/O).

    `audience` is this service's name for delegated tokens (tokens another service minted to act for a user here).
    Without one, the service accepts only tokens users hold themselves.

    `external` verifies a bearer token that is not one of Nemesis's own (an access token from the identity
    provider) and says whose it is, or returns None. Without it, only Nemesis's own tokens are accepted.
    """

    def __init__(
        self,
        connection: Callable[[], AbstractContextManager[Any]],
        audience: str | None = None,
        external: Callable[[str], ExternalIdentity | None] | None = None,
    ):
        self._connection = connection
        self._audience = audience
        self._external = external

    def __call__(self, request: Request) -> None:
        request.state.principal = None
        route = request.scope.get("route")
        if _is_public(route):
            return
        if _is_internal(route):
            _check_sidecar(request)
            return
        principal = self.resolve(request)
        if (
            principal.credential is TokenKind.SESSION
            and principal.active_project is None
            and not _is_any_project(route)
        ):
            # The web interface names its active project on every request. One that doesn't is a mistake in it, and
            # would otherwise quietly show all of the user's projects at once: refuse it. Scripts (API tokens) do
            # reach all of their projects without the header.
            raise _NO_ACTIVE_PROJECT
        if _is_any_project(route):
            # These routes hold no project's data, or name the project they act on themselves (/projects/{name}):
            # the web interface's active project must not narrow them. A token's own project limit still applies.
            principal = replace(principal, active_project=None)
        elif principal.active_project is not None and not principal.reaches(principal.active_project):
            raise _PROJECT_ACCESS_ENDED
        request.state.principal = principal

    def resolve(self, request: Request) -> Principal:
        """The caller, or 401. For public routes that authenticate the caller themselves."""
        token = bearer_token(request)
        if token is None:
            raise _UNAUTHENTICATED
        if token_kind(token) is None:
            # Not a Nemesis token. Verified before a database connection is taken: it can involve fetching the
            # provider's signing keys.
            identity = self._external(token) if self._external is not None else None
            if identity is None:
                raise _UNAUTHENTICATED
            with self._connection() as conn:
                principal = resolve_identity(conn, identity)
                if principal is not None:
                    principal = load_project_permissions(conn, principal)
        else:
            with self._connection() as conn:
                principal = resolve_token(conn, token, self._audience)
                if principal is not None:
                    principal = load_project_permissions(conn, principal)
        if principal is None:
            raise _UNAUTHENTICATED
        project = active_project(request)
        return replace(principal, active_project=project) if project is not None else principal


_caller: ContextVar[Principal | None] = ContextVar("nemesis_caller", default=None)


async def bind_caller(request: Request) -> None:
    """The second app-level dependency (after the Authenticator): makes the caller available to code that isn't
    handed the request, through caller(). Asynchronous on purpose: it runs in the request's own task, so the value
    is visible to the handler and to the worker threads it starts, and to no other request."""
    _caller.set(getattr(request.state, "principal", None))


@contextmanager
def bound_caller(principal: Principal | None) -> Generator[None]:
    """caller() is PRINCIPAL inside the block, and what it was before once the block ends.

    For entry points that aren't FastAPI routes (an ASGI app attached as a route authenticates its requests
    itself). Enter and leave it in the same task, around the work done for the request: the value reaches that
    work, the tasks it starts and its worker threads (asyncio.to_thread), and no other request."""
    token = _caller.set(principal)
    try:
        yield
    finally:
        _caller.reset(token)


def caller() -> Principal:
    """The authenticated caller of the request being handled. Raises outside one (and in public and internal
    routes): code that needs a caller must not run without one."""
    principal = _caller.get()
    if principal is None:
        raise LookupError("No authenticated caller: this code only runs for a signed-in request")
    return principal


def current_principal(request: Request) -> Principal:
    """The authenticated caller (a dependency for handlers that need to know who is calling)."""
    principal = getattr(request.state, "principal", None)
    if principal is None:
        raise _UNAUTHENTICATED
    return principal


def _missing(missing: list[str]) -> HTTPException:
    return HTTPException(status_code=403, detail=f"Missing permission: {', '.join(missing)}")


def require(*permissions: Permission) -> Callable[[Request], Principal]:
    """A dependency that admits an authenticated caller holding every permission named (none: any caller).

    A system permission is the account role's. A project or tool permission is held in the request's active
    project, or (no active project) in at least one of the caller's projects: the data the route then reads is
    filtered per project and permission by the database, and a write checks its own project."""

    def dependency(request: Request) -> Principal:
        principal = current_principal(request)
        missing = [p.value for p in permissions if not principal.has(p)]
        if missing:
            raise _missing(missing)
        return principal

    setattr(dependency, _REQUIRES, tuple(permissions))
    return dependency


def require_any(*permissions: Permission) -> Callable[[Request], Principal]:
    """A dependency that admits an authenticated caller holding at least one of the permissions named (each as
    require() counts it), for a route that serves callers with different jobs."""
    if not permissions:
        raise ValueError("require_any needs at least one permission")

    def dependency(request: Request) -> Principal:
        principal = current_principal(request)
        if not any(principal.has(p) for p in permissions):
            raise HTTPException(
                status_code=403, detail=f"Missing permission: one of {', '.join(p.value for p in permissions)}"
            )
        return principal

    setattr(dependency, _REQUIRES_ANY, tuple(permissions))
    return dependency


# The path parameter that names the project in /projects/{name}/... routes
PROJECT_PATH_PARAM = "name"


def require_in_project(*permissions: Permission) -> Callable[[Request], Principal]:
    """For routes under /projects/{name}: the caller holds every permission named in that project (whatever project
    the request names as active: managing a project is not working in it). 404 when the caller has no access to the
    project at all, as for one that doesn't exist; 403 when they have some but not these."""

    def dependency(request: Request) -> Principal:
        principal = replace(current_principal(request), active_project=None)
        project = str(request.path_params.get(PROJECT_PATH_PARAM, ""))
        if not principal.reaches(project):
            raise HTTPException(status_code=404, detail="Project not found")
        missing = [p.value for p in permissions if not principal.has_in(project, p)]
        if missing:
            raise _missing(missing)
        return principal

    setattr(dependency, _REQUIRES, tuple(permissions))
    return dependency


def route_permissions(route: APIRoute) -> tuple[Permission, ...] | None:
    """The permissions a route declares through require(); None when it declares nothing."""
    declared: list[Permission] = []
    found = False
    for dependency in route.dependant.dependencies:
        permissions = getattr(dependency.call, _REQUIRES, None)
        if permissions is not None:
            found = True
            declared.extend(permissions)
    return tuple(declared) if found else None


def route_any_permissions(route: APIRoute) -> tuple[Permission, ...] | None:
    """The permissions a route declares through require_any() (any one admits); None when it declares none."""
    for dependency in route.dependant.dependencies:
        permissions = getattr(dependency.call, _REQUIRES_ANY, None)
        if permissions is not None:
            return permissions
    return None


def unprotected_routes(app: FastAPI) -> list[str]:
    """Routes that are neither public, internal, nor guarded by require() or require_any(): each is a mistake."""
    return sorted(
        f"{','.join(sorted(route.methods))} {route.path}"
        for route in app.routes
        if isinstance(route, APIRoute)
        and not _is_public(route)
        and not _is_internal(route)
        and route_permissions(route) is None
        and route_any_permissions(route) is None
    )
