"""Routes for signing in and for managing users, roles, projects and API tokens.

The handlers are synchronous (FastAPI runs them in worker threads): each is a few blocking database calls.
"""

import secrets
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from urllib.parse import urlsplit
from uuid import UUID

from common.auth.deps import public, require
from common.auth.oidc import OidcError, OidcProvider
from common.auth.permissions import REQUIRES, Permission
from common.auth.principal import Principal
from common.auth.tokens import TokenKind
from common.logger import get_logger
from common.project_alerts import DestinationInput, build_destination, get_project_alert_policy
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from web_api.auth import cli, projects, service, sso
from web_api.auth.deps import CurrentPrincipal, authenticator
from web_api.auth.models import (
    AuthConfigResponse,
    ChangePasswordRequest,
    CliAuthorizeRequest,
    CliAuthorizeResponse,
    CliChallengeStatus,
    CliLoginResponse,
    CliTokenRequest,
    CliTokenResponse,
    CreatedTokenResponse,
    CreateProjectRequest,
    CreateRoleRequest,
    CreateTokenRequest,
    CreateUserRequest,
    LoginRequest,
    MemberResponse,
    MeResponse,
    PermissionResponse,
    PersonResponse,
    ProjectName,
    ProjectResponse,
    RoleResponse,
    SessionResponse,
    SetActiveProjectRequest,
    TokenResponse,
    UpdateProjectRequest,
    UpdateRoleRequest,
    UpdateUserRequest,
    UserResponse,
)
from web_api.auth.provider import configured_provider
from web_api.db import get_db_pool
from web_api.settings import get_settings

router = APIRouter()
logger = get_logger(__name__)

_ANY_USER = [Depends(require())]
_USERS = [Depends(require(Permission.USERS_MANAGE))]
_ROLES = [Depends(require(Permission.ROLES_MANAGE))]
_TOKENS = [Depends(require(Permission.TOKENS_MANAGE))]
_PROJECTS = [Depends(require(Permission.PROJECTS_MANAGE))]


def _interactive(principal: Principal) -> None:
    """403 unless the caller signed in themselves: an API token must not be able to change credentials or accounts
    (a leaked token would otherwise mint itself replacements, or outlive its owner's password change)."""
    if principal.credential is not TokenKind.SESSION:
        raise HTTPException(
            status_code=403, detail="Sign in to do this: API tokens can't manage accounts or credentials"
        )


# --- signing in ----------------------------------------------------------------------------------------------


@router.get("/auth/config", tags=["auth"], summary="How users can sign in", response_model=AuthConfigResponse)
@public
def auth_config() -> AuthConfigResponse:
    settings = get_settings()
    return AuthConfigResponse(
        local_login=settings.nemesis_local_login, sso=settings.sso_enabled, sso_name=settings.oidc_display_name
    )


def _client_address(request: Request) -> str:
    """The address the request came from. Traefik replaces what a client sends in X-Forwarded-For and appends the
    address it saw, so the last entry is that address."""
    forwarded = request.headers.get("x-forwarded-for", "")
    last = forwarded.rsplit(",", 1)[-1].strip()
    return last or (request.client.host if request.client else "") or "unknown"


@router.post(
    "/auth/login", tags=["auth"], summary="Sign in with a username and password", response_model=SessionResponse
)
@public
def login(body: LoginRequest, request: Request) -> SessionResponse:
    settings = get_settings()
    if not settings.nemesis_local_login:
        raise HTTPException(status_code=403, detail="Password sign-in is disabled")
    with get_db_pool().connection() as conn:
        session = service.login(
            conn, body.username, body.password, settings.nemesis_session_ttl_hours, _client_address(request)
        )
    if session is None:
        # One answer for every refusal: it doesn't say whether the account exists, is locked or is disabled
        raise HTTPException(status_code=401, detail="Invalid username or password")
    token, expires_at = session
    return SessionResponse(token=token, expires_at=expires_at)


# --- single sign-on ------------------------------------------------------------------------------------------
# The browser goes: /auth/oidc/login -> the identity provider -> /auth/oidc/callback, which leaves a one-time code
# in a cookie -> the sign-in page -> POST /auth/sso/token, which answers with the session token. Neither the code
# nor the session token is ever in a URL.

STATE_COOKIE = "nemesis_sso_state"
MAX_SUBSCRIPTION_CONNECTION = timedelta(minutes=5)


def _code_cookie() -> tuple[str, bool]:
    """The cookie that carries a completed sign-in's one-time code to POST /auth/sso/token, and whether it is
    HTTPS-only. Only the browser that signed in has it, and no page can read it or plant one: another site can't hand
    a victim's browser the attacker's own sign-in. Over HTTPS the __Host- prefix also keeps sibling subdomains from
    setting it."""
    secure = urlsplit(get_settings().nemesis_url).scheme == "https"
    return ("__Host-nemesis_sso" if secure else "nemesis_sso"), secure


def _sso_enabled_or_404() -> None:
    if not get_settings().sso_enabled:
        raise HTTPException(status_code=404, detail="Single sign-on is not configured")


def sso_provider() -> OidcProvider:
    """The configured identity provider; 404 when single sign-on is off."""
    provider = configured_provider()
    if provider is None:
        raise HTTPException(status_code=404, detail="Single sign-on is not configured")
    return provider


def check_sso_at_startup() -> bool | None:
    """Read the identity provider's metadata once at startup, so a wrong OIDC_ISSUER_URL (or a provider that can't
    be reached) is in the log before the first user tries to sign in. None when single sign-on is off.

    Never stops the start: password sign-in and API tokens work without the provider, and a provider that is down
    now may be back by the time someone signs in (every sign-in asks again).
    """
    if not get_settings().sso_enabled:
        return None
    try:
        metadata = sso_provider().metadata()
    except OidcError:
        logger.exception(
            "Single sign-on is configured but the identity provider is not usable: check OIDC_ISSUER_URL, and "
            "OIDC_PROXY_URL and the egress proxy's allow-list if the provider is outside the cluster"
        )
        return False
    logger.info("Single sign-on is ready", issuer=metadata.issuer)
    return True


def _sso_config() -> sso.SsoConfig:
    settings = get_settings()
    return sso.SsoConfig(
        scopes=settings.oidc_scopes,
        groups_claim=settings.oidc_groups_claim,
        group_roles=settings.group_roles,
        required_group=settings.oidc_required_group,
        auto_provision=settings.oidc_auto_provision,
        redirect_uri=sso.redirect_uri(settings.nemesis_url),
    )


def _to_sign_in_page(fragment: str) -> RedirectResponse:
    """Back to the sign-in page with the outcome in the fragment (which browsers don't send to any server)."""
    response = RedirectResponse(f"{get_settings().nemesis_url}login#{fragment}", status_code=302)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def _cookie_scope(redirect_uri: str) -> tuple[str, bool]:
    """The state cookie is sent only to the callback, and only over HTTPS when Nemesis is served over it."""
    parts = urlsplit(redirect_uri)
    return parts.path.rsplit("/", 1)[0], parts.scheme == "https"


@router.get(
    "/auth/oidc/login",
    tags=["auth"],
    summary="Start single sign-on",
    description="Redirects the browser to the identity provider.",
    status_code=302,
    response_class=RedirectResponse,
)
@public
def oidc_login() -> RedirectResponse:
    provider, config = sso_provider(), _sso_config()
    try:
        url, state = sso.start(get_db_pool().connection, provider, config)
    except OidcError:
        logger.exception("Single sign-on could not start: the identity provider is not usable")
        return _to_sign_in_page("sso_error=unavailable")
    response = RedirectResponse(url, status_code=302)
    response.headers["Cache-Control"] = "no-store"
    path, secure = _cookie_scope(config.redirect_uri)
    # Ties the sign-in to the browser that started it: a callback link sent to someone else has no cookie to match
    response.set_cookie(
        STATE_COOKIE,
        state,
        max_age=int(sso.LOGIN_TTL.total_seconds()),
        path=path,
        secure=secure,
        httponly=True,
        samesite="lax",
    )
    return response


@router.get(
    "/auth/oidc/callback",
    tags=["auth"],
    summary="Finish single sign-on",
    description="Where the identity provider sends the browser back. Redirects to the sign-in page.",
    status_code=302,
    response_class=RedirectResponse,
)
@public
def oidc_callback(request: Request, state: str = "", code: str = "", error: str = "") -> RedirectResponse:
    provider, config = sso_provider(), _sso_config()
    path, secure = _cookie_scope(config.redirect_uri)

    def finish(fragment: str) -> RedirectResponse:
        response = _to_sign_in_page(fragment)
        # With the attributes it was set with: a browser keeps a Secure cookie that a removal without Secure names
        response.delete_cookie(STATE_COOKIE, path=path, secure=secure, httponly=True, samesite="lax")
        return response

    cookie = request.cookies.get(STATE_COOKIE, "")
    if not state or not cookie or not secrets.compare_digest(cookie.encode(), state.encode()):
        logger.warning("Single sign-on callback without the browser's own state")
        return finish("sso_error=expired")
    try:
        if error or not code:
            # Spent in a transaction that ends before the refusal: this sign-in is over
            with get_db_pool().connection() as conn:
                sso.take_login(conn, state)
            raise sso.SsoDenied("denied", f"The identity provider answered with an error: {error[:100]!r}")
        one_time = sso.complete(get_db_pool().connection, provider, config, state=state, code=code)
    except sso.SsoDenied as e:
        logger.warning("Single sign-on was not accepted", reason=e.reason, detail=str(e))
        return finish(f"sso_error={e.reason}")
    response = finish("sso=done")
    name, secure = _code_cookie()
    response.set_cookie(
        name,
        one_time,
        max_age=int(sso.CODE_TTL.total_seconds()),
        path="/",
        secure=secure,
        httponly=True,
        samesite="lax",
    )
    return response


@router.post(
    "/auth/sso/token",
    tags=["auth"],
    summary="Exchange a completed single sign-on for a session token",
    description="The sign-in page calls this after the identity provider sent the browser back. The one-time code "
    "is in a cookie the callback set; it works once, for a minute.",
    response_model=SessionResponse,
)
@public
def sso_token(request: Request, response: Response) -> SessionResponse:
    name, secure = _code_cookie()
    code = request.cookies.get(name, "")
    # A __Host- cookie is only replaced (here: removed) by one that is Secure too
    response.delete_cookie(name, path="/", secure=secure, httponly=True, samesite="lax")
    response.headers["Cache-Control"] = "no-store"
    session = None
    if code:
        with get_db_pool().connection() as conn:
            session = sso.redeem(conn, code, get_settings().nemesis_session_ttl_hours)
    if session is None:
        raise HTTPException(status_code=401, detail="The sign-in has expired: start again")
    token, expires_at = session
    return SessionResponse(token=token, expires_at=expires_at)


@router.post("/auth/logout", tags=["auth"], summary="End the current session", status_code=204, dependencies=_ANY_USER)
def logout(principal: CurrentPrincipal) -> Response:
    with get_db_pool().connection() as conn:
        service.logout(conn, principal)
    return Response(status_code=204)


@router.get("/auth/me", tags=["auth"], summary="The signed-in user", response_model=MeResponse, dependencies=_ANY_USER)
def me(principal: CurrentPrincipal) -> dict:
    with get_db_pool().connection() as conn:
        return service.get_me(conn, principal.user_id)


@router.put(
    "/auth/me/project",
    tags=["auth"],
    summary="Choose the project the web interface works in",
    description="Remembered on the account, so every browser and sign-in starts there. It only tells the web "
    "interface where to start: requests are narrowed by the X-Nemesis-Project header alone.",
    status_code=204,
    dependencies=_ANY_USER,
)
def set_active_project(body: SetActiveProjectRequest, principal: CurrentPrincipal) -> Response:
    if principal.credential is not TokenKind.SESSION:
        raise HTTPException(status_code=403, detail="Sign in to do this: it is a setting of the web interface")
    with get_db_pool().connection() as conn:
        service.set_active_project(conn, principal, body.project)
    return Response(status_code=204)


@router.get(
    "/auth/hasura",
    tags=["auth"],
    summary="Who a GraphQL request acts as",
    description="Hasura's authentication hook: Hasura calls it with the caller's Authorization header for every "
    "request and every new subscription connection, and applies the answer to its row filters.",
)
@public
def hasura_session(request: Request, response: Response) -> dict[str, str]:
    principal = authenticator.resolve(request)  # 401 without a valid token: Hasura then refuses the request
    if principal.token_projects is not None:
        # Hasura's filters know the user, not the token: a token limited to some projects would see all of its
        # owner's. Such tokens use the REST API.
        raise HTTPException(status_code=401, detail="An API token limited to some projects can't use GraphQL")
    # Hasura checks the credential only when a subscription's connection opens, and closes it at this time. Never
    # later than a few minutes away: a signed-out session or a revoked token then loses its open subscriptions within
    # that time, not when the credential would have run out (never, for some API tokens). The web interface's
    # client opens a new connection by itself, with the current token.
    expires = datetime.now(UTC) + MAX_SUBSCRIPTION_CONNECTION
    if principal.expires_at is not None:
        expires = min(expires, principal.expires_at.astimezone(UTC))
    response.headers["Expires"] = format_datetime(expires, usegmt=True)
    if principal.credential is TokenKind.SESSION and principal.active_project is None:
        # The web interface without an active project (none chosen yet): no project's rows, as the REST API refuses
        # such requests. The tables of no project (settings) still answer.
        projects = []
    else:
        with get_db_pool().connection() as conn:
            projects = service.visible_projects(conn, principal)
    # Every caller gets the one role; what they see is decided per query from these values
    # (infra/hasura/metadata/tables.yaml), against the same views the REST API's row filters use.
    # X-Hasura-Projects narrows that to the projects this request may see: the active project when one is chosen.
    return {
        "X-Hasura-Role": "user",
        "X-Hasura-User-Id": str(principal.user_id),
        "X-Hasura-User-Name": principal.username,
        "X-Hasura-Projects": service.pg_array(projects),
    }


@router.put("/auth/password", tags=["auth"], summary="Change your password", status_code=204, dependencies=_ANY_USER)
def change_password(body: ChangePasswordRequest, principal: CurrentPrincipal) -> Response:
    _interactive(principal)
    with get_db_pool().connection() as conn:
        service.change_own_password(conn, principal, body.current_password, body.new_password)
    return Response(status_code=204)


# --- command-line sign-ins ----------------------------------------------------------------------------------
# `nemesis login`: OAuth's authorization code flow with PKCE (web_api.auth.cli). The tokens act as the user, like an
# API token, so making one needs tokens:Manage too.


@router.get(
    "/auth/cli/authorize",
    tags=["auth"],
    summary="Whether a command-line sign-in was allowed already",
    description="The /cli-login page asks before offering to allow: a challenge is allowed once, so a reloaded page "
    "says so instead.",
    response_model=CliChallengeStatus,
    dependencies=_TOKENS,
)
def cli_challenge_status(code_challenge: str) -> dict:
    with get_db_pool().connection() as conn:
        return {"allowed": cli.challenge_allowed(conn, code_challenge)}


@router.post(
    "/auth/cli/authorize",
    tags=["auth"],
    summary="Allow a command-line sign-in",
    description="The web interface's /cli-login page calls it when the signed-in user allows the CLI. The code goes "
    "to the CLI (by its loopback redirect URI, or pasted), which exchanges it at POST /auth/cli/token.",
    response_model=CliAuthorizeResponse,
    dependencies=_TOKENS,
)
def cli_authorize(body: CliAuthorizeRequest, principal: CurrentPrincipal) -> dict:
    _interactive(principal)
    with get_db_pool().connection() as conn:
        return {"code": cli.authorize(conn, principal, body.code_challenge, body.redirect_uri, body.name)}


@router.post(
    "/auth/cli/token",
    tags=["auth"],
    summary="Get command-line tokens",
    description="grant_type authorization_code (with code, code_verifier and redirect_uri) starts a sign-in; "
    "grant_type refresh_token swaps the refresh token for a new access token and refresh token. A refresh token "
    "used a second time revokes its sign-in.",
    response_model=CliTokenResponse,
)
@public
def cli_token(body: CliTokenRequest) -> dict:
    # The refusal is decided inside the transaction but answered after it commits: a code is used up, and a reused
    # refresh token's sign-in revoked, even though the request is refused
    tokens = None
    with get_db_pool().connection() as conn:
        try:
            if body.grant_type == "authorization_code":
                if not body.code or not body.code_verifier:
                    raise cli.CliGrantError
                tokens = cli.exchange_code(conn, body.code, body.code_verifier, body.redirect_uri)
            else:
                if not body.refresh_token:
                    raise cli.CliGrantError
                tokens = cli.refresh(conn, body.refresh_token)
        except cli.CliGrantError:
            pass
    if tokens is None:
        raise HTTPException(
            status_code=400, detail="invalid_grant: the code or refresh token is not valid (sign in again)"
        )
    return {
        "access_token": tokens.access_token,
        "expires_in": tokens.expires_in,
        "refresh_token": tokens.refresh_token,
        "refresh_expires_at": tokens.refresh_expires_at,
        "login_id": tokens.login_id,
        "username": tokens.username,
    }


@router.get(
    "/auth/cli/logins",
    tags=["auth"],
    summary="List your command-line sign-ins",
    response_model=list[CliLoginResponse],
    dependencies=_TOKENS,
)
def list_cli_logins(principal: CurrentPrincipal) -> list[dict]:
    with get_db_pool().connection() as conn:
        return cli.list_logins(conn, principal.user_id)


@router.delete(
    "/auth/cli/logins/{login_id}",
    tags=["auth"],
    summary="Revoke a command-line sign-in",
    description="Its access and refresh tokens stop working at once. `nemesis logout` calls it with the sign-in's "
    "own access token.",
    status_code=204,
    dependencies=_TOKENS,
)
def revoke_cli_login(login_id: UUID, principal: CurrentPrincipal) -> Response:
    with get_db_pool().connection() as conn:
        cli.revoke_login(conn, principal.user_id, login_id)
    return Response(status_code=204)


# --- roles and permissions -----------------------------------------------------------------------------------


@router.get(
    "/permissions",
    tags=["auth"],
    summary="The permissions a role can hold",
    response_model=list[PermissionResponse],
    dependencies=_ANY_USER,
)
def list_permissions() -> list[PermissionResponse]:
    return [PermissionResponse(name=p.value, requires=sorted(r.value for r in REQUIRES.get(p, ()))) for p in Permission]


@router.get("/roles", tags=["auth"], summary="List roles", response_model=list[RoleResponse], dependencies=_ANY_USER)
def list_roles() -> list[dict]:
    with get_db_pool().connection() as conn:
        return service.list_roles(conn)


@router.post(
    "/roles", tags=["auth"], summary="Create a role", response_model=RoleResponse, status_code=201, dependencies=_ROLES
)
def create_role(body: CreateRoleRequest, principal: CurrentPrincipal) -> dict:
    _interactive(principal)
    with get_db_pool().connection() as conn:
        return service.create_role(conn, principal, body.name, body.description, body.permissions)


@router.patch(
    "/roles/{role_id}", tags=["auth"], summary="Change a role", response_model=RoleResponse, dependencies=_ROLES
)
def update_role(role_id: UUID, body: UpdateRoleRequest, principal: CurrentPrincipal) -> dict:
    _interactive(principal)
    with get_db_pool().connection() as conn:
        return service.update_role(conn, principal, role_id, body.description, body.permissions)


@router.delete("/roles/{role_id}", tags=["auth"], summary="Delete a role", status_code=204, dependencies=_ROLES)
def delete_role(role_id: UUID, principal: CurrentPrincipal) -> Response:
    _interactive(principal)
    with get_db_pool().connection() as conn:
        service.delete_role(conn, principal, role_id)
    return Response(status_code=204)


# --- users ---------------------------------------------------------------------------------------------------


@router.get("/users", tags=["auth"], summary="List users", response_model=list[UserResponse], dependencies=_USERS)
def list_users() -> list[dict]:
    with get_db_pool().connection() as conn:
        return service.list_users(conn)


@router.post(
    "/users", tags=["auth"], summary="Create a user", response_model=UserResponse, status_code=201, dependencies=_USERS
)
def create_user(body: CreateUserRequest, principal: CurrentPrincipal) -> dict:
    _interactive(principal)
    with get_db_pool().connection() as conn:
        return service.create_user(
            conn,
            principal,
            username=body.username,
            kind=body.kind,
            display_name=body.display_name,
            email=body.email,
            role=body.role,
            password=body.password,
        )


@router.patch(
    "/users/{user_id}", tags=["auth"], summary="Change a user", response_model=UserResponse, dependencies=_USERS
)
def update_user(user_id: UUID, body: UpdateUserRequest, principal: CurrentPrincipal) -> dict:
    _interactive(principal)
    # Only what was sent; null is meaningful for role and email (remove it) and ignored for the rest
    changes = {
        field: getattr(body, field)
        for field in body.model_fields_set
        if field in ("role", "email") or getattr(body, field) is not None
    }
    with get_db_pool().connection() as conn:
        return service.update_user(conn, principal, user_id, changes)


@router.delete("/users/{user_id}", tags=["auth"], summary="Delete a user", status_code=204, dependencies=_USERS)
def delete_user(user_id: UUID, principal: CurrentPrincipal) -> Response:
    _interactive(principal)
    with get_db_pool().connection() as conn:
        service.delete_user(conn, principal, user_id)
    return Response(status_code=204)


# --- API tokens ----------------------------------------------------------------------------------------------


@router.get(
    "/tokens", tags=["auth"], summary="List your API tokens", response_model=list[TokenResponse], dependencies=_TOKENS
)
def list_tokens(principal: CurrentPrincipal) -> list[dict]:
    with get_db_pool().connection() as conn:
        return service.list_tokens(conn, principal.user_id)


@router.post(
    "/tokens",
    tags=["auth"],
    summary="Create an API token",
    description="The token is in the response and can't be read again. It acts as you, with your current role and "
    "projects; `projects` limits it further. 409 for an account an agent acts as (an agent definition's "
    "`service_account`, or `triage-agent`).",
    response_model=CreatedTokenResponse,
    status_code=201,
    dependencies=_TOKENS,
)
def create_token(body: CreateTokenRequest, principal: CurrentPrincipal) -> dict:
    _interactive(principal)
    with get_db_pool().connection() as conn:
        return service.create_token(conn, principal.user_id, body.name, body.projects, body.expires_at)


@router.delete(
    "/tokens/{token_id}", tags=["auth"], summary="Revoke an API token", status_code=204, dependencies=_TOKENS
)
def revoke_token(token_id: UUID, principal: CurrentPrincipal) -> Response:
    with get_db_pool().connection() as conn:
        service.revoke_token(conn, principal.user_id, token_id)
    return Response(status_code=204)


@router.get(
    "/users/{user_id}/tokens",
    tags=["auth"],
    summary="List a user's API tokens",
    response_model=list[TokenResponse],
    dependencies=_USERS,
)
def list_user_tokens(user_id: UUID) -> list[dict]:
    with get_db_pool().connection() as conn:
        service.get_user(conn, user_id)
        return service.list_tokens(conn, user_id)


@router.post(
    "/users/{user_id}/tokens",
    tags=["auth"],
    summary="Create an API token for a service account",
    description="The token is in the response and can't be read again. 409 for a person's account, and for a service "
    "account an agent acts as (an agent definition's `service_account`, or `triage-agent`): create a separate service "
    "account for the tool instead.",
    response_model=CreatedTokenResponse,
    status_code=201,
    dependencies=_USERS,
)
def create_service_token(user_id: UUID, body: CreateTokenRequest, principal: CurrentPrincipal) -> dict:
    _interactive(principal)
    with get_db_pool().connection() as conn:
        user = service.get_user(conn, user_id)
        if user["kind"] != "service":
            # A token that acts as a person is theirs to create: nobody else gets to act as them
            raise HTTPException(status_code=409, detail="Only a service account's tokens can be created for it")
        if set(user["permissions"]) - principal.permissions:
            raise HTTPException(status_code=403, detail="You can't create a token with more access than your own")
        return service.create_token(conn, user_id, body.name, body.projects, body.expires_at)


@router.delete(
    "/users/{user_id}/tokens/{token_id}",
    tags=["auth"],
    summary="Revoke a user's API token",
    status_code=204,
    dependencies=_USERS,
)
def revoke_user_token(user_id: UUID, token_id: UUID, principal: CurrentPrincipal) -> Response:
    _interactive(principal)
    with get_db_pool().connection() as conn:
        if set(service.get_user(conn, user_id)["permissions"]) - principal.permissions:
            raise HTTPException(status_code=403, detail="You can't change an account with more access than your own")
        service.revoke_token(conn, user_id, token_id)
    return Response(status_code=204)


# --- projects ------------------------------------------------------------------------------------------------
# A caller manages the projects they can reach. projects:Manage comes with projects:AccessAll (a role can't hold one
# without the other), so that is every project; a project the caller can't see answers "not found", whether or not
# it exists.


@router.get(
    "/projects",
    tags=["projects"],
    summary="List the projects you can reach",
    response_model=list[ProjectResponse],
    dependencies=_ANY_USER,
)
def list_projects(principal: CurrentPrincipal) -> list[dict]:
    with get_db_pool().connection() as conn:
        return projects.list_projects(conn, principal)


@router.get("/projects/alert-destination-options", tags=["projects"], dependencies=_PROJECTS)
def alert_destination_options() -> list[dict]:
    return get_project_alert_policy().catalog()


def _build_alert_destination(destination: DestinationInput | None) -> str | None:
    if destination is None:
        return None
    try:
        return build_destination(destination, get_project_alert_policy())
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e)) from None


@router.post(
    "/projects",
    tags=["projects"],
    summary="Create a project",
    description="Data can only be submitted to a project that exists. Needs projects:AccessAll too (which every "
    "role holding projects:Manage has).",
    response_model=ProjectResponse,
    status_code=201,
    dependencies=_PROJECTS,
)
def create_project(body: CreateProjectRequest, principal: CurrentPrincipal) -> dict:
    url = _build_alert_destination(body.alert_destination)
    with get_db_pool().connection() as conn:
        return projects.create_project(conn, principal, body.name, body.description, alert_apprise_url=url)


@router.patch(
    "/projects/{name}",
    tags=["projects"],
    summary="Describe, archive or reopen a project",
    response_model=ProjectResponse,
    dependencies=_PROJECTS,
)
def update_project(name: ProjectName, body: UpdateProjectRequest, principal: CurrentPrincipal) -> dict:
    url = _build_alert_destination(body.alert_destination)
    with get_db_pool().connection() as conn:
        return projects.update_project(
            conn,
            principal,
            name,
            body.description,
            body.archived,
            alert_apprise_url=url,
            update_alert_destination="alert_destination" in body.model_fields_set,
        )


@router.delete(
    "/projects/{name}",
    tags=["projects"],
    summary="Delete a project that holds no data",
    status_code=204,
    dependencies=_PROJECTS,
)
def delete_project(name: ProjectName, principal: CurrentPrincipal) -> Response:
    with get_db_pool().connection() as conn:
        projects.delete_project(conn, principal, name)
    return Response(status_code=204)


@router.get(
    "/projects/{name}/members",
    tags=["projects"],
    summary="List the people assigned to a project",
    response_model=list[MemberResponse],
    dependencies=_PROJECTS,
)
def list_project_members(name: ProjectName, principal: CurrentPrincipal) -> list[dict]:
    with get_db_pool().connection() as conn:
        return projects.list_members(conn, principal, name)


@router.put(
    "/projects/{name}/members/{user_id}",
    tags=["projects"],
    summary="Assign someone to a project",
    status_code=204,
    dependencies=_PROJECTS,
)
def add_project_member(name: ProjectName, user_id: UUID, principal: CurrentPrincipal) -> Response:
    with get_db_pool().connection() as conn:
        projects.add_member(conn, principal, name, user_id)
    return Response(status_code=204)


@router.delete(
    "/projects/{name}/members/{user_id}",
    tags=["projects"],
    summary="Remove someone from a project",
    description="Takes effect on their next request, including queries and subscriptions that are already open.",
    status_code=204,
    dependencies=_PROJECTS,
)
def remove_project_member(name: ProjectName, user_id: UUID, principal: CurrentPrincipal) -> Response:
    with get_db_pool().connection() as conn:
        projects.remove_member(conn, principal, name, user_id)
    return Response(status_code=204)


@router.get(
    "/people",
    tags=["projects"],
    summary="List who can be assigned to projects",
    description="Names and roles only, for those who assign people to projects without managing accounts.",
    response_model=list[PersonResponse],
    dependencies=_PROJECTS,
)
def list_people() -> list[dict]:
    with get_db_pool().connection() as conn:
        return projects.list_people(conn)
