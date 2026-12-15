"""Routes for signing in and for managing users, roles and API tokens (projects, grants, groups and tools:
web_api.auth.access_routes).

The handlers are synchronous (FastAPI runs them in worker threads): each is a few blocking database calls.
"""

import secrets
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from urllib.parse import urlsplit
from uuid import UUID

from common.auth.deps import PASSWORD_CHANGE_REQUIRED, open_before_password_change, public, require
from common.auth.oidc import OidcError, OidcProvider
from common.auth.permissions import DESCRIPTIONS, Permission, permission_group, tool_of
from common.auth.principal import Principal
from common.auth.tokens import TokenKind
from common.logger import get_logger
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from web_api.auth import cli, service, sso
from web_api.auth.access_routes import router as access_router
from web_api.auth.deps import CurrentPrincipal, authenticator
from web_api.auth.models import (
    AccountProjectResponse,
    AccountResponse,
    AuthConfigResponse,
    ChangePasswordRequest,
    CliAuthorizeRequest,
    CliAuthorizeResponse,
    CliChallengeStatus,
    CliLoginResponse,
    CliTokenRequest,
    CliTokenResponse,
    CreatedTokenResponse,
    CreatedUserResponse,
    CreateRoleRequest,
    CreateTokenRequest,
    CreateUserRequest,
    GeneratedPasswordResponse,
    LoginRequest,
    MeResponse,
    PermissionResponse,
    RoleResponse,
    SessionResponse,
    SetActiveProjectRequest,
    TokenResponse,
    UpdateRoleRequest,
    UpdateUserRequest,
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


def _sso_issuer() -> str:
    """The provider an account made for single sign-on waits for; 409 where single sign-on is off."""
    provider = configured_provider() if get_settings().sso_enabled else None
    if provider is None:
        raise HTTPException(status_code=409, detail="Single sign-on is not set up for this deployment")
    return provider.issuer


def sso_config() -> sso.SsoConfig:
    settings = get_settings()
    return sso.SsoConfig(
        scopes=settings.oidc_scopes,
        groups_claim=settings.oidc_groups_claim,
        required_group=settings.oidc_required_group,
        auto_provision=settings.oidc_auto_provision,
        redirect_uri=sso.redirect_uri(settings.nemesis_url),
        default_role=settings.oidc_default_role,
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
    provider, config = sso_provider(), sso_config()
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
    provider, config = sso_provider(), sso_config()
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
        logger.warning("Single sign-on was not accepted", reason=e.reason, detail=type(e).__name__)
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
@open_before_password_change
def logout(principal: CurrentPrincipal) -> Response:
    with get_db_pool().connection() as conn:
        service.logout(conn, principal)
    return Response(status_code=204)


@router.get(
    "/auth/me",
    tags=["auth"],
    summary="The signed-in user",
    description="With every project the caller has access to now: its phase and dates, when the caller's access "
    "ends, the project and tool permissions they hold there (the web interface shows only what they allow), and "
    "the read permissions the AI assistants would lack for them there.",
    response_model=MeResponse,
    dependencies=_ANY_USER,
)
@open_before_password_change
def me(principal: CurrentPrincipal) -> dict:
    with get_db_pool().connection() as conn:
        return service.get_me(conn, principal)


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
        service.set_active_project(conn, principal, body.project_id)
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
    try:
        principal = authenticator.resolve(request)  # 401 without a valid token: Hasura then refuses the request
    except HTTPException as e:
        if e.detail != PASSWORD_CHANGE_REQUIRED:
            raise
        # Hasura takes only 200 or 401 from its hook
        raise HTTPException(status_code=401, detail=PASSWORD_CHANGE_REQUIRED) from e
    if principal.token_project_ids is not None:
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
    if principal.credential is TokenKind.SESSION and principal.active_project_id is None:
        # The web interface without an active project (none chosen yet): no project's rows, as the REST API refuses
        # such requests. The tables of no project (settings) still answer.
        projects = []
    else:
        with get_db_pool().connection() as conn:
            projects = service.visible_projects(conn, principal)
    # Every caller gets the one role; what they see is decided per query from these values
    # (infra/hasura/metadata/tables.yaml), against the same views the REST API's row filters use.
    # X-Hasura-Projects narrows that to the projects this request may see: the active project when one is chosen.
    # X-Hasura-Findings-Projects are those of them where the caller may list findings: a file's number of findings
    # (files_enriched.findings_count) shows there only. Fixed for an open subscription's connection, as the projects
    # are: never longer than MAX_SUBSCRIPTION_CONNECTION.
    findings_projects = [p for p in projects if principal.has_in(p, Permission.FINDINGS_LIST)]
    return {
        "X-Hasura-Role": "user",
        "X-Hasura-User-Id": str(principal.user_id),
        "X-Hasura-User-Name": principal.username,
        "X-Hasura-Projects": service.pg_array(projects),
        "X-Hasura-Findings-Projects": service.pg_array(findings_projects),
    }


@router.put(
    "/auth/password",
    tags=["auth"],
    summary="Change your password",
    description="Signs out your other sessions and CLI sign-ins. A password an administrator generated "
    "(`password_must_change` in GET /auth/me) must be replaced here before anything else answers.",
    status_code=204,
    dependencies=_ANY_USER,
)
@open_before_password_change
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
    summary="The permission catalogue",
    description="Every permission, in its group: system permissions (system roles), project permissions and tool "
    "permissions (project roles), each tool permission with its tool and workspace, and what each allows.",
    response_model=list[PermissionResponse],
    dependencies=_ANY_USER,
)
def list_permissions() -> list[PermissionResponse]:
    from common.workspaces import TOOLS, WORKSPACES

    workspace_of = {tool.name: workspace.name for workspace in WORKSPACES for tool in workspace.tools}
    result = []
    for permission in Permission:
        tool = tool_of(permission.value)
        result.append(
            PermissionResponse(
                name=permission.value,
                group=permission_group(permission),  # ty: ignore[invalid-argument-type]
                tool=tool,
                workspace=workspace_of.get(tool) if tool else None,
                read=tool is not None and permission in TOOLS[tool].read_actions,
                description=DESCRIPTIONS[permission],
            )
        )
    return result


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
        return service.create_role(conn, principal, body.name, body.kind, body.description, body.permissions)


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


@router.get("/users", tags=["auth"], summary="List users", response_model=list[AccountResponse], dependencies=_USERS)
def list_users(principal: CurrentPrincipal) -> list[dict]:
    with get_db_pool().connection() as conn:
        return service.accounts_for(conn, principal, service.list_users(conn))


@router.post(
    "/users",
    tags=["auth"],
    summary="Create a user",
    description="A person's local account gets a generated password, in the response this once (`password`): hand "
    "it to them, and they choose their own at their first sign-in. Nobody sets another person's password.",
    response_model=CreatedUserResponse,
    status_code=201,
    dependencies=_USERS,
)
def create_user(body: CreateUserRequest, principal: CurrentPrincipal) -> dict:
    _interactive(principal)
    with get_db_pool().connection() as conn:
        created = service.create_user(
            conn,
            principal,
            username=body.username,
            kind=body.kind,
            display_name=body.display_name,
            email=body.email,
            role=body.role,
            sso_issuer=_sso_issuer() if body.sso else None,
        )
        return service.accounts_for(conn, principal, [created])[0]


@router.patch(
    "/users/{user_id}", tags=["auth"], summary="Change a user", response_model=AccountResponse, dependencies=_USERS
)
def update_user(user_id: UUID, body: UpdateUserRequest, principal: CurrentPrincipal) -> dict:
    _interactive(principal)
    # Only what was sent; null is meaningful for email (remove it) and ignored for the rest
    changes = {
        field: getattr(body, field)
        for field in body.model_fields_set
        if field == "email" or getattr(body, field) is not None
    }
    if changes.pop("sso", None):
        changes["sso_issuer"] = _sso_issuer()
    with get_db_pool().connection() as conn:
        return service.accounts_for(conn, principal, [service.update_user(conn, principal, user_id, changes)])[0]


@router.post(
    "/users/{user_id}/password",
    tags=["auth"],
    summary="Reset a user's password",
    description="Generates a new password for another person's account, in the response this once: hand it to them, "
    "and they choose their own at their next sign-in. Their sessions, CLI sign-ins and API tokens end. An account "
    "waiting for its first single sign-on becomes a local one.",
    response_model=GeneratedPasswordResponse,
    dependencies=_USERS,
)
def reset_password(user_id: UUID, principal: CurrentPrincipal) -> dict:
    _interactive(principal)
    with get_db_pool().connection() as conn:
        return {"password": service.reset_password(conn, principal, user_id)}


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
    description="The token is in the response and can't be read again. It acts as you, with your current roles and "
    "projects; `project_ids` limits it further. 409 for an account an agent acts as (an agent definition's "
    "`service_account`, or `triage-agent`).",
    response_model=CreatedTokenResponse,
    status_code=201,
    dependencies=_TOKENS,
)
def create_token(body: CreateTokenRequest, principal: CurrentPrincipal) -> dict:
    _interactive(principal)
    with get_db_pool().connection() as conn:
        return service.create_token(conn, principal.user_id, body.name, body.project_ids, body.expires_at)


@router.delete(
    "/tokens/{token_id}", tags=["auth"], summary="Revoke an API token", status_code=204, dependencies=_TOKENS
)
def revoke_token(token_id: UUID, principal: CurrentPrincipal) -> Response:
    with get_db_pool().connection() as conn:
        service.revoke_token(conn, principal.user_id, token_id)
    return Response(status_code=204)


@router.get(
    "/users/{user_id}/projects",
    tags=["auth"],
    summary="List the projects an account reaches",
    description="The projects the account reaches now and its permissions there (the choices for its tokens' "
    "projects), as far as you reach them too.",
    response_model=list[AccountProjectResponse],
    dependencies=_USERS,
)
def list_user_projects(user_id: UUID, principal: CurrentPrincipal) -> list[dict]:
    with get_db_pool().connection() as conn:
        service.get_user(conn, user_id)  # 404 for an unknown account
        return service.account_projects(conn, user_id, principal)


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
        # Before the comparison of access: an agent's account takes no token from anyone, whatever the caller reaches
        service.refuse_agent_account(conn, user_id)
        if set(user["permissions"]) - principal.permissions or service.has_access_beyond(conn, user_id, principal):
            # Its system permissions, and in each project its grants: a token for it must not reach data the caller
            # can't (a project they don't reach, a tool they don't hold)
            raise HTTPException(status_code=403, detail="You can't create a token with more access than your own")
        return service.create_token(conn, user_id, body.name, body.project_ids, body.expires_at)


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


router.include_router(access_router)
