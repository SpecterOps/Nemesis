import asyncio
import fcntl
import importlib.metadata
import json
import ntpath
import os
import re
import shutil
import time
import uuid
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path as PathLib
from typing import Annotated, Any, Literal
from urllib.parse import urlencode, urlparse
from uuid import UUID

import httpx
import psycopg
from common.auth.access import tool_off_in
from common.auth.deps import (
    ACTIVE_PROJECT_HEADER,
    any_project,
    any_project_routes,
    bind_caller,
    caller,
    internal,
    public,
    require,
    require_any,
)
from common.auth.permissions import Permission
from common.auth.principal import Principal
from common.auth.store import mint_delegated_token
from common.auth.tokens import AGENTS_AUDIENCE
from common.dapr_auth import dapr_api_headers
from common.data_issues import DataIssueKind, log_data_issue, log_rejected_validation
from common.env_hints import warn_unknown_env
from common.helpers import as_uuid, binary_format, get_drive_from_path
from common.logger import get_logger
from common.models import (
    DECOMPILATION_QUEUED_STALE_SECONDS,
    DECOMPILATION_RUNNING_STALE_SECONDS,
    BulkEnrichmentEvent,
    CloudEvent,
    DecompileRequest,
    DecompilerTransform,
    DecompileStart,
    decompilation_placeholder,
    resolve_decompiler_options,
)
from common.models import File as FileModel
from common.models2.api import (
    APIInfo,
    ErrorResponse,
    FileMetadata,
    FileWithMetadataResponse,
)
from common.models2.dpapi import DpapiCredentialRequest
from common.models2.enrichments import EnrichmentRequest
from common.object_keys import (
    KEY_SERVICE_METHOD,
    DatabaseKeyring,
    NoObjectKeyError,
    ProjectClosedError,
    key_response,
)
from common.project_alerts import get_project_alert_policy
from common.project_expunge import expunge_router
from common.queues import (
    DECOMPILE_REQUEST_TOPIC,
    DECOMPILER_PUBSUB,
    FILES_BULK_ENRICHMENT_TASK_TOPIC,
    FILES_NEW_FILE_TOPIC,
    FILES_PUBSUB,
    WORKFLOW_MONITOR_COMPLETED_TOPIC,
    WORKFLOW_MONITOR_PUBSUB,
)
from common.settings import StorageSettings, load_settings
from common.storage import StorageS3, set_default_keyring
from common.tracing import setup_tracing
from common.workspaces import ASSISTANTS, CONNECTORS
from dapr.aio.clients import DaprClient
from dapr.ext.fastapi import DaprApp
from fastapi import Body, Depends, FastAPI, File, Form, HTTPException, Path, Query, Request, UploadFile
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.concurrency import run_in_threadpool
from web_api import image_preview
from web_api.auth import devseed, sso
from web_api.auth import service as auth_service
from web_api.auth.deps import authenticator, mcp_authenticator
from web_api.auth.operations import router as operations_router
from web_api.auth.routes import check_sso_at_startup, sso_config
from web_api.auth.routes import router as auth_router
from web_api.connectors.routes import connections_for
from web_api.connectors.routes import router as connectors_router
from web_api.container_monitor import get_monitor, remove_project_containers, start_monitor, stop_monitor
from web_api.cross_site import CrossSiteRequestBlocker
from web_api.db import get_db_pool, user_db, user_db_any_project
from web_api.errors import ServiceError, add_service_error_handler
from web_api.large_containers import (
    ContainerExtractionError,
    ContainerMetadataError,
    LargeContainerProcessor,
    normalize_container_path,
)
from web_api.mcp.expiry import periodic_expiry
from web_api.mcp.routes import router as mcp_actions_router
from web_api.mcp.server import create_mcp
from web_api.models.responses import (
    ContainerStatusResponse,
    ContainerSubmissionResponse,
    DecompileResponse,
    DecompilerInfo,
    DecompilersResponse,
    EnrichmentResponse,
    EnrichmentsListResponse,
    FailedWorkflowsResponse,
    FileProjectResponse,
    LLMSynthesisResponse,
    QueuesResponse,
    SingleQueueResponse,
    SourceReport,
    SourceSummary,
    StorageStatusResponse,
    SystemHealthResponse,
    SystemReport,
    WorkflowStatusResponse,
)
from web_api.pdf_generator import generate_source_report_pdf
from web_api.queue_monitor import WorkflowQueueMonitor
from web_api.settings import Settings, UploadSettings, get_settings
from web_api.storage_status import get_storage_status
from web_api.workflow_stats import get_workflow_metrics

logger = get_logger(__name__)

# Nemesis's release version (the repo's VERSION file, written into pyproject.toml by tools/version.py)
VERSION = importlib.metadata.version("web_api")
MOUNTED_CONTAINER_PATH = get_settings().mounted_container_path
DAPR_PORT = get_settings().dapr_http_port
# The one worker holding this file's lock runs the container monitor
CONTAINER_MONITOR_LOCK = "/tmp/nemesis_container_monitor.lock"


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage application lifespan events"""
    get_project_alert_policy()
    # Variables that look meant for this service but aren't read as written (typos, wrong case or underscores)
    warn_unknown_env(Settings, logger)
    # In the background (never delays startup); the reference keeps the task alive
    app.state.storage_check = asyncio.create_task(report_storage_at_startup())
    await asyncio.to_thread(prepare_accounts)
    # In the background: an identity provider that answers slowly (or not at all) doesn't delay the start
    app.state.sso_check = asyncio.create_task(asyncio.to_thread(check_sso_at_startup))
    lock_file, monitor_started = await start_container_monitor()

    # The MCP endpoint serves requests while its session manager runs (once per server: see web_api/mcp/server.py);
    # with write tools on, overdue MCP actions are ended on a timer (web_api/mcp/expiry.py)
    async with nemesis_mcp.run(), periodic_expiry(enabled=True):
        yield

    # Shutdown
    try:
        if monitor_started:
            await stop_monitor()
            logger.info("Container monitor stopped successfully")
        if lock_file:
            lock_file.close()
    except Exception as e:
        logger.exception(f"Error stopping container monitor: {type(e).__name__}")
        if lock_file:
            try:
                lock_file.close()
            except OSError:
                pass


async def start_container_monitor():
    """Start the container monitor in the one worker that gets its lock, unless the mounted folder is off (it is then
    left alone). Returns (lock file, started): the lock file is held open (it carries the flock) until shutdown."""
    if not mounted_containers_enabled():
        logger.info("The mounted folder is off (ENABLE_MOUNTED_CONTAINERS=false): the container monitor isn't started")
        return None, False
    lock_file = None
    try:
        # Try to acquire exclusive lock for container monitoring
        # This ensures only one worker process handles container monitoring
        # At startup, before requests are served; held open (it carries the flock) until shutdown
        lock_file = open(CONTAINER_MONITOR_LOCK, "w")  # noqa: ASYNC230, SIM115
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

        # If we got here, we acquired the lock - start the monitor
        await start_monitor()
        logger.info("Container monitor started successfully (acquired lock)")
        return lock_file, True
    except OSError:
        # Lock is held by another process
        logger.info("Container monitor already running in another worker")
    except Exception as e:
        logger.exception(f"Error starting container monitor: {type(e).__name__}")
    if lock_file:
        lock_file.close()
    return None, False


def prepare_accounts(attempts: int = 30) -> None:
    """Write the built-in roles and the bootstrap admin (NEMESIS_USER / NEMESIS_PASSWORD) before serving.

    Nobody could sign in without them, so a database that stays unreachable stops the start.
    """
    settings = get_settings()
    for attempt in range(1, attempts + 1):
        try:
            with get_db_pool().connection() as conn:
                auth_service.sync_builtin_roles(conn)
                if settings.nemesis_password:
                    auth_service.ensure_bootstrap_admin(conn, settings.nemesis_user, settings.nemesis_password)
                else:
                    logger.warning("NEMESIS_PASSWORD is not set: no bootstrap admin account was written")
                if settings.nemesis_dev_accounts:
                    devseed.seed(conn)
                    logger.warning(
                        "Development accounts and example projects written; each account's password is its name "
                        "(NEMESIS_DEV_ACCOUNTS)"
                    )
                if settings.sso_enabled:
                    for problem in sso.config_problems(conn, sso_config()):
                        logger.error("Single sign-on will refuse sign-ins: fix the setting", problem=problem)
            return
        except psycopg.OperationalError:
            if attempt == attempts:
                raise
            logger.warning("Database not reachable yet; retrying account setup", attempt=attempt)
            time.sleep(2)


app = FastAPI(
    title="Enrichment API",
    description="API for file enrichment services",
    version=VERSION,
    root_path="/api",
    lifespan=lifespan,
    # Every route requires a signed-in caller unless it is marked @public or @internal (common/auth/deps.py);
    # each route then names the permission it needs with require(...).
    dependencies=[Depends(authenticator), Depends(bind_caller)],
    openapi_tags=[
        {"name": "auth", "description": "Signing in; users, roles and API tokens"},
        {"name": "files", "description": "File management operations"},
        {"name": "workflows", "description": "Workflow management operations"},
        {"name": "enrichments", "description": "Enrichment management operations"},
        {"name": "dpapi", "description": "DPAPI credential and masterkey operations"},
        {"name": "queues", "description": "Internal pub/sub queue operations"},
        {"name": "reports", "description": "Reporting and analytics operations"},
        {"name": "system", "description": "System and health check endpoints"},
    ],
)
add_service_error_handler(app)
setup_tracing(app, "web_api")
# Refuse requests another site makes a logged-in browser send (see web_api/cross_site.py)
app.add_middleware(CrossSiteRequestBlocker)


# The upload routes' bodies (files of any size) are read before any dependency runs, so the app-level authentication
# would only refuse an unknown caller after the whole upload was spooled to disk. Check the caller first instead.
_UPLOAD_PATHS = {"/files", "/containers", "/api/files", "/api/containers"}


@app.middleware("http")
async def authenticate_uploads_first(request: Request, call_next):
    if request.method == "POST" and request.url.path in _UPLOAD_PATHS:
        # The same authentication the route's dependency runs (honouring app.dependency_overrides, as it does)
        authenticate = app.dependency_overrides.get(authenticator, authenticator)
        try:
            await run_in_threadpool(authenticate, request)
            principal = request.state.principal
        except HTTPException as e:
            return JSONResponse({"detail": e.detail}, status_code=e.status_code, headers=e.headers)
        if not principal.has(Permission.FILES_UPLOAD):
            return JSONResponse({"detail": f"Missing permission: {Permission.FILES_UPLOAD.value}"}, status_code=403)
        # Refused before the body (a container of any size) is spooled, as the route's dependency would after
        if request.url.path.endswith("/containers") and not container_upload_api_enabled():
            return JSONResponse({"detail": CONTAINER_UPLOAD_API_DISABLED}, status_code=404)
    return await call_next(request)


# Add timeout middleware for requests
@app.middleware("http")
async def timeout_middleware(request: Request, call_next):
    try:
        # Set timeout for file uploads (10 minutes; also an MCP add_transform upload, up to MCP_MAX_TRANSFORM_BYTES),
        # PDF generation (5 minutes), and other requests (60 seconds)
        if (
            request.url.path.endswith("/files")
            or request.url.path.endswith("/containers")
            or ("/transform-uploads/" in request.url.path and request.method == "PUT")
        ):
            timeout = 600
        elif (
            request.url.path.endswith("/runs")
            and request.url.path.startswith(("/agents/", "/api/agents/"))
            and request.method == "POST"
        ):
            # Starting an agent run may wait up to 60 seconds for its output (wait_seconds)
            timeout = AGENT_START_TIMEOUT + 15
        elif "/pdf" in request.url.path or "/synthesize" in request.url.path:
            # PDF generation and AI synthesis can take longer
            timeout = 300
        else:
            timeout = 60
        return await asyncio.wait_for(call_next(request), timeout=timeout)
    except TimeoutError:
        # HTTPException raised inside @app.middleware bypasses FastAPI's exception handlers (-> 500),
        # so build the 504 response directly.
        return JSONResponse(status_code=504, content={"detail": "Request timeout"})


# web-api holds NEMESIS_SECRETS_KEY: it unwraps the projects' object keys itself (and hands them to the other services
# through /internal/object-keys)
object_keyring = DatabaseKeyring(lambda: get_db_pool().connection(), lambda: get_settings().nemesis_secrets_key)
set_default_keyring(object_keyring)
storage = StorageS3(keyring=object_keyring)
DOWNLOAD_SIZE_LIMIT_MB = 500

# Initialize container processor
container_processor = LargeContainerProcessor()

# Initialize Dapr app for pub/sub
dapr_app = DaprApp(app)

LLM_DISABLED = "The LLM features are not enabled in this deployment (start Nemesis with --llm; Helm: llm.enabled)"


def llm_enabled() -> bool:
    """Whether the LLM services are deployed (NEMESIS_LLM). Without them nothing here calls the agents service."""
    return get_settings().llm_enabled


# The two ways to submit a container, each with its own switch
CONTAINER_UPLOAD_API_DISABLED = (
    "Container uploads to the API are not enabled in this deployment (ENABLE_CONTAINER_UPLOAD_API; Helm: "
    "webApi.env.enableContainerUploadApi)"
)
MOUNTED_CONTAINERS_DISABLED = (
    "The mounted container folder is not enabled in this deployment (ENABLE_MOUNTED_CONTAINERS; Helm: "
    "mountedContainers.enabled)"
)
CONTAINERS_DISABLED = (
    "Neither way to submit a container is enabled in this deployment (ENABLE_CONTAINER_UPLOAD_API, "
    "ENABLE_MOUNTED_CONTAINERS)"
)


def container_upload_api_enabled() -> bool:
    """Whether containers can be uploaded to POST /containers (ENABLE_CONTAINER_UPLOAD_API)."""
    return get_settings().enable_container_upload_api


def mounted_containers_enabled() -> bool:
    """Whether the containers dropped into the mounted folder are processed (ENABLE_MOUNTED_CONTAINERS)."""
    return get_settings().enable_mounted_containers


def require_container_upload_api() -> None:
    """Dependency of POST /containers: 404 while container uploads to the API are off."""
    if not container_upload_api_enabled():
        raise HTTPException(status_code=404, detail=CONTAINER_UPLOAD_API_DISABLED)


def require_mounted_containers() -> None:
    """Dependency of the container monitor's status: 404 while the mounted folder is off."""
    if not mounted_containers_enabled():
        raise HTTPException(status_code=404, detail=MOUNTED_CONTAINERS_DISABLED)


def require_containers() -> None:
    """Dependency of a container's status: 404 while neither way to submit one is on (it tracks both)."""
    if not (container_upload_api_enabled() or mounted_containers_enabled()):
        raise HTTPException(status_code=404, detail=CONTAINERS_DISABLED)


def require_llm() -> None:
    """Dependency of every route that needs the LLM services (agents, chatbot, report synthesis, connectors): 404
    without them, before anything is sent to the agents service."""
    if not llm_enabled():
        raise HTTPException(status_code=404, detail=LLM_DISABLED)


# Answer of the routes that would send a project's data to the LLM while the AI assistants are off there
ASSISTANTS_OFF = "assistants_off"


def _assistants_off_in(project_ids: list[UUID]) -> list[UUID]:
    with get_db_pool().connection() as conn:
        return tool_off_in(conn, ASSISTANTS.name, project_ids)


async def require_assistants_on(project_id: UUID | None = None) -> None:
    """For work that sends project data to the LLM without an assistants permission of its own (report synthesis):
    409 assistants_off unless the AI assistants are on, for the deployment and in every project the request reads
    (the active project, or each one the caller reaches; only PROJECT_ID when the request narrows to it). The same
    condition as automated triage. Routes gated on an assistants permission need no more: those permissions only
    count where the tool is on."""
    principal = caller()
    project_ids = sorted(p for p in principal.project_permissions if principal.reaches(p) and project_id in (None, p))
    if await asyncio.to_thread(_assistants_off_in, project_ids):
        raise HTTPException(status_code=409, detail=ASSISTANTS_OFF)


# Accounts, projects, the operations sign-in and connectors hold no project's data: the web interface may call them
# without an active project (it has none until the user chooses one)
for _router in (auth_router, operations_router, connectors_router):
    any_project_routes(_router)


# The requests that may carry an alert provider's credentials: their validation errors leave out what was sent
_ALERT_DESTINATION_ROUTES = {
    ("POST", "/projects"),
    ("PUT", "/projects/{project_id}/alert-destination"),
    ("PUT", "/system/alert-destinations/{purpose}"),
}


@app.exception_handler(RequestValidationError)
async def redact_project_validation(request: Request, exc: RequestValidationError) -> Response:
    route = request.scope.get("route")
    if (request.method, getattr(route, "path", "")) in _ALERT_DESTINATION_ROUTES:
        errors = [{"loc": e.get("loc"), "msg": e.get("msg"), "type": e.get("type")} for e in exc.errors()]
        return JSONResponse(status_code=422, content={"detail": errors})
    return await request_validation_exception_handler(request, exc)


app.include_router(auth_router)
app.include_router(operations_router)
# Connectors are for the agents (the chatbot): there are none without the LLM services
app.include_router(connectors_router, dependencies=[Depends(require_llm)])
# The MCP approval queue (/mcp-actions): project-scoped like the data it changes, so not any_project
app.include_router(mcp_actions_router)

# The MCP server at /mcp (public URL /api/mcp). A plain route that authenticates every request itself, since the
# app-level dependencies don't run for it (web_api/mcp/caller.py; tests/mcp/test_mcp_route.py). Its authenticator
# also takes an agent run's delegated token (audience web-api), which the REST API's refuses.
nemesis_mcp = create_mcp(get_settings().nemesis_url, mcp_authenticator.resolve)
app.router.routes.append(nemesis_mcp.route())


# --- what the caller may touch ---------------------------------------------------------------------------------
# Stored objects are addressed by ID alone, so every route that reads or starts work on one first asks the
# database, as the caller, whether they can see it. The queries carry no project condition of their own: the
# connection only returns rows of the caller's projects (web_api/db.py).

# An object is a submitted file, or something derived from one (a transform). Its project names the object's key.
_OBJECT_VISIBLE = """
    SELECT project_id FROM files_enriched WHERE object_id = %(id)s
    UNION ALL SELECT project_id FROM files WHERE object_id = %(id)s
    UNION ALL SELECT project_id FROM transforms WHERE transform_object_id = %(id)s
    LIMIT 1
"""


def _visible(sql: str, params: dict[str, Any]) -> bool:
    with user_db().connection() as conn, conn.cursor() as cur:
        cur.execute(sql, params)
        row = cur.fetchone()
        return bool(row and row[0])


def _object_project(object_id: UUID) -> UUID | None:
    with user_db().connection() as conn, conn.cursor() as cur:
        cur.execute(_OBJECT_VISIBLE, {"id": object_id})
        row = cur.fetchone()
        return row[0] if row else None


async def require_object(object_id: UUID, *permissions: Permission) -> UUID:
    """The project id of OBJECT_ID; 404 unless it is a file (or a file's transform) the caller can see. The same answer
    as for an object that doesn't exist: an ID from another project tells the caller nothing. Then 403 unless the
    caller holds PERMISSIONS in the object's own project (a read that spans projects checks each object's)."""
    project_id = await asyncio.to_thread(_object_project, object_id)
    if project_id is None:
        raise HTTPException(status_code=404, detail=f"File {object_id} not found")
    principal = caller()
    missing = [p.value for p in permissions if not principal.has_in(project_id, p)]
    if missing:
        raise HTTPException(status_code=403, detail=f"Missing permission: {', '.join(missing)}")
    return project_id


async def require_request_object(request: dict, *permissions: Permission) -> None:
    """require_object for a request body that names its file in `object_id` (422 when it doesn't)."""
    try:
        object_id = as_uuid(request.get("object_id"))
    except (TypeError, ValueError, AttributeError) as e:
        raise HTTPException(status_code=422, detail="object_id must be a file's ID") from e
    await require_object(object_id, *permissions)


async def require_container(container_id: UUID) -> None:
    """404 unless the container was submitted to one of the caller's projects."""
    sql = "SELECT EXISTS (SELECT 1 FROM container_processing WHERE container_id = %(id)s)"
    if not await asyncio.to_thread(_visible, sql, {"id": container_id}):
        raise HTTPException(status_code=404, detail="Container not found")


def _project_phase(project_id: UUID) -> tuple[str, str] | None:
    """The project's name and phase (see the project_lifecycle view); None when it doesn't exist or isn't one of the
    caller's."""
    with user_db().connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT name, phase FROM project_lifecycle WHERE id = %s", (project_id,))
        row = cur.fetchone()
        return (row[0], row[1]) if row else None


async def require_project(project_id: UUID, permission: Permission) -> None:
    """Refuse a write to a project that doesn't exist or that the caller has no access to (403, one answer for
    both), where the caller doesn't hold PERMISSION (403), or that has ended (409). Writes name one project, and
    projects are created before data is submitted to them."""
    principal = caller()
    found = await asyncio.to_thread(_project_phase, project_id) if principal.reaches(project_id) else None
    if found is None:
        raise HTTPException(
            status_code=403,
            detail=f"Project {project_id} does not exist or you have no access to it. A project manager creates "
            "projects and gives people access to them.",
        )
    name, phase = found
    if not principal.has_in(project_id, permission):
        raise HTTPException(status_code=403, detail=f"Missing permission in project '{name}': {permission.value}")
    if phase != "active":
        raise HTTPException(status_code=409, detail=f"Project '{name}' has ended and takes no new data")


# Upstream HTTP calls (Dapr service invocation, Traefik) use httpx.AsyncClient so a slow or hung
# dependency never blocks the worker's event loop. Every call carries an explicit timeout.
DAPR_CONNECT_TIMEOUT = 5.0
# Errors that mean "the upstream service could not be reached or answered garbage"
# (the requests-based code treated a bad JSON body as a RequestException too).
UPSTREAM_ERRORS = (httpx.HTTPError, json.JSONDecodeError)


async def _http_request(
    method: str,
    url: str,
    *,
    timeout: float,  # noqa: ASYNC109  # httpx's own timeout (connect is capped separately)
    json_body: Any = None,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    """Make a non-blocking HTTP request with a total timeout of `timeout` seconds."""
    client_timeout = httpx.Timeout(timeout, connect=min(DAPR_CONNECT_TIMEOUT, timeout))
    async with httpx.AsyncClient(timeout=client_timeout) as client:
        return await client.request(method, url, json=json_body, headers=headers)


async def _dapr_request(
    method: str,
    url: str,
    *,
    timeout: float,  # noqa: ASYNC109  # passed on to _http_request
    json_body: Any = None,
) -> httpx.Response:
    """_http_request to the local Dapr sidecar, which requires the Dapr API token."""
    return await _http_request(method, url, timeout=timeout, json_body=json_body, headers=dapr_api_headers())


# The agents service's routes, through the local Dapr sidecar; AGENTS_URL is its /agents/... routes
AGENTS_APP_URL = f"http://localhost:{DAPR_PORT}/v1.0/invoke/agents/method"
AGENTS_URL = f"{AGENTS_APP_URL}/agents"


def _agents_headers() -> dict[str, str]:
    """Headers for a call to the agents service on behalf of the request's caller: the sidecar's token, a token with
    which the agents service acts as that user (it checks the user's permissions and projects itself), and the
    caller's active project (X-Nemesis-Project, its id), which narrows what the agents service reaches as it does
    here."""
    principal = caller()
    with get_db_pool().connection() as conn:
        token = mint_delegated_token(conn, principal, AGENTS_AUDIENCE)
    headers = {"Authorization": f"Bearer {token}"}
    if principal.active_project_id is not None:
        headers[ACTIVE_PROJECT_HEADER] = str(principal.active_project_id)
    return dapr_api_headers(headers)


async def _agents_request(
    method: str,
    path: str,
    *,
    timeout: float,  # noqa: ASYNC109  # passed on to _http_request
    json_body: Any = None,
) -> httpx.Response:
    """_http_request to the agents service's /agents/PATH (through the local Dapr sidecar), as the request's caller."""
    return await _agents_call(method, f"/agents/{path}", timeout=timeout, json_body=json_body)


async def _agents_call(
    method: str,
    service_path: str,
    *,
    timeout: float,  # noqa: ASYNC109  # passed on to _http_request
    json_body: Any = None,
) -> httpx.Response:
    """_http_request to the agents service's SERVICE_PATH (from its root, e.g. /agent-runs), as the request's
    caller: with a delegated token minted for them and their active project (_agents_headers)."""
    require_llm()
    headers = await asyncio.to_thread(_agents_headers)
    return await _http_request(
        method, f"{AGENTS_APP_URL}{service_path}", timeout=timeout, json_body=json_body, headers=headers
    )


# Enrichment module names are plain identifiers; anything else (e.g. "..") could be normalized
# into a different Dapr method path.
ENRICHMENT_NAME_RE = re.compile(r"^[a-z0-9_]+$")


def validate_enrichment_name(enrichment_name: str) -> None:
    if not ENRICHMENT_NAME_RE.fullmatch(enrichment_name):
        raise HTTPException(
            status_code=400,
            detail="Invalid enrichment name: only lowercase letters, digits and underscores are allowed",
        )


# Metadata length limits not covered by the FileMetadata model types (agent_id, project and source limits live on
# the model; see common.models2.api), matching the columns in infra/postgres/01-schema.sql.
MAX_FILENAME_LENGTH = 255  # files_enriched.file_name, container_processing.original_filename
MAX_PATH_LENGTH = 32767  # path is TEXT; cap at the Windows extended-length path maximum


def validate_file_metadata(file_metadata: FileMetadata, upload_filename: str | None = None) -> None:
    """Reject metadata that the database columns can't hold or that is already expired (HTTP 400)."""
    limits = [
        ("path", file_metadata.path, MAX_PATH_LENGTH),
        ("path file name", PathLib(file_metadata.path.replace("\\", "/")).name, MAX_FILENAME_LENGTH),
        ("filename", upload_filename, MAX_FILENAME_LENGTH),
    ]
    for field, value, max_len in limits:
        if value is not None and len(value) > max_len:
            log_data_issue(
                DataIssueKind.REJECTED_INPUT,
                field=f"metadata.{field}",
                reason="too long",
                length=len(value),
                limit=max_len,
                agent_id=file_metadata.agent_id,
            )
            raise HTTPException(
                status_code=400,
                detail=f"Metadata field '{field}' is too long ({len(value)} characters, maximum is {max_len})",
            )


async def reset_workflows() -> int:
    """Delete every workflow tracking row (all services'); returns how many were deleted. Part of a full wipe."""

    def delete_all() -> int:
        with get_db_pool().connection() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM workflows")
                return cur.rowcount

    deleted = await asyncio.to_thread(delete_all)
    logger.info("Reset workflows", deleted=deleted)
    return deleted


def is_valid_uri(uri):
    try:
        result = urlparse(uri)
        # Check if scheme and netloc are present (for absolute URIs)
        return all([result.scheme, result.netloc])
    except Exception:
        return False


#######################################
#
# file routes
#
#######################################


def normalize_path(path: str) -> str:
    """Normalize file paths to use forward slashes and remove redundant separators.

    TODO: Standardize on URIs?
    """
    if is_valid_uri(path):
        return path

    if ntpath.isabs(path):
        path = ntpath.abspath(path)
    else:
        pass

    path = path.replace("\\", "/")

    drive = get_drive_from_path(path)
    if drive is not None and len(drive) == 2 and drive[1] == ":":
        path = "/" + path

    return path


@app.post(
    "/files",
    dependencies=[Depends(require(Permission.FILES_UPLOAD))],
    response_model=FileWithMetadataResponse,
    tags=["files"],
    summary="Upload file with metadata",
    description="""
    Upload a file using multipart/form-data with metadata.
    Returns an object_id for the uploaded file and submission_id for the metadata submission.

    `timestamp` must be an ISO 8601 datetime with a timezone (`Z` or an offset such as `+02:00`); a time
    without one is rejected with 400. It is stored in UTC.

    The file is kept as long as its project keeps data: a file has no expiration of its own. A project that has
    ended takes no new files (409).

    Optional fields describe the file on its original system: `creation_time`, `access_time` and
    `modification_time` (timezone-aware like the above) and `security_info`
    (`{"owner": ..., "group": ..., "mode": <st_mode int>, "extra": {...}}`).

    Example:
    ```
    curl -k -H "Authorization: Bearer $NEMESIS_API_TOKEN" -F "file=@example.txt" \
         -F 'metadata={"agent_id":"agent123","project_id":"00000000-0000-0000-0000-000000000001","timestamp":"2024-01-29T12:00:00Z","path":"/tmp/example.txt"}' \
         https://nemesis:7443/api/files
    ```

    Example:
    ```
    curl -k -H "Authorization: Bearer $NEMESIS_API_TOKEN" -F "file=@example.txt" \
         -F 'metadata={"agent_id":"agent123","project_id":"00000000-0000-0000-0000-000000000001","path":"/tmp/example.txt"}' \
         https://nemesis:7443/api/files
    ```

    Example with original file times and ownership:
    ```
    curl -k -H "Authorization: Bearer $NEMESIS_API_TOKEN" -F "file=@example.txt" \
         -F 'metadata={"agent_id":"agent123","project_id":"00000000-0000-0000-0000-000000000001","path":"/tmp/example.txt","modification_time":"2024-01-28T09:15:00Z","security_info":{"owner":"alice","group":"staff","mode":33188}}' \
         https://nemesis:7443/api/files
    ```
    """,
)
async def upload_file(
    file: Annotated[UploadFile, File(description="The file to upload")],
    metadata: Annotated[str, Form(description="JSON string containing file metadata")],
) -> FileWithMetadataResponse:
    try:
        # Parse the metadata string into FileMetadata model
        logger.debug("Metadata received", metadata=metadata)
        metadata_dict = json.loads(metadata)
        if not isinstance(metadata_dict, dict):
            raise HTTPException(status_code=400, detail="Metadata must be a JSON object")

        # Handle timestamp - use current UTC time if not provided
        if metadata_dict.get("timestamp") is None:
            current_utc = datetime.now(UTC)
            metadata_dict["timestamp"] = current_utc.isoformat()

        file_metadata = FileMetadata(**metadata_dict)
        file_metadata.path = normalize_path(file_metadata.path)

        # Validate before anything is written to storage
        validate_file_metadata(file_metadata)
        await require_project(file_metadata.project_id, Permission.FILES_UPLOAD)

        logger.debug("Received file upload request")

        try:
            object_id = await storage.upload_uploadfile(file, project_id=file_metadata.project_id)
        except ProjectClosedError as e:
            raise HTTPException(status_code=409, detail="The project takes no new data") from e
        except Exception as e:
            # The object store refused the write or can't be reached (down, out of space): say so, not "error"
            logger.exception("The uploaded file could not be written to the object store")
            raise HTTPException(status_code=503, detail=STORAGE_UNAVAILABLE) from e
        logger.info("File uploaded to datalake", object_id=object_id)

        try:
            file_model = FileModel.from_file_metadata(file_metadata, object_id)
            submission_id = await submit_file(file_model)
        except BaseException:
            # Publishing failed, so nothing will ever reference the uploaded object: remove it (best effort)
            await _delete_orphaned_object(object_id, file_metadata.project_id)
            raise

        logger.info("File metadata submitted", submission_id=str(submission_id), object_id=object_id)
        return FileWithMetadataResponse(object_id=object_id, submission_id=submission_id)

    except HTTPException:
        raise
    except ValidationError as e:
        log_rejected_validation(e, where="metadata")
        raise HTTPException(status_code=400, detail=e.errors(include_url=False, include_context=False)) from e
    except json.JSONDecodeError as e:
        raise HTTPException(status_code=400, detail=f"Metadata is not valid JSON: {e}") from e
    except Exception as e:
        logger.exception(message="Error processing file upload")
        raise HTTPException(status_code=500, detail=str(e)) from e


STORAGE_UNAVAILABLE = "File storage is unavailable or full; check the storage service"


async def _delete_orphaned_object(object_id: UUID, project_id: UUID) -> None:
    """Best-effort removal of an uploaded object whose submission failed."""
    try:
        await storage.delete_object(object_id, project_id=project_id)
        logger.info("Deleted orphaned object after failed submission", object_id=object_id)
    except Exception:
        logger.exception("Failed to delete orphaned object", object_id=object_id)


_OBJECT_PROJECT = """
    SELECT o.project_id, p.name
    FROM (SELECT project_id FROM files_enriched WHERE object_id = %(id)s
          UNION SELECT project_id FROM files WHERE object_id = %(id)s
          UNION SELECT fe.project_id FROM transforms t JOIN files_enriched fe ON fe.object_id = t.object_id
              WHERE t.transform_object_id = %(id)s) o
    JOIN projects p ON p.id = o.project_id
    LIMIT 1
"""


@app.get(
    "/files/{object_id}/project",
    dependencies=[Depends(require(Permission.FILES_LIST))],
    tags=["files"],
    response_model=FileProjectResponse,
    responses={404: {"model": ErrorResponse}},
    summary="Which project a file is in",
    description="The project of a file (or a file's transform) in any of the caller's projects, whatever project "
    "the request names as active: the web interface uses it to offer switching to a linked file's project. 404 as "
    "for a file that doesn't exist when the file is in none of them.",
)
@any_project
async def get_file_project(object_id: UUID = Path(..., description="The file's object ID")) -> FileProjectResponse:
    def lookup() -> tuple[UUID, str] | None:
        with user_db_any_project().connection() as conn, conn.cursor() as cur:
            cur.execute(_OBJECT_PROJECT, {"id": object_id})
            row = cur.fetchone()
            return (row[0], row[1]) if row else None

    found = await asyncio.to_thread(lookup)
    if found is None:
        raise HTTPException(status_code=404, detail=f"File {object_id} not found")
    return FileProjectResponse(project_id=found[0], project_name=found[1])


@app.get(
    "/files/{object_id}",
    dependencies=[Depends(require(Permission.FILES_VIEW))],
    tags=["files"],
    responses={
        404: {"model": ErrorResponse},
        400: {"model": ErrorResponse},
        403: {"model": ErrorResponse},
        500: {"model": ErrorResponse},
    },
    summary="Read or download a file",
    description="A file's (or a transform's) content by its object ID, for viewing: files:View in the file's project. "
    "With download=true it is served for saving as an attachment (named after its object ID: the client names the "
    "saved file, so no file name travels in the URL), which needs files:Download there too.",
)
async def download_file(
    object_id: UUID = Path(..., description="Unique identifier of the file to read"),
    raw: bool = Query(False, description="Show the file inline as plain text (for viewing)"),
    download: bool = Query(False, description="Serve the file as an attachment to save (needs files:Download)"),
    offset: int = Query(0, ge=0, description="Byte offset to start reading from"),
    length: int = Query(0, ge=0, description="Number of bytes to read (0 = entire file)"),
):
    try:
        saving = download
        # Viewing content needs files:View; saving it out of Nemesis needs files:Download as well
        needed = (Permission.FILES_VIEW, Permission.FILES_DOWNLOAD) if saving else (Permission.FILES_VIEW,)
        project_id = await require_object(object_id, *needed)
        if not await storage.check_file_exists(object_id, project_id=project_id):
            raise HTTPException(status_code=404, detail=f"File {object_id} not found")

        file_data = await storage.get_object_stats(object_id, project_id=project_id)

        if not file_data:
            raise HTTPException(status_code=404, detail=f"File data for {object_id} not retrieved")

        if not file_data.size:
            raise HTTPException(status_code=404, detail=f"File data for {object_id} has no size information")

        if offset >= file_data.size:
            raise HTTPException(status_code=400, detail=f"Offset {offset} is beyond file size {file_data.size}")

        # For range requests, check the effective size instead of total file size
        is_range_request = offset > 0 or length > 0
        if is_range_request:
            effective_size = min(length, file_data.size - offset) if length > 0 else (file_data.size - offset)
        else:
            effective_size = file_data.size

        if effective_size > DOWNLOAD_SIZE_LIMIT_MB * 1024 * 1024:
            raise HTTPException(
                status_code=400,
                detail=f"File too large to download directly. Maximum size is {DOWNLOAD_SIZE_LIMIT_MB}MB.",
            )

        headers = {"Content-Type": "text/plain" if raw else "application/octet-stream"}

        if download:
            headers["Content-Disposition"] = f'attachment; filename="{object_id}"'
        else:
            # For viewing: shown in the browser (as text with raw), never run
            headers["Content-Disposition"] = "inline"
            headers["X-Content-Type-Options"] = "nosniff"

        if is_range_request:
            data = await storage.download_bytes(object_id, offset, length, project_id=project_id)
            headers["Content-Length"] = str(len(data))
            return Response(content=data, headers=headers, media_type=headers["Content-Type"])

        return StreamingResponse(
            storage.download_stream(object_id, project_id=project_id),
            headers=headers,
            media_type=headers["Content-Type"],
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.exception(message="Error downloading file")
        raise HTTPException(status_code=500, detail=str(e)) from e


@app.get(
    "/files/{object_id}/image",
    dependencies=[Depends(require(Permission.FILES_VIEW))],
    tags=["files"],
    responses={404: {"model": ErrorResponse}, 400: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
    summary="Show a file as an image",
    description=(
        "Serve a file for an image preview. Raster images are served as their image type; anything else is served as "
        "SVG only to an <img> (Sec-Fetch-Dest: image) and as plain text otherwise, so a preview opened in its own tab "
        "shows the source instead of running it."
    ),
)
async def view_file_as_image(
    request: Request,
    object_id: UUID = Path(..., description="Unique identifier of the file to show"),
):
    try:
        project_id = await require_object(object_id, Permission.FILES_VIEW)
        if not await storage.check_file_exists(object_id, project_id=project_id):
            raise HTTPException(status_code=404, detail=f"File {object_id} not found")
        file_data = await storage.get_object_stats(object_id, project_id=project_id)
        if not file_data or not file_data.size:
            raise HTTPException(status_code=404, detail=f"File data for {object_id} not retrieved")
        if file_data.size > DOWNLOAD_SIZE_LIMIT_MB * 1024 * 1024:
            raise HTTPException(
                status_code=400,
                detail=f"File too large to show. Maximum size is {DOWNLOAD_SIZE_LIMIT_MB}MB.",
            )

        head = await storage.download_bytes(
            object_id, 0, min(image_preview.SNIFF_BYTES, file_data.size), project_id=project_id
        )
        content_type = image_preview.preview_content_type(head, request.headers.get("sec-fetch-dest"))
        headers = {**image_preview.PREVIEW_HEADERS, "Content-Type": content_type}
        return StreamingResponse(
            storage.download_stream(object_id, project_id=project_id), headers=headers, media_type=content_type
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.exception(message="Error serving image preview")
        raise HTTPException(status_code=500, detail=str(e)) from e


#######################################
#
# container routes
#
#######################################


@app.post(
    "/containers",
    dependencies=[Depends(require(Permission.FILES_UPLOAD)), Depends(require_container_upload_api)],
    response_model=ContainerSubmissionResponse,
    tags=["files"],
    summary="Submit large container file for processing with optional filtering",
    description="""...""",
)
async def submit_container(
    file: Annotated[UploadFile, File(description="The container file to process")],
    metadata: Annotated[str, Form(description="JSON string containing file metadata with optional file_filters")],
) -> ContainerSubmissionResponse:
    try:
        # Parse the metadata string into FileMetadata model
        logger.debug("Container metadata received", metadata=metadata)
        metadata_dict = json.loads(metadata)
        if not isinstance(metadata_dict, dict):
            raise HTTPException(status_code=400, detail="Metadata must be a JSON object")
        file_metadata = FileMetadata(**metadata_dict)

        # Normalize the path like upload_file does, so extracted files keep their directory
        # (e.g. C:\Users\x\a.zip -> /C:/Users/x/a.zip) and match file_listings / file_linkings paths.
        file_metadata.path = normalize_container_path(file_metadata.path)
        validate_file_metadata(file_metadata, upload_filename=file.filename)
        await require_project(file_metadata.project_id, Permission.FILES_UPLOAD)

        logger.info(
            "Received container submission request",
            content_type=file.content_type,
            size=file.size,
            has_filters=file_metadata.file_filters is not None,
        )

        # Log filter configuration if present
        if file_metadata.file_filters:
            logger.info(
                "Container submission includes file filters",
                pattern_type=file_metadata.file_filters.pattern_type,
                include_count=len(file_metadata.file_filters.include) if file_metadata.file_filters.include else 0,
                exclude_count=len(file_metadata.file_filters.exclude) if file_metadata.file_filters.exclude else 0,
            )

        # Generate container ID
        container_id = uuid.uuid4()

        # Save uploaded file to temporary location
        temp_dir = load_settings(UploadSettings).temp_container_path
        os.makedirs(temp_dir, exist_ok=True)

        # Never use the client-supplied filename in the temp path; the original name travels in the
        # processing metadata (used for container type detection) instead.
        temp_file_path = os.path.join(temp_dir, f"{container_id}.bin")

        try:
            # The copy is inside the try so a partially written temp file is removed on failure
            await asyncio.to_thread(_copy_upload_to_path, file, temp_file_path)

            # Prepare file metadata for processing
            processing_metadata = file_metadata.model_dump()
            processing_metadata["filename"] = file.filename
            processing_metadata["content_type"] = file.content_type
            processing_metadata["size"] = file.size

            # Process the container from file path (zip/disk-image reads and DB work run on threads, uploads on the loop)
            result = await container_processor.process_container_from_path(
                container_id, PathLib(temp_file_path), processing_metadata
            )

            logger.info(
                "Container extraction + file submission completed",
                container_id=container_id,
                success=result.get("success", True),
            )

            # Older processors didn't report success; treat a missing key as success
            success = result.get("success", True)
            error_message = result.get("error_message")
            if success:
                message = "Files extracted from container and processing initiated"
            else:
                message = f"Container extraction failed or was partial: {error_message or 'unknown error'}"

            response = ContainerSubmissionResponse(
                container_id=container_id,
                message=message,
                estimated_files=result["estimated_files"],
                estimated_size=result["estimated_size"],
                success=success,
                error_message=error_message,
            )

            # Add filter configuration to response if filters were used
            if file_metadata.file_filters:
                filter_config = {
                    "pattern_type": file_metadata.file_filters.pattern_type,
                    "include_patterns": file_metadata.file_filters.include or [],
                    "exclude_patterns": file_metadata.file_filters.exclude or [],
                    "filters_enabled": True,
                }
                response.filter_config = filter_config

            return response

        finally:
            # Extraction is finished (or failed): the in-memory progress is only read while extracting
            container_processor.progress_tracker.cleanup(container_id)

            # Clean up temporary file
            try:
                os.unlink(temp_file_path)
            except FileNotFoundError:
                pass
            except Exception as cleanup_error:
                logger.warning(f"Error cleaning up a temporary container file: {type(cleanup_error).__name__}")

    except HTTPException:
        raise
    except ValidationError as e:
        logger.exception("Validation error in container metadata", error_count=e.error_count())
        raise HTTPException(status_code=400, detail=e.errors(include_url=False, include_context=False)) from e
    except json.JSONDecodeError as e:
        raise HTTPException(status_code=400, detail=f"Metadata is not valid JSON: {e}") from e
    except ContainerMetadataError as e:
        logger.warning("Invalid container metadata", error=type(e).__name__)
        raise HTTPException(status_code=400, detail=str(e)) from e
    except ContainerExtractionError as e:
        logger.warning("Container could not be extracted", error=type(e).__name__)
        raise HTTPException(status_code=422, detail=f"Container could not be extracted: {e}") from e
    except Exception as e:
        logger.exception(message="Error processing container submission")
        raise HTTPException(status_code=500, detail=str(e)) from e


def _copy_upload_to_path(file: UploadFile, dest_path: str) -> None:
    """Copy an uploaded file's spooled contents to dest_path (blocking; run in a thread)."""
    file.file.seek(0)
    with open(dest_path, "wb") as temp_file:
        shutil.copyfileobj(file.file, temp_file, length=1024 * 1024)


# In-memory container progress lives per worker. Entries are removed when extraction finishes, when a
# status poll sees the container is no longer extracting, and as a last resort once they are this old.
CONTAINER_PROGRESS_MAX_AGE = timedelta(days=7)


def _evict_stale_container_progress(max_age: timedelta = CONTAINER_PROGRESS_MAX_AGE) -> int:
    """Drop in-memory progress entries older than max_age. Returns the number evicted."""
    tracker = container_processor.progress_tracker
    entries: dict[UUID, dict[str, Any]] = getattr(tracker, "_progress", {})
    cutoff = datetime.now(UTC) - max_age
    stale = [
        cid
        for cid, progress in list(entries.items())
        if isinstance(progress.get("started_at"), datetime) and progress["started_at"] < cutoff
    ]
    for cid in stale:
        tracker.cleanup(cid)
    return len(stale)


@app.get(
    "/containers/{container_id}/status",
    dependencies=[Depends(require(Permission.FILES_LIST)), Depends(require_containers)],
    response_model=ContainerStatusResponse,
    tags=["files"],
    responses={404: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
    summary="Get container processing status",
    description="Get the current processing status and progress of a submitted container",
)
async def get_container_status(
    container_id: UUID = Path(..., description="Unique identifier of the container"),
) -> ContainerStatusResponse:
    try:
        await require_container(container_id)
        # Check database first (source of truth)
        db_status = await asyncio.to_thread(container_processor.get_container_status, container_id)
        if not db_status:
            raise HTTPException(status_code=404, detail="Container not found")

        # Calculate progress percentages
        progress_percent_files = None
        progress_percent_bytes = None

        if db_status["workflows_total"] > 0:
            completed_workflows = db_status["workflows_completed"] + db_status["workflows_failed"]
            progress_percent_files = round((completed_workflows / db_status["workflows_total"]) * 100, 2)

        if db_status["total_bytes_extracted"] > 0:
            progress_percent_bytes = round(
                (db_status["total_bytes_processed"] / db_status["total_bytes_extracted"]) * 100, 2
            )

        # Get current_file from in-memory tracking if container is still extracting
        current_file = None
        if db_status["status"] in ["processing", "extracting"]:
            progress = container_processor.get_container_progress(container_id)
            if progress and "error" not in progress:
                current_file = progress.get("current_file")
        else:
            # Finished/failed containers no longer need this worker's in-memory progress
            container_processor.progress_tracker.cleanup(container_id)
        _evict_stale_container_progress()

        return ContainerStatusResponse(
            container_id=container_id,
            status=db_status["status"],
            progress_percent_files=progress_percent_files,
            progress_percent_bytes=progress_percent_bytes,
            processed_files=db_status["workflows_completed"] + db_status["workflows_failed"],
            total_files=db_status["workflows_total"],
            processed_bytes=db_status["total_bytes_processed"],
            total_bytes=db_status["total_bytes_extracted"],
            current_file=current_file,
            started_at=db_status["processing_started_at"],
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.exception(message="Error getting container status")
        raise HTTPException(status_code=500, detail=str(e)) from e


#######################################
#
# workflow routes
#
#######################################


@app.get(
    "/workflows/status",
    dependencies=[Depends(require(Permission.FILES_LIST))],
    response_model=WorkflowStatusResponse,
    tags=["workflows"],
    responses={500: {"model": ErrorResponse}},
    summary="Get workflow enrichment workflow status",
    description="Get the current status of the enrichment workflow system",
)
async def get_status():
    """Gets the current enrichment pipeline status with metrics."""
    try:
        # Get metrics and workflow information from database
        who = caller()

        def get_db_metrics():
            pool = user_db()
            with pool.connection() as conn:
                with conn.cursor() as cur:
                    # Counts, runtimes and per-status counts in one scan (percentiles cached)
                    metrics, status_counts = get_workflow_metrics(cur, (who.user_id, who.project_limit))

                    # Get active workflow details from database
                    cur.execute("""
                        SELECT
                            wf_id,
                            object_id,
                            status,
                            EXTRACT(EPOCH FROM (CURRENT_TIMESTAMP - start_time)) as runtime_seconds,
                            enrichments_success,
                            enrichments_failure
                        FROM workflows
                        WHERE status = 'RUNNING'
                    """)
                    active_workflows_db = []
                    for row in cur.fetchall():
                        wf_id, object_id, status, runtime_seconds, success_modules, failure_modules = row
                        active_workflows_db.append(
                            {
                                "id": wf_id,
                                "status": status,
                                "runtime_seconds": runtime_seconds,
                                "object_id": str(object_id) if object_id else None,
                                "success_modules": success_modules,
                                "failure_modules": failure_modules,
                            }
                        )

                    return {
                        "metrics": metrics,
                        "status_counts": status_counts,
                        "active_workflows_db": active_workflows_db,
                    }

        # Get database metrics and status information
        db_info = await asyncio.to_thread(get_db_metrics)
        metrics = db_info["metrics"]
        status_counts = db_info["status_counts"]
        db_active_workflows = db_info["active_workflows_db"]

        # Use database count for active workflows
        db_active_count = metrics.get("running_count", 0)

        return {
            "active_workflows": db_active_count,
            "available_capacity": 0,  # This was specific to workflow manager's semaphore
            "max_concurrent": 3,  # Default value, could be made configurable
            "status_counts": status_counts,
            "active_details": db_active_workflows,
            "metrics": metrics,
            "timestamp": datetime.now(UTC).isoformat(),
        }

    except Exception as e:
        logger.exception(message="Error getting workflow status")
        raise HTTPException(status_code=500, detail=str(e)) from e


@app.get(
    "/workflows/failed",
    dependencies=[Depends(require(Permission.FILES_LIST))],
    response_model=FailedWorkflowsResponse,
    tags=["workflows"],
    responses={500: {"model": ErrorResponse}},
    summary="Get failed workflows",
    description="Get the set of failed enrichment workflows",
)
async def get_failed():
    """Gets the set of failed enrichment workflows."""
    try:
        # Query failed workflows from database
        def get_failed_workflows_from_db():
            pool = user_db()
            with pool.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        SELECT
                            wf_id as id,
                            object_id,
                            status,
                            runtime_seconds,
                            start_time,
                            enrichments_failure
                        FROM workflows
                        WHERE status IN ('FAILED', 'ERROR', 'TIMEOUT')
                        ORDER BY start_time DESC
                        LIMIT 100
                    """)
                    columns = [desc[0] for desc in cur.description] if cur.description else []
                    failed_workflows = []

                    for row in cur.fetchall():
                        workflow_dict = dict(zip(columns, row, strict=True))

                        # Convert UUID to string if present
                        if workflow_dict.get("object_id"):
                            workflow_dict["object_id"] = str(workflow_dict["object_id"])

                        # Convert datetime to string
                        if "start_time" in workflow_dict:
                            workflow_dict["timestamp"] = workflow_dict["start_time"].isoformat()
                            del workflow_dict["start_time"]

                        # Add error from failure list if available
                        if workflow_dict.get("enrichments_failure") and len(workflow_dict["enrichments_failure"]) > 0:
                            workflow_dict["error"] = workflow_dict["enrichments_failure"][-1]  # Most recent failure

                        failed_workflows.append(workflow_dict)

                    return failed_workflows

        failed_workflows = await asyncio.to_thread(get_failed_workflows_from_db)

        return {
            "failed_count": len(failed_workflows),
            "workflows": failed_workflows,
            "timestamp": datetime.now(UTC).isoformat(),
        }
    except Exception as e:
        logger.exception(message="Error getting failed workflow information")
        raise HTTPException(status_code=500, detail=str(e)) from e


#######################################
#
# enrichment routes
#
#######################################


@app.get(
    "/enrichments",
    dependencies=[Depends(require(Permission.FILES_LIST))],
    response_model=EnrichmentsListResponse,
    tags=["enrichments"],
    responses={500: {"model": ErrorResponse}},
    summary="List enrichment modules",
    description="Get a list of all available enrichment modules",
)
@any_project
async def list_enrichments():
    """List all available enrichment modules by forwarding to file-enrichment service."""
    try:
        url = f"http://localhost:{DAPR_PORT}/v1.0/invoke/file-enrichment/method/enrichments"

        response = await _dapr_request("GET", url, timeout=30)
        if response.status_code != 200:
            raise HTTPException(status_code=response.status_code, detail=f"Error listing enrichments: {response.text}")

        return response.json()

    except HTTPException:
        raise
    except UPSTREAM_ERRORS as e:
        logger.exception(message="Error connecting to enrichment service")
        raise HTTPException(status_code=503, detail="Enrichment service unavailable") from e
    except Exception as e:
        logger.exception(message="Error listing enrichment modules")
        raise HTTPException(status_code=500, detail=str(e)) from e


async def _decompilers() -> DecompilersResponse:
    """The decompilers the decompiler service offers (Dapr service invocation)."""
    url = f"http://localhost:{DAPR_PORT}/v1.0/invoke/decompiler-service/method/decompilers"
    unreachable = (
        "The decompiler service isn't reachable. Try again shortly; if it keeps failing, check that it is running."
    )
    try:
        response = await _dapr_request("GET", url, timeout=10)
    except UPSTREAM_ERRORS as e:
        logger.exception("Could not reach the decompiler service")
        raise ServiceError(503, unreachable, repr(e)) from e
    if response.status_code != 200:
        body = response.text[:2000]
        logger.error("The decompiler service did not list its decompilers", status=response.status_code)
        raise ServiceError(503, unreachable, f"HTTP {response.status_code}: {body}")
    return DecompilersResponse.model_validate(response.json())


@app.get(
    "/decompilers",
    dependencies=[Depends(require(Permission.FILES_LIST))],
    response_model=DecompilersResponse,
    tags=["decompilation"],
    responses={503: {"model": ErrorResponse}},
    summary="List decompilers",
    description="The decompilers the Decompile button offers, the file formats each one loads, and whether it is installed",
)
@any_project
async def list_decompilers() -> DecompilersResponse:
    return await _decompilers()


@app.post(
    "/decompile",
    dependencies=[Depends(require(Permission.FILES_RUN_ENRICHMENT))],
    response_model=DecompileResponse,
    status_code=202,
    tags=["decompilation"],
    responses={
        400: {"model": ErrorResponse},
        404: {"model": ErrorResponse},
        409: {"model": ErrorResponse},
        503: {"model": ErrorResponse},
    },
    summary="Decompile a file",
    description="Start decompiling a PE, ELF or Mach-O file. With resolve_symbols (the default), the PDB of a PE is "
    "fetched from the enabled symbol stores first. The run shows as the file's `decompilation` transform with status "
    "queued, then running (with progress), and its output replaces it as the file's transforms. 409 while a run with "
    "the same decompiler is queued or running for the file. `options` are the decompiler's settings (GET /decompilers "
    "lists them); left out ones take their default, and an unknown option or value is a 400.",
)
async def start_decompilation(start: DecompileStart = Body(...)) -> DecompileResponse:
    request, info = await check_decompilation(start)
    return await queue_decompilation(request, info)


# Starting a decompilation, shared by POST /decompile and the MCP tool start_decompile (web_api/mcp/tools/decompile.py):
# check_decompilation validates a request as the caller, queue_decompilation does it. Both raise the route's
# HTTPException / ServiceError (the tool turns them into its own errors).


async def check_decompilation(start: DecompileStart) -> tuple[DecompileRequest, DecompilerInfo]:
    """Validate START as the caller (user_db: a file in a project the caller can't see is not found; files:RunEnrichment
    in the file's project): a PE, ELF or Mach-O file; a decompiler the service offers, installed, that loads the
    format; valid options. Returns the request (with the file's project, and every option of the decompiler filled
    in: defaults for the left-out ones) and the decompiler. Changes nothing."""

    def magic_type() -> tuple[str | None, UUID] | None:
        with user_db().connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT magic_type, project_id FROM files_enriched WHERE object_id = %s", (start.object_id,)
                )
                return cur.fetchone()

    row = await asyncio.to_thread(magic_type)
    if row is None:
        raise HTTPException(status_code=404, detail=f"File {start.object_id} not found")
    if not caller().has_in(row[1], Permission.FILES_RUN_ENRICHMENT):
        # The file is visible, but this caller doesn't run enrichments in its project
        raise HTTPException(status_code=403, detail=f"Missing permission: {Permission.FILES_RUN_ENRICHMENT.value}")
    request = DecompileRequest(**start.model_dump(), project_id=row[1])
    fmt = binary_format(row[0])
    if fmt is None:
        raise HTTPException(status_code=400, detail="Only PE, ELF and Mach-O files can be decompiled")

    info = next((d for d in (await _decompilers()).decompilers if d.name == request.decompiler), None)
    if info is None:
        raise HTTPException(status_code=404, detail=f"Decompiler '{request.decompiler}' not found")
    if not info.available:
        raise HTTPException(status_code=503, detail=f"Decompiler '{request.decompiler}' is not installed")
    if fmt not in info.formats:
        raise HTTPException(status_code=400, detail=f"{info.display_name} does not decompile {fmt} files")
    try:
        # Every option of the decompiler, defaults filled in: the run (and its placeholder) records what it used
        options = resolve_decompiler_options(info.options, request.options)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=f"Invalid {info.display_name} options: {e}") from e
    return request.model_copy(update={"options": options}), info


async def queue_decompilation(request: DecompileRequest, info: DecompilerInfo) -> DecompileResponse:
    """Start the run check_decompilation validated: its queued placeholder transform (409 while a run of this
    decompiler is queued or running for the file), then the request on the decompiler's queue (503, and the
    placeholder removed, when the broker refuses it)."""
    placeholder = decompilation_placeholder(request, datetime.now(UTC))
    if not await asyncio.to_thread(_add_decompilation_placeholder, placeholder, request):
        raise HTTPException(
            status_code=409, detail=f"A decompilation with {info.display_name} is already queued or running"
        )
    try:
        async with DaprClient() as client:
            await client.publish_event(
                pubsub_name=DECOMPILER_PUBSUB,
                topic_name=DECOMPILE_REQUEST_TOPIC,
                data=request.model_dump_json(),
                data_content_type="application/json",
            )
    except Exception as e:
        logger.exception(message="Could not queue the decompilation", object_id=request.object_id)
        await asyncio.to_thread(_remove_decompilation_placeholder, placeholder.object_id, request)
        raise ServiceError(
            503,
            "The decompilation couldn't be queued: the message broker didn't accept it. Try again shortly.",
            repr(e),
        ) from e

    logger.info(
        "Decompilation requested",
        object_id=request.object_id,
        decompiler=request.decompiler,
        resolve_symbols=request.resolve_symbols,
        options=request.options,
    )
    return DecompileResponse(
        status="started",
        object_id=request.object_id,
        decompiler=request.decompiler,
        resolve_symbols=request.resolve_symbols,
        options=request.options,
    )


# The run's placeholder transform (status queued), unless a live one (queued or running, recently updated) exists: a
# run is requested once at a time per file and decompiler. The run's result replaces it (module decompiler:<name>).
# A placeholder is live (its run queued or running, recently updated) when this holds for its transforms row; the MCP
# tool start_decompile checks it too, before a run waits for approval.
LIVE_DECOMPILATION = """(
            (transforms.metadata->>'status' = 'queued'
                AND transforms.updated_at > CURRENT_TIMESTAMP - make_interval(secs => %(queued_stale)s))
            OR (transforms.metadata->>'status' = 'running'
                AND transforms.updated_at > CURRENT_TIMESTAMP - make_interval(secs => %(running_stale)s))
        )"""
_ADD_DECOMPILATION_PLACEHOLDER = f"""
    INSERT INTO transforms (object_id, type, transform_object_id, metadata, module_name)
    VALUES (%(object_id)s, %(type)s, %(transform_object_id)s, %(metadata)s::jsonb, %(module_name)s)
    ON CONFLICT (object_id, transform_object_id) DO UPDATE
        SET type = EXCLUDED.type, metadata = EXCLUDED.metadata, module_name = EXCLUDED.module_name,
            updated_at = CURRENT_TIMESTAMP
        WHERE NOT {LIVE_DECOMPILATION}
    RETURNING transform_object_id
"""  # noqa: S608  # a constant condition; values are parameters


def _add_decompilation_placeholder(placeholder: DecompilerTransform, request: DecompileRequest) -> bool:
    """Store the run's queued placeholder; False when a live run of this decompiler exists for the file."""
    with user_db().connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                _ADD_DECOMPILATION_PLACEHOLDER,
                {
                    "object_id": request.object_id,
                    "type": placeholder.type,
                    "transform_object_id": placeholder.object_id,
                    "metadata": placeholder.metadata.model_dump_json(exclude_none=True),
                    "module_name": f"decompiler:{request.decompiler}",
                    "queued_stale": DECOMPILATION_QUEUED_STALE_SECONDS,
                    "running_stale": DECOMPILATION_RUNNING_STALE_SECONDS,
                },
            )
            return cur.fetchone() is not None


def _remove_decompilation_placeholder(transform_object_id: UUID, request: DecompileRequest) -> None:
    """Best effort: the request could not be queued, so its placeholder goes (a stale one is replaceable anyway)."""
    try:
        with user_db().connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "DELETE FROM transforms WHERE object_id = %s AND transform_object_id = %s"
                    " AND metadata->>'status' = 'queued'",
                    (request.object_id, transform_object_id),
                )
    except Exception as e:
        logger.warning(
            "Could not remove a decompilation placeholder", object_id=request.object_id, error=type(e).__name__
        )


def _upstream_detail(response, default: str) -> str:
    """The `detail` of an upstream FastAPI error response, or `default`."""
    try:
        detail = response.json().get("detail")
    except Exception:
        return default
    return detail if isinstance(detail, str) and detail else default


@app.post(
    "/enrichments/{enrichment_name}",
    dependencies=[Depends(require(Permission.FILES_RUN_ENRICHMENT))],
    response_model=EnrichmentResponse,
    tags=["enrichments"],
    responses={404: {"model": ErrorResponse}, 500: {"model": ErrorResponse}, 503: {"model": ErrorResponse}},
    summary="Run enrichment module",
    description="Start a run of a specific enrichment module on a file (returns once the run is scheduled)",
)
async def run_enrichment(
    enrichment_name: str = Path(..., description="Name of the enrichment module to run"),
    request: EnrichmentRequest = Body(..., description="The enrichment request containing the object ID"),
):
    """Run a specific enrichment module by forwarding the request to file-enrichment service."""
    return await start_enrichment(enrichment_name, request)


async def start_enrichment(enrichment_name: str, request: EnrichmentRequest) -> Any:
    """Start a run of ENRICHMENT_NAME on the file REQUEST names, as the request's caller: the file must be in one of
    their projects. POST /enrichments/{enrichment_name} and the MCP tool run_enrichment both run this. Returns
    file-enrichment's answer (its instance_id is the workflow's); HTTPException for a refusal or failure."""
    validate_enrichment_name(enrichment_name)
    try:
        project_id = await require_object(request.object_id, Permission.FILES_RUN_ENRICHMENT)
        # First verify the file exists in our storage
        if not await storage.check_file_exists(request.object_id, project_id=project_id):
            raise HTTPException(status_code=404, detail=f"File {request.object_id} not found")

        # Forward the request to the enrichment service
        url = f"http://localhost:{DAPR_PORT}/v1.0/invoke/file-enrichment/method/enrichments/{enrichment_name}"

        logger.info("Forwarding enrichment request", enrichment_name=enrichment_name, object_id=request.object_id)

        response = await _dapr_request("POST", url, json_body=request.model_dump(), timeout=30)

        # Handle various response status codes
        if response.status_code == 404:
            # Unknown module, or a file file-enrichment has no record of
            raise HTTPException(
                status_code=404, detail=_upstream_detail(response, f"Enrichment module '{enrichment_name}' not found")
            )
        elif response.status_code == 503:
            raise HTTPException(status_code=503, detail="Enrichment service is unavailable or not initialized")
        elif response.status_code != 200:
            raise HTTPException(
                status_code=response.status_code, detail=f"Error from enrichment service: {response.text}"
            )

        return response.json()

    except httpx.TimeoutException as e:
        logger.exception("Timeout connecting to enrichment service", enrichment_name=enrichment_name)
        raise HTTPException(status_code=504, detail="Request to enrichment service timed out") from e
    except UPSTREAM_ERRORS as e:
        logger.exception(message="Error connecting to enrichment service")
        raise HTTPException(status_code=503, detail="Enrichment service unavailable") from e
    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Error running enrichment", enrichment_name=enrichment_name, object_id=request.object_id)
        raise HTTPException(status_code=500, detail=str(e)) from e


@app.post(
    "/enrichments/{enrichment_name}/bulk",
    dependencies=[Depends(require(Permission.FILES_RUN_ENRICHMENT, Permission.SYSTEM_OPERATE))],
    tags=["enrichments"],
    responses={404: {"model": ErrorResponse}, 500: {"model": ErrorResponse}, 503: {"model": ErrorResponse}},
    summary="Start bulk enrichment",
    description="Start bulk enrichment for a specific module against all files in the system using distributed processing",
)
async def run_bulk_enrichment(
    enrichment_name: str = Path(..., description="Name of the enrichment module to run"),
):
    """Start bulk enrichment for a specific module by publishing individual tasks to pub/sub."""
    validate_enrichment_name(enrichment_name)
    raise HTTPException(status_code=500, detail="Currently disabled")

    try:
        # First verify enrichment module exists
        enrichments_url = f"http://localhost:{DAPR_PORT}/v1.0/invoke/file-enrichment/method/enrichments"

        enrichments_response = await _dapr_request("GET", enrichments_url, timeout=10)
        if enrichments_response.status_code != 200:
            raise HTTPException(status_code=503, detail="Enrichment service unavailable")

        available_modules = enrichments_response.json().get("modules", [])
        if enrichment_name not in available_modules:
            raise HTTPException(status_code=404, detail=f"Enrichment module '{enrichment_name}' not found")

        # Get all object_ids (and their projects) from files_enriched table
        def get_all_object_ids():
            pool = user_db()
            with pool.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT object_id, project_id FROM files_enriched ORDER BY created_at")
                    return [(row[0], row[1]) for row in cur.fetchall()]

        object_ids = await asyncio.to_thread(get_all_object_ids)

        if not object_ids:
            return {
                "status": "success",
                "message": "No files found in files_enriched table",
                "total_files": 0,
                "enrichment_name": enrichment_name,
            }

        # Publish individual enrichment tasks to pub/sub
        async with DaprClient() as client:
            for object_id, project_id in object_ids:
                # Create strongly-typed task model
                task = BulkEnrichmentEvent(enrichment_name=enrichment_name, object_id=object_id, project_id=project_id)

                await client.publish_event(
                    pubsub_name=FILES_PUBSUB,
                    topic_name=FILES_BULK_ENRICHMENT_TASK_TOPIC,
                    data=json.dumps(task.model_dump()),
                    data_content_type="application/json",
                )

        logger.info("Published bulk enrichment tasks", enrichment_name=enrichment_name, total_tasks=len(object_ids))

        return {
            "status": "started",
            "message": f"Bulk enrichment started for module '{enrichment_name}' using distributed processing. {len(object_ids)} tasks published.",
            "total_files": len(object_ids),
            "enrichment_name": enrichment_name,
            "note": "Monitor progress using /workflows/status endpoint to see active single enrichment workflows",
        }

    except HTTPException:
        raise
    except Exception as e:
        logger.exception(message="Error starting bulk enrichment", enrichment_name=enrichment_name)
        raise HTTPException(status_code=500, detail=str(e)) from e


@app.get(
    "/enrichments/{enrichment_name}/bulk/status",
    dependencies=[Depends(require(Permission.FILES_RUN_ENRICHMENT, Permission.SYSTEM_OPERATE))],
    tags=["enrichments"],
    summary="Get bulk enrichment status",
    description="Bulk enrichment status tracking has been simplified",
)
async def get_bulk_enrichment_status(
    enrichment_name: str = Path(..., description="Name of the enrichment module to check status for"),
):
    """Bulk enrichment status is now tracked through the general workflow status."""
    return {
        "message": f"Bulk enrichment status for '{enrichment_name}' is not tracked individually. Use /workflows/status to see active single enrichment workflows",
        "enrichment_name": enrichment_name,
        "status_endpoint": "/workflows/status",
    }


@app.post(
    "/enrichments/{enrichment_name}/bulk/stop",
    dependencies=[Depends(require(Permission.FILES_RUN_ENRICHMENT, Permission.SYSTEM_OPERATE))],
    tags=["enrichments"],
    summary="Stop bulk enrichment",
    description="Bulk enrichment cannot be stopped once tasks are published",
)
async def stop_bulk_enrichment(
    enrichment_name: str = Path(..., description="Name of the enrichment module to stop"),
):
    """Bulk enrichment cannot be stopped once tasks are published to pub/sub."""
    return {
        "message": f"Bulk enrichment for '{enrichment_name}' cannot be stopped once tasks are published. Individual tasks will complete naturally as workers process them.",
        "enrichment_name": enrichment_name,
        "note": "The distributed nature of pub/sub means tasks are already queued across workers",
    }


#######################################
#
# dpapi routes
#
#######################################


@app.post(
    "/dpapi/credentials",
    dependencies=[Depends(require(Permission.CREDENTIALS_SUBMIT_DPAPI))],
    tags=["dpapi"],
    responses={400: {"model": ErrorResponse}, 500: {"model": ErrorResponse}, 503: {"model": ErrorResponse}},
    summary="Submit DPAPI credential for masterkey decryption",
    description="Submit credential material to decrypt DPAPI master keys. Supports passwords, NTLM hashes, cred keys, domain backup keys, decrypted master keys, and Chromium app-bound-encryption keys.",
)
async def submit_dpapi_credential(
    request: DpapiCredentialRequest = Body(..., description="The DPAPI credential data"),
):
    """Submit DPAPI credential for masterkey decryption by forwarding to file-enrichment service."""
    return await forward_dpapi_credential(request)


async def forward_dpapi_credential(request: DpapiCredentialRequest) -> Any:
    """Hand the credential to file-enrichment, which uses it on the masterkeys of request.project_id only, as the
    request's caller: the project must exist, be one of theirs and not be archived. POST /dpapi/credentials and the
    MCP tool submit_dpapi_credential both run this. Returns file-enrichment's answer; HTTPException for a refusal or
    failure."""
    try:
        # Key material decrypts only the data of its own project
        await require_project(request.project_id, Permission.CREDENTIALS_SUBMIT_DPAPI)
        # Forward the request to the enrichment service
        url = f"http://localhost:{DAPR_PORT}/v1.0/invoke/file-enrichment/method/dpapi/credentials"

        has_user_sid = hasattr(request, "user_sid")
        logger.info("Forwarding DPAPI credential request", credential_type=request.type, has_user_sid=has_user_sid)

        response = await _dapr_request("POST", url, json_body=request.model_dump(), timeout=30)

        # Handle various response status codes
        if response.status_code == 400:
            raise HTTPException(status_code=400, detail=response.text)
        elif response.status_code == 503:
            raise HTTPException(status_code=503, detail="File enrichment service is unavailable")
        elif response.status_code != 200:
            raise HTTPException(
                status_code=response.status_code, detail=f"Error from file enrichment service: {response.text}"
            )

        return response.json()

    except httpx.TimeoutException as e:
        logger.exception("Timeout connecting to file enrichment service for DPAPI credential")
        raise HTTPException(status_code=504, detail="Request to file enrichment service timed out") from e
    except UPSTREAM_ERRORS as e:
        logger.exception(message="Error connecting to file enrichment service")
        raise HTTPException(status_code=503, detail="File enrichment service unavailable") from e
    except HTTPException:
        raise
    except Exception as e:
        logger.exception(message="Error submitting DPAPI credential", credential_type=request.type)
        raise HTTPException(status_code=500, detail=str(e)) from e


#######################################
#
# queue routes
#
#######################################


@app.get(
    "/queues",
    dependencies=[Depends(require(Permission.SYSTEM_READ))],
    response_model=QueuesResponse,
    tags=["queues"],
    responses={500: {"model": ErrorResponse}},
    summary="Get queue statistics",
    description="Get comprehensive queue metrics for all workflow topics",
)
@any_project
async def get_queue_metrics():
    """Get queue metrics for all workflow topics."""
    try:
        async with WorkflowQueueMonitor() as monitor:
            metrics = await monitor.get_workflow_queue_metrics()
            return metrics
    except Exception as e:
        logger.exception(message="Error getting queue metrics")
        raise HTTPException(status_code=500, detail=str(e)) from e


@app.get(
    "/queues/{queue_name}",
    dependencies=[Depends(require(Permission.SYSTEM_READ))],
    response_model=SingleQueueResponse,
    tags=["queues"],
    responses={500: {"model": ErrorResponse}},
    summary="Get single queue statistics",
    description="Get metrics for a specific queue topic",
)
@any_project
async def get_single_queue_metrics(queue_name: str = Path(..., description="Name of the queue to get metrics for")):
    """Get metrics for a specific queue topic."""
    try:
        async with WorkflowQueueMonitor() as monitor:
            metrics = await monitor.get_single_queue_metrics(queue_name)
            return metrics
    except Exception as e:
        logger.exception(message="Error getting single queue metrics", queue_name=queue_name)
        raise HTTPException(status_code=500, detail=str(e)) from e


#######################################
#
# system routes
#
#######################################


@app.post(
    "/system/cleanup",
    dependencies=[Depends(require(Permission.SYSTEM_RESET))],
    tags=["system"],
    responses={
        500: {"model": ErrorResponse},
        502: {"model": ErrorResponse, "description": "Housekeeping reported an error; nothing was purged"},
        503: {"model": ErrorResponse, "description": "Housekeeping service unreachable; nothing was purged"},
        504: {"model": ErrorResponse, "description": "Housekeeping service timed out; nothing was purged"},
    },
    summary="Delete the data of every project",
    description="Wipe the deployment: the housekeeping service deletes every file and database entry of every "
    "project, then the RabbitMQ queues are purged and the workflow manager state is reset. To delete the data of "
    "one project, use POST /projects/{project_id}/expunge. If housekeeping reports an error the request fails with 502 "
    "(504 on timeout, 503 if unreachable) and nothing is purged.",
)
@any_project
async def trigger_cleanup():
    """
    Forward a full wipe to the housekeeping service through Dapr service invocation, then purge the RabbitMQ
    queues and reset the workflows.
    """
    try:
        payload = {"all": True}
        results = {}

        # 1. Call housekeeping service
        housekeeping_url = f"http://localhost:{DAPR_PORT}/v1.0/invoke/housekeeping/method/trigger-cleanup"
        logger.info("Forwarding a full wipe to the housekeeping service")

        housekeeping_response = await _dapr_request("POST", housekeeping_url, json_body=payload, timeout=30)

        if housekeeping_response.status_code != 200:
            logger.warning(
                "Error from housekeeping service",
                status_code=housekeeping_response.status_code,
            )
            raise HTTPException(
                status_code=502,
                detail=f"Housekeeping service failed (HTTP {housekeeping_response.status_code}); "
                "nothing was cleaned up or purged",
            )

        results["housekeeping"] = housekeeping_response.json()
        # Housekeeping reports rejected input or an uninitialized service as 200 with status "error"
        if isinstance(results["housekeeping"], dict) and results["housekeeping"].get("status") == "error":
            reason = results["housekeeping"].get("message") or "unknown error"
            logger.warning("Housekeeping service reported an error", reason=reason)
            raise HTTPException(
                status_code=502,
                detail=f"Housekeeping service failed: {reason}; nothing was cleaned up or purged",
            )

        # 2. The wipe also drops in-flight work: purge every RabbitMQ queue and reset the workflows. Housekeeping
        # succeeded to get here.
        async with WorkflowQueueMonitor() as monitor:
            results["queues"] = await monitor.purge_all_rabbitmq_queues()

        try:
            deleted = await reset_workflows()
            results["workflows"] = {"status": "success", "message": f"Deleted {deleted} workflow rows"}
        except Exception as reset_error:
            logger.exception("Error resetting workflows", error=type(reset_error).__name__)
            results["workflows"] = {
                "status": "error",
                "message": f"Error resetting workflows: {str(reset_error)}",
            }

        # Return combined results
        return {"status": "completed", "services": results, "timestamp": datetime.now(UTC).isoformat()}

    except httpx.TimeoutException as e:
        # The housekeeping call is the only HTTP request made by this route
        logger.exception("Timeout connecting to housekeeping service")
        raise HTTPException(status_code=504, detail="Request to housekeeping service timed out") from e
    except UPSTREAM_ERRORS as e:
        logger.exception(message="Error connecting to services")
        raise HTTPException(status_code=503, detail="One or more services unavailable") from e
    except HTTPException:
        raise
    except Exception as e:
        logger.exception(message="Error triggering cleanup")
        raise HTTPException(status_code=500, detail=str(e)) from e


# Per-dependency budget for /system/health. Kept under the default 1s Kubernetes probe timeout.
HEALTH_CHECK_TIMEOUT = 0.8
# Cache the result briefly so frequent probes can't pile up threads against a hung dependency.
HEALTH_CACHE_SECONDS = 5.0
_health_cache: tuple[float, dict[str, Any]] | None = None


def _check_database() -> None:
    with get_db_pool().connection(timeout=HEALTH_CHECK_TIMEOUT) as conn:
        conn.execute("SELECT 1")


async def _check_storage() -> None:
    if not await storage.bucket_exists():
        raise RuntimeError(f"Bucket '{storage.bucket_name}' does not exist")


async def report_storage_at_startup() -> bool:
    """With an external store (STORAGE_BACKEND=s3), check once at startup that its bucket is reachable and log one
    clear error naming the settings if it isn't (the bundled SeaweedFS creates its bucket itself)."""
    settings = load_settings(StorageSettings)
    if settings.storage_backend != "s3":
        return True
    try:
        await asyncio.wait_for(_check_storage(), timeout=30)
    except Exception as e:
        logger.exception(
            "The external object store isn't usable: check S3_ENDPOINT, S3_BUCKET (it must already exist), S3_REGION, "
            "S3_ACCESS_KEY/S3_SECRET_KEY and EGRESS_PROXY_STORAGE_ALLOW",
            endpoint=settings.s3_endpoint,
            bucket=settings.s3_bucket,
            error=str(e) or type(e).__name__,
        )
        return False
    logger.info("External object store reachable", endpoint=settings.s3_endpoint, bucket=settings.s3_bucket)
    return True


async def _run_health_check(name: str, check: Callable[[], Awaitable[object]]) -> str:
    try:
        await asyncio.wait_for(check(), timeout=HEALTH_CHECK_TIMEOUT)
        return "ok"
    except TimeoutError:
        logger.warning("Health check timed out", dependency=name)
        return "timeout"
    except Exception as e:
        logger.warning("Health check failed", dependency=name, error=type(e).__name__)
        return "error"


@app.get(
    "/system/health",
    dependencies=[Depends(require(Permission.SYSTEM_READ))],
    response_model=SystemHealthResponse,
    tags=["system"],
    summary="Health check",
    description="Reports 'healthy' when PostgreSQL and object storage are reachable, otherwise 'degraded' "
    "(always HTTP 200 so liveness probes don't restart the API over a dependency outage).",
)
@any_project
async def healthcheck():
    global _health_cache
    now = time.monotonic()
    if _health_cache is not None and now - _health_cache[0] < HEALTH_CACHE_SECONDS:
        return _health_cache[1]

    db_result, storage_result = await asyncio.gather(
        _run_health_check("database", lambda: asyncio.to_thread(_check_database)),
        _run_health_check("storage", lambda: _check_storage()),
    )
    checks = {"database": db_result, "storage": storage_result}
    result = {"status": "healthy" if all(v == "ok" for v in checks.values()) else "degraded", "checks": checks}
    _health_cache = (now, result)
    return result


@app.get(
    "/system/upload-health",
    dependencies=[Depends(require(Permission.FILES_UPLOAD))],
    tags=["system"],
    summary="Check upload readiness",
)
@any_project
async def upload_health() -> dict[str, str]:
    return {"status": (await healthcheck())["status"]}


@app.api_route("/healthz", methods=["GET", "HEAD"], include_in_schema=False)
@public
async def liveness():
    """Liveness only (Docker healthcheck, Kubernetes probes): the process is up and serving requests. Public, unlike
    /system/health, so probes need no credentials."""
    return {"status": "healthy"}


@app.get(
    "/system/storage-status",
    dependencies=[Depends(require(Permission.SYSTEM_READ))],
    response_model=StorageStatusResponse,
    tags=["system"],
    summary="Get object storage capacity status",
    description="Free space on each SeaweedFS data disk (from its Prometheus metrics, cached for 30 seconds) "
    "and whether it is below DISK_SPACE_ALERT_THRESHOLD_PERCENT. The UI shows a warning while it is.",
)
@any_project
async def system_storage_status(response: Response):
    response.headers["Cache-Control"] = "no-store"
    return await get_storage_status()


@app.get(
    "/system/info",
    dependencies=[Depends(require())],
    response_model=APIInfo,
    tags=["system"],
    summary="API information",
    description="Root endpoint that shows API information",
)
@any_project
async def root():
    return {
        "name": "Enrichment API",
        "version": VERSION,
    }


async def _scan_agent_metadata():
    """
    Scan agent files to extract metadata (name, description, has_prompt).
    This function queries the agents service to get the agent information.
    """
    try:
        response = await _agents_request("GET", "metadata", timeout=5)  # Short timeout to prevent blocking
        if response.status_code == 200:
            return response.json().get("agents", [])
        else:
            logger.warning(f"Failed to get agent metadata from agents service: {response.status_code}")
            return []

    except httpx.TimeoutException:
        logger.warning("Timeout getting agent metadata (agents service may be busy)")
        return []
    except UPSTREAM_ERRORS as e:
        logger.warning(f"Could not connect to agents service for metadata: {type(e).__name__}")
        return []


@app.get(
    "/agents",
    dependencies=[
        Depends(require_any(Permission.ASSISTANTS_RUN_ANALYSIS, Permission.SETTINGS_MANAGE)),
        Depends(require_llm),
    ],
    tags=["system"],
    summary="Get available agents",
    description="Get a list of available AI agents with their metadata and capabilities: for those who run them "
    "(assistants:RunAnalysis) and those who edit their prompts (settings:Manage)",
)
@any_project
async def get_available_agents():
    """
    Get a list of available agents with their descriptions and capabilities.
    Returns agent metadata including whether they use prompts.
    """
    try:
        # Get agent metadata from the agents service
        agents = await _scan_agent_metadata()

        # If agents service is unavailable, return empty list
        if not agents:
            return {
                "agents": [],
                "total_count": 0,
                "timestamp": datetime.now(UTC).isoformat(),
                "note": "Agents service unavailable or no agents found",
            }

        return {"agents": agents, "total_count": len(agents), "timestamp": datetime.now(UTC).isoformat()}

    except Exception as e:
        logger.exception(message="Error getting available agents")
        raise HTTPException(status_code=500, detail=str(e)) from e


@app.get(
    "/agents/spend-data",
    dependencies=[Depends(require(Permission.SYSTEM_READ)), Depends(require_llm)],
    tags=["system"],
    summary="Get LLM spend and usage data",
    description="Get total spend and token usage statistics from LiteLLM logs",
)
@any_project
async def get_agents_spend_data():
    """
    Get LLM spend and token usage data by forwarding request to agents service.
    Returns total spend, token counts, and request statistics.
    """
    try:
        response = await _agents_request("GET", "spend-data", timeout=10)
        if response.status_code == 200:
            return response.json()
        else:
            logger.warning(f"Failed to get spend data from agents service: {response.status_code}")
            # Return default values if service is unavailable
            return {
                "total_spend": 0.0,
                "total_tokens": 0,
                "total_prompt_tokens": 0,
                "total_completion_tokens": 0,
                "total_requests": 0,
                "error": "Agents service unavailable",
                "timestamp": datetime.now(UTC).isoformat(),
            }

    except UPSTREAM_ERRORS as e:
        logger.warning(f"Could not connect to agents service for spend data: {type(e).__name__}")
        # Return default values if service is unavailable
        return {
            "total_spend": 0.0,
            "total_tokens": 0,
            "total_prompt_tokens": 0,
            "total_completion_tokens": 0,
            "total_requests": 0,
            "error": f"Connection error: {str(e)}",
            "timestamp": datetime.now(UTC).isoformat(),
        }
    except Exception as e:
        logger.exception(message="Error getting agents spend data")
        raise HTTPException(status_code=500, detail=str(e)) from e


# The AI actions on a file, by agent: what the job is called in messages to the user
AGENT_JOBS = {
    "text_summarizer": "summarization",
    "llm_credential_analysis": "credential extraction",
    "translate": "translation",
}


async def _start_agent_job(agent: str, request: dict) -> dict:
    """Ask the agents service to start AGENT's background job on the request's file. A failure is logged with the
    agents service's answer and raised as a ServiceError: what went wrong in plain words, that answer as its details."""
    job = AGENT_JOBS[agent]
    await require_request_object(request, Permission.ASSISTANTS_RUN_ANALYSIS, Permission.FILES_VIEW)
    object_id = request.get("object_id")
    try:
        response = await _agents_request("POST", agent, json_body=request, timeout=10)  # returns once queued
    except httpx.TimeoutException as e:
        logger.exception("Timed out starting an AI job", agent=agent, object_id=object_id)
        raise ServiceError(
            504,
            f"The AI service took too long to answer, so the {job} may not have started. Try again shortly.",
            repr(e),
        ) from e
    except UPSTREAM_ERRORS as e:
        logger.exception("Could not reach the agents service", agent=agent, object_id=object_id)
        raise ServiceError(503, _agents_unreachable(job), repr(e)) from e

    if response.status_code == 200:
        try:
            answer = response.json()
        except json.JSONDecodeError as e:
            logger.exception("The agents service answered with something other than JSON", agent=agent)
            raise ServiceError(
                502, f"The AI service gave an unreadable answer; the {job} may not have started.", response.text[:2000]
            ) from e
        # The agents service answers 200 with {success: false, error} when it could not start the job
        if isinstance(answer, dict) and answer.get("success") is False:
            reason = str(answer.get("error") or "no reason given")
            logger.error("The agents service did not start the job", agent=agent, object_id=object_id)
            raise ServiceError(502, f"The AI service could not start the {job}.", reason)
        return answer

    body = response.text[:2000]
    # Dapr answers for the agents service when it can't reach it (not running, restarting)
    if "ERR_DIRECT_INVOKE" in body:
        logger.error(
            "Could not reach the agents service",
            agent=agent,
            object_id=object_id,
            status=response.status_code,
        )
        raise ServiceError(503, _agents_unreachable(job), body)
    if response.status_code < 500:
        logger.warning(
            "The agents service refused the job",
            agent=agent,
            object_id=object_id,
            status=response.status_code,
        )
        raise ServiceError(response.status_code, f"The AI service refused to start the {job}.", body)
    logger.error(
        "The agents service failed to start the job",
        agent=agent,
        object_id=object_id,
        status=response.status_code,
    )
    raise ServiceError(
        502,
        f"The AI service ran into an error starting the {job}. Try again; if it keeps failing, check its logs.",
        body,
    )


def _agents_unreachable(job: str) -> str:
    return f"The AI service isn't reachable, so the {job} didn't start. Try again shortly; if it keeps failing, check that the agents service is running."


@app.post(
    "/agents/text_summarizer",
    dependencies=[Depends(require(Permission.ASSISTANTS_RUN_ANALYSIS)), Depends(require_llm)],
    tags=["system"],
    summary="Run text summarization",
    description="Trigger text summarization in background (non-blocking)",
)
async def run_text_summarizer(request: dict = Body(..., description="Request containing object_id")):
    """Trigger text summarization in agents service (returns immediately)."""
    return await _start_agent_job("text_summarizer", request)


@app.post(
    "/agents/llm_credential_analysis",
    dependencies=[Depends(require(Permission.ASSISTANTS_RUN_ANALYSIS)), Depends(require_llm)],
    tags=["system"],
    summary="Run credential analysis",
    description="Trigger credential analysis in background (non-blocking)",
)
async def run_llm_credential_analysis(request: dict = Body(..., description="Request containing object_id")):
    """Trigger credential analysis in agents service (returns immediately)."""
    return await _start_agent_job("llm_credential_analysis", request)


@app.post(
    "/agents/translate",
    dependencies=[Depends(require(Permission.ASSISTANTS_RUN_ANALYSIS)), Depends(require_llm)],
    tags=["system"],
    summary="Run text translation",
    description="Trigger text translation in background (non-blocking)",
)
async def run_translation(
    request: dict = Body(..., description="Request containing object_id and optional target_language"),
):
    """Trigger text translation in agents service (returns immediately)."""
    return await _start_agent_job("translate", request)


# --- the agents' control surface (plan §11), forwarded to the agents service as the caller ---
# Each route checks its permission here (and require_llm), then the agents service checks it again for the user the
# delegated token names, with what only it knows: the agent's run_permission, the permissions its writes need, and
# which runs the caller may see. Its answer (status code and body) is passed through as it is.

AGENT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
AGENT_NAME_DOC = "The agent's name (its definition's slug)"
AGENT_CALL_TIMEOUT = 30.0
AGENT_START_TIMEOUT = 75.0  # a start may wait up to 60 s for its run (wait_seconds)


def _agent_name(name: str = Path(..., description=AGENT_NAME_DOC)) -> str:
    """NAME as a path segment of the agents service: an agent's name is a slug, and anything else (e.g. "..") could be
    normalized into a different Dapr method path. 404 otherwise: there is no such agent."""
    if not AGENT_NAME_RE.fullmatch(name):
        raise HTTPException(status_code=404, detail=f"No agent named {name}")
    return name


async def _agents_forward(
    method: str,
    service_path: str,
    *,
    json_body: Any = None,
    timeout: float = AGENT_CALL_TIMEOUT,  # noqa: ASYNC109  # passed on to _http_request
) -> Response:
    """Call the agents service's SERVICE_PATH as the caller and answer with its status code and body as they are (a
    403 or 409 stays one). Not reaching it is 503 (504 when it didn't answer in time); an answer that isn't JSON, 502."""
    try:
        response = await _agents_call(method, service_path, timeout=timeout, json_body=json_body)
    except httpx.TimeoutException as e:
        logger.exception("Timed out calling the agents service", method=method)
        raise ServiceError(504, "The AI service took too long to answer. Try again shortly.", repr(e)) from e
    except UPSTREAM_ERRORS as e:
        logger.exception("Could not reach the agents service", method=method)
        raise ServiceError(503, AGENTS_SERVICE_UNREACHABLE, repr(e)) from e
    body = response.text
    # Dapr answers for the agents service when it can't reach it (not running, restarting)
    if response.status_code >= 400 and "ERR_DIRECT_INVOKE" in body:
        logger.error("Could not reach the agents service", method=method, status=response.status_code)
        raise ServiceError(503, AGENTS_SERVICE_UNREACHABLE, body[:2000])
    if not body:
        return Response(status_code=response.status_code)
    try:
        content = response.json()
    except json.JSONDecodeError as e:
        logger.exception(
            "The agents service answered with something other than JSON", method=method, status=response.status_code
        )
        raise ServiceError(502, "The AI service gave an unreadable answer.", body[:2000]) from e
    if response.status_code >= 500:
        logger.error("The agents service failed", method=method, status=response.status_code)
    return JSONResponse(content, status_code=response.status_code)


AGENTS_SERVICE_UNREACHABLE = (
    "The AI service isn't reachable. Try again shortly; if it keeps failing, check that the agents service is running."
)

# Reading the definitions and the pause: those who run agents and those who edit them
_AGENTS_READ = [
    Depends(
        require_any(Permission.ASSISTANTS_RUN_ANALYSIS, Permission.ASSISTANTS_RUN_TRIAGE, Permission.SETTINGS_MANAGE)
    ),
    Depends(require_llm),
]
# Runs and batches: one of the assistants' run permissions, in the active project (or, without one, in any)
_AGENTS_RUN = [
    Depends(require_any(Permission.ASSISTANTS_RUN_ANALYSIS, Permission.ASSISTANTS_RUN_TRIAGE)),
    Depends(require_llm),
]
_AGENTS_MANAGE = [Depends(require(Permission.SETTINGS_MANAGE)), Depends(require_llm)]


@app.get(
    "/agents/definitions",
    dependencies=_AGENTS_READ,
    tags=["agents"],
    summary="List agent definitions",
    description="Every agent definition with its effective limits, budget and write policy, its status (enabled, "
    "paused and why, the global pause, the dispatcher's last word), its spend over its budget period and its runs "
    "(queued, running, and the failure rate of those that ended in the last 24 hours). Needs assistants:RunAnalysis, assistants:RunTriage or settings:Manage.",
)
@any_project
async def list_agent_definitions():
    return await _agents_forward("GET", "/agents/definitions")


@app.post(
    "/agents/definitions",
    dependencies=_AGENTS_MANAGE,
    tags=["agents"],
    summary="Create an agent definition",
    description="Save a new, UI-defined agent (generic hooks only); 422 lists every problem in `problems`, 409 when "
    "the name is taken or the service_account has active API tokens. Naming a service_account also needs "
    "users:Manage. Needs settings:Manage.",
)
@any_project
async def create_agent_definition(body: dict = Body(..., description="The agent definition")):
    return await _agents_forward("POST", "/agents/definitions", json_body=body)


@app.get(
    "/agents/definitions/{name}",
    dependencies=_AGENTS_READ,
    tags=["agents"],
    summary="Get an agent definition",
    description="One agent definition, as the list shows it. Needs assistants:RunAnalysis, assistants:RunTriage or settings:Manage.",
)
@any_project
async def get_agent_definition(name: str = Path(..., description=AGENT_NAME_DOC)):
    return await _agents_forward("GET", f"/agents/definitions/{_agent_name(name)}")


@app.put(
    "/agents/definitions/{name}",
    dependencies=_AGENTS_MANAGE,
    tags=["agents"],
    summary="Save an agent definition",
    description="Save the definition (a built-in one keeps the edit over its default); 422 lists every problem in "
    "`problems`; 409 when its service_account has active API tokens. Changing its service_account also needs "
    "users:Manage. Needs settings:Manage.",
)
@any_project
async def update_agent_definition(
    name: str = Path(..., description=AGENT_NAME_DOC), body: dict = Body(..., description="The agent definition")
):
    return await _agents_forward("PUT", f"/agents/definitions/{_agent_name(name)}", json_body=body)


@app.delete(
    "/agents/definitions/{name}",
    dependencies=_AGENTS_MANAGE,
    tags=["agents"],
    summary="Delete an agent definition",
    description="Delete a UI-defined agent; a built-in one can't be deleted (409): disable or reset it. Needs "
    "settings:Manage.",
)
@any_project
async def delete_agent_definition(name: str = Path(..., description=AGENT_NAME_DOC)):
    return await _agents_forward("DELETE", f"/agents/definitions/{_agent_name(name)}")


@app.post(
    "/agents/definitions/{name}/reset",
    dependencies=_AGENTS_MANAGE,
    tags=["agents"],
    summary="Reset a built-in agent to its default",
    description="Restore a built-in agent's definition to its default, which it then follows again (409 for an agent "
    "that isn't built in). Needs settings:Manage.",
)
@any_project
async def reset_agent_definition(name: str = Path(..., description=AGENT_NAME_DOC)):
    return await _agents_forward("POST", f"/agents/definitions/{_agent_name(name)}/reset")


@app.post(
    "/agents/definitions/{name}/resume",
    dependencies=_AGENTS_MANAGE,
    tags=["agents"],
    summary="Resume a paused agent",
    description="Clear the agent's pause (after failed runs in a row, or a spent budget); `resumed` says whether it "
    "was paused. Needs settings:Manage.",
)
@any_project
async def resume_agent(name: str = Path(..., description=AGENT_NAME_DOC)):
    return await _agents_forward("POST", f"/agents/definitions/{_agent_name(name)}/resume")


@app.get(
    "/agents/pause",
    dependencies=_AGENTS_READ,
    tags=["agents"],
    summary="Get the global agent pause",
    description="Whether every agent is paused: by the AGENTS_PAUSED setting or by the switch (either one). Needs "
    "assistants:RunAnalysis, assistants:RunTriage or settings:Manage.",
)
@any_project
async def get_agents_pause():
    return await _agents_forward("GET", "/agents/pause")


@app.put(
    "/agents/pause",
    dependencies=_AGENTS_MANAGE,
    tags=["agents"],
    summary="Switch the global agent pause",
    description='Body `{"paused": true, "reason": "..."}`. While on, no agent run starts; queued runs wait. It '
    "doesn't lift AGENTS_PAUSED. Needs settings:Manage.",
)
@any_project
async def set_agents_pause(body: dict = Body(..., description='{"paused": bool, "reason": optional text}')):
    return await _agents_forward("PUT", "/agents/pause", json_body=body)


# Start, cancel and re-run need the run's agent's run_permission, which only the agents service knows: web-api checks
# one of the assistants' run permissions and the agents service makes the precise check, with the permissions the
# agent's writes need and whether the caller can see the file, finding or run.
@app.post(
    "/agents/{name}/runs",
    dependencies=_AGENTS_RUN,
    tags=["agents"],
    summary="Start an agent run",
    description='Body `{"input": {...}, "wait_seconds": optional, at most 60}`. The input is what the agent\'s '
    "input_kind takes: object_id (and target_language), finding_id, source (in the active project), text, or "
    "report_data. The run acts as the caller. Refused (403, naming it) when the caller lacks the agent's "
    "run_permission or a permission its writes need; 409 while the agent is disabled or paused.",
    status_code=201,
)
async def start_agent_run(
    name: str = Path(..., description=AGENT_NAME_DOC),
    body: dict = Body(..., description="The run's input, and wait_seconds"),
):
    return await _agents_forward(
        "POST", f"/agents/{_agent_name(name)}/runs", json_body=body, timeout=AGENT_START_TIMEOUT
    )


# The agent editor: an administrator's (settings:Manage). A test run also needs, in the run's project, what a start of
# the draft needs; the agents service checks that, as for a start
@app.post(
    "/agents/test-runs",
    dependencies=_AGENTS_MANAGE,
    tags=["agents"],
    summary="Test-run a draft agent definition",
    description='Body `{"definition": {...}, "input": {...}, "project": optional project id, "wait_seconds": optional, '
    "at most 60}`. Runs the draft (saved or not; it is not saved) once, as the caller, as the agent would run except "
    "that no write runs without approval (the draft's `auto` writes become `approve`; `deny` stays): an agent run with trigger_type `test` under the "
    "draft's name. 422 lists every problem of a draft that couldn't be saved (`problems`), or a bad input; 403 when the "
    "caller lacks, in the run's project, the draft's run_permission or a permission its writes need, or the AI "
    "assistants are off there; 409 while every agent is paused. Needs settings:Manage.",
    status_code=201,
)
async def start_agent_test_run(body: dict = Body(..., description="The draft definition, the run's input")):
    return await _agents_forward("POST", "/agents/test-runs", json_body=body, timeout=AGENT_START_TIMEOUT)


@app.post(
    "/agents/file-trigger-preview",
    dependencies=_AGENTS_MANAGE,
    tags=["agents"],
    summary="Preview a file trigger",
    description='Body `{"trigger": {"mime_types": [...], "extensions": [...], "tags": [...], "has_findings": '
    'null}, "agent": optional name}`. How many files the trigger would have matched in the last 24 hours and 7 days '
    "(files that arrived then and finished their enrichment), in the projects the request reaches where the caller "
    "holds files:View (the active project when one is selected, else every project of theirs). 422 for a trigger without a mime_types, extensions or tags filter. Needs settings:Manage.",
)
@any_project
async def preview_agent_file_trigger(body: dict = Body(..., description="The file trigger")):
    return await _agents_forward("POST", "/agents/file-trigger-preview", json_body=body)


@app.get(
    "/agent-runs",
    dependencies=_AGENTS_RUN,
    tags=["agents"],
    summary="List agent runs",
    description="The runs the caller may see, newest first: those in their projects (the active project's), and a "
    "run with no project only to whoever started it, never through a token limited to projects. Needs "
    "assistants:RunAnalysis or assistants:RunTriage.",
)
async def list_agent_runs(
    agent: str | None = Query(default=None, max_length=64, description="Only this agent's runs"),
    status: str | None = Query(
        default=None,
        max_length=16,
        description="Only runs in this status: queued, running, succeeded, failed, cancelled, budget_exceeded, skipped",
    ),
    object_id: UUID | None = Query(default=None, description="Only runs about this file"),
    finding_id: int | None = Query(default=None, ge=1, description="Only runs about this finding"),
    batch_id: UUID | None = Query(default=None, description="Only runs of this batch"),
    limit: int = Query(
        default=50, ge=1, le=200, description="At most this many runs (has_more says if there are more)"
    ),
    offset: int = Query(default=0, ge=0, description="Skip this many runs"),
):
    query = {
        "agent": agent,
        "status": status,
        "object_id": object_id,
        "finding_id": finding_id,
        "batch_id": batch_id,
        "limit": limit,
        "offset": offset,
    }
    params = urlencode({k: str(v) for k, v in query.items() if v is not None})
    return await _agents_forward("GET", f"/agent-runs?{params}")


@app.get(
    "/agent-runs/{run_id}",
    dependencies=_AGENTS_RUN,
    tags=["agents"],
    summary="Get an agent run",
    description="One run in full (input, output, attempts, usage, error, tool calls), with what the caller may do "
    "with it now: can_cancel (it is queued or running and they hold its agent's run_permission in its project) and "
    "can_rerun (a re-run would start: not a test run or chat turn, the agent's run_permission and the permissions its writes need, and the agent "
    "is neither disabled nor paused); 404 when the caller may not see it. Needs assistants:RunAnalysis or "
    "assistants:RunTriage.",
)
async def get_agent_run(run_id: UUID = Path(..., description="The run's ID")):
    return await _agents_forward("GET", f"/agent-runs/{run_id}")


@app.post(
    "/agent-runs/{run_id}/cancel",
    dependencies=_AGENTS_RUN,
    tags=["agents"],
    summary="Cancel an agent run",
    description="Cancel a queued or running run the caller can see, with its agent's run_permission (409 once it "
    "has ended).",
)
async def cancel_agent_run(run_id: UUID = Path(..., description="The run's ID")):
    return await _agents_forward("POST", f"/agent-runs/{run_id}/cancel")


@app.post(
    "/agent-runs/{run_id}/rerun",
    dependencies=_AGENTS_RUN,
    tags=["agents"],
    summary="Re-run an agent run",
    description="Start a run the caller can see again, acting as the caller, checked as a start.",
    status_code=201,
)
async def rerun_agent_run(run_id: UUID = Path(..., description="The run's ID")):
    return await _agents_forward("POST", f"/agent-runs/{run_id}/rerun")


# Batches (plan §7.1): many runs of one agent in the caller's active project, acting as the caller. As for a start,
# web-api checks one of the assistants' run permissions and the agents service the agent's run_permission, its writes and the caller's projects.
@app.post(
    "/agents/{name}/batches",
    dependencies=_AGENTS_RUN,
    tags=["agents"],
    summary="Start or preview an agent batch",
    description='Body `{"selection": {...}, "input": {...}, "rerun": false, "dry_run": false}`. Runs the agent on '
    "every file (object_id agents: source, path_prefix, extensions, mime_types, tags, has_findings, or object_ids) "
    "or finding (finding_id agents: source, categories, min_severity, untriaged_only, triage_values, or "
    "finding_ids) of the active project (required) that the caller can see, acting as the caller. Items this agent "
    "already succeeded on are skipped unless rerun. With dry_run (200): matched, skipped_done, not_visible, "
    "would_create, over_limit against AGENT_MAX_BATCH_SIZE and the worst-case spend (price null with the reason "
    "when LiteLLM's prices can't be read); nothing is created. Without (201): batch_id and total. 422 for an agent "
    "that takes other input, a bad selection, no active project, too many items or nothing to run; 403 without the "
    "project or the agent's permissions; 409 while the agent is disabled or paused.",
    status_code=201,
)
async def create_agent_batch(
    name: str = Path(..., description=AGENT_NAME_DOC),
    body: dict = Body(..., description="The selection, the runs' shared input, rerun and dry_run"),
):
    return await _agents_forward("POST", f"/agents/{_agent_name(name)}/batches", json_body=body)


@app.get(
    "/agent-batches",
    dependencies=_AGENTS_RUN,
    tags=["agents"],
    summary="List agent batches",
    description="The batches the caller may see (their projects', the active project's in the web interface, within "
    "their token's limit), newest first, with their status (running, completed, cancelled, or stopped while the "
    "agent can't run, with the reason) and their runs counted by status. Needs assistants:RunAnalysis or assistants:RunTriage.",
)
async def list_agent_batches(
    agent: str | None = Query(default=None, max_length=64, description="Only this agent's batches"),
    status: str | None = Query(
        default=None, max_length=16, description="Only batches in this status: running, completed, cancelled, stopped"
    ),
    limit: int = Query(
        default=50, ge=1, le=200, description="At most this many batches (has_more says if there are more)"
    ),
    offset: int = Query(default=0, ge=0, description="Skip this many batches"),
):
    query = {"agent": agent, "status": status, "limit": limit, "offset": offset}
    params = urlencode({k: str(v) for k, v in query.items() if v is not None})
    return await _agents_forward("GET", f"/agent-batches?{params}")


@app.get(
    "/agent-batches/{batch_id}",
    dependencies=_AGENTS_RUN,
    tags=["agents"],
    summary="Get an agent batch",
    description="One batch: its selection, status, runs counted by status, its first failed runs (run id, error "
    "kind, error) and can_cancel (it is running or stopped and the caller holds its agent's run_permission in its "
    "project); 404 when the caller may not see it. Needs assistants:RunAnalysis or assistants:RunTriage.",
)
async def get_agent_batch(batch_id: UUID = Path(..., description="The batch's ID")):
    return await _agents_forward("GET", f"/agent-batches/{batch_id}")


@app.post(
    "/agent-batches/{batch_id}/cancel",
    dependencies=_AGENTS_RUN,
    tags=["agents"],
    summary="Cancel an agent batch",
    description="Cancel a batch the caller can see, with its agent's run_permission: its queued runs are cancelled "
    "and its running ones finish (409 once it was cancelled or has completed).",
)
async def cancel_agent_batch(batch_id: UUID = Path(..., description="The batch's ID")):
    return await _agents_forward("POST", f"/agent-batches/{batch_id}/cancel")


def _chat_connections(principal: Principal) -> list[dict[str, str]]:
    """The caller's connectors for this chat, when every project the chatbot reads (the active project, or each one
    where the caller may chat) has its connectors switched on (common.workspaces.CONNECTORS): what is asked, and
    what the data tools read, reaches the outside MCP servers. None otherwise: the chatbot answers from Nemesis
    alone."""
    project_ids = list(principal.projects_with(Permission.ASSISTANTS_CHAT))
    if not project_ids:
        return []
    with get_db_pool().connection() as conn:
        if tool_off_in(conn, CONNECTORS.name, project_ids):
            return []
    return connections_for(principal)


# --- the chat (plan §10, docs/chatbot.md "Chat API"): the caller's own chats, each in one project ----------------
# Forwarded to the agents service as the caller (a delegated token limited as this request is), which checks
# assistants:Chat in the chat's project and answers 404 for any chat not the caller's own.

CHAT_DEPENDENCIES = [Depends(require(Permission.ASSISTANTS_CHAT)), Depends(require_llm)]
# A turn streams for up to the chatbot's timeout; the agents service sends a comment every 15 s while it works
CHAT_STREAM_TIMEOUT = httpx.Timeout(30.0, read=90.0)
CHAT_SUMMARY_TIMEOUT = 120.0  # a chat from a summary waits for one model request


class ChatContext(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["file", "finding"]
    id: UUID | int


class NewChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    context: ChatContext | None = Field(None, description="The page the chat is opened from: its kind and id only")
    from_session: UUID | None = Field(None, description="Start from a summary of this chat of yours")


class ChatMessageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    message: str = Field(..., min_length=1, max_length=32_000)


@app.post(
    "/chat/sessions",
    status_code=201,
    dependencies=CHAT_DEPENDENCIES,
    tags=["chatbot"],
    summary="Start a chat",
    description="A new chat in the project you work in, opened from a file's or finding's page (context: kind and id) "
    "or from a summary of another of your chats (from_session: one model request). A chat started from a summary of "
    "one whose connector tools were withheld starts with them withheld.",
)
async def create_chat_session(request: NewChatRequest = Body(...)):
    return await _agents_forward(
        "POST", "/chat/sessions", json_body=request.model_dump(mode="json"), timeout=CHAT_SUMMARY_TIMEOUT
    )


@app.get(
    "/chat/sessions",
    dependencies=CHAT_DEPENDENCIES,
    tags=["chatbot"],
    summary="List your chats",
    description="Your chats in the project you work in, the most recently used first.",
)
async def list_chat_sessions(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
    return await _agents_forward("GET", f"/chat/sessions?limit={limit}&offset={offset}")


@app.get(
    "/chat/sessions/{session_id}",
    dependencies=CHAT_DEPENDENCIES,
    tags=["chatbot"],
    summary="Get one of your chats",
    description="One of your chats with its turns, token and cost totals, size limit (max_context_tokens), "
    "whether its connector tools are withheld, and turn_running (a message of it is still being answered). Each turn "
    "has its reply (all the text) and, in order, its steps (the tool calls and the working notes written before them) "
    "and its answer (the text after the last tool call). A chat "
    "opened from a file or finding has context {kind, id, label}, the label being its name. Another user's chat is "
    "not found.",
)
async def get_chat_session(session_id: UUID = Path(..., description="The chat's ID")):
    return await _agents_forward("GET", f"/chat/sessions/{session_id}")


@app.delete(
    "/chat/sessions/{session_id}",
    dependencies=CHAT_DEPENDENCIES,
    tags=["chatbot"],
    summary="Delete one of your chats",
    description="Deletes the chat, its turns and their agent runs. 409 while a turn of it is running.",
)
async def delete_chat_session(session_id: UUID = Path(..., description="The chat's ID")):
    return await _agents_forward("DELETE", f"/chat/sessions/{session_id}")


@app.post(
    "/chat/sessions/{session_id}/messages",
    dependencies=CHAT_DEPENDENCIES,
    tags=["chatbot"],
    summary="Send a message in one of your chats",
    description="Answers as server-sent events: start, text, tool_start, tool_end, usage (after each model request), "
    "connectors_withheld, then done or error (docs/chatbot.md). Refused before any stream with {detail, code}: 404 "
    "not_found, 409 context_full, turn_in_progress, unavailable or budget_exceeded, 429 busy.",
    response_class=StreamingResponse,
)
async def send_chat_message(
    session_id: UUID = Path(..., description="The chat's ID"), request: ChatMessageRequest = Body(...)
):
    # Minted before the response starts: the stream below runs after this handler has returned
    headers = await asyncio.to_thread(_agents_headers)
    # The caller's own connections (renewing tokens that ran out), never taken from the request; the agents service
    # uses them only where the chat's project has its connectors on and the chat has not withheld them
    body = {"message": request.message, "connections": await asyncio.to_thread(_chat_connections, caller())}
    url = f"{AGENTS_APP_URL}/chat/sessions/{session_id}/messages"
    client = httpx.AsyncClient(timeout=CHAT_STREAM_TIMEOUT)
    try:
        response = await client.send(client.build_request("POST", url, json=body, headers=headers), stream=True)
    except httpx.TimeoutException as e:
        await client.aclose()
        raise ServiceError(504, "The AI service took too long to answer. Try again shortly.", repr(e)) from e
    except UPSTREAM_ERRORS as e:
        await client.aclose()
        logger.exception("Could not reach the agents service for a chat message")
        raise ServiceError(503, AGENTS_SERVICE_UNREACHABLE, repr(e)) from e
    if response.status_code >= 400 or not response.headers.get("content-type", "").startswith("text/event-stream"):
        # Refused before the turn started (its JSON {detail, code} passes through), or Dapr's own error
        text = (await response.aread()).decode(errors="replace")
        await response.aclose()
        await client.aclose()
        if "ERR_DIRECT_INVOKE" in text:
            raise ServiceError(503, AGENTS_SERVICE_UNREACHABLE, text[:2000])
        try:
            content = json.loads(text)
        except json.JSONDecodeError as e:
            raise ServiceError(502, "The AI service gave an unreadable answer.", text[:2000]) from e
        return JSONResponse(content, status_code=response.status_code if response.status_code >= 400 else 502)

    async def relay():
        try:
            async for chunk in response.aiter_bytes():
                if chunk:
                    yield chunk
        except httpx.HTTPError as e:
            # The turn goes on in the agents service and is stored: the chat shows it when reloaded
            logger.warning("Chat stream from the agents service broke off", error=type(e).__name__)
            data = json.dumps(
                {"code": "stream_lost", "message": "The answer's stream was interrupted: reload the chat"}
            )
            yield f"event: error\ndata: {data}\n\n".encode()
        finally:
            await response.aclose()
            await client.aclose()

    return StreamingResponse(
        relay(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
    )


@app.get(
    "/system/features",
    dependencies=[Depends(require())],
    tags=["system"],
    summary="Get the optional features",
    description="Which optional parts this deployment runs: monitoring (Grafana; --monitoring, Helm's monitoring.enabled) "
    "the LLM services (agents, chatbot, LiteLLM, Phoenix; --llm, Helm's llm.enabled) and the two ways to submit a "
    "container: the mounted folder (ENABLE_MOUNTED_CONTAINERS, Helm's mountedContainers.enabled) and uploads to "
    "POST /containers (ENABLE_CONTAINER_UPLOAD_API, Helm's webApi.env.enableContainerUploadApi). The web interface "
    "hides what isn't there.",
)
@any_project
async def get_features():
    settings = get_settings()
    return {
        "monitoring": settings.monitoring_enabled,
        "llm": settings.llm_enabled,
        "mounted_containers": settings.enable_mounted_containers,
        "container_upload_api": settings.enable_container_upload_api,
    }


@app.get(
    "/system/container-monitor/status",
    dependencies=[Depends(require(Permission.SYSTEM_READ)), Depends(require_mounted_containers)],
    tags=["system"],
    summary="Container monitor status",
    description="Get the status of the container file monitor",
)
@any_project
async def get_container_monitor_status():
    """Get container monitor status information"""
    try:
        monitor = get_monitor()
        status = monitor.get_status()
        return status
    except Exception as e:
        logger.exception(f"Error getting container monitor status: {type(e).__name__}")
        raise HTTPException(status_code=500, detail=str(e)) from e


async def submit_file(file_data: FileModel) -> uuid.UUID:
    """
    Internal function to handle metadata submission.
    Returns a submission ID.
    """
    try:
        if not await storage.check_file_exists(file_data.object_id, project_id=file_data.project_id):
            logger.error("File doesn't exist", object_id=file_data.object_id)
            raise HTTPException(status_code=400, detail=f"File {file_data.object_id} doesn't exist")

        submission_id = uuid.uuid4()

        async with DaprClient() as client:
            data = file_data.model_dump(
                exclude_unset=True,
                mode="json",
            )
            await client.publish_event(
                pubsub_name=FILES_PUBSUB,
                topic_name=FILES_NEW_FILE_TOPIC,
                data=json.dumps(data),
                data_content_type="application/json",
            )
            logger.debug(
                "Published file metadata for enrichment", object_id=file_data.object_id, submission_id=submission_id
            )

        return submission_id

    except HTTPException:
        raise
    except Exception as e:
        logger.exception(message="Error submitting file metadata")
        raise HTTPException(status_code=500, detail=str(e)) from e


class ObjectKeyRequest(BaseModel):
    project_id: UUID
    write: bool = False


@app.post(f"/{KEY_SERVICE_METHOD}", include_in_schema=False)
@internal
async def get_object_key(request: ObjectKeyRequest) -> dict[str, Any]:
    """A project's object key, for the services that store or read its objects (common/object_keys.py DaprKeyring;
    each service's Dapr configuration lets it call only this route on web-api). 404: the project doesn't exist or has
    no key (never stored an object, or its key was destroyed with its data); 409: it takes no new data (write)."""
    try:
        key = await asyncio.to_thread(object_keyring.lookup, request.project_id, request.write)
    except NoObjectKeyError as e:
        raise HTTPException(status_code=404, detail="No object key") from e
    except ProjectClosedError as e:
        raise HTTPException(status_code=409, detail="The project takes no new data") from e
    if request.write and not key.active:
        raise HTTPException(status_code=409, detail="The project takes no new data")
    return key_response(key)


def _project_state(project_id: UUID) -> str | None:
    with get_db_pool().connection() as conn:
        row = conn.execute("SELECT state FROM projects WHERE id = %s", (project_id,)).fetchone()
    return None if row is None else row[0]


async def _remove_project_containers(project_id: UUID) -> bool:
    return await asyncio.to_thread(remove_project_containers, project_id)


# Housekeeping's expunge: web-api's scratch files and the project's processed containers (/mounted-containers)
app.include_router(
    expunge_router(
        lambda project_id: asyncio.to_thread(_project_state, project_id), remove_other=_remove_project_containers
    )
)


@dapr_app.subscribe(pubsub=WORKFLOW_MONITOR_PUBSUB, topic=WORKFLOW_MONITOR_COMPLETED_TOPIC)
@internal
async def process_workflow_completion(event: CloudEvent):
    """Handler for workflow completion events to update container processing progress"""
    try:
        data = event.data
        object_id = data.get("object_id")
        originating_container_id = data.get("originating_container_id")
        completed = data.get("completed", False)
        file_size = data.get("file_size", 0)

        logger.debug(
            f"workflow-completed event received, object_id={object_id}, originating_container_id={originating_container_id}, completed={completed}"
        )

        if not object_id or not originating_container_id:
            logger.warning("Workflow completion event missing required fields", object_id=object_id)
            return
        originating_container_id = as_uuid(originating_container_id)

        # Update container processing progress
        all_complete = await asyncio.to_thread(
            container_processor.update_container_workflow_progress,
            originating_container_id,
            file_size=file_size,
            increment_completed=completed,
            increment_failed=not completed,
        )

        if all_complete:
            # Clean up in-memory progress tracking
            container_processor.progress_tracker.cleanup(originating_container_id)

            logger.info(
                "Container processing completed", container_id=originating_container_id, final_object_id=object_id
            )

        # The completion event may land on a worker that never tracked this container; bound what
        # other workers keep around.
        _evict_stale_container_progress()

    except Exception:
        logger.exception(message="Error processing workflow completion event", cloud_event=event)


#######################################
#
# reporting routes
#
#######################################


@app.get(
    "/reports/sources",
    dependencies=[Depends(require(Permission.REPORTS_VIEW))],
    tags=["reports"],
    summary="List all sources",
    description="Get a list of all sources with summary statistics",
    response_model=list[SourceSummary],
)
async def list_sources(
    project_id: UUID | None = Query(None, description="Filter by project id"),
    start_date: datetime | None = Query(None, description="Filter by start date"),
    end_date: datetime | None = Query(None, description="Filter by end date"),
):
    """Get list of all sources with summary statistics."""
    try:
        from web_api.reporting_routes import get_sources_list

        sources = await asyncio.to_thread(get_sources_list, user_db(), project_id, start_date, end_date)
        return sources

    except Exception as e:
        logger.exception(message="Error listing sources")
        raise HTTPException(status_code=500, detail=str(e)) from e


@app.get(
    "/file-browser/sources",
    dependencies=[Depends(require(Permission.FILES_LIST))],
    tags=["file-browser"],
    summary="List file listing sources",
    description="Each project's sources in file_listings with their total and per-status listing counts.",
)
async def file_browser_sources():
    try:
        from web_api.file_browser_routes import list_sources

        return await asyncio.to_thread(list_sources, user_db())
    except Exception as e:
        logger.exception(message="Error listing file browser sources")
        raise HTTPException(status_code=500, detail=str(e)) from e


@app.get(
    "/file-browser/children",
    dependencies=[Depends(require(Permission.FILES_LIST))],
    tags=["file-browser"],
    summary="List one folder level of a source's file listings",
    description="Immediate sub-folders (first page only) and a keyset-paged list of files directly in `path`.",
)
async def file_browser_children(
    project_id: UUID = Query(..., description="Id of the project the source belongs to"),
    source: str = Query(..., description="file_listings source"),
    path: str = Query("", description="Folder path without leading slash ('' for the root)"),
    cursor: str | None = Query(None, description="Return files after this path (next_cursor of the previous page)"),
    limit: int = Query(200, ge=1, le=1000, description="Files per page"),
    search: str | None = Query(None, description="Case-insensitive substring filter on folder/file names"),
):
    try:
        from web_api.file_browser_routes import list_children

        return await asyncio.to_thread(list_children, user_db(), project_id, source, path, cursor, limit, search)
    except Exception as e:
        logger.exception(message="Error listing file browser folder")
        raise HTTPException(status_code=500, detail=str(e)) from e


@app.get(
    "/file-browser/collection",
    dependencies=[Depends(require(Permission.FILES_LIST))],
    tags=["file-browser"],
    summary="List paths that still need collection",
    description="Paged list of a source's needs_to_be_collected paths with the linkings that require them.",
)
async def file_browser_collection(
    project_id: UUID = Query(..., description="Id of the project the source belongs to"),
    source: str = Query(..., description="file_listings source"),
    offset: int = Query(0, ge=0),
    limit: int = Query(200, ge=1, le=1000),
    search: str | None = Query(None, description="Case-insensitive substring filter on the path"),
):
    try:
        from web_api.file_browser_routes import list_collection_paths

        return await asyncio.to_thread(list_collection_paths, user_db(), project_id, source, offset, limit, search)
    except Exception as e:
        logger.exception(message="Error listing collection paths")
        raise HTTPException(status_code=500, detail=str(e)) from e


@app.get(
    "/reports/dashboard-stats",
    # Either half of the dashboard: each count covers only the rows the caller may read (row-level security)
    dependencies=[Depends(require_any(Permission.FILES_LIST, Permission.FINDINGS_LIST))],
    tags=["reports"],
    summary="Dashboard file and triage counts",
    description="File counts (total, submitted, derived, containers, unviewed) and findings counts by latest "
    "triage value (true_positive, false_positive, needs_review, untriaged), aggregated server-side.",
)
async def get_dashboard_stats():
    """Get dashboard file counts and findings triage counts."""
    try:
        from web_api.reporting_routes import get_dashboard_stats as _get_dashboard_stats

        return await asyncio.to_thread(_get_dashboard_stats, user_db())
    except Exception as e:
        logger.exception(message="Error getting dashboard stats")
        raise HTTPException(status_code=500, detail=str(e)) from e


@app.get(
    "/reports/source",
    dependencies=[Depends(require(Permission.REPORTS_VIEW))],
    tags=["reports"],
    summary="Get source report",
    description="Get detailed report for a specific source. Use query parameter to support sources with special characters (e.g., URLs)",
    response_model=SourceReport,
)
async def get_source_report(
    source: str = Query(..., description="Source name (supports URLs and special characters, case-insensitive)"),
    start_date: datetime | None = Query(None, description="Filter by start date"),
    end_date: datetime | None = Query(None, description="Filter by end date"),
):
    """
    Get detailed report for a specific source.

    The source parameter is a query parameter to handle special characters like:
    - URLs: http://www.site.com
    - Host URIs: host://BLAH
    - Any other source identifier with special chars
    """
    try:
        from web_api.reporting_routes import get_source_report_data

        report = await asyncio.to_thread(get_source_report_data, user_db(), source, start_date, end_date)
        return report

    except Exception as e:
        logger.exception(message="Error generating source report")
        raise HTTPException(status_code=500, detail=str(e)) from e


@app.get(
    "/reports/system",
    dependencies=[Depends(require(Permission.REPORTS_VIEW))],
    tags=["reports"],
    summary="Get system-wide report",
    description="Get system-wide statistics and findings across all sources",
    response_model=SystemReport,
)
async def get_system_report(
    start_date: datetime | None = Query(None, description="Filter by start date"),
    end_date: datetime | None = Query(None, description="Filter by end date"),
    project_id: UUID | None = Query(None, description="Filter by project id"),
    sources_limit: int = Query(
        50, ge=0, description="Max number of (most recently active) sources to include; 0 = all sources"
    ),
):
    """Get system-wide statistics and findings."""
    try:
        from web_api.reporting_routes import get_system_report_data

        report = await asyncio.to_thread(
            get_system_report_data, user_db(), start_date, end_date, project_id, sources_limit or None
        )
        return report

    except Exception as e:
        logger.exception(message="Error generating system report")
        raise HTTPException(status_code=500, detail=str(e)) from e


@app.post(
    "/reports/source/synthesize",
    dependencies=[Depends(require(Permission.REPORTS_GENERATE)), Depends(require_llm)],
    tags=["reports"],
    summary="Generate LLM synthesis for source report",
    description="Generate AI-based risk assessment synthesis for a specific source. NOT CACHED - regenerated each time. "
    "409 assistants_off unless the AI assistants are on for the deployment and in each project the report reads.",
    response_model=LLMSynthesisResponse,
)
async def synthesize_source_report(
    source: str = Query(..., description="Source name (supports URLs and special characters, case-insensitive)"),
    include_findings_details: bool = Query(True, description="Include detailed findings in the analysis"),
    max_tokens: int = Query(150000, description="Maximum tokens for LLM analysis"),
    start_date: datetime | None = Query(
        None, description="Filter by start date (same filter as the source report/PDF)"
    ),
    end_date: datetime | None = Query(None, description="Filter by end date (same filter as the source report/PDF)"),
):
    """
    Generate LLM-based risk assessment for a source.

    WARNING: This endpoint regenerates the report each time (NOT CACHED).
    Token limit: 150k tokens maximum.
    """
    await require_assistants_on()
    try:
        # First get the source report data
        from web_api.reporting_routes import get_source_report_data

        # Apply the same date filters as the report/PDF the synthesis is embedded in
        report = await asyncio.to_thread(get_source_report_data, user_db(), source, start_date, end_date)

        # Convert report to dict for passing to agent (mode='json' handles datetime serialization)
        report_data = report.model_dump(mode="json")

        # Call agents service via Dapr
        request_data = {
            "report_data": report_data,
            "report_type": "source",
            "source_name": source,
            "max_tokens": max_tokens,
        }

        response = await _agents_request("POST", "report_generator", json_body=request_data, timeout=120)

        if response.status_code != 200:
            logger.error("Error calling agents service", status_code=response.status_code)
            raise HTTPException(status_code=503, detail="Agents service unavailable")

        result = response.json()

        if not result.get("success"):
            error_msg = result.get("error", "Unknown error")
            logger.error("Report synthesis failed")
            return LLMSynthesisResponse(
                success=False,
                error=error_msg,
                report_markdown=None,
                risk_level=None,
            )

        # Build full markdown report
        full_markdown = f"""# Risk Assessment Report: {source}

{result.get("full_report_markdown", "")}
"""

        return LLMSynthesisResponse(
            success=True,
            report_markdown=full_markdown,
            risk_level=result.get("risk_level"),
            key_findings=result.get("critical_findings", []),
            recommendations=[],  # Not providing recommendations as per requirements
            token_usage=result.get("token_usage"),
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.exception(message="Error generating source synthesis")
        raise HTTPException(status_code=500, detail=str(e)) from e


@app.post(
    "/reports/system/synthesize",
    dependencies=[Depends(require(Permission.REPORTS_GENERATE)), Depends(require_llm)],
    tags=["reports"],
    summary="Generate LLM synthesis for system report",
    description="Generate AI-based risk assessment synthesis for the entire system. NOT CACHED - regenerated each time. "
    "409 assistants_off unless the AI assistants are on for the deployment and in each project the report reads.",
    response_model=LLMSynthesisResponse,
)
async def synthesize_system_report(
    max_tokens: int = Query(150000, description="Maximum tokens for LLM analysis"),
    start_date: datetime | None = Query(None, description="Filter by start date"),
    end_date: datetime | None = Query(None, description="Filter by end date"),
    project_id: UUID | None = Query(None, description="Filter by project id"),
):
    """
    Generate LLM-based system-wide risk assessment.

    WARNING: This endpoint regenerates the report each time (NOT CACHED).
    Token limit: 150k tokens maximum.
    """
    await require_assistants_on(project_id)
    try:
        # First get the system report data
        from web_api.reporting_routes import get_system_report_data

        report = await asyncio.to_thread(get_system_report_data, user_db(), start_date, end_date, project_id)

        # Convert report to dict for passing to agent (mode='json' handles datetime serialization)
        report_data = report.model_dump(mode="json")

        # Call agents service via Dapr
        request_data = {
            "report_data": report_data,
            "report_type": "system",
            "source_name": "System-Wide",
            "max_tokens": max_tokens,
        }

        response = await _agents_request("POST", "report_generator", json_body=request_data, timeout=120)

        if response.status_code != 200:
            logger.error("Error calling agents service", status_code=response.status_code)
            raise HTTPException(status_code=503, detail="Agents service unavailable")

        result = response.json()

        if not result.get("success"):
            error_msg = result.get("error", "Unknown error")
            logger.error("Report synthesis failed")
            return LLMSynthesisResponse(
                success=False,
                error=error_msg,
                report_markdown=None,
                risk_level=None,
            )

        # Build full markdown report
        full_markdown = f"""# System-Wide Risk Assessment Report

{result.get("full_report_markdown", "")}
"""

        return LLMSynthesisResponse(
            success=True,
            report_markdown=full_markdown,
            risk_level=result.get("risk_level"),
            key_findings=result.get("critical_findings", []),
            recommendations=[],  # Not providing recommendations as per requirements
            token_usage=result.get("token_usage"),
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.exception(message="Error generating system synthesis")
        raise HTTPException(status_code=500, detail=str(e)) from e


@app.post(
    "/reports/source/pdf",
    dependencies=[Depends(require(Permission.REPORTS_GENERATE))],
    tags=["reports"],
    summary="Download source report as PDF",
    description="Generate and download a PDF report for a specific source. POST allows including pre-generated AI synthesis.",
    response_class=Response,
)
async def download_source_report_pdf(
    source: str = Query(..., description="Source name (supports URLs and special characters, case-insensitive)"),
    start_date: datetime | None = Query(None, description="Filter by start date"),
    end_date: datetime | None = Query(None, description="Filter by end date"),
    ai_synthesis: dict | None = Body(None, description="Optional pre-generated AI synthesis to include in PDF"),
):
    """
    Generate and download a PDF report for a specific source.

    Args:
        source: Source name to generate report for
        start_date: Optional start date filter
        end_date: Optional end date filter
        ai_synthesis: Optional pre-generated AI synthesis to include

    Returns:
        PDF file download
    """
    try:
        # Get the source report data
        from web_api.reporting_routes import get_source_report_data

        report = await asyncio.to_thread(get_source_report_data, user_db(), source, start_date, end_date)

        # Convert report to dict for PDF generation
        report_data = report.model_dump()

        # Debug logging
        logger.debug("Received an AI synthesis", present=ai_synthesis is not None)

        # Add AI synthesis to report data if provided
        # The body comes as {"ai_synthesis": {...}}, so extract the inner dict
        if ai_synthesis and "ai_synthesis" in ai_synthesis:
            actual_synthesis = ai_synthesis["ai_synthesis"]
            logger.debug(
                f"Adding ai_synthesis to report_data: risk_level={actual_synthesis.get('risk_level')}, markdown length={len(actual_synthesis.get('report_markdown') or '')}"
            )
            report_data["ai_synthesis"] = actual_synthesis
        elif ai_synthesis:
            # Fallback if it's already the right structure
            logger.debug(
                f"Adding ai_synthesis to report_data (direct): risk_level={ai_synthesis.get('risk_level')}, markdown length={len(ai_synthesis.get('report_markdown') or '')}"
            )
            report_data["ai_synthesis"] = ai_synthesis

        pdf_bytes = await asyncio.to_thread(generate_source_report_pdf, report_data)

        # Create safe filename from source name
        safe_source = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in source)
        filename = f"nemesis_source_report_{safe_source}_{datetime.now(UTC).strftime('%Y%m%d_%H%M%S')}.pdf"

        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.exception(message="Error generating source PDF")
        raise HTTPException(status_code=500, detail=f"Failed to generate PDF: {str(e)}") from e


@app.get(
    "/reports/system/pdf",
    dependencies=[Depends(require(Permission.REPORTS_GENERATE))],
    tags=["reports"],
    summary="Download system-wide report as PDF",
    description="Generate and download a PDF report for the entire system",
    response_class=Response,
)
async def download_system_report_pdf(
    start_date: datetime | None = Query(None, description="Filter by start date"),
    end_date: datetime | None = Query(None, description="Filter by end date"),
    project_id: UUID | None = Query(None, description="Filter by project id"),
):
    """
    Generate and download a PDF report for the entire system.

    Args:
        start_date: Optional start date filter
        end_date: Optional end date filter
        project_id: Optional project filter

    Returns:
        PDF file download
    """
    try:
        # Get the system report data
        from web_api.reporting_routes import get_system_report_data

        report = await asyncio.to_thread(get_system_report_data, user_db(), start_date, end_date, project_id)

        # Convert report to dict for PDF generation
        report_data = report.model_dump()

        # Generate PDF
        from web_api.pdf_generator import generate_system_report_pdf

        pdf_bytes = await asyncio.to_thread(generate_system_report_pdf, report_data)

        # Create filename with timestamp
        filename = f"nemesis_system_report_{datetime.now(UTC).strftime('%Y%m%d_%H%M%S')}.pdf"

        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.exception(message="Error generating system PDF")
        raise HTTPException(status_code=500, detail=f"Failed to generate PDF: {str(e)}") from e
