"""The agents service: the agent runtime (runtime.py: built-in definitions, the run queue's worker and the dispatcher),
the routes web-api calls to start the built-in agents, and the chatbot.

Every agent runs through the run queue (agent_runs): the routes below create a run acting as their caller and answer
at once (the report route waits for its run); findings are triaged by the finding-validator's trigger (dispatcher.py).
The Dapr pub/sub subscriptions only wake the dispatcher: a lost event delays a run, never loses it.
"""

import asyncio
import re
import time
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import asyncpg
import psycopg
import structlog
from agents import batches, chat, chat_turn, control, definitions, dispatcher, expunge, hooks, limits, runs, wakeup
from agents.database import agents_connection_str
from agents.helpers import get_litellm_token
from agents.keys import AgentKeys, DaprKeyStore, KeyMode, key_mode
from agents.model_manager import ModelManager
from agents.phoenix_cost_sync import sync_pricing_to_phoenix
from agents.prompt_manager import PromptManager
from agents.runtime import Runtime, build_runtime
from agents.settings import LlmSettings, PhoenixSettings, RuntimeSettings, Settings, TaskSettings, get_settings
from agents.task_io import get_storage
from agents.tasks.chatbot import Connection
from agents.worker import connect_with
from common.auth.access import switched_on_psycopg, tool_off_in
from common.auth.deps import Authenticator, any_project, bind_caller, internal, public, require, require_any
from common.auth.permissions import Permission
from common.auth.principal import Principal
from common.auth.tokens import AGENTS_AUDIENCE, TokenKind
from common.db import get_postgres_connection_str
from common.env_hints import warn_unknown_env
from common.helpers import as_uuid
from common.queues import ALERTING_FINDING_ALERT_TOPIC, MCP_ACTION_DECIDED_TOPIC, WORKFLOW_MONITOR_COMPLETED_TOPIC
from common.settings import load_settings
from common.workspaces import ASSISTANTS, CONNECTORS
from dapr.ext.fastapi import DaprApp
from fastapi import Body, Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .logger import configure_logging

configure_logging()
logger = structlog.get_logger(module=__name__)

# The chatbot's LiteLLM model alias
litellm_model = "default"

# The Dapr pub/sub components agents subscribes through: `agents` (its own consumerID, so its own copy of
# finding_alert and workflow_completed) and `mcp` (mcp_action_decided)
AGENTS_PUBSUB = "agents"
MCP_PUBSUB = "mcp"

# The built-in agents the routes below start
FINDING_VALIDATOR = "finding-validator"
TEXT_SUMMARIZER = "text-summarizer"
CREDENTIAL_ANALYZER = "credential-analyzer"
TRANSLATOR = "translator"
REPORT_SYNTHESIZER = "report-synthesizer"

# How long the report route waits for its run: within web-api's 120 s call to this service
REPORT_WAIT_SECONDS = 115.0
REPORT_POLL_SECONDS = 0.5

runtime: Runtime | None = None

CHATBOT_ONLY_IN_CHAT = "The chatbot runs only from a chat: send a message in a chat instead"


def _single_key_provisioner():
    """Single-key mode's token when LITELLM_API_KEY isn't set: provisioned with LITELLM_ADMIN_KEY (litellm_startup),
    tried again at a run's first model call while LiteLLM wasn't ready."""

    async def provision() -> str | None:
        return await get_litellm_token()

    return provision


async def _chatbot_model(token: str | None) -> None:
    """The chatbot's shared model, and Phoenix's pricing for it (as before)."""
    if not token:
        return
    ModelManager.initialize(token, litellm_model)
    logger.info("ModelManager initialized", litellm_model=litellm_model)
    if load_settings(PhoenixSettings).phoenix_sql_database_url:
        try:
            if await sync_pricing_to_phoenix(litellm_model):
                logger.info("Synced model pricing to Phoenix", model=litellm_model)
        except Exception as e:
            logger.debug("Could not sync pricing to Phoenix", error=type(e).__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Start the agent runtime (and the chatbot); stop it within AGENT_SHUTDOWN_GRACE_SECONDS."""
    global runtime
    get_settings()  # a bad value stops the service here, naming the variable
    warn_unknown_env(Settings, logger)
    settings = load_settings(RuntimeSettings)
    llm = load_settings(LlmSettings)
    try:
        from agents.logger import get_tracer

        get_tracer("agents")
        ModelManager.setup_tracing()

        mode = key_mode(settings, llm)
        token = settings.litellm_api_key
        if not token:
            token = await get_litellm_token()  # None while LiteLLM isn't reachable: provisioned at the first run
        keys = AgentKeys(
            mode,
            settings,
            llm,
            store=DaprKeyStore(llm.dapr_state_store) if mode is KeyMode.PER_AGENT else None,
            single_key=token,
            provision=_single_key_provisioner() if mode is KeyMode.SINGLE else None,
        )
        logger.info("Agent LiteLLM keys", mode=mode.value)
        await _chatbot_model(token)

        PromptManager.initialize()  # the chatbot's prompt

        # The storage client reads its S3 credentials from Dapr (blocking): once, here, not on a run's first read
        storage = get_storage()

        runtime = build_runtime(
            settings,
            agents_connection_str(),
            storage,
            keys,
            enforce_budget=keys.enforces_budget_locally,
        )
        await runtime.start()
        logger.info("Agent runtime started", builtin=[s.name for s in runtime.seeds])
    except Exception:
        logger.exception(message="Error initializing service")
        raise

    yield

    logger.info("Starting service shutdown cleanup")
    try:
        await expunge.close_pool()
    except Exception as e:
        logger.warning("Error during service shutdown", error=type(e).__name__)
    if runtime is not None:
        await runtime.stop(settings.agent_shutdown_grace_seconds)
        logger.info("Agent runtime stopped")


# Every route acts for a user: web-api sends, with each call, a short-lived token for the user whose request it is
# carrying out (common.auth.store.mint_delegated_token). A call without one is refused, so reaching this service on
# the internal network gives access to nothing; each route then checks that user's permissions and projects itself.
# The pub/sub routes are @internal: only this service's Dapr sidecar (APP_API_TOKEN) may call them. It takes delegated
# tokens only (no user's own token): nemesis_agents reads no other kind's table.
authenticator = Authenticator(
    lambda: psycopg.connect(agents_connection_str()), audience=AGENTS_AUDIENCE, kinds=(TokenKind.DELEGATED,)
)

app = FastAPI(lifespan=lifespan, dependencies=[Depends(authenticator), Depends(bind_caller)])
dapr_app = DaprApp(app)
# POST /internal/projects/expunge (housekeeping, through agents' sidecar): ends an expunged project's runs
app.include_router(expunge.router())

# Whoever may start some agent in the project they work in (or, without an active project, in one of their projects).
# The agent's own run_permission, and what its writes need, are checked per run, in the run's project.
RunsAgents = Depends(require_any(*batches.RUN_PERMISSIONS))
# The definitions and the pause are also read by those who edit them
SeesAgents = Depends(require_any(*batches.RUN_PERMISSIONS, Permission.SETTINGS_MANAGE))
ManagesSettings = Depends(require(Permission.SETTINGS_MANAGE))


def _runtime() -> Runtime:
    if runtime is None:
        raise HTTPException(status_code=503, detail="The agent runtime is not running")
    return runtime


def _connect():
    return connect_with(agents_connection_str())()


async def _project_of(query: str, key: Any) -> UUID | None:
    async with _connect() as conn:
        cur = await conn.execute(query, (key,))
        row = await cur.fetchone()
    return row[0] if row else None


async def _file_project(principal: Principal, object_id: UUID) -> UUID | None:
    """The project of the enriched file OBJECT_ID when PRINCIPAL may open it there (files:View, within the request's
    project limit), else None."""
    project_id = await _project_of("SELECT project_id FROM files_enriched WHERE object_id = %s", object_id)
    if project_id is None or not principal.has_in(project_id, Permission.FILES_VIEW):
        return None
    return project_id


async def _finding_project(principal: Principal, finding_id: int) -> UUID | None:
    """The project of finding FINDING_ID when PRINCIPAL may open it there (findings:View), else None."""
    project_id = await _project_of("SELECT project_id FROM findings WHERE finding_id = %s", finding_id)
    if project_id is None or not principal.has_in(project_id, Permission.FINDINGS_VIEW):
        return None
    return project_id


async def requested_file(request: dict, principal: Principal) -> tuple[UUID, UUID]:
    """The file a request names in `object_id`, and its project: 422 when it names none, 404 unless the caller may
    open it (the same answer as for a file that doesn't exist)."""
    try:
        object_id = as_uuid(request.get("object_id"))
    except (TypeError, ValueError, AttributeError) as e:
        raise HTTPException(status_code=422, detail="object_id must be a file's ID") from e
    project_id = await _file_project(principal, object_id)
    if project_id is None:
        raise HTTPException(status_code=404, detail=f"File {object_id} not found")
    return object_id, project_id


def _max_text_bytes() -> int:
    """The most text a start request may send (AGENT_MAX_TEXT_BYTES, as much as an agent reads from a file)."""
    return load_settings(TaskSettings).agent_max_text_bytes


def working_project(principal: Principal, permission: Permission) -> UUID:
    """The project a run about no file or finding works in: the caller's active project, or, when the request names
    none (an API token), the one project where the caller holds PERMISSION. 422 when that leaves a choice: every run
    works in one project, whose AI assistants switch and permissions it follows."""
    if principal.active_project_id is not None:
        return principal.active_project_id
    candidates = principal.projects_with(permission)
    if len(candidates) == 1:
        return candidates[0]
    raise HTTPException(
        status_code=422, detail="An agent runs in one project: name the project to work in (X-Nemesis-Project)"
    )


async def _run_target(
    defn: definitions.AgentDefinition, raw: Any, principal: Principal
) -> tuple[control.RunInput, UUID]:
    """A start request's input for DEFN, checked (422), and the project the run works in: its file's or finding's
    (404 unless the caller may open it, the same answer as for one that doesn't exist); for a source, text or report
    data, the caller's working project (working_project)."""
    try:
        run_input = control.parse_run_input(defn, raw, _max_text_bytes())
    except control.RunInputError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e
    if run_input.object_id is not None:
        project_id = await _file_project(principal, run_input.object_id)
        if project_id is None:
            raise HTTPException(status_code=404, detail=f"File {run_input.object_id} not found")
        return run_input, project_id
    if run_input.finding_id is not None:
        project_id = await _finding_project(principal, run_input.finding_id)
        if project_id is None:
            raise HTTPException(status_code=404, detail=f"Finding {run_input.finding_id} not found")
        return run_input, project_id
    return run_input, working_project(principal, Permission(defn.run_permission))


async def _definition(name: str) -> definitions.AgentDefinition:
    """NAME's definition; 404 when there is none."""
    async with _connect() as conn:
        defn = await definitions.load(conn, name)
    if defn is None:
        raise HTTPException(status_code=404, detail=f"No agent named {name}")
    return defn


def _check_start(defn: definitions.AgentDefinition, principal: Principal, project_id: UUID) -> None:
    """DEFN checked for the caller in project PROJECT_ID before any run is created: 403 without its run_permission
    there or without a permission its output handler's writes need there (the run writes as the caller: the up-front
    refusal, plan §9), naming the missing permission; 409 while it is disabled or paused, and for the chatbot, which
    runs only from a chat (POST /chat/sessions/{id}/messages)."""
    if defn.name == definitions.CHATBOT:
        raise HTTPException(status_code=409, detail=CHATBOT_ONLY_IN_CHAT)
    refusal = control.run_refusal(defn, principal, project_id)
    if refusal is not None:
        raise HTTPException(status_code=403, detail=refusal)
    reason = control.not_runnable(defn)
    if reason is not None:
        raise HTTPException(status_code=409, detail=reason)


async def start_run(
    name: str,
    principal: Principal,
    *,
    input: dict[str, Any],  # noqa: A002  (the run's input)
    project_id: UUID,
    object_id: UUID | None = None,
    finding_id: int | None = None,
    defn: definitions.AgentDefinition | None = None,
    parent_run_id: UUID | None = None,
    depth: int = 0,
) -> UUID:
    """Queue a run of agent NAME in project PROJECT_ID acting as PRINCIPAL (its user, its token's project limit), at a
    person's priority, and wake the worker, once the caller is checked for it there (_check_start). DEFN: NAME's
    definition, when the caller has loaded it. PARENT_RUN_ID and DEPTH: the run that launched it (run_agent), already
    checked (_parent). Returns the run's ID."""
    if defn is None:
        defn = await _definition(name)
    _check_start(defn, principal, project_id)
    settings = _runtime().settings
    async with _connect() as conn:
        try:
            created = await runs.create_run(
                conn,
                defn,
                settings,
                started_by=principal.username,
                principal_user_id=principal.user_id,
                token_project_ids=principal.token_project_ids,
                project_id=project_id,
                input=input,
                object_id=object_id,
                finding_id=finding_id,
                trigger_type="manual",
                priority=runs.PRIORITY_PERSON,
                parent_run_id=parent_run_id,
                depth=depth,
            )
        except runs.DepthExceeded as e:
            raise HTTPException(status_code=409, detail=str(e)) from e
    logger.info(
        "Agent run queued",
        agent=name,
        run_id=created.run_id,
        user_id=principal.user_id,
        object_id=object_id,
        parent_run_id=parent_run_id,
    )
    return created.run_id


# For those who run the agents and those who edit them
@app.get("/agents/metadata", dependencies=[SeesAgents])
async def get_agents_metadata():
    """The agents (the definitions, and the chatbot), as the Settings page lists them."""
    try:
        async with _connect() as conn:
            defns = await definitions.list_definitions(conn)
        agents = [
            {
                "name": d.display_name,
                "agent_name": d.name,
                "description": d.description,
                "agent_type": "llm_based",
                "has_prompt": True,
                "enabled": d.enabled and not d.paused_reason,
                "builtin": d.builtin,
            }
            for d in defns
        ]
        if not any(d.name == definitions.CHATBOT for d in defns):  # the old chatbot's entry until it is seeded
            agents.append(
                {
                    "name": "chatbot",
                    "agent_name": "chatbot",
                    "description": "Conversational interface for querying Nemesis data via MCP",
                    "agent_type": "llm_based",
                    "has_prompt": True,
                    "enabled": True,
                    "builtin": True,
                }
            )
        return {"agents": agents, "total_count": len(agents), "timestamp": datetime.now(UTC).isoformat()}
    except Exception as e:
        logger.exception(message="Error getting agent metadata")
        return {"agents": [], "total_count": 0, "error": str(e), "timestamp": datetime.now(UTC).isoformat()}


@app.get("/agents/spend-data", dependencies=[Depends(require(Permission.SYSTEM_READ))])
async def get_llm_spend_data():
    """Get LiteLLM spend and token usage data."""
    try:
        # LiteLLM's own database (not Nemesis data), as the database owner: the one connection of this service that is
        # not nemesis_agents' (agents/database.py)
        postgres_connection_url = get_postgres_connection_str()
        # Modify connection URL to connect to litellm database instead of enrichment
        litellm_connection_string = postgres_connection_url.replace("/enrichment", "/litellm")

        conn = await asyncpg.connect(litellm_connection_string)
        try:
            query = """
                SELECT
                    COALESCE(SUM(spend), 0) as total_spend,
                    COALESCE(SUM(total_tokens), 0) as total_tokens,
                    COALESCE(SUM(prompt_tokens), 0) as total_prompt_tokens,
                    COALESCE(SUM(completion_tokens), 0) as total_completion_tokens,
                    COUNT(*) as total_requests
                FROM "LiteLLM_SpendLogs"
            """
            result = await conn.fetchrow(query)
            if result is None:
                raise RuntimeError("No spend data")
            return {
                "total_spend": float(result["total_spend"]),
                "total_tokens": int(result["total_tokens"]),
                "total_prompt_tokens": int(result["total_prompt_tokens"]),
                "total_completion_tokens": int(result["total_completion_tokens"]),
                "total_requests": int(result["total_requests"]),
                "timestamp": datetime.now(UTC).isoformat(),
            }
        finally:
            await conn.close()

    except Exception as e:
        logger.exception(message="Error getting LLM spend data")
        return {
            "total_spend": 0.0,
            "total_tokens": 0,
            "total_prompt_tokens": 0,
            "total_completion_tokens": 0,
            "total_requests": 0,
            "error": str(e),
            "timestamp": datetime.now(UTC).isoformat(),
        }


# --- the control surface (plan §11): definitions, the global pause, runs ---
# Reading needs one of the agents' run permissions or settings:Manage; changing a definition, resuming an agent and the global pause need settings:Manage. A run
# is started, cancelled or re-run with the agent's run_permission and sight of the run (runs.list_runs' rule).


def _problems(error: definitions.DefinitionError) -> JSONResponse:
    """422 for a definition that can't be saved: every problem, in `problems` and in words in `detail`."""
    detail = f"The definition can't be saved: {'; '.join(error.problems)}"
    return JSONResponse({"detail": detail, "problems": error.problems}, status_code=422)


async def _views(conn, names: list[str]) -> list[dict[str, Any]]:
    """The definitions NAMES as the agents page shows them (control.definition_view)."""
    rt = _runtime()
    pause = await limits.global_pause(conn, rt.settings)
    counts = await control.run_counts(conn, names)
    views = []
    for name in names:
        row = await definitions.load_row(conn, name)
        if row is None:
            continue
        try:
            defn = definitions.from_row(row)
        except definitions.DefinitionError as e:
            views.append(control.invalid_definition_view(row, e))
            continue
        view = await control.definition_view(
            conn,
            defn,
            rt.settings,
            pause=pause,
            counts=counts[name],
            dispatch=rt.dispatcher.dispatch_status(name),
            keys=rt.keys,
        )
        found = getattr(rt, "chat", None)  # (a test's stand-in runtime has none)
        if name == definitions.CHATBOT and found is not None:
            # What the Limits tab shows beside the context limit field (the model's info is cached)
            view["effective"]["context_limit"] = await found.context_limit_view(defn)
        views.append(view)
    return views


async def _view(name: str) -> dict[str, Any]:
    async with _connect() as conn:
        views = await _views(conn, [name])
    if not views:
        raise HTTPException(status_code=404, detail=f"No agent named {name}")
    return views[0]


@app.get("/agents/definitions", dependencies=[SeesAgents])
async def list_agent_definitions():
    """Every agent definition, by name, with what is in effect, its status, spend and recent runs."""
    async with _connect() as conn:
        cur = await conn.execute("SELECT name FROM agent_definitions ORDER BY name")
        names = [row[0] for row in await cur.fetchall()]
        views = await _views(conn, names)
    return {"definitions": views, "recent_window_hours": control.RECENT_WINDOW_HOURS}


@app.get("/agents/definitions/{name}", dependencies=[SeesAgents])
async def get_agent_definition(name: str):
    """One definition, as the list shows it (404 when there is none)."""
    return await _view(name)


@app.post("/agents/definitions", status_code=201)
async def create_agent_definition(body: Any = Body(...), principal: Principal = ManagesSettings):
    """Save a new, UI-defined agent (never built-in; only the generic hooks). 422 with every problem; 409 when the
    name is taken or its service account has active API tokens."""
    try:
        defn = control.editor_definition(body)
    except definitions.DefinitionError as e:
        return _problems(e)
    refusal = control.service_account_refusal(principal, None, defn.service_account)
    if refusal is not None:
        raise HTTPException(status_code=403, detail=refusal)
    async with _connect() as conn:
        try:
            await definitions.create(conn, defn, username=principal.username)
        except definitions.DefinitionError as e:
            return _problems(e)
        except (definitions.DefinitionExists, definitions.AccountHasTokens) as e:
            raise HTTPException(status_code=409, detail=str(e)) from e
    logger.info("Agent definition created", agent=defn.name, user_id=principal.user_id)
    return await _view(defn.name)


@app.put("/agents/definitions/{name}")
async def update_agent_definition(name: str, body: Any = Body(...), principal: Principal = ManagesSettings):
    """Save the definition NAME (a built-in one then keeps the edit over its seed). Whether it is built-in and why it is
    paused are kept. 404 when there is none; 422 with every problem; 409 when its service account has active API
    tokens."""
    async with _connect() as conn:
        stored = await definitions.load_row(conn, name)
        if stored is None:
            raise HTTPException(status_code=404, detail=f"No agent named {name}")
        try:
            defn = control.editor_definition(body, name, builtin=stored["builtin"])
        except definitions.DefinitionError as e:
            return _problems(e)
        refusal = control.service_account_refusal(principal, stored["service_account"], defn.service_account)
        if refusal is not None:
            raise HTTPException(status_code=403, detail=refusal)
        try:
            await definitions.update(conn, defn, username=principal.username)
        except definitions.DefinitionError as e:
            return _problems(e)
        except definitions.DefinitionNotFound as e:
            raise HTTPException(status_code=404, detail=f"No agent named {name}") from e
        except definitions.AccountHasTokens as e:
            raise HTTPException(status_code=409, detail=str(e)) from e
    logger.info("Agent definition saved", agent=name, user_id=principal.user_id)
    wakeup.notify()  # enabled again, or a new limit: the worker and dispatcher look now
    return await _view(name)


@app.delete("/agents/definitions/{name}")
async def delete_agent_definition(name: str, principal: Principal = ManagesSettings):
    """Delete a UI-defined agent (its runs keep their snapshots). A built-in agent can't be deleted: disable it, or
    reset it to its default (409)."""
    async with _connect() as conn:
        stored = await definitions.load_row(conn, name)
        if stored is None:
            raise HTTPException(status_code=404, detail=f"No agent named {name}")
        if stored["builtin"]:
            raise HTTPException(
                status_code=409,
                detail=f"{stored['display_name']} is built in and can't be deleted: disable it, or reset it to its default",
            )
        await definitions.delete(conn, name)
    logger.info("Agent definition deleted", agent=name, user_id=principal.user_id)
    return {"deleted": name}


@app.post("/agents/definitions/{name}/reset")
async def reset_agent_definition(name: str, principal: Principal = ManagesSettings):
    """Restore a built-in agent to its seed and mark it unedited (updated_by null), so it follows the seed again. Why it
    is paused is kept (resume clears it). 404 when there is no such agent; 409 for one that isn't built in."""
    rt = _runtime()
    async with _connect() as conn:
        stored = await definitions.load_row(conn, name)
        if stored is not None and not stored["builtin"]:
            raise HTTPException(
                status_code=409, detail=f"{name} is not a built-in agent: there is no default to reset to"
            )
        if stored is None and not any(seed.name == name for seed in rt.seeds):
            raise HTTPException(status_code=404, detail=f"No agent named {name}")
        await definitions.reset_to_default(conn, name, rt.seeds)
    logger.info("Agent definition reset to its default", agent=name, user_id=principal.user_id)
    wakeup.notify()
    return await _view(name)


@app.post("/agents/definitions/{name}/resume")
async def resume_agent(name: str, principal: Principal = ManagesSettings):
    """Clear the agent's pause (the breaker's or a spent budget's); its count of failed runs starts again from now.
    `resumed` says whether it was paused. 404 when there is no such agent."""
    async with _connect() as conn:
        if await definitions.load_row(conn, name) is None:
            raise HTTPException(status_code=404, detail=f"No agent named {name}")
        resumed = await limits.resume(conn, name)
    if resumed:
        logger.info("Agent resumed", agent=name, user_id=principal.user_id)
        wakeup.notify()
    return {**(await _view(name)), "resumed": resumed}


class PauseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    paused: bool
    reason: str | None = Field(default=None, max_length=1000)


def _pause_answer(pause: limits.GlobalPause) -> dict[str, Any]:
    return {
        "paused": pause.paused,
        "reason": pause.describe(),
        "setting": pause.setting,
        "switch": {
            "paused": pause.switch,
            "reason": pause.reason,
            "updated_by": pause.updated_by,
            "updated_at": pause.updated_at.isoformat() if pause.updated_at else None,
        },
    }


@app.get("/agents/pause", dependencies=[SeesAgents])
async def get_global_pause():
    """The global pause: on while the AGENTS_PAUSED setting or the switch is (either one pauses every agent)."""
    async with _connect() as conn:
        return _pause_answer(await limits.global_pause(conn, _runtime().settings))


@app.put("/agents/pause")
async def set_global_pause(request: PauseRequest, principal: Principal = ManagesSettings):
    """Switch the global pause on or off, for every replica. Queued runs wait while it is on. Switching it off doesn't
    lift AGENTS_PAUSED: while that is set, every agent stays paused."""
    async with _connect() as conn:
        pause = await limits.set_global_pause(
            conn, _runtime().settings, paused=request.paused, reason=request.reason, username=principal.username
        )
    logger.warning("Global agent pause switched", paused=request.paused, user_id=principal.user_id)
    if not pause.paused:
        wakeup.notify()
    return _pause_answer(pause)


class StartRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    input: dict[str, Any] = Field(default_factory=dict)
    # Wait up to this long for the run to end, and answer with its output if it did
    wait_seconds: float | None = Field(default=None, ge=0, le=control.MAX_WAIT_SECONDS)


async def _wait_for(run_id: UUID, principal: Principal, seconds: float) -> dict[str, Any]:
    """The start answer once the run ends, or as it stands after SECONDS."""
    deadline = time.monotonic() + seconds
    while True:
        async with _connect() as conn:
            row = await runs.get_run(conn, principal, run_id)
        if row is None or control.run_done(row["status"]) or time.monotonic() >= deadline:
            return control.start_answer(run_id, row)
        await asyncio.sleep(control.WAIT_POLL_SECONDS)


# Sent by web-api when it starts a run_agent write a person approved: the action's id. The run that asked for it may
# have ended since. The header is not trusted: it counts only when the database shows that action approved and running
# now, for this agent, asked for by this user through this run in this project (runs.approved_run_agent_action);
# otherwise it is ignored, and the parent must be running as for any start. It relaxes nothing but that one check
APPROVED_ACTION_HEADER = "X-Nemesis-Approved-Action"
_ACTION_ID_MAX = 2**63 - 1  # bigint


def _action_id(header: str | None) -> int | None:
    if header is None or not header.isascii() or not header.isdigit():
        return None
    value = int(header)
    return value if 0 < value <= _ACTION_ID_MAX else None


async def _parent(principal: Principal, project_id: UUID, agent: str, approved: str | None) -> tuple[UUID | None, int]:
    """The run that launches this one, and the new run's depth: (None, 0) for a person's start. A run launches another
    through web-api's run_agent tool, with a delegated token that names it (Principal.agent_run_id, from the token's
    row, never from the request): that run must exist, act as the same user, work in PROJECT_ID, be running (unless
    APPROVED names an approved run_agent action of that run, user, project and AGENT that web-api is running) and be
    less deep than AGENT_MAX_DEPTH (control.parent_refusal: 403 or 409)."""
    if principal.agent_run_id is None:
        return None, 0
    action_id = _action_id(approved)
    async with _connect() as conn:
        parent = await runs.parent_of(conn, principal.agent_run_id)
        verified = (
            parent is not None
            and action_id is not None
            and await runs.approved_run_agent_action(
                conn,
                action_id,
                parent_run_id=principal.agent_run_id,
                requester=principal.user_id,
                project_id=project_id,
                agent=agent,
            )
        )
    if action_id is not None and not verified:
        logger.warning(
            "Approved-action header not matched by an approved run_agent action; ignored",
            action_id=action_id,
            parent_run_id=principal.agent_run_id,
            user_id=principal.user_id,
        )
    refusal = control.parent_refusal(
        parent,
        principal,
        project_id,
        max_depth=_runtime().settings.agent_max_depth,
        may_have_ended=verified,
    )
    if refusal is not None or parent is None:
        reason = refusal or control.Refusal(403, "The agent run that asked for this run no longer exists.")
        logger.info(
            "Agent run launch refused",
            parent_run_id=principal.agent_run_id,
            status=reason.status_code,
            user_id=principal.user_id,
        )
        raise HTTPException(status_code=reason.status_code, detail=reason.detail)
    return parent["id"], parent["depth"] + 1


# web-api checks that the caller may run some agent; the agent's own run_permission (and the permissions its writes
# need) are checked here, where the definition is, in the project the run works in
@app.post("/agents/{name}/runs", status_code=201)
async def start_agent_run(name: str, request: StartRunRequest, http: Request, principal: Principal = RunsAgents):
    """Start a run of agent NAME acting as the caller, with the input its input_kind takes. With wait_seconds (at most
    60), wait for it to end and answer with its output; otherwise, or when it is still going, with its run_id.

    Started by an agent run (web-api's run_agent tool, with a delegated token naming that run): the new run's parent is
    that run and its depth one more (_parent), so agents can't launch agents without bound."""
    defn = await _definition(name)
    run_input, project_id = await _run_target(defn, request.input, principal)
    parent_run_id, depth = await _parent(principal, project_id, defn.name, http.headers.get(APPROVED_ACTION_HEADER))
    run_id = await start_run(
        name,
        principal,
        input=run_input.input,
        project_id=project_id,
        object_id=run_input.object_id,
        finding_id=run_input.finding_id,
        defn=defn,
        parent_run_id=parent_run_id,
        depth=depth,
    )
    if request.wait_seconds:
        return await _wait_for(run_id, principal, request.wait_seconds)
    return {"run_id": str(run_id), "status": runs.QUEUED, "done": False}


# --- test runs and the file trigger's preview (the agent editor, settings:Manage) ---


class DraftRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    definition: dict[str, Any]  # the draft, as the editor would save it (saved or not)
    input: dict[str, Any] = Field(default_factory=dict)  # what its input_kind takes, as for a start
    # The project to work in when the input names no file or finding (default: the working project); with a file or
    # finding, it must be that item's project
    project: UUID | None = None
    wait_seconds: float | None = Field(default=None, ge=0, le=control.MAX_WAIT_SECONDS)


async def _draft(body: dict[str, Any]) -> definitions.AgentDefinition | JSONResponse:
    """BODY (an editor's draft) checked as saving it would be: as a built-in one when the stored row of its name is
    built in, else as a UI-defined one. The 422 answer with every problem otherwise."""
    name = body.get("name")
    builtin = False
    if isinstance(name, str) and re.fullmatch(definitions.NAME_PATTERN, name):
        async with _connect() as conn:
            stored = await definitions.load_row(conn, name)
        builtin = bool(stored and stored["builtin"])
    try:
        return control.editor_definition(body, builtin=builtin)
    except definitions.DefinitionError as e:
        return _problems(e)


async def _test_run_target(
    defn: definitions.AgentDefinition, raw: Any, project: UUID | None, principal: Principal
) -> tuple[control.RunInput, UUID]:
    """_run_target for a test run: PROJECT, when given, is the project to work in (404 unless the caller reaches it)
    and must be the project of the file or finding the input names (422)."""
    if project is not None and not principal.reaches(project):
        raise HTTPException(status_code=404, detail=f"Project {project} not found")
    if project is None:
        return await _run_target(defn, raw, principal)
    try:
        run_input = control.parse_run_input(defn, raw, _max_text_bytes())
    except control.RunInputError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e
    if run_input.object_id is None and run_input.finding_id is None:
        return run_input, project
    run_input, item_project = await _run_target(defn, raw, principal)
    if item_project != project:
        raise HTTPException(status_code=422, detail="The input's file or finding is in another project than `project`")
    return run_input, project


@app.post("/agents/test-runs", status_code=201)
async def start_test_run(request: DraftRunRequest, principal: Principal = ManagesSettings):
    """Run an editor's draft definition once (saved or not; it is not saved), acting as the caller, as the agent
    would run except that no write runs without a person's approval: each write tool of its allowlist and of its output
    handler keeps the draft's policy, `auto` becoming `approve` (`deny` stays: not offered, refused).
    The run is an ordinary agent_runs row: trigger_type `test`, the draft (with those policies) as its snapshot, under
    the draft's name, one attempt, the draft's limits. It counts toward no trigger's dedupe, no hourly allowance and
    no breaker; its spend is recorded under the draft's name.

    Needs settings:Manage, and in the run's project what a start of the draft needs: its run_permission and the
    permissions its output handler's writes need (403, naming them), the AI assistants switched on (403), and
    files:View or findings:View to open the file or finding the input names (404 otherwise, as for a start). 422 with
    every problem for a draft that couldn't be saved, or for an input its input_kind doesn't take; 409 while every
    agent is paused. With wait_seconds (at most 60), the answer waits for the run to end and carries its output."""
    draft = await _draft(request.definition)
    if isinstance(draft, JSONResponse):
        return draft
    if draft.name == definitions.CHATBOT:
        raise HTTPException(status_code=409, detail=CHATBOT_ONLY_IN_CHAT)
    run_input, project_id = await _test_run_target(draft, request.input, request.project, principal)
    refusal = control.run_refusal(draft, principal, project_id)
    if refusal is not None:
        raise HTTPException(status_code=403, detail=refusal)
    rt = _runtime()
    async with _connect() as conn:
        if not await switched_on_psycopg(conn, ASSISTANTS.name, project_id):
            raise HTTPException(status_code=403, detail="The AI assistants are switched off in the project")
        paused = (await limits.global_pause(conn, rt.settings)).describe()
        if paused is not None:
            raise HTTPException(status_code=409, detail=paused)
        snapshot = definitions.for_test_run(draft)
        created = await runs.create_run(
            conn,
            snapshot,
            rt.settings,
            started_by=principal.username,
            principal_user_id=principal.user_id,
            token_project_ids=principal.token_project_ids,
            project_id=project_id,
            input=run_input.input,
            object_id=run_input.object_id,
            finding_id=run_input.finding_id,
            trigger_type=runs.TEST,
            priority=runs.PRIORITY_PERSON,
            max_attempts=1,
        )
    logger.info("Agent test run queued", agent=draft.name, run_id=created.run_id, user_id=principal.user_id)
    answer: dict[str, Any] = {
        "run_id": str(created.run_id),
        "status": runs.QUEUED,
        "done": False,
        "agent_name": draft.name,
        "trigger_type": runs.TEST,
        "project_id": str(project_id),
        "write_policy": dict(snapshot.write_policy),
    }
    if request.wait_seconds:
        answer.update(await _wait_for(created.run_id, principal, request.wait_seconds))
    return answer


class FileTriggerPreviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    trigger: dict[str, Any]  # a file trigger: mime_types, extensions, tags, has_findings (type optional)
    agent: str | None = Field(default=None, max_length=64)  # the agent's name: its own findings don't count


@app.post("/agents/file-trigger-preview")
@any_project
async def file_trigger_preview(request: FileTriggerPreviewRequest, principal: Principal = ManagesSettings):
    """How many files a file trigger would have matched: those that arrived in the last 24 hours and 7 days and whose
    enrichment has finished, in every project the request reaches where the caller holds files:View (web-api's token
    for the call is limited to the caller's active project when one is selected; none is required). The trigger's runs act as its service account, so the projects it reaches can
    differ. 422 with every problem for a trigger that couldn't be saved (at least one of mime_types, extensions and
    tags)."""
    try:
        trigger = definitions.FileTrigger.model_validate({"type": "file", **request.trigger})
    except ValidationError as e:
        problems = [f"trigger.{'.'.join(str(p) for p in err['loc'])}: {err['msg']}" for err in e.errors()]
        return _problems(definitions.DefinitionError(problems))
    problems = definitions.file_trigger_problems(trigger)
    if problems:
        return _problems(definitions.DefinitionError(problems))
    projects = list(principal.projects_with(Permission.FILES_VIEW))
    async with _connect() as conn:
        last_day, last_week = await dispatcher.preview_file_trigger(conn, trigger, projects, request.agent)
    return {
        "last_24h": last_day,
        "last_7d": last_week,
        "projects": len(projects),
        "trigger": trigger.model_dump(mode="json"),
    }


@app.get("/agents/available")
async def list_available_agents(principal: Principal = RunsAgents):
    """The enabled agents a run can be started of (web-api's `agents` reference topic for run_agent): each one's name,
    description, the input it takes, its run_permission, whether it is paused, the projects the caller may start it in,
    and for the project the caller works in (the active project, or the one project its token reaches) whether they
    may start it there and why not. Definitions that no longer parse are left out."""
    working = principal.active_project_id
    if working is None and principal.token_project_ids is not None and len(principal.token_project_ids) == 1:
        working = principal.token_project_ids[0]
    agents_found = []
    async with _connect() as conn:
        cur = await conn.execute("SELECT name FROM agent_definitions WHERE enabled ORDER BY name")
        for (agent_name,) in await cur.fetchall():
            row = await definitions.load_row(conn, agent_name)
            if row is None:
                continue
            try:
                defn = definitions.from_row(row)
            except definitions.DefinitionError:
                continue
            if defn.name == definitions.CHATBOT:
                continue  # it runs only from a chat
            agents_found.append(control.available_view(defn, principal, working))
    return {"agents": agents_found, "working_project_id": str(working) if working else None}


@app.get("/agent-runs")
async def list_agent_runs(
    principal: Principal = RunsAgents,
    agent: str | None = Query(default=None, max_length=64),
    status: str | None = Query(default=None, max_length=16),
    object_id: UUID | None = None,
    finding_id: int | None = Query(default=None, ge=1),
    batch_id: UUID | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    """The runs the caller may see (those of the agents they may run, in the projects where they may run them, within
    their token's limit and active project), newest first, without their snapshot, input, output and tool calls."""
    if status is not None and status not in runs.STATUSES:
        raise HTTPException(status_code=422, detail=f"status must be one of {', '.join(sorted(runs.STATUSES))}")
    async with _connect() as conn:
        rows = await runs.list_runs(
            conn,
            principal,
            agent=agent,
            status=status,
            object_id=object_id,
            finding_id=finding_id,
            batch_id=batch_id,
            limit=limit + 1,
            offset=offset,
        )
    return {
        "runs": [control.run_summary(row) for row in rows[:limit]],
        "limit": limit,
        "offset": offset,
        "has_more": len(rows) > limit,
    }


@app.get("/agent-runs/{run_id}")
async def get_agent_run(run_id: UUID, principal: Principal = RunsAgents):
    """One run in full; 404 when there is none or the caller may not see it (the same answer)."""
    async with _connect() as conn:
        row = await runs.get_run(conn, principal, run_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Run {run_id} not found")
    return row


async def _seen_run(conn, run_id: UUID, principal: Principal) -> dict[str, Any]:
    row = await runs.get_run(conn, principal, run_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Run {run_id} not found")
    return row


# As for a start, the run's agent's run_permission is checked here, in the run's project
@app.post("/agent-runs/{run_id}/cancel")
async def cancel_agent_run(run_id: UUID, principal: Principal = RunsAgents):
    """Cancel a queued or running run the caller can see, with its agent's run_permission. 404 when it can't be seen;
    409 when it has already ended."""
    async with _connect() as conn:
        row = await _seen_run(conn, run_id, principal)
        # A test run's agent is its draft (its snapshot), not the stored definition of the same name
        defn = None if row["trigger_type"] == runs.TEST else await definitions.load(conn, row["agent_name"])
        permission = defn.run_permission if defn else row["definition_snapshot"].get("run_permission")
        if not control.may_cancel(principal, row["project_id"], permission):
            raise HTTPException(
                status_code=403,
                detail=f"Cancelling a {row['agent_name']} run needs {permission}. Missing permission: {permission}",
            )
        was = await runs.cancel_run(conn, run_id, principal)
    if was is None:
        raise HTTPException(status_code=409, detail=f"Run {run_id} has already ended ({row['status']})")
    logger.info("Agent run cancelled", run_id=run_id, agent=row["agent_name"], user_id=principal.user_id)
    await hooks.on_cancelled([hooks.CancelledRun.from_row(row)], _connect)  # e.g. triage hands its alert back
    return {"run_id": str(run_id), "status": runs.CANCELLED, "was": was}


@app.post("/agent-runs/{run_id}/rerun", status_code=201)
async def rerun_agent_run(run_id: UUID, principal: Principal = RunsAgents):
    """Start a run the caller can see again, as a new run with the same input, file, finding and project, acting as the
    caller (the re-runner) with the agent's current definition. Checked as a start: the agent's run_permission and the
    permissions its writes need (403), not disabled or paused (409). 404 when the run can't be seen or its agent is
    gone; 409 for a test run (it ran an editor's draft)."""
    async with _connect() as conn:
        row = await _seen_run(conn, run_id, principal)
    if row["trigger_type"] == runs.TEST:
        raise HTTPException(
            status_code=409, detail="A test run is not re-run: start a new test run from the agent's editor"
        )
    if row["trigger_type"] == runs.CHAT:
        raise HTTPException(status_code=409, detail="A chat turn is not re-run: send the message again in its chat")
    defn = await _definition(row["agent_name"])
    _check_start(defn, principal, row["project_id"])
    async with _connect() as conn:
        try:
            created = await runs.rerun(conn, run_id, principal, _runtime().settings)
        except definitions.DefinitionNotFound as e:
            raise HTTPException(status_code=404, detail=f"No agent named {row['agent_name']}") from e
        except runs.NotRerunnable as e:
            raise HTTPException(status_code=409, detail=str(e)) from e
    if created is None:
        raise HTTPException(status_code=404, detail=f"Run {run_id} not found")
    logger.info("Agent run re-run", run_id=created.run_id, rerun_of=run_id, agent=defn.name, user_id=principal.user_id)
    return {"run_id": str(created.run_id), "rerun_of": str(run_id), "status": runs.QUEUED, "done": False}


# --- batches (plan §7.1): many runs of one agent, as the starter, in the project they work in ---


class BatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    selection: dict[str, Any] = Field(default_factory=dict)  # batches.FileSelection or FindingSelection
    input: dict[str, Any] = Field(default_factory=dict)  # what every run's input holds besides its item
    rerun: bool = False  # also the items this agent already succeeded on
    dry_run: bool = False  # only say what it would do


async def _model_price(model: str) -> batches.Price:
    """MODEL's dearest token price from LiteLLM, or why it is unknown (tests replace this)."""
    return await batches.model_price(model, load_settings(LlmSettings))


# The agent's run_permission and the permissions its writes need are checked here, in the batch's project
@app.post("/agents/{name}/batches", status_code=201)
async def create_agent_batch(name: str, request: BatchRequest, principal: Principal = RunsAgents):
    """Run agent NAME on every file or finding of the project the caller works in (working_project) that the selection matches, acting as
    the caller. With dry_run: how many match, are skipped (already succeeded, unless rerun) and would run, whether
    that is over AGENT_MAX_BATCH_SIZE, and the worst-case spend; nothing is created. Without: the batch and its
    queued runs (201). 422 for an agent that can't be batched, a bad selection, no project to work in, too many items
    or nothing to run; 403 without the agent's permissions in the project, or without the permission that opens its
    items there (files:View, findings:View); 409 while the agent is disabled or paused."""
    defn = await _definition(name)
    try:
        selection = batches.parse_selection(defn, request.selection)
        extras = control.extra_input(defn, request.input)
    except (batches.SelectionError, control.RunInputError) as e:
        raise HTTPException(status_code=422, detail=str(e)) from e
    project_id = working_project(principal, Permission(defn.run_permission))
    _check_start(defn, principal, project_id)
    opens = Permission.FILES_VIEW if isinstance(selection, batches.FileSelection) else Permission.FINDINGS_VIEW
    if not principal.has_in(project_id, opens):
        raise HTTPException(status_code=403, detail=f"Missing permission: {opens.value}")
    settings = _runtime().settings
    async with _connect() as conn:
        if request.dry_run:
            plan = await batches.preview(conn, defn, settings, project_id, selection, rerun=request.rerun)
            price = await _model_price(defn.model) if plan.would_create else batches.Price(0.0)
            answer = {
                "agent": defn.name,
                "project_id": str(project_id),
                "dry_run": True,
                **plan.as_dict(),
                "worst_case": batches.worst_case(defn, settings, plan, price),
            }
            return JSONResponse(answer, status_code=200)
        try:
            created = await batches.create(
                conn, defn, settings, principal, project_id, selection, input=extras, rerun=request.rerun
            )
        except batches.BatchRefused as e:
            return JSONResponse({"detail": str(e), **e.plan.as_dict()}, status_code=422)
    logger.info(
        "Agent batch created", agent=name, batch_id=created.batch_id, runs=created.total, user_id=principal.user_id
    )
    return {
        "batch_id": str(created.batch_id),
        "agent": defn.name,
        "project_id": str(project_id),
        "total": created.total,
        "status": batches.RUNNING,
        **created.plan.as_dict(),
    }


@app.get("/agent-batches")
async def list_agent_batches(
    principal: Principal = RunsAgents,
    agent: str | None = Query(default=None, max_length=64),
    status: str | None = Query(default=None, max_length=16),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    """The batches the caller may see (in the projects where they may run agents, within their token's limit and
    active project), newest first, with their status and their runs counted by status."""
    if status is not None and status not in batches.STATUSES:
        raise HTTPException(status_code=422, detail=f"status must be one of {', '.join(sorted(batches.STATUSES))}")
    async with _connect() as conn:
        pause = (await limits.global_pause(conn, _runtime().settings)).describe()
        rows = await batches.list_batches(
            conn, principal, global_pause=pause, agent=agent, status=status, limit=limit + 1, offset=offset
        )
    return {"batches": rows[:limit], "limit": limit, "offset": offset, "has_more": len(rows) > limit}


@app.get("/agent-batches/{batch_id}")
async def get_agent_batch(batch_id: UUID, principal: Principal = RunsAgents):
    """One batch: its status, its runs counted by status and its first failed runs (run id, error kind, error). 404
    when there is none or the caller may not see it (the same answer)."""
    async with _connect() as conn:
        pause = (await limits.global_pause(conn, _runtime().settings)).describe()
        batch = await batches.get_batch(conn, principal, batch_id, global_pause=pause)
    if batch is None:
        raise HTTPException(status_code=404, detail=f"Batch {batch_id} not found")
    return batch


# As for a run, the batch's agent's run_permission is checked here, in the batch's project
@app.post("/agent-batches/{batch_id}/cancel")
async def cancel_agent_batch(batch_id: UUID, principal: Principal = RunsAgents):
    """Cancel a batch the caller can see, with its agent's run_permission: its queued runs are cancelled and its
    running ones finish. 404 when it can't be seen; 409 when it was cancelled or has completed."""
    async with _connect() as conn:
        pause = (await limits.global_pause(conn, _runtime().settings)).describe()
        batch = await batches.get_batch(conn, principal, batch_id, global_pause=pause)
        if batch is None:
            raise HTTPException(status_code=404, detail=f"Batch {batch_id} not found")
        defn = await definitions.load(conn, batch["agent_name"])
        permission = defn.run_permission if defn else await batches.run_permission(conn, batch_id)
        if not control.may_cancel(principal, batch["project_id"], permission):
            raise HTTPException(
                status_code=403,
                detail=f"Cancelling a {batch['agent_name']} batch needs {permission}. Missing permission: {permission}",
            )
        try:
            result = await batches.cancel(conn, principal, batch_id)
        except batches.AlreadyEnded as e:
            raise HTTPException(status_code=409, detail=str(e)) from e
    if result is None:
        raise HTTPException(status_code=404, detail=f"Batch {batch_id} not found")
    counts = {"cancelled_runs": len(result.cancelled), "still_running": result.still_running}
    logger.info(
        "Agent batch cancelled",
        batch_id=batch_id,
        agent=batch["agent_name"],
        user_id=principal.user_id,
        cancelled_runs=counts["cancelled_runs"],
        still_running=counts["still_running"],
    )
    await hooks.on_cancelled(result.cancelled, _connect)
    return {"batch_id": str(batch_id), "status": batches.CANCELLED, **counts}


# The routes that start the file agents keep their old answer ({success, run_id, message}); the run's ID is now an
# agent_runs row, which the run routes (step 4b) report on


@app.post("/agents/text_summarizer")
async def run_text_summarizer(request: dict, principal: Principal = RunsAgents):
    """Summarize a file's text (queued; answers at once)."""
    object_id, project_id = await requested_file(request, principal)
    run_id = await start_run(TEXT_SUMMARIZER, principal, input={}, project_id=project_id, object_id=object_id)
    return {"success": True, "run_id": str(run_id), "message": "Text summarization started in background"}


@app.post("/agents/llm_credential_analysis")
async def run_credential_analysis(request: dict, principal: Principal = RunsAgents):
    """Look for credentials in a file's text (queued; answers at once)."""
    object_id, project_id = await requested_file(request, principal)
    run_id = await start_run(CREDENTIAL_ANALYZER, principal, input={}, project_id=project_id, object_id=object_id)
    return {"success": True, "run_id": str(run_id), "message": "Credential analysis started in background"}


@app.post("/agents/translate")
async def run_translation(request: dict, principal: Principal = RunsAgents):
    """Translate a file's text (queued; answers at once)."""
    object_id, project_id = await requested_file(request, principal)
    target_language = request.get("target_language") or "English"
    if not isinstance(target_language, str) or len(target_language) > 100:
        raise HTTPException(status_code=422, detail="target_language must be a language's name")
    run_id = await start_run(
        TRANSLATOR,
        principal,
        input={"target_language": target_language},
        project_id=project_id,
        object_id=object_id,
    )
    return {
        "success": True,
        "run_id": str(run_id),
        "message": f"Translation to {target_language} started in background",
    }


def report_answer(run: dict[str, Any]) -> dict[str, Any]:
    """A finished report run as the report route answered before: the synthesis and its token count, or the error."""
    if run["status"] == runs.SUCCEEDED and isinstance(run.get("output"), dict):
        out = run["output"]
        return {
            "success": True,
            "run_id": str(run["id"]),
            "risk_level": out.get("risk_level"),
            "executive_summary": out.get("executive_summary"),
            "critical_findings": out.get("critical_findings", []),
            "credential_exposure": out.get("credential_exposure"),
            "sensitive_data_exposure": out.get("sensitive_data_exposure"),
            "attack_surface": out.get("attack_surface"),
            "full_report_markdown": out.get("full_report_markdown"),
            "token_usage": (run.get("usage") or {}).get("total_tokens"),
        }
    error = run.get("error") or f"The report run ended {run['status']}"
    return {"success": False, "run_id": str(run["id"]), "error": error}


# The report's data comes in the request: web-api gathered it as the caller, from the project the caller works in
@app.post("/agents/report_generator")
async def run_report_generator(request: dict, principal: Principal = Depends(require(Permission.REPORTS_GENERATE))):
    """Synthesize a risk report in the caller's working project: queue the run and wait for it (up to
    REPORT_WAIT_SECONDS)."""
    report_data = request.get("report_data")
    if not report_data or not isinstance(report_data, dict):
        return {"success": False, "error": "report_data is required"}
    run_input = {
        "report_data": report_data,
        "report_type": request.get("report_type", "source"),
        "source_name": request.get("source_name", "Unknown"),
        "max_tokens": request.get("max_tokens", 150000),
    }
    project_id = working_project(principal, Permission.REPORTS_GENERATE)
    run_id = await start_run(REPORT_SYNTHESIZER, principal, input=run_input, project_id=project_id)
    deadline = time.monotonic() + REPORT_WAIT_SECONDS
    while True:
        async with _connect() as conn:
            run = await runs.get_run(conn, principal, run_id)
        if run is None:
            return {"success": False, "run_id": str(run_id), "error": "The report run is gone"}
        if run["status"] in runs.FINAL_STATUSES or run["status"] == "cancelled":
            return report_answer(run)
        if time.monotonic() >= deadline:
            return {
                "success": False,
                "run_id": str(run_id),
                "error": f"The report is still being written (run {run_id}, {run['status']})",
            }
        await asyncio.sleep(REPORT_POLL_SECONDS)


def _connectors_off(project_ids: list[UUID]) -> bool:
    """Whether the chatbot must leave the user's connectors out: no project to read, or one of PROJECT_IDS has its
    connectors switched off (common.workspaces.CONNECTORS). Unknown counts as off."""
    if not project_ids:
        return True
    try:
        with psycopg.connect(agents_connection_str()) as conn:
            return bool(tool_off_in(conn, CONNECTORS.name, project_ids))
    except Exception as e:
        logger.warning("Could not read the connectors switch: leaving connectors out", error=type(e).__name__)
        return True


@app.post("/agents/chatbot/stream")
async def chatbot_stream_endpoint(request: dict, principal: Principal = Depends(require(Permission.ASSISTANTS_CHAT))):
    """Stream chatbot responses for interactive querying. Its data tools read as the caller (chatbot_stream), so it
    answers only from what the caller may read, in the projects where they may chat."""
    try:
        from agents.tasks.chatbot import ChatbotRequest, chatbot_stream

        # Parse and validate request
        chatbot_request = ChatbotRequest(**request)

        # Its tools read only the projects where the caller may chat: those where the AI assistants are on (an
        # assistants permission counts only there). Without an active project the caller's other projects stay out.
        chatting = replace(principal, token_project_ids=principal.projects_with(Permission.ASSISTANTS_CHAT))
        # The user's connectors only where every project read has its connectors switched on (web-api checks too)
        if chatbot_request.connections and await asyncio.to_thread(
            _connectors_off, list(chatting.token_project_ids or ())
        ):
            chatbot_request.connections = []
        return await chatbot_stream(chatbot_request, chatting)

    except Exception as e:
        logger.exception(message="Error in chatbot streaming")
        return {"success": False, "error": str(e)}


# --- the chat (plan §10, docs/chatbot.md "Chat API"): a user's own chats, each in one project, a run per turn ---

Chats = Depends(require(Permission.ASSISTANTS_CHAT))


def _chat() -> chat_turn.Chat:
    found = _runtime().chat
    if found is None:
        raise HTTPException(status_code=503, detail="The chat is not running")
    return found


def _refused(e: chat_turn.ChatRefused) -> JSONResponse:
    """A refused chat request: its status, with the code a client acts on (context_full, busy, ...)."""
    return JSONResponse(status_code=e.status, content={"detail": e.message, "code": e.code})


class NewChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    context: dict[str, Any] | None = None  # {"kind": "file" | "finding", "id": ...}: the page it was opened from
    from_session: UUID | None = None  # start from a summary of this chat of the caller's


class ChatMessageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    message: str = Field(min_length=1, max_length=chat.MAX_MESSAGE_CHARS)
    # The caller's connector connections, from web-api (_chat_connections): used only where the chat's project has
    # its Connectors switch on and the chat has not withheld them
    connections: list[Connection] = Field(default_factory=list)


async def _session_answer(found: chat_turn.Chat, session: chat.Session, *, with_messages: bool) -> dict[str, Any]:
    async with _connect() as conn:
        defn = await definitions.load(conn, definitions.CHATBOT)
    answer = session.view()
    answer["max_context_tokens"] = (
        await found.max_context_tokens(defn) if defn is not None else found.default_context_tokens()
    )
    answer["context_full"] = session.last_context_tokens >= answer["max_context_tokens"]
    if with_messages:
        async with _connect() as conn:
            answer["messages"] = await chat.messages(conn, session.user_id, session.id)
    return answer


@app.post("/chat/sessions", status_code=201)
async def create_chat_session(request: NewChatRequest, principal: Principal = Chats):
    """A new chat of the caller in the project they work in (or, without one, the one project where they may chat),
    opened from a page (context) or from a summary of another of their chats (from_session: one model request, a run
    of the chatbot)."""
    found = _chat()
    project_id = working_project(principal, Permission.ASSISTANTS_CHAT)
    try:
        session = await found.create_session(
            principal, project_id, context=request.context, from_session=request.from_session
        )
    except chat_turn.ChatRefused as e:
        return _refused(e)
    logger.info("Chat created", session_id=session.id, user_id=principal.user_id, project_id=project_id)
    return await _session_answer(found, session, with_messages=False)


@app.get("/chat/sessions")
async def list_chat_sessions(
    principal: Principal = Chats,
    limit: int = Query(50, ge=1, le=chat.MAX_SESSIONS_LISTED),
    offset: int = Query(0, ge=0),
):
    """The caller's chats in the projects where they may chat in this request, the most recently used first."""
    projects = chat_turn.Chat.chat_projects(principal)
    async with _connect() as conn:
        sessions = await chat.list_sessions(conn, principal.user_id, projects, limit=limit, offset=offset)
    return {"sessions": [s.view() for s in sessions], "limit": limit, "offset": offset}


@app.get("/chat/sessions/{session_id}")
async def get_chat_session(session_id: UUID, principal: Principal = Chats):
    """One of the caller's chats with its turns, totals, size limit and whether its connectors are withheld; 404 for
    any other (another user's included)."""
    found = _chat()
    try:
        session = await found.session_of(principal, session_id)
    except chat_turn.ChatRefused as e:
        return _refused(e)
    return await _session_answer(found, session, with_messages=True)


@app.delete("/chat/sessions/{session_id}")
async def delete_chat_session(session_id: UUID, principal: Principal = Chats):
    """Delete one of the caller's chats, with its turns and their runs; 409 while a turn of it is running."""
    found = _chat()
    try:
        await found.session_of(principal, session_id)
    except chat_turn.ChatRefused as e:
        return _refused(e)
    async with _connect() as conn:
        deleted = await chat.delete_session(conn, principal.user_id, session_id)
    if deleted is None:
        return _refused(chat_turn.ChatRefused(409, "turn_in_progress", "A turn of this chat is still running"))
    if not deleted:
        return _refused(chat_turn.not_found(session_id))
    logger.info("Chat deleted", session_id=session_id, user_id=principal.user_id)
    return {"deleted": True, "id": str(session_id)}


async def _events(queue: "asyncio.Queue[str | None]"):
    while True:
        try:
            item = await asyncio.wait_for(queue.get(), timeout=chat_turn.KEEPALIVE_SECONDS)
        except TimeoutError:
            yield ": keepalive\n\n"
            continue
        if item is None:
            return
        yield item


@app.post("/chat/sessions/{session_id}/messages")
async def send_chat_message(session_id: UUID, request: ChatMessageRequest, principal: Principal = Chats):
    """Answer a message in one of the caller's chats, streamed as server-sent events (docs/chatbot.md "Chat API").
    Refused before any stream (JSON {detail, code}): 404 not_found, 409 context_full / turn_in_progress /
    unavailable / budget_exceeded, 429 busy, 422 invalid."""
    found = _chat()
    connections = list(request.connections)
    try:
        turn = await found.prepare_turn(principal, session_id, request.message, connections)
    except chat_turn.ChatRefused as e:
        return _refused(e)
    queue = found.start(turn)
    return StreamingResponse(
        _events(queue),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# --- pub/sub: each event only wakes the dispatcher, which reads what to do from Postgres ---


@dapr_app.subscribe(pubsub=AGENTS_PUBSUB, topic=ALERTING_FINDING_ALERT_TOPIC)
@internal
async def on_finding_alert(_event: dict | None = None):
    """A new finding: the finding-validator's trigger looks for untriaged findings now."""
    if runtime is not None:
        await runtime.dispatcher.on_finding_alert()
    return {"status": "SUCCESS"}


@dapr_app.subscribe(pubsub=AGENTS_PUBSUB, topic=WORKFLOW_MONITOR_COMPLETED_TOPIC)
@internal
async def on_workflow_completed(_event: dict | None = None):
    """A file's enrichment finished: file triggers look now."""
    if runtime is not None:
        await runtime.dispatcher.on_workflow_completed()
    return {"status": "SUCCESS"}


@dapr_app.subscribe(pubsub=MCP_PUBSUB, topic=MCP_ACTION_DECIDED_TOPIC)
@internal
async def on_mcp_action_decided(_event: dict | None = None):
    """An MCP action reached its end: action triggers look now."""
    if runtime is not None:
        await runtime.dispatcher.on_mcp_action_decided()
    return {"status": "SUCCESS"}


@app.api_route("/healthz", methods=["GET", "HEAD"])
@public
async def health_check():
    """200 only while runs will happen: the run worker is running and Postgres answers. Alerting reads a 200 as "LLM
    triage is on" (it then holds alerts for the triage row); 503 otherwise."""
    if runtime is None:
        return JSONResponse({"status": "unhealthy", "error": "The agent runtime is not running"}, status_code=503)
    healthy, error = await runtime.health()
    if not healthy:
        return JSONResponse({"status": "unhealthy", "error": error}, status_code=503)
    return {"status": "healthy"}
