# projects/agents/agents/main.py
import asyncio
from collections.abc import Coroutine
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any, cast
from uuid import UUID

import asyncpg
import psycopg
import structlog
from agents import expunge
from agents.agent_manager import agent_manager
from agents.agent_runs import new_run_id, record_run, run_agent_job
from agents.finding_data import extract_summary_from_triage_request
from agents.helpers import check_triage_consensus, fetch_finding_details, get_litellm_token
from agents.model_manager import ModelManager
from agents.phoenix_cost_sync import sync_pricing_to_phoenix
from agents.prompt_manager import PromptManager
from agents.schemas import TriageCategory, TriageRequest, TriageResult
from agents.settings import PhoenixSettings, Settings, TaskSettings, get_settings
from agents.task_io import get_storage
from agents.tasks.credential_analyzer import analyze_credentials
from agents.tasks.dotnet_analyzer import analyze_dotnet_assembly
from agents.tasks.summarizer import summarize_text
from agents.tasks.translate import translate_text
from agents.triage_text import fit_triage_text
from agents.triage_tracking import finish_triage, register_triage
from common.auth.access import file_visible, tool_off_in
from common.auth.deps import Authenticator, bind_caller, public, require, require_any
from common.auth.permissions import Permission
from common.auth.principal import Principal
from common.auth.tokens import AGENTS_AUDIENCE
from common.db import get_postgres_connection_str
from common.env_hints import warn_unknown_env
from common.helpers import as_uuid, jsonable
from common.settings import load_settings
from common.workspaces import CONNECTORS
from dapr.aio.clients import DaprClient

# from dapr.ext.fastapi import DaprApp # needed if we're doing pub/sub
from dapr.ext.workflow import DaprWorkflowContext, WorkflowRuntime
from dapr.ext.workflow.aio import DaprWorkflowClient
from dapr.ext.workflow.logger.options import LoggerOptions
from dapr.ext.workflow.workflow_activity_context import WorkflowActivityContext
from fastapi import Depends, FastAPI, HTTPException
from gql import Client, gql
from gql.transport.requests import RequestsHTTPTransport
from gql.transport.websockets import WebsocketsTransport

from .logger import WORKFLOW_CLIENT_LOG_LEVEL, WORKFLOW_RUNTIME_LOG_LEVEL, configure_logging

configure_logging()
logger = structlog.get_logger(module=__name__)

db_pool = None
workflow_client: DaprWorkflowClient | None = None

litellm_model = "default"

# Automated triage has no user behind it: its results are recorded under this service account (seeded in
# infra/postgres/01-schema.sql)
TRIAGE_AGENT_USERNAME = "triage-agent"

workflow_runtime = WorkflowRuntime(logger_options=LoggerOptions(log_level=WORKFLOW_RUNTIME_LOG_LEVEL))

hasura_admin_secret = ""  # read from Dapr in the lifespan, before the workflow runtime and subscription start


async def load_hasura_admin_secret() -> str:
    async with DaprClient() as client:
        secret = await client.get_secret(store_name="nemesis-secret-store", key="HASURA_ADMIN_SECRET")
    logger.info("[agents] HASURA_ADMIN_SECRET retrieved")
    return secret.secret["HASURA_ADMIN_SECRET"]


# Configuration
dapr_port = get_settings().dapr_http_port
gotenberg_url = f"http://localhost:{dapr_port}/v1.0/invoke/gotenberg/method/forms/libreoffice/convert"


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifespan manager for FastAPI - handles startup and shutdown events"""
    global workflow_runtime, workflow_client, litellm_model, hasura_admin_secret
    get_settings()  # a bad value stops the service here, naming the variable
    warn_unknown_env(Settings, logger)
    try:
        hasura_admin_secret = await load_hasura_admin_secret()

        # setup the LiteLLM connection/token (if available)
        litellm_token = await get_litellm_token()

        # Initialize OpenTelemetry tracer provider first (needed for Phoenix)
        from agents.logger import get_tracer

        _tracer = get_tracer("agents")
        logger.debug("OpenTelemetry tracer initialized")

        # Initialize ModelManager if we have a model
        #   this is so we can pull the custom pricing and sync it back to Phoenix for tracking
        if litellm_token:
            ModelManager.initialize(litellm_token, litellm_model)
            logger.info("ModelManager initialized", litellm_model=litellm_model)

            # Sync model pricing to Phoenix if we can reach LiteLLM and have Phoenix DB configured
            phoenix_db_url = load_settings(PhoenixSettings).phoenix_sql_database_url
            if phoenix_db_url:
                try:
                    pricing_synced = await sync_pricing_to_phoenix(litellm_model)
                    if pricing_synced:
                        logger.info(f"Successfully synced pricing for model '{litellm_model}' to Phoenix")
                    else:
                        logger.debug(
                            f"Could not sync pricing for model '{litellm_model}' to Phoenix (LiteLLM may be unavailable)"
                        )
                except Exception as e:
                    logger.debug(f"Could not sync pricing to Phoenix: {type(e).__name__}")

        # Initialize PromptManager
        PromptManager.initialize()
        logger.info("PromptManager initialized")

        # The storage client reads its S3 credentials from Dapr (blocking): once, here, not on a task's first run
        get_storage()

        # Load and register agents; their workflow activities run on this loop
        agent_manager.load_agents()
        agent_manager.app_loop = asyncio.get_running_loop()
        agent_manager.register_activities(workflow_runtime)
        logger.info("Agent manager initialized and activities registered")

        # start the workflow runtime
        workflow_runtime.start()
        logger.debug("Started Dapr runtime")

        # Initialize workflow client
        workflow_client = DaprWorkflowClient(
            logger_options=LoggerOptions(log_level=WORKFLOW_CLIENT_LOG_LEVEL),
        )
        logger.debug("Started Dapr workflow client")

        # Now that everything is initialized, save agent prompts to database
        agent_manager.initialize_agent_prompts()
        logger.info("Agent prompts initialized in database")

        # Start findings subscription
        app.state.findings_subscription = asyncio.create_task(handle_findings_subscription())
        logger.debug("Started findings subscription handler")

    except Exception:
        logger.exception(message="Error initializing service")
        raise

    yield

    # Cleanup on shutdown
    try:
        logger.info("Starting service shutdown cleanup")

        # PromptManager cleanup no longer needed with sync operations

        await expunge.close_pool()

        # Shutdown workflow runtime
        if workflow_runtime:
            workflow_runtime.shutdown()
            logger.info("Workflow runtime shutdown completed")

    except Exception as e:
        logger.warning("Error during service shutdown", error=type(e).__name__)


# Every route acts for a user: web-api sends, with each call, a short-lived token for the user whose request it is
# carrying out (common.auth.store.mint_delegated_token). A call without one is refused, so reaching this service on
# the internal network gives access to nothing; each route then checks that user's permissions and projects itself.
authenticator = Authenticator(lambda: psycopg.connect(get_postgres_connection_str()), audience=AGENTS_AUDIENCE)

app = FastAPI(lifespan=lifespan, dependencies=[Depends(authenticator), Depends(bind_caller)])
# POST /internal/projects/expunge (housekeeping, through agents' sidecar): drops an expunged project's triage workflows
app.include_router(expunge.router(lambda: workflow_client))

RunsAgents = Depends(require(Permission.ASSISTANTS_RUN_ANALYSIS))


def _file_visible(principal: Principal, object_id: UUID, permission: Permission) -> bool:
    with psycopg.connect(get_postgres_connection_str()) as conn:
        return file_visible(conn, principal, object_id, permission)


async def requested_file(request: dict, principal: Principal) -> UUID:
    """The file a request names in `object_id`: 422 when it names none, 404 unless the caller may view it (the same
    answer as for a file that doesn't exist), 403 unless they may also run the AI assistants' analyses in its
    project: an assistant reads the file as the caller."""
    try:
        object_id = as_uuid(request.get("object_id"))
    except (TypeError, ValueError, AttributeError) as e:
        raise HTTPException(status_code=422, detail="object_id must be a file's ID") from e
    if not await asyncio.to_thread(_file_visible, principal, object_id, Permission.FILES_VIEW):
        raise HTTPException(status_code=404, detail=f"File {object_id} not found")
    if not await asyncio.to_thread(_file_visible, principal, object_id, Permission.ASSISTANTS_RUN_ANALYSIS):
        raise HTTPException(status_code=403, detail=f"Missing permission: {Permission.ASSISTANTS_RUN_ANALYSIS.value}")
    return object_id


# Instrument FastAPI with OpenTelemetry if monitoring is enabled
# dapr_app = DaprApp(app) # for pub/sub, if used


def _mock_activity_ctx() -> WorkflowActivityContext:
    """Placeholder context for calling activity functions directly, outside a workflow."""
    return cast(WorkflowActivityContext, type("MockContext", (), {})())


# Workflow Activities


@workflow_runtime.activity
def check_consensus_activity(ctx: WorkflowActivityContext, activity_input: dict):
    """Check if there's a triage consensus for the file associated with this finding."""
    try:
        object_id = activity_input["object_id"]
        threshold = activity_input.get("threshold", 3)

        transport = RequestsHTTPTransport(
            url="http://hasura:8080/v1/graphql",
            headers={"x-hasura-admin-secret": hasura_admin_secret},
        )

        with Client(
            transport=transport,
            fetch_schema_from_transport=True,
        ) as session:
            consensus = check_triage_consensus(session, object_id, threshold)
            return consensus

    except Exception:
        logger.exception(message=f"Error checking consensus for object {activity_input.get('object_id')}")
        return None


@workflow_runtime.activity
def insert_triage_result(ctx: WorkflowActivityContext, activity_input: dict):
    """Insert triage result into Hasura via GraphQL mutation."""
    try:
        triage_result = activity_input["triage_result"]
        finding_id = activity_input["finding_id"]

        INSERT_TRIAGE = gql("""
            mutation InsertTriage($finding_id: bigint!, $username: String!, $value: String!, $explanation: String!, $confidence: Float!, $true_positive_context: String, $automated: Boolean!) {
                insert_findings_triage_history_one(object: {
                    finding_id: $finding_id,
                    username: $username,
                    value: $value,
                    explanation: $explanation,
                    confidence: $confidence,
                    true_positive_context: $true_positive_context,
                    automated: $automated
                }) {
                    id
                }
            }
        """)

        transport = RequestsHTTPTransport(
            url="http://hasura:8080/v1/graphql",
            headers={"x-hasura-admin-secret": hasura_admin_secret},
        )

        with Client(
            transport=transport,
            fetch_schema_from_transport=True,
        ) as session:
            variable_values = {
                "finding_id": finding_id,
                "username": TRIAGE_AGENT_USERNAME,
                "value": triage_result["decision"],
                "explanation": fit_triage_text(triage_result["explanation"], "explanation", finding_id),
                "confidence": triage_result["confidence"],
                "true_positive_context": fit_triage_text(
                    triage_result.get("true_positive_context"), "true_positive_context", finding_id
                ),
                "automated": True,
            }

            session.execute(INSERT_TRIAGE, variable_values=variable_values)

        logger.debug(
            f"Inserted triage result for finding {finding_id}",
            decision=triage_result["decision"],
            explanation=triage_result["explanation"],
            confidence=triage_result["confidence"],
        )

    except Exception:
        logger.exception(message=f"Error inserting triage result for finding {activity_input.get('finding_id')}")
        raise


@workflow_runtime.workflow
def finding_triage_workflow(ctx: DaprWorkflowContext, workflow_input: dict):
    """Main workflow for triaging findings."""
    try:
        # Parse workflow_input as TriageRequest
        triage_request = TriageRequest(**workflow_input)
        finding_id = triage_request.finding_id
        object_id = triage_request.object_id

        if not ctx.is_replaying:
            logger.info(f"Starting triage workflow for finding {finding_id}")

        # Step 1: Extract out the finding summary
        summary = extract_summary_from_triage_request(triage_request)

        if not summary:
            logger.warning(f"No summary found for finding {finding_id}")
            result = TriageResult(
                finding_id=finding_id,
                decision=TriageCategory.NOT_TRIAGED,
                explanation="No summary available",
                confidence=0.0,
                true_positive_context=None,
                success=False,
            )

            yield ctx.call_activity(
                insert_triage_result,
                input={
                    "finding_id": finding_id,
                    "triage_result": result.model_dump(),
                },
            )
            return

        file_path = triage_request.file_path

        # Step 2: Check for finding consensus:
        #         If we hit this number of the same triage values for the same file, all future findings get that value
        consensus_threshold = load_settings(TaskSettings).triage_consensus_threshold
        consensus = yield ctx.call_activity(
            check_consensus_activity,
            input=jsonable({"object_id": object_id, "threshold": consensus_threshold}),
        )

        if consensus and consensus.get("has_consensus"):
            if not ctx.is_replaying:
                logger.info(
                    f"Using consensus triage for finding {finding_id}: {consensus['decision']} based on {consensus['count']} findings"
                )

            result = TriageResult(
                finding_id=finding_id,
                decision=consensus["decision"],
                explanation=f"Determined by existing {consensus['decision'].replace('_', ' ')} consensus for this file ({consensus['count']} findings)",
                confidence=1.0,
                true_positive_context=None,
                success=True,
            )

            yield ctx.call_activity(
                insert_triage_result,
                input={
                    "finding_id": finding_id,
                    "triage_result": result.model_dump(),
                },
            )
            return

        # Step 3: Use LLM validation agent if ModelManager has a model available
        if ModelManager.is_available():
            if not ctx.is_replaying:
                logger.info(f"Processing finding {finding_id} with AI validation")

            validate_wrapper = agent_manager.get_wrapper_function("validate")
            validation_result = yield ctx.call_activity(
                validate_wrapper,
                input=jsonable(
                    {"file_path": file_path, "finding_id": finding_id, "object_id": object_id, "summary": summary}
                ),
            )
            if not ctx.is_replaying:
                logger.debug("Validation result", finding_id=finding_id, decision=validation_result.get("decision"))

            true_positive_context = ""
            if validation_result["decision"].lower() == "true_positive":
                true_positive_context = validation_result["true_positive_context"]

            result = TriageResult(
                finding_id=finding_id,
                decision=validation_result["decision"],
                explanation=validation_result["explanation"],
                confidence=validation_result["confidence"],
                true_positive_context=true_positive_context,
                success=True,
            )

            yield ctx.call_activity(
                insert_triage_result,
                input={"finding_id": finding_id, "triage_result": result.model_dump()},
            )
            return

        else:
            if not ctx.is_replaying:
                logger.warning("No LLM available for finding triage", finding_id=finding_id)

            return

    except Exception:
        logger.exception(message=f"Error in finding triage workflow for finding {workflow_input.get('finding_id')}")


async def run_triage_workflow(triage_request: TriageRequest, finding_id: int, object_id: Any) -> bool:
    """Run the triage workflow of one finding and wait for it, recorded in the workflows table (agents.triage_tracking).
    False when it was skipped: the finding is gone, its project is closed (being expunged), or the AI assistants are
    switched off for it."""
    conninfo = get_postgres_connection_str()
    instance_id = await asyncio.to_thread(register_triage, conninfo, finding_id, object_id)
    if instance_id is None:
        logger.info(
            "Not triaging the finding: it is gone, its project is closed or the AI assistants are off for it",
            finding_id=finding_id,
        )
        return False

    status = "FAILED"
    try:
        assert workflow_client is not None
        await workflow_client.schedule_new_workflow(
            workflow=finding_triage_workflow,
            instance_id=instance_id,
            input=triage_request.model_dump(),
        )

        try:
            state = await asyncio.wait_for(
                workflow_client.wait_for_workflow_completion(
                    instance_id,
                    timeout_in_seconds=3 * 60,  # internal timeout in workflow client
                ),
                timeout=3 * 60 + 10,  # small outer buffer, in seconds
            )

            if not state:
                logger.error("Workflow not found!", instance_id=instance_id)
            elif state.runtime_status.name == "COMPLETED":
                status = "COMPLETED"
                logger.debug("Workflow completed", finding_id=finding_id, instance_id=instance_id)
            else:
                logger.warning(f"Workflow failed! Status: {state.runtime_status.name}", instance_id=instance_id)

        except TimeoutError:
            status = "TIMEOUT"
            logger.exception("Workflow client timed out internally", instance_id=instance_id)
        except Exception:
            logger.exception(message=f"Error waiting for workflow completion for {finding_id}")
    finally:
        await asyncio.to_thread(finish_triage, conninfo, instance_id, status)
    return True


# A skipped finding stays untriaged, so the subscription keeps listing it: it is looked at again after this long
# (the assistants may have been switched on since)
TRIAGE_RECHECK_SECONDS = 300


async def handle_findings_subscription():
    """Sets up and handles subscription to findings table in Hasura"""

    SUBSCRIPTION = gql("""
        subscription NewFindingIds {
            findings(
                where: {
                    triage_id: {_is_null: true},
                    category: {_nin: ["extracted_hash", "yara_match", "extracted_data"]},
                    finding_triage_histories_aggregate: {count: {predicate: {_eq: 0}}}
                },
                order_by: {created_at: desc}
            ) {
                finding_id
            }
        }
    """)

    # finding_id -> when to look at a skipped finding again (event-loop time)
    skipped: dict[int, float] = {}

    while True:
        try:
            transport = WebsocketsTransport(
                url="ws://hasura:8080/v1/graphql",
                headers={"x-hasura-admin-secret": hasura_admin_secret},
                connect_args={"max_size": 20 * 1024 * 1024},
            )

            async with Client(
                transport=transport,
                fetch_schema_from_transport=True,
            ) as session:
                async for result in session.subscribe(SUBSCRIPTION):
                    if result is None:
                        continue

                    findings_list = result.get("findings", [])
                    now = asyncio.get_running_loop().time()
                    listed = {finding["finding_id"] for finding in findings_list}
                    for finding_id in [f for f, until in skipped.items() if f not in listed or until <= now]:
                        del skipped[finding_id]

                    for finding in findings_list:
                        finding_id = finding["finding_id"]
                        if finding_id in skipped:
                            continue
                        logger.info(f"Processing finding ID: {finding_id}")

                        finding_details = await fetch_finding_details(session, finding_id)

                        if not finding_details:
                            continue

                        file_path = finding_details["files_enriched"]["path"]
                        object_id = finding_details["files_enriched"]["object_id"]

                        try:
                            triage_request = TriageRequest(
                                finding_id=finding_id,
                                finding_name=finding_details["finding_name"],
                                category=finding_details["category"],
                                severity=finding_details["severity"],
                                object_id=object_id,
                                origin_type=finding_details["origin_type"],
                                origin_name=finding_details["origin_name"],
                                data=finding_details.get("data") or [],
                                raw_data=finding_details["raw_data"],
                                file_path=file_path,
                            )

                            if not await run_triage_workflow(triage_request, finding_id, object_id):
                                skipped[finding_id] = now + TRIAGE_RECHECK_SECONDS

                        except Exception:
                            logger.exception(message=f"Error running workflow for finding {finding_id}")

                        del finding_details

        except Exception:
            logger.exception(message="Error in findings subscription, reconnecting in 5 seconds...")
            await asyncio.sleep(5)


# For those who run the agents and those who edit their prompts
@app.get(
    "/agents/metadata",
    dependencies=[Depends(require_any(Permission.ASSISTANTS_RUN_ANALYSIS, Permission.SETTINGS_MANAGE))],
)
async def get_agents_metadata():
    """Get metadata for all available agents."""
    try:
        # Run in thread pool to avoid blocking event loop
        agents = await asyncio.to_thread(agent_manager.get_agent_metadata)
        return {"agents": agents, "total_count": len(agents), "timestamp": datetime.now(UTC).isoformat()}
    except Exception as e:
        logger.exception(message="Error getting agent metadata")
        return {"agents": [], "total_count": 0, "error": str(e), "timestamp": datetime.now(UTC).isoformat()}


@app.get("/agents/spend-data", dependencies=[Depends(require(Permission.SYSTEM_READ))])
async def get_llm_spend_data():
    """Get LiteLLM spend and token usage data."""
    try:
        postgres_connection_url = get_postgres_connection_str()
        # Modify connection URL to connect to litellm database instead of enrichment
        litellm_connection_string = postgres_connection_url.replace("/enrichment", "/litellm")

        # Connect to the litellm database and fetch spend data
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
            import pprint

            pprint.pprint(result)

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


# Strong references to fire-and-forget tasks: the event loop only keeps weak ones, so an unreferenced task can be
# garbage-collected mid-run. Each task removes itself when it finishes.
_background_tasks: set[asyncio.Task[Any]] = set()


def _on_background_task_done(task: asyncio.Task[Any]) -> None:
    _background_tasks.discard(task)
    if task.cancelled():
        return
    exc = task.exception()
    if exc is not None:
        logger.error("Background task failed", task=task.get_name(), exc_info=exc)


def _spawn_background(coro: Coroutine[Any, Any, Any], name: str) -> asyncio.Task[Any]:
    """Start `coro` without awaiting it, keeping it alive until done and logging any exception it raises."""
    task = asyncio.create_task(coro, name=name)
    _background_tasks.add(task)
    task.add_done_callback(_on_background_task_done)
    return task


async def _start_job(agent: str, object_id: UUID, job: Coroutine[Any, Any, dict], message: str) -> dict:
    """Record AGENT's run on the file as running, then run JOB in the background (agent_runs records how it ends).
    The answer carries the run's ID, which the file page matches against the record."""
    run_id = new_run_id()
    try:
        await record_run(object_id, agent, run_id, "running")
        _spawn_background(run_agent_job(agent, object_id, run_id, job), name=f"{agent}:{object_id}")
    except Exception as e:
        job.close()  # never started: don't leave it un-awaited
        logger.exception("Could not start an AI job", agent=agent, object_id=object_id)
        return {"success": False, "error": f"{type(e).__name__}: {e}"}
    return {"success": True, "run_id": run_id, "message": message}


@app.post("/agents/text_summarizer")
async def run_text_summarizer(request: dict, principal: Principal = RunsAgents):
    """Run text summarization on a file (async, non-blocking)."""
    object_id = await requested_file(request, principal)
    job = summarize_text(_mock_activity_ctx(), {"object_id": object_id})
    return await _start_job("text_summarizer", object_id, job, "Text summarization started in background")


@app.post("/agents/llm_credential_analysis")
async def run_credential_analysis(request: dict, principal: Principal = RunsAgents):
    """Run credential analysis on a file (async, non-blocking)."""
    object_id = await requested_file(request, principal)
    job = analyze_credentials(_mock_activity_ctx(), {"object_id": object_id})
    return await _start_job("llm_credential_analysis", object_id, job, "Credential analysis started in background")


@app.post("/agents/dotnet_analysis")
async def run_dotnet_analysis(request: dict, principal: Principal = RunsAgents):
    """Run .NET assembly analysis on a file (async, non-blocking)."""
    object_id = await requested_file(request, principal)
    job = analyze_dotnet_assembly(_mock_activity_ctx(), {"object_id": object_id})
    return await _start_job("dotnet_analysis", object_id, job, ".NET analysis started in background")


@app.post("/agents/translate")
async def run_translation(request: dict, principal: Principal = RunsAgents):
    """Run text translation on a file (async, non-blocking)."""
    object_id = await requested_file(request, principal)
    target_language = request.get("target_language", "English")
    job = translate_text(_mock_activity_ctx(), {"object_id": object_id, "target_language": target_language})
    return await _start_job("translate", object_id, job, f"Translation to {target_language} started in background")


# The report's data comes in the request: web-api gathered it as the caller, from the caller's projects
@app.post("/agents/report_generator", dependencies=[Depends(require(Permission.REPORTS_GENERATE))])
async def run_report_generator(request: dict):
    """Generate LLM-based risk assessment report."""
    try:
        report_data = request.get("report_data")
        if not report_data:
            return {"success": False, "error": "report_data is required"}

        report_type = request.get("report_type", "source")
        source_name = request.get("source_name", "Unknown")
        max_tokens = request.get("max_tokens", 150000)

        # Create a mock workflow context for compatibility
        mock_ctx = _mock_activity_ctx()

        from agents.tasks.reporting_agent import generate_report

        result = await generate_report(
            mock_ctx,
            {
                "report_data": report_data,
                "report_type": report_type,
                "source_name": source_name,
                "max_tokens": max_tokens,
            },
        )
        return result

    except Exception as e:
        logger.exception(message="Error running report generator")
        return {"success": False, "error": str(e)}


def _connectors_off(project_ids: list[UUID]) -> bool:
    """Whether the chatbot must leave the user's connectors out: no project to read, or one of PROJECT_IDS has its
    connectors switched off (common.workspaces.CONNECTORS). Unknown counts as off."""
    if not project_ids:
        return True
    try:
        with psycopg.connect(get_postgres_connection_str()) as conn:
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


@app.api_route("/healthz", methods=["GET", "HEAD"])
@public
async def health_check():
    """Health check endpoint."""
    try:
        if not workflow_runtime or not workflow_client:
            return {"status": "unhealthy", "error": "Workflow runtime not initialized"}

        return {"status": "healthy"}

    except Exception as e:
        logger.exception(message="Health check failed")
        return {"status": "unhealthy", "error": str(e)}
