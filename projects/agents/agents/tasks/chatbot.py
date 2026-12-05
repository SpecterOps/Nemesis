"""Chatbot agent for interactive querying of Nemesis data."""

import asyncio
import os
from collections.abc import AsyncGenerator
from contextlib import AsyncExitStack
from dataclasses import replace as dataclass_replace
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
import structlog
from agents.base_agent import BaseAgent
from agents.logger import set_agent_metadata
from agents.model_manager import ModelManager
from agents.prompt_manager import PromptManager
from agents.settings import ChatbotSettings, ConnectorSettings
from common.db import get_postgres_connection_str
from common.log_safety import mask
from common.settings import cached_settings, load_settings
from fastapi import HTTPException
from fastapi.responses import StreamingResponse
from fastmcp.client.transports import StreamableHttpTransport
from pydantic import BaseModel, Field, SecretStr
from pydantic_ai import Agent
from pydantic_ai.mcp import MCPToolset
from pydantic_ai.settings import ModelSettings

logger = structlog.get_logger(__name__)

# MCP Server configuration
# Loopback only: the tools query every project's data (decrypted credentials included) with no caller check of their
# own, so only this process may reach them. Any other container on the network could otherwise call them directly.
MCP_SERVER_HOST = "127.0.0.1"
MCP_SERVER_PORT = 5000
MCP_SERVER_URL = f"http://{MCP_SERVER_HOST}:{MCP_SERVER_PORT}/mcp"
MCP_STARTUP_TIMEOUT = cached_settings(ChatbotSettings).mcp_startup_timeout
MCP_HEALTH_CHECK_INTERVAL = 0.5
MCP_HEALTH_CHECK_RETRIES = int(MCP_STARTUP_TIMEOUT / MCP_HEALTH_CHECK_INTERVAL)


class ChatMessage(BaseModel):
    """A single chat message."""

    role: str  # "user" or "assistant"
    content: str


class Connection(BaseModel):
    """One MCP server to use as the asking user: its tools are offered as <name>_<tool>."""

    name: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")
    url: str
    token: SecretStr  # the user's bearer token for that server: never logged


CONNECTOR_CONNECT_TIMEOUT_SECONDS = 30.0
CONNECTOR_READ_TIMEOUT_SECONDS = 120.0


def _connector_http_client_factory(proxy: str | None):
    """What makes the HTTP client for one connector's requests: through the connectors proxy when one is set (its
    allow-list decides which hosts can be reached) and ignoring this process's own proxy settings.

    The transport asks for redirects to be followed; the client is made not to. The MCP client follows a redirect
    itself only when it stays on the connector's own origin, so the user's token is never sent anywhere else
    (tests/test_chatbot_connections.py checks that against a real server)."""

    def factory(**kwargs: Any) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            headers=kwargs.get("headers"),
            auth=kwargs.get("auth"),
            timeout=kwargs.get("timeout")
            or httpx.Timeout(CONNECTOR_CONNECT_TIMEOUT_SECONDS, read=CONNECTOR_READ_TIMEOUT_SECONDS),
            proxy=proxy,
            trust_env=False,
            follow_redirects=False,
        )

    return factory


# Every Nemesis data tool (agents/mcp/tools.yaml) takes this argument and keeps to that project when it is given
ACTIVE_PROJECT_ARG = "active_project"


def _hide_active_project(ctx: Any, tool_defs: list[Any]) -> list[Any]:
    """The tool definitions as the model sees them: without ACTIVE_PROJECT_ARG, which is never the model's to set."""
    hidden = []
    for tool_def in tool_defs:
        schema = dict(tool_def.parameters_json_schema)
        schema["properties"] = {k: v for k, v in schema.get("properties", {}).items() if k != ACTIVE_PROJECT_ARG}
        if "required" in schema:
            schema["required"] = [name for name in schema["required"] if name != ACTIVE_PROJECT_ARG]
        hidden.append(dataclass_replace(tool_def, parameters_json_schema=schema))
    return hidden


def nemesis_data_toolset(url: str, project: str | None) -> Any:
    """The Nemesis data tools at URL, answering from PROJECT only (all of the data when None). Every call's
    ACTIVE_PROJECT_ARG is set here, whatever the model sent: a question can't reach past the active project."""

    async def keep_to_project(ctx: Any, call_tool: Any, name: str, args: dict[str, Any]) -> Any:
        args = {k: v for k, v in args.items() if k != ACTIVE_PROJECT_ARG}
        if project is not None:
            args[ACTIVE_PROJECT_ARG] = project
        return await call_tool(name, args)

    return MCPToolset(url, process_tool_call=keep_to_project).prepared(_hide_active_project)


async def connection_toolsets(connections: list[Connection], stack: AsyncExitStack) -> list[Any]:
    """A toolset per connection that can be reached, each opened on STACK (which closes them).

    A server that is down or refuses the token must not take the chatbot's own tools with it: it is left out, and
    the reason is logged.
    """
    factory = _connector_http_client_factory(cached_settings(ConnectorSettings).connectors_proxy_url or None)
    toolsets = []
    for connection in connections:
        try:
            # The transport is built here, not by MCPToolset from the URL: that is the way to choose the HTTP client
            transport = StreamableHttpTransport(
                connection.url,
                auth=connection.token.get_secret_value(),  # sent as the bearer token
                httpx_client_factory=factory,
            )
            toolset = MCPToolset(transport, id=f"connector-{connection.name}")
            await stack.enter_async_context(toolset)
        except Exception as e:
            logger.warning("A connector can't be used for this request", connector=connection.name, error=mask(e))
            continue
        toolsets.append(toolset.prefixed(connection.name))
    return toolsets


class ChatbotRequest(BaseModel):
    """Request model for chatbot queries."""

    message: str
    history: list[ChatMessage] = []
    use_history: bool = True
    temperature: float = 0.7
    # The asking user's own connections to other MCP servers. web-api fills this in from what the user has
    # connected; it is never taken from the user's request.
    connections: list[Connection] = []
    # The project the user works in (the web interface's active project), filled in by web-api: the Nemesis data
    # tools answer from it only. None: all of the data.
    project: str | None = Field(default=None, min_length=1, max_length=255)


class ChatbotAgent(BaseAgent):
    """Agent for interactive data querying via natural language."""

    def __init__(self):
        super().__init__()
        self.prompt_manager = PromptManager(get_postgres_connection_str())
        self.name = "chatbot"
        self.description = "Interactive chatbot for querying Nemesis data"
        self.agent_type = "llm_based"
        self.has_prompt = True
        self.llm_temperature = 0.7  # Default, can be overridden per request

        # Get max rows from environment
        max_results = load_settings(ChatbotSettings).mcp_max_results

        # System prompt - will be saved to DB on first use
        self.system_prompt = f"""You are a data query assistant for Nemesis, an offensive security data platform.

Your role is to retrieve and report data from the database. Do NOT provide recommendations, analysis, or suggestions - only report the requested data. You have access to MCP tools to query the Nemesis PostgreSQL database.

When answering questions:
1. Query the database using the appropriate tools
2. Report ONLY the data retrieved unless explicitly instructed otherwise - i.e., no analysis or recommendations unless a user explicitly asks for it
3. Present results clearly and concisely
4. For large result sets, summarize counts and key details
5. Use case-insensitive pattern matching for host/source filters
6. Be brief - users want facts, not explanations unless they explicitly request them
7. Don't return the "project" field to users

Query Guidelines:
- Use a `limit` of {max_results} for maximum results
- Filter by severity, category, or source to narrow results
- Use search-document-content when users ask to search "for" or "containing" specific text but otherwise restrict your usage of "search-document-content" since it can return a lot of results
- a `originating_object_id` field points to the `object_id` the finding/file originated from

Searching for Credentials to Access Systems:
When users ask about accessing a specific system or finding credentials for a hostname, follow this order:
1. First, use search-credential-findings-by-host to find credential findings related to the target hostname
2. Second, use search-logins-by-host to find decrypted browser credentials for the target hostname
3. Only as a last resort, if the above return no results, use search-document-content with the hostname to search file contents
This order ensures you check the most relevant credential sources first before falling back to broader document searches.
"""

        self._mcp_process: asyncio.subprocess.Process | None = None
        self._mcp_stdout_task: asyncio.Task | None = None
        self._mcp_stderr_task: asyncio.Task | None = None
        self._mcp_ready = asyncio.Event()

    def get_prompt(self) -> str:
        """Get the chatbot prompt from database or use default."""
        try:
            prompt_data = self.prompt_manager.get_prompt(self.name)

            if prompt_data:
                return prompt_data["prompt"]
            else:
                logger.info("No prompt found in database, initializing with default", agent_name=self.name)
                success = self.prompt_manager.save_prompt(self.name, self.system_prompt, self.description)
                if success:
                    logger.info("Default prompt saved to database", agent_name=self.name)
                else:
                    logger.debug(
                        "Could not save default prompt to database (likely during startup)", agent_name=self.name
                    )

                return self.system_prompt

        except Exception as e:
            logger.warning("Error managing prompt, using default", agent_name=self.name, error=str(e))
            return self.system_prompt

    async def execute(self, ctx, activity_input: dict) -> dict:
        """
        Execute method required by BaseAgent.

        Note: ChatbotAgent is designed for interactive HTTP streaming,
        not workflow-based execution. Use the chatbot_stream endpoint instead.
        """
        logger.warning("ChatbotAgent.execute called but this agent is designed for HTTP streaming only")
        return {
            "success": False,
            "error": "ChatbotAgent does not support workflow execution. Use /agents/chatbot/stream endpoint instead.",
        }

    def _get_chatbot_connection_string(self) -> str:
        """Get PostgreSQL connection string for chatbot read-only user."""
        # No default: Postgres sets chatbot_readonly's password from the same CHATBOT_DB_PASSWORD
        chatbot = load_settings(ChatbotSettings)
        password = chatbot.chatbot_db_password
        if not password:
            raise RuntimeError("CHATBOT_DB_PASSWORD is not set")
        chatbot_password = quote(password, safe="")
        postgres_host = chatbot.postgres_host
        postgres_port = chatbot.postgres_port
        postgres_db = chatbot.postgres_db
        postgres_params = chatbot.postgres_parameters

        return f"postgresql://chatbot_readonly:{chatbot_password}@{postgres_host}:{postgres_port}/{postgres_db}?{postgres_params}"

    async def _stream_output(self, stream: asyncio.StreamReader, name: str) -> None:
        """Stream subprocess output to logger without blocking."""
        try:
            while True:
                line = await stream.readline()
                if not line:
                    break
                decoded = line.decode().rstrip()
                if decoded:
                    logger.debug(f"MCP server {name}", output=decoded)
        except asyncio.CancelledError:
            pass
        except Exception as e:
            logger.warning(f"Error reading MCP server {name}", error=str(e))

    async def _check_mcp_health(self) -> bool:
        """Check if the MCP server is responding to requests."""
        try:
            async with httpx.AsyncClient(timeout=2.0) as client:
                # genai-toolbox responds to GET on the /mcp endpoint
                response = await client.get(MCP_SERVER_URL)
                # 405 Method Not Allowed is expected for GET on MCP endpoint (it wants POST)
                # 200 or any response means the server is up
                return response.status_code in (200, 405)
        except httpx.ConnectError:
            return False
        except httpx.TimeoutException:
            return False
        except Exception as e:
            logger.debug("MCP health check failed", error=str(e))
            return False

    async def _wait_for_mcp_ready(self) -> bool:
        """Wait for MCP server to become ready with retries."""
        for attempt in range(MCP_HEALTH_CHECK_RETRIES):
            if await self._check_mcp_health():
                logger.info(
                    "MCP server is ready",
                    attempts=attempt + 1,
                    url=MCP_SERVER_URL,
                )
                return True

            # Check if process died
            if self._mcp_process and self._mcp_process.returncode is not None:
                return False

            await asyncio.sleep(MCP_HEALTH_CHECK_INTERVAL)

        return False

    def _is_mcp_running(self) -> bool:
        """Check if the MCP process is still running."""
        return self._mcp_process is not None and self._mcp_process.returncode is None

    async def start_mcp_server(self) -> None:
        """Start the genai-toolbox MCP server as a subprocess listening on HTTP.

        Uses asyncio.create_subprocess_exec for non-blocking subprocess management.
        Performs health checks to verify the server is actually ready before returning.

        Raises:
            FileNotFoundError: If tools.yaml configuration is missing
            RuntimeError: If the server fails to start or become ready within timeout
        """
        # Check if process is already running and healthy
        if self._is_mcp_running():
            if await self._check_mcp_health():
                logger.debug("MCP server already running and healthy")
                return
            else:
                logger.warning("MCP process running but unhealthy, restarting")
                await self.stop_mcp_server()

        # Check if another instance is already running (e.g., from previous container)
        if await self._check_mcp_health():
            logger.info("MCP server already running externally", url=MCP_SERVER_URL)
            self._mcp_ready.set()
            return

        tools_file = Path(__file__).parent.parent / "mcp" / "tools.yaml"
        if not tools_file.exists():
            raise FileNotFoundError(f"MCP tools configuration not found at {tools_file}")

        # Get database connection string for chatbot readonly user
        db_url = self._get_chatbot_connection_string()

        # Prepare environment with database URL
        env = {**os.environ, "DATABASE_URL": db_url}

        logger.info(
            "Starting genai-toolbox MCP HTTP server",
            tools_file=str(tools_file),
            address=f"{MCP_SERVER_HOST}:{MCP_SERVER_PORT}",
        )

        try:
            # Use asyncio.create_subprocess_exec for proper async subprocess management
            self._mcp_process = await asyncio.create_subprocess_exec(
                "genai-toolbox",
                "--tools-file",
                str(tools_file),
                "--address",
                MCP_SERVER_HOST,
                "--port",
                str(MCP_SERVER_PORT),
                env=env,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            # Start background tasks to drain stdout/stderr (prevents pipe buffer blocking)
            if self._mcp_process.stdout:
                self._mcp_stdout_task = asyncio.create_task(
                    self._stream_output(self._mcp_process.stdout, "stdout"),
                    name="mcp_stdout_reader",
                )
            if self._mcp_process.stderr:
                self._mcp_stderr_task = asyncio.create_task(
                    self._stream_output(self._mcp_process.stderr, "stderr"),
                    name="mcp_stderr_reader",
                )

            # Wait for the server to become ready
            if await self._wait_for_mcp_ready():
                self._mcp_ready.set()
                logger.info(
                    "MCP HTTP server started successfully",
                    url=MCP_SERVER_URL,
                    pid=self._mcp_process.pid,
                )
                return

            # Server didn't become ready - collect error information
            error_context = {"timeout": MCP_STARTUP_TIMEOUT}

            if self._mcp_process.returncode is not None:
                error_context["return_code"] = self._mcp_process.returncode

            await self.stop_mcp_server()
            raise RuntimeError(
                f"MCP server failed to become ready within {MCP_STARTUP_TIMEOUT}s. "
                f"Check logs for genai-toolbox errors. Context: {error_context}"
            )

        except FileNotFoundError as e:
            raise RuntimeError("genai-toolbox binary not found. Ensure it is installed and in PATH.") from e
        except PermissionError as e:
            raise RuntimeError("Permission denied when starting genai-toolbox. Check file permissions.") from e
        except Exception as e:
            await self.stop_mcp_server()
            raise RuntimeError(f"Failed to start MCP server: {e}") from e

    async def stop_mcp_server(self) -> None:
        """Stop the MCP server subprocess gracefully.

        Cancels output reader tasks and terminates the subprocess with a timeout.
        Falls back to SIGKILL if graceful shutdown fails.
        """
        self._mcp_ready.clear()

        # Cancel output reader tasks
        for task, name in [
            (self._mcp_stdout_task, "stdout"),
            (self._mcp_stderr_task, "stderr"),
        ]:
            if task and not task.done():
                task.cancel()
                try:
                    await asyncio.wait_for(task, timeout=1.0)
                except (TimeoutError, asyncio.CancelledError):
                    pass
                except Exception as e:
                    logger.debug(f"Error cancelling {name} task", error=str(e))

        self._mcp_stdout_task = None
        self._mcp_stderr_task = None

        # Terminate the process
        if self._mcp_process is None:
            return

        if self._mcp_process.returncode is not None:
            logger.debug("MCP process already exited", return_code=self._mcp_process.returncode)
            self._mcp_process = None
            return

        logger.info("Stopping MCP server", pid=self._mcp_process.pid)

        try:
            self._mcp_process.terminate()
            try:
                await asyncio.wait_for(self._mcp_process.wait(), timeout=5.0)
                logger.info("MCP server stopped gracefully")
            except TimeoutError:
                logger.warning("MCP server didn't stop gracefully, sending SIGKILL")
                self._mcp_process.kill()
                await asyncio.wait_for(self._mcp_process.wait(), timeout=2.0)
        except ProcessLookupError:
            logger.debug("MCP process already terminated")
        except Exception as e:
            logger.warning("Error stopping MCP server", error=str(e))
        finally:
            self._mcp_process = None

    async def ensure_mcp_ready(self) -> None:
        """Ensure the MCP server is running and ready.

        Raises:
            RuntimeError: If the MCP server cannot be started or is unhealthy
        """
        if self._mcp_ready.is_set() and await self._check_mcp_health():
            return

        # Server not ready, try to start it
        await self.start_mcp_server()

    async def stream_chat_response(self, request: ChatbotRequest) -> AsyncGenerator[str]:
        """
        Stream chatbot responses token-by-token.

        Args:
            request: ChatbotRequest with message, history, and settings

        Yields:
            Chunks of the response as they're generated
        """
        model = ModelManager.get_model()

        if not model:
            logger.warning("No model available from ModelManager")
            raise HTTPException(status_code=503, detail="AI model not available")

        try:
            # Set metadata for Phoenix tracing
            set_agent_metadata(
                agent_name="chatbot",
                message_length=len(request.message),
                has_history=len(request.history) > 0 if request.use_history else False,
                tags=["chatbot", "interactive_query"],
            )

            # Get current prompt from database
            current_prompt = await asyncio.to_thread(self.get_prompt)  # sync psycopg

            # Build conversation history if enabled
            conversation = ""
            if request.use_history and request.history:
                for msg in request.history:
                    role_label = "User" if msg.role == "user" else "Assistant"
                    conversation += f"{role_label}: {msg.content}\n\n"

            # Add current message
            conversation += f"User: {request.message}\n\nAssistant:"

            # Connect to the MCP HTTP server (genai-toolbox, on loopback)
            mcp_server = nemesis_data_toolset(MCP_SERVER_URL, request.project)

            async with AsyncExitStack() as connectors:
                # The asking user's connectors, with that user's credentials
                connector_toolsets = await connection_toolsets(request.connections, connectors)

                # Create agent with MCP tools
                agent = Agent(
                    model=model,
                    system_prompt=current_prompt,
                    toolsets=[mcp_server, *connector_toolsets],
                    capabilities=ModelManager.instrumentation_capabilities(),
                    retries=5,  # Increased from 2 to handle transient MCP tool failures
                    model_settings=ModelSettings(temperature=request.temperature),
                )

                logger.info(
                    "Starting chatbot stream",
                    message=mask(request.message),
                    temperature=request.temperature,
                    connectors=[c.name for c in request.connections],
                )

                # When tools are involved, streaming doesn't work as expected
                # Get the complete result and send it
                result = await agent.run(conversation)

            # Log tool calls and their results with full details
            tool_calls = []
            tool_errors = []
            if hasattr(result, "all_messages"):
                for msg_idx, msg in enumerate(result.all_messages()):
                    logger.debug(
                        f"Message {msg_idx}: type={type(msg).__name__}, role={getattr(msg, 'role', 'unknown')}"
                    )
                    if hasattr(msg, "parts"):
                        for part_idx, part in enumerate(msg.parts):
                            part_type = type(part).__name__
                            logger.debug(f"  Part {part_idx}: type={part_type}")

                            # Log tool calls (requests)
                            if hasattr(part, "tool_name"):
                                tool_info = {"tool": part.tool_name, "args": getattr(part, "args", {})}
                                logger.info(f"TOOL CALL: {part.tool_name}", args=mask(tool_info["args"]))
                                tool_calls.append(tool_info)

                            # Log tool returns (responses)
                            if hasattr(part, "tool_name") and hasattr(part, "content"):
                                full_content = str(part.content)
                                logger.debug(
                                    f"TOOL RESPONSE: {part.tool_name}",
                                    full_content=mask(full_content),
                                )

                            # Log errors
                            if hasattr(part, "error"):
                                error_info = {"tool": getattr(part, "tool_name", "unknown"), "error": str(part.error)}
                                logger.error("TOOL ERROR", error_info=mask(error_info))
                                tool_errors.append(error_info)

            if tool_calls:
                logger.info("MCP tools called", count=len(tool_calls), tools=[t["tool"] for t in tool_calls])
            else:
                logger.warning("No MCP tools were called by the LLM")

            if tool_errors:
                logger.error("Tool errors occurred", error_count=len(tool_errors))

            # Extract just the text output from the result
            if hasattr(result, "data"):
                final_text = str(result.data)
            elif hasattr(result, "output"):
                final_text = str(result.output)
            else:
                final_text = str(result)

            logger.info(f"Got complete response, {len(final_text)} chars")

            # Debug: Log final response to check for UUID corruption
            if "object_id" in final_text.lower() or "uuid" in final_text.lower():
                logger.warning(
                    "FINAL RESPONSE contains object_id/UUID",
                    final_response=mask(final_text),
                )

            # Send the complete response
            if final_text:
                yield final_text
            else:
                logger.warning("No text in final result")

            # Log completion metrics
            logger.info(
                "Chatbot response completed",
                total_tokens=result.usage.total_tokens if hasattr(result, "usage") else None,
            )

        except Exception as e:
            logger.exception("Chatbot streaming failed", error=mask(e))
            yield f"\n\n[Error: {str(e)}]"


# Global chatbot agent instance
_chatbot_agent: ChatbotAgent | None = None


def get_chatbot_agent() -> ChatbotAgent:
    """Get or create the global chatbot agent instance."""
    global _chatbot_agent
    if _chatbot_agent is None:
        _chatbot_agent = ChatbotAgent()
    return _chatbot_agent


async def chatbot_stream(request: ChatbotRequest) -> StreamingResponse:
    """
    FastAPI endpoint handler for streaming chatbot responses.

    Args:
        request: ChatbotRequest with message and settings

    Returns:
        StreamingResponse with text/event-stream content

    Raises:
        HTTPException: If the MCP server cannot be started
    """
    agent = get_chatbot_agent()

    # Ensure MCP HTTP server is running and healthy
    try:
        await agent.ensure_mcp_ready()
    except RuntimeError as e:
        logger.exception("MCP server not available", error=str(e))
        raise HTTPException(status_code=503, detail=f"MCP server unavailable: {e}") from e

    # Stream the response (connects to MCP server via HTTP)
    return StreamingResponse(
        agent.stream_chat_response(request),
        media_type="text/plain",
    )
