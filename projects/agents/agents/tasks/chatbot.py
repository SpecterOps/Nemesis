"""Chatbot agent for interactive querying of Nemesis data."""

import asyncio
from collections.abc import AsyncGenerator
from contextlib import AsyncExitStack
from typing import Any

import httpx
import structlog
from agents.base_agent import BaseAgent
from agents.logger import set_agent_metadata
from agents.model_manager import ModelManager
from agents.prompt_manager import PromptManager
from agents.settings import ChatbotSettings, ConnectorSettings
from agents.tasks.chatbot_tools import nemesis_data_toolset, scoped_connect
from common.auth.principal import Principal
from common.db import get_postgres_connection_str
from common.settings import cached_settings, load_settings
from fastapi import HTTPException
from fastapi.responses import StreamingResponse
from fastmcp.client.transports import StreamableHttpTransport
from pydantic import BaseModel, Field, SecretStr
from pydantic_ai import Agent
from pydantic_ai.mcp import MCPToolset
from pydantic_ai.settings import ModelSettings

logger = structlog.get_logger(__name__)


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
            logger.warning(
                "A connector can't be used for this request", connector=connection.name, error=type(e).__name__
            )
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

Your role is to retrieve and report data from the database. Do NOT provide recommendations, analysis, or suggestions - only report the requested data. You have access to tools to query the Nemesis PostgreSQL database.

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
            logger.warning("Error managing prompt, using default", agent_name=self.name, error=type(e).__name__)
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

    async def stream_chat_response(self, request: ChatbotRequest, principal: Principal) -> AsyncGenerator[str]:
        """
        Stream chatbot responses token-by-token.

        Args:
            request: ChatbotRequest with message, history, and settings
            principal: the asking user, whom the data tools read as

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

            # The Nemesis data tools, reading as the asking user (row-level security decides what they see)
            connect = scoped_connect(load_settings(ChatbotSettings).nemesis_api_db_password)
            data_tools = nemesis_data_toolset(principal, request.project, connect)

            async with AsyncExitStack() as connectors:
                # The asking user's connectors, with that user's credentials
                connector_toolsets = await connection_toolsets(request.connections, connectors)

                # Create agent with the data tools and the user's connectors
                agent = Agent(
                    model=model,
                    system_prompt=current_prompt,
                    toolsets=[data_tools, *connector_toolsets],
                    capabilities=ModelManager.instrumentation_capabilities(),
                    retries=5,  # Increased from 2 to handle transient tool failures
                    model_settings=ModelSettings(temperature=request.temperature),
                )

                logger.info(
                    "Starting chatbot stream",
                    temperature=request.temperature,
                    connector_count=len(request.connections),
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
                                logger.info("Tool call", tool=part.tool_name)
                                tool_calls.append(tool_info)

                            # Log tool returns (responses)
                            if hasattr(part, "tool_name") and hasattr(part, "content"):
                                logger.debug("Tool response", tool=part.tool_name)

                            # Log errors
                            if hasattr(part, "error"):
                                error_info = {"tool": getattr(part, "tool_name", "unknown"), "error": str(part.error)}
                                logger.error("Tool error", tool=error_info["tool"])
                                tool_errors.append(error_info)

            if tool_calls:
                logger.info("Tools called", count=len(tool_calls), tools=[t["tool"] for t in tool_calls])
            else:
                logger.warning("No tools were called by the LLM")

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
            logger.exception("Chatbot streaming failed", error=type(e).__name__)
            yield f"\n\n[Error: {str(e)}]"


# Global chatbot agent instance
_chatbot_agent: ChatbotAgent | None = None


def get_chatbot_agent() -> ChatbotAgent:
    """Get or create the global chatbot agent instance."""
    global _chatbot_agent
    if _chatbot_agent is None:
        _chatbot_agent = ChatbotAgent()
    return _chatbot_agent


async def chatbot_stream(request: ChatbotRequest, principal: Principal) -> StreamingResponse:
    """The chatbot's answer to REQUEST, for PRINCIPAL: its Nemesis data tools read only what that user may read."""
    agent = get_chatbot_agent()
    return StreamingResponse(agent.stream_chat_response(request, principal), media_type="text/plain")
