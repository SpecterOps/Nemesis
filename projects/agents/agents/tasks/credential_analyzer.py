"""Credential analysis agent using Pydantic AI."""

import asyncio

import psycopg
import structlog
from agents.agent_runs import failure_result
from agents.base_agent import BaseAgent
from agents.logger import set_agent_metadata
from agents.model_manager import ModelManager
from agents.prompt_manager import PromptManager
from agents.schemas import CredentialAnalysisResponse, CredentialWithContext
from agents.task_io import INSERT_TRANSFORM, file_project_id, get_storage, read_text_content
from common.db import get_postgres_connection_str
from common.helpers import as_uuid, jsonb_dumps
from common.models import FileObject, FindingCategory, FindingOrigin
from dapr.ext.workflow.workflow_activity_context import WorkflowActivityContext
from pydantic_ai import Agent
from pydantic_ai.settings import ModelSettings

logger = structlog.get_logger(__name__)


def credentials_to_markdown(credentials: list[CredentialWithContext]) -> str:
    """Format extracted credentials as markdown report."""
    if not credentials:
        return "## LLM Credential Analysis\n\nNo credentials found in this document."

    markdown = "## LLM Credential Analysis\n\n"
    markdown += "### Detected Credentials\n\n"

    for i, cred in enumerate(credentials, 1):
        markdown += f"#### Credential {i}\n\n"
        markdown += f"**Credential:** `{cred.credential}`\n\n"
        markdown += f"**Context:**\n```\n{cred.context}\n```\n\n"

    return markdown


class CredentialAnalyzer(BaseAgent):
    """Agent for extracting credentials from text using LLM."""

    def __init__(self):
        super().__init__()
        self.prompt_manager = PromptManager(get_postgres_connection_str())
        self.name = "Credential Analyzer"
        self.description = "Extracts credentials and passwords from text content using LLM analysis"
        self.agent_type = "llm_based"
        self.has_prompt = True
        self.llm_temperature = 0.2
        self.system_prompt = """You are a cybersecurity expert extremely proficient at identifying credentials and passwords.

Analyze the following document and extract any credentials or passwords you find. For each credential found, provide:
1. The credential itself (password, API key, token, etc.)
2. The surrounding textual context (2-3 lines before and after the credential to show where it was found)

Return your findings as a structured list. If no credentials are found, return an empty list."""
        self.storage = get_storage()
        self.postgres_connection_url = get_postgres_connection_str()

    def get_prompt(self) -> str:
        """Get the credential analysis prompt from database or use default."""
        try:
            # Try to get prompt from database
            prompt_data = self.prompt_manager.get_prompt(self.name)

            if prompt_data:
                return prompt_data["prompt"]
            else:
                # No prompt in database, try to save default
                logger.info("No prompt found in database, initializing with default", agent_name=self.name)
                success = self.prompt_manager.save_prompt(self.name, self.system_prompt, self.description)
                if success:
                    logger.info("Default prompt saved to database", agent_name=self.name)
                else:
                    # This is expected during startup when event loop is running
                    logger.debug(
                        "Could not save default prompt to database (likely during startup)", agent_name=self.name
                    )

                return self.system_prompt

        except Exception as e:
            logger.warning("Error managing prompt, using default", agent_name=self.name, error=type(e).__name__)
            return self.system_prompt

    async def execute(self, ctx: WorkflowActivityContext, activity_input: dict) -> dict:
        """Analyze credentials in the given file."""
        object_id = as_uuid(activity_input.get("object_id"))

        logger.debug("credential_analysis activity started", object_id=object_id)

        model = ModelManager.get_model()

        if not model:
            logger.warning("No model available from ModelManager")
            return {"success": False, "error": "AI model not available for credential analysis"}

        try:
            # Set metadata for this agent run
            set_agent_metadata(
                agent_name="credential_analyzer",
                object_id=object_id,
                tags=["credential_extraction"],
            )

            # Get text content
            text_content = await read_text_content(self.storage, self.postgres_connection_url, object_id)
            if not text_content:
                return {"success": False, "error": "No text content found to analyze"}

            # Get the current prompt from database or default
            current_prompt = await asyncio.to_thread(self.get_prompt)  # sync psycopg

            agent = Agent(
                model=model,
                system_prompt=current_prompt,
                output_type=CredentialAnalysisResponse,
                capabilities=ModelManager.instrumentation_capabilities(),
                retries=3,
                model_settings=ModelSettings(temperature=self.llm_temperature),
            )

            prompt = f"""Document:

{text_content}"""

            result = await agent.run(prompt)
            logger.debug(
                "Credential LLM analysis completed",
                object_id=object_id,
                total_tokens=result.usage.total_tokens,
                request_tokens=result.usage.input_tokens,
                response_tokens=result.usage.output_tokens,
            )

            credentials = result.output.credentials

            # Create markdown report
            markdown_report = credentials_to_markdown(credentials)

            # Store the analysis as a file
            project_id = await file_project_id(self.postgres_connection_url, object_id)
            credentials_id = await self.storage.upload(markdown_report.encode("utf-8"), project_id=project_id)

            # Add transform (and finding) to database, in one transaction
            async with await psycopg.AsyncConnection.connect(self.postgres_connection_url) as conn:
                async with conn.cursor() as cur:
                    metadata = {
                        "file_name": "extracted_credentials.md",
                        "display_type_in_dashboard": "markdown",
                        "display_title": "LLM-Extracted Credentials",
                        "default_display": True,
                    }

                    await cur.execute(
                        INSERT_TRANSFORM,
                        (
                            object_id,
                            "llm_extracted_credentials",
                            credentials_id,
                            jsonb_dumps(metadata, column="transforms.metadata", object_id=object_id),
                        ),
                    )

                    # Create finding if credentials were found
                    if credentials:
                        display_data = FileObject(
                            type="finding_summary",
                            metadata={"summary": markdown_report},
                        )

                        await cur.execute(
                            """
                            INSERT INTO findings (
                                category, finding_name, origin_type, origin_name,
                                object_id, severity, raw_data, data
                            )
                            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                            ON CONFLICT DO NOTHING
                            """,
                            (
                                FindingCategory.CREDENTIAL.value,
                                "llm_extracted_credentials",
                                FindingOrigin.AI_AGENT.value,
                                "credential_analyzer",
                                object_id,
                                8,
                                jsonb_dumps(
                                    {"credentials": [cred.model_dump() for cred in credentials]},
                                    column="findings.raw_data",
                                    object_id=object_id,
                                    finding_name="llm_extracted_credentials",
                                ),
                                jsonb_dumps(
                                    [display_data.model_dump(mode="json")],
                                    column="findings.data",
                                    object_id=object_id,
                                    finding_name="llm_extracted_credentials",
                                ),
                            ),
                        )

            logger.debug("Credential analysis completed", object_id=object_id)
            return {
                "success": True,
                "credentials_found": bool(credentials),
                "transform_id": credentials_id,
            }

        except Exception as e:
            logger.exception("Credential analysis failed", object_id=object_id, error=type(e).__name__)
            return failure_result("llm_credential_analysis", e)


async def analyze_credentials(ctx: WorkflowActivityContext, activity_input: dict) -> dict:
    """Wrapper function to maintain compatibility with existing workflow calls."""
    agent = CredentialAnalyzer()
    return await agent.execute(ctx, activity_input)
