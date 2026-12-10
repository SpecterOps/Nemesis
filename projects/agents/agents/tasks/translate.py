"""Text translation agent using Pydantic AI."""

import asyncio

import structlog
from agents.agent_runs import failure_result
from agents.base_agent import BaseAgent
from agents.logger import set_agent_metadata
from agents.model_manager import ModelManager
from agents.prompt_manager import PromptManager
from agents.schemas import TranslationResponse
from agents.task_io import get_storage, read_text_content, store_markdown_transform
from common.db import get_postgres_connection_str
from common.helpers import as_uuid
from dapr.ext.workflow.workflow_activity_context import WorkflowActivityContext
from pydantic_ai import Agent
from pydantic_ai.settings import ModelSettings

logger = structlog.get_logger(__name__)


class TextTranslator(BaseAgent):
    """Agent for translating text content using LLM."""

    def __init__(self):
        super().__init__()
        self.prompt_manager = PromptManager(get_postgres_connection_str())
        self.name = "Text Translator"
        self.description = "Translates text content to a specified target language using a LLM"
        self.agent_type = "llm_based"
        self.has_prompt = True
        self.llm_temperature = 0.3
        self.system_prompt = """You are a document translation assistant. Translate the provided text to the specified target language. Preserve the original formatting, structure, and meaning as much as possible. If the document contains multiple languages, translate all text to the target language. Use markdown formatting where appropriate."""
        self.storage = get_storage()
        self.postgres_connection_url = get_postgres_connection_str()

    def get_prompt(self) -> str:
        """Get the text translation prompt from database or use default."""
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
        """Translate text content in the given file to the specified target language."""
        object_id = as_uuid(activity_input.get("object_id"))
        target_language = activity_input.get("target_language", "English")

        logger.debug("text_translation activity started", object_id=object_id, target_language=target_language)

        model = ModelManager.get_model()

        if not model:
            logger.warning("No model available from ModelManager")
            return {"success": False, "error": "AI model not available for text translation"}

        try:
            # Set metadata for this agent run
            set_agent_metadata(
                agent_name="text_translator",
                object_id=object_id,
                target_language=target_language,
                tags=["translation"],
            )

            # Get text content
            text_content = await read_text_content(self.storage, self.postgres_connection_url, object_id)
            if not text_content:
                return {"success": False, "error": "No text content found to translate"}

            # Get the current prompt from database or default
            current_prompt = await asyncio.to_thread(self.get_prompt)  # sync psycopg

            agent = Agent(
                model=model,
                system_prompt=current_prompt,
                output_type=TranslationResponse,
                capabilities=ModelManager.instrumentation_capabilities(),
                retries=3,
                model_settings=ModelSettings(temperature=self.llm_temperature),
            )

            prompt = f"Please translate this text to {target_language}. If the document contains multiple languages, translate all text to {target_language}:\n\n{text_content}"

            result = await agent.run(prompt)
            logger.debug(
                "Text translation LLM analysis completed",
                object_id=object_id,
                target_language=target_language,
                total_tokens=result.usage.total_tokens,
                request_tokens=result.usage.input_tokens,
                response_tokens=result.usage.output_tokens,
            )

            translated_text = result.output.translated_text

            translation_id = await store_markdown_transform(
                self.storage,
                self.postgres_connection_url,
                object_id,
                "text_translation",
                translated_text,
                {
                    "file_name": f"translation_{target_language.lower().replace(' ', '_')}.md",
                    "display_type_in_dashboard": "markdown",
                    "display_title": f"Translation ({target_language})",
                    "default_display": True,
                },
            )

            logger.debug("Text translation completed", object_id=object_id, target_language=target_language)
            return {"success": True, "transform_id": translation_id}

        except Exception as e:
            logger.exception("Text translation failed", object_id=object_id, error=type(e).__name__)
            return failure_result("translate", e)


async def translate_text(ctx: WorkflowActivityContext, activity_input: dict) -> dict:
    """Wrapper function to maintain compatibility with existing workflow calls."""
    agent = TextTranslator()
    return await agent.execute(ctx, activity_input)
