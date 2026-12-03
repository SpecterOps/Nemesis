"""Text translation agent using Pydantic AI."""

import tempfile
from uuid import UUID

import psycopg
import structlog
from agents.base_agent import BaseAgent
from agents.logger import set_agent_metadata
from agents.model_manager import ModelManager
from agents.prompt_manager import PromptManager
from agents.schemas import TranslationResponse
from agents.settings import TaskSettings
from common.db import get_postgres_connection_str
from common.helpers import as_uuid, jsonb_dumps
from common.settings import load_settings
from common.state_helpers import get_file_enriched
from common.storage import StorageS3
from dapr.ext.workflow.workflow_activity_context import WorkflowActivityContext
from pydantic_ai import Agent
from pydantic_ai.settings import ModelSettings


def _max_text_bytes() -> int:
    """AGENT_MAX_TEXT_BYTES: a large file is read only up to this many bytes (a ranged read)."""
    return load_settings(TaskSettings).agent_max_text_bytes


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
        self.storage = StorageS3()
        self.postgres_connection_url = get_postgres_connection_str()

    def _get_text_content(self, object_id: UUID) -> str:
        """Get text content from file or extracted_text transform."""
        try:
            file_enriched = get_file_enriched(object_id)

            if file_enriched.is_plaintext:
                try:
                    file_bytes = self.storage.download_bytes(object_id, length=_max_text_bytes())
                    return file_bytes.decode("utf-8", errors="replace")
                except Exception as e:
                    logger.warning(f"Failed to decode plaintext file content: {e}")

            # Look for extracted_text transform
            with psycopg.connect(self.postgres_connection_url) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT transform_object_id
                        FROM transforms
                        WHERE object_id = %s AND type = 'extracted_text'
                        LIMIT 1
                        """,
                        (object_id,),
                    )
                    result = cur.fetchone()
                    transform_object_id = result[0] if result else None
            if transform_object_id:
                try:
                    transform_bytes = self.storage.download_bytes(transform_object_id, length=_max_text_bytes())
                    return transform_bytes.decode("utf-8", errors="replace")
                except Exception as e:
                    logger.exception(f"Failed to get extracted text transform content: {e}")

            return ""

        except Exception as e:
            logger.exception(f"Error getting text content: {e}")
            return ""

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
            logger.warning("Error managing prompt, using default", agent_name=self.name, error=str(e))
            return self.system_prompt

    def execute(self, ctx: WorkflowActivityContext, activity_input: dict) -> dict:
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
            text_content = self._get_text_content(object_id)
            if not text_content:
                return {"success": False, "error": "No text content found to translate"}

            # Get the current prompt from database or default
            current_prompt = self.get_prompt()

            agent = Agent(
                model=model,
                system_prompt=current_prompt,
                output_type=TranslationResponse,
                capabilities=ModelManager.instrumentation_capabilities(),
                retries=3,
                model_settings=ModelSettings(temperature=self.llm_temperature),
            )

            prompt = f"Please translate this text to {target_language}. If the document contains multiple languages, translate all text to {target_language}:\n\n{text_content}"

            result = agent.run_sync(prompt)
            logger.debug(
                "Text translation LLM analysis completed",
                object_id=object_id,
                target_language=target_language,
                total_tokens=result.usage.total_tokens,
                request_tokens=result.usage.input_tokens,
                response_tokens=result.usage.output_tokens,
            )

            translated_text = result.output.translated_text

            # Store the translation as a file
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8") as tmp_translation:
                tmp_translation.write(translated_text)
                tmp_translation.flush()
                translation_id = self.storage.upload_file(tmp_translation.name)

            # Add transform to database
            with psycopg.connect(self.postgres_connection_url) as conn:
                with conn.cursor() as cur:
                    metadata = {
                        "file_name": f"translation_{target_language.lower().replace(' ', '_')}.md",
                        "display_type_in_dashboard": "markdown",
                        "display_title": f"Translation ({target_language})",
                        "default_display": True,
                    }

                    cur.execute(
                        """
                        INSERT INTO transforms (object_id, type, transform_object_id, metadata)
                        VALUES (%s, %s, %s, %s)
                        """,
                        (
                            object_id,
                            "text_translation",
                            translation_id,
                            jsonb_dumps(metadata, column="transforms.metadata", object_id=object_id),
                        ),
                    )
                conn.commit()

            logger.debug("Text translation completed", object_id=object_id, target_language=target_language)
            return {"success": True, "transform_id": translation_id}

        except Exception as e:
            logger.exception("Text translation failed", object_id=object_id, error=str(e))
            return {"success": False, "error": str(e)}


def translate_text(ctx: WorkflowActivityContext, activity_input: dict) -> dict:
    """Wrapper function to maintain compatibility with existing workflow calls."""
    agent = TextTranslator()
    return agent.execute(ctx, activity_input)
