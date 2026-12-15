"""Text extraction activities."""

import asyncio
import os
import re
import tempfile
from pathlib import Path
from types import SimpleNamespace

import document_conversion.global_vars as global_vars
import jpype
import jpype.imports
from common.helpers import as_uuid
from common.logger import get_logger
from common.models import Transform
from common.settings import load_settings
from common.state_helpers import get_file_enriched_async
from common.storage import StorageS3
from common.workflows.setup import workflow_activity
from dapr.ext.workflow.workflow_activity_context import WorkflowActivityContext
from document_conversion.settings import TikaSettings

logger = get_logger(__name__)

storage = StorageS3()
java = SimpleNamespace()  # Java types namespace - initialized in init_jvm
tika_instance: jpype.JClass | None = None  # Initialized by init_tika()


@workflow_activity
async def extract_text(ctx: WorkflowActivityContext, file_input: dict) -> dict | None:
    """Extract text using Tika."""
    global tika_instance

    if not tika_instance:
        raise ValueError("Tika is not initialized")

    object_id = as_uuid(file_input.get("object_id"))
    result = None

    assert global_vars.tracking_service is not None, "tracking_service must be initialized"

    try:
        file_enriched = await get_file_enriched_async(object_id, global_vars.asyncpg_pool)

        if not can_extract_plaintext(file_enriched.mime_type):
            return None

        async with storage.download(file_enriched.object_id, project_id=file_enriched.project_id) as temp_file:
            extracted_text: str | None = None
            try:
                extracted_text = await asyncio.to_thread(parse_tika_file, temp_file.name)

            except Exception as e:
                failure = f"extract_tika_text:{e}" if isinstance(e, TikaParseError) else "extract_tika_text"
                logger.warning(
                    "Tika extraction failed",
                    object_id=file_enriched.object_id,
                    error=type(e).__name__,
                    failure=failure,
                )
                # Record failure in database
                await global_vars.tracking_service.update_enrichment_results(
                    instance_id=ctx.workflow_id,
                    failure_list=[failure],
                )

            # Tika pads its output with blank lines: whitespace alone is no text
            extracted_text = extracted_text.strip() if extracted_text else None
            if not extracted_text:
                logger.debug("Text extraction complete: no text extracted.")
                return None

            # Upload extracted text (encoding a large document takes a while: off the loop)
            object_id = await storage.upload(
                await asyncio.to_thread(extracted_text.encode, "utf-8"), project_id=file_enriched.project_id
            )

            transform = Transform(
                type="extracted_text",
                object_id=object_id,
                metadata={
                    "file_name": "extracted_plaintext.txt",
                    "display_type_in_dashboard": "monaco",
                    "display_title": "Extracted Plaintext",
                },
            )

            # Record success in database
            await global_vars.tracking_service.update_enrichment_results(
                instance_id=ctx.workflow_id,
                success_list=["extract_tika_text"],
            )

            logger.debug("Text extracted to extracted_plaintext.txt with Tika", object_id=file_enriched.object_id)

            result = transform.model_dump()
            return result

    except Exception as e:
        logger.exception(message="Unexpected error performing text extraction", object_id=object_id)

        # Record failure in database
        try:
            await global_vars.tracking_service.update_enrichment_results(
                instance_id=ctx.workflow_id,
                failure_list=[f"extract_tika_text:{str(e)[:100]}"],
            )
        except Exception as db_error:
            logger.exception(f"Failed to update extract_tika_text failure in database: {type(db_error).__name__}")

        raise


def can_extract_plaintext(mime_type: str) -> bool:
    """Returns True if the file's mime type can be used with Tika."""

    # from https://tika.apache.org/2.8.0/formats.html#Full_list_of_Supported_Formats_in_standard_artifacts
    supported_mime_types = {
        "text/csv": 1,
        # "text/plain": 1,
        "text/html": 1,
        "application/vnd.wap.xhtml+xml": 1,
        "application/x-asp": 1,
        "application/xhtml+xml": 1,
        "image/png": 1,
        "image/vnd.wap.wbmp": 1,
        "image/x-jbig2": 1,
        "image/bmp": 1,
        "image/x-xcf": 1,
        "image/gif": 1,
        "image/x-ms-bmp": 1,
        "image/jpeg": 1,
        # "application/mbox": 1,
        "image/emf": 1,
        # "application/x-msaccess": 1,
        "application/x-tika-msoffice-embedded; format=ole10_native": 1,
        "application/msword": 1,
        "application/vnd.visio": 1,
        "application/x-tika-ole-drm-encrypted": 1,
        "application/vnd.ms-project": 1,
        "application/x-tika-msworks-spreadsheet": 1,
        "application/x-mspublisher": 1,
        "application/vnd.ms-powerpoint": 1,
        "application/x-tika-msoffice": 1,
        "application/sldworks": 1,
        "application/x-tika-ooxml-protected": 1,
        "application/vnd.ms-excel": 1,
        # "application/vnd.ms-outlook": 1,
        "application/vnd.ms-excel.workspace.3": 1,
        "application/vnd.ms-excel.workspace.4": 1,
        "application/vnd.ms-excel.sheet.2": 1,
        "application/vnd.ms-excel.sheet.3": 1,
        "application/vnd.ms-excel.sheet.4": 1,
        "image/wmf": 1,
        "application/vnd.ms-htmlhelp": 1,
        "application/x-chm": 1,
        "application/chm": 1,
        "application/onenote; format=one": 1,
        "application/vnd.ms-powerpoint.template.macroenabled.12": 1,
        "application/vnd.ms-excel.addin.macroenabled.12": 1,
        "application/vnd.openxmlformats-officedocument.wordprocessingml.template": 1,
        "application/vnd.ms-excel.sheet.binary.macroenabled.12": 1,
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document": 1,
        "application/vnd.ms-powerpoint.slide.macroenabled.12": 1,
        "application/vnd.ms-visio.drawing": 1,
        "application/vnd.ms-powerpoint.slideshow.macroenabled.12": 1,
        "application/vnd.ms-powerpoint.presentation.macroenabled.12": 1,
        "application/vnd.openxmlformats-officedocument.presentationml.slide": 1,
        "application/vnd.ms-excel.sheet.macroenabled.12": 1,
        "application/vnd.ms-word.template.macroenabled.12": 1,
        "application/vnd.ms-word.document.macroenabled.12": 1,
        "application/vnd.ms-powerpoint.addin.macroenabled.12": 1,
        "application/vnd.openxmlformats-officedocument.spreadsheetml.template": 1,
        "application/vnd.ms-xpsdocument": 1,
        "application/vnd.ms-visio.drawing.macroenabled.12": 1,
        "application/vnd.ms-visio.template.macroenabled.12": 1,
        "model/vnd.dwfx+xps": 1,
        "application/vnd.openxmlformats-officedocument.presentationml.template": 1,
        "application/vnd.openxmlformats-officedocument.presentationml.presentation": 1,
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": 1,
        "application/vnd.ms-visio.stencil": 1,
        "application/vnd.ms-visio.template": 1,
        "application/vnd.openxmlformats-officedocument.presentationml.slideshow": 1,
        "application/vnd.ms-visio.stencil.macroenabled.12": 1,
        "application/vnd.ms-excel.template.macroenabled.12": 1,
        "application/vnd.ms-word2006ml": 1,
        "application/vnd.ms-outlook-pst": 1,
        "application/rtf": 1,
        "application/vnd.ms-wordml": 1,
        "image/ocr-x-portable-pixmap": 1,
        "image/ocr-jpx": 1,
        "image/x-portable-pixmap": 1,
        "image/ocr-jpeg": 1,
        "image/ocr-jp2": 1,
        "image/jpx": 1,
        "image/ocr-png": 1,
        "image/ocr-tiff": 1,
        "image/ocr-gif": 1,
        "image/ocr-bmp": 1,
        "image/jp2": 1,
        "application/pdf": 1,
        "application/vnd.wordperfect; version=5.1": 1,
        "application/vnd.wordperfect; version=5.0": 1,
        "application/vnd.wordperfect; version=6.x": 1,
        "application/xml": 1,
    }

    return mime_type in supported_mime_types


TIKA_CLASSPATH = load_settings(TikaSettings).tika_classpath
TIKA_SCRATCH_DIR = Path(load_settings(TikaSettings).tika_scratch_dir)
TIKA_WORKERS = 2
TIKA_TASK_TIMEOUT_MS = 300_000
TIKA_PROGRESS_TIMEOUT_MS = 120_000
TIKA_TEXT_LIMIT = 1_000_000
_LANGUAGE_PLACEHOLDER = '"language": "eng"'
# Tesseract's data for the OCR languages other than English (infra/docker/ocr_languages)
OCR_LANGUAGES_DIR = Path("/ocr-languages")
_OCR_LANGUAGES = re.compile(r"^[A-Za-z0-9_/]+(\+[A-Za-z0-9_/]+)*$")


def init_jvm():
    """Initialize Java Virtual Machine and load Java classes."""
    if not jpype.isJVMStarted():
        logger.info("Starting JVM")
        jpype.startJVM(f"-Djava.io.tmpdir={TIKA_SCRATCH_DIR}", classpath=[TIKA_CLASSPATH])
        logger.info("JVM started successfully")
    else:
        logger.info("JVM already running")

    java.ForkParser = jpype.JClass("org.apache.tika.pipes.fork.PipesForkParser")
    java.ForkConfig = jpype.JClass("org.apache.tika.pipes.fork.PipesForkParserConfig")
    java.ForkParserException = jpype.JClass("org.apache.tika.pipes.fork.PipesForkParserException")
    java.TimeoutLimits = jpype.JClass("org.apache.tika.config.TimeoutLimits")
    java.HandlerType = jpype.JClass("org.apache.tika.sax.BasicContentHandlerFactory$HANDLER_TYPE")
    java.ParseMode = jpype.JClass("org.apache.tika.pipes.api.ParseMode")
    java.Paths = jpype.JClass("java.nio.file.Paths")

    logger.info("Java classes loaded and configured")


class TikaParseError(RuntimeError):
    """A Tika failure whose message contains only a worker status code."""


def parse_tika_file(path: str) -> str:
    parser = tika_instance
    if parser is None:
        raise RuntimeError("Tika is not initialized")
    try:
        result = parser.parse(java.Paths.get(path))
    except java.ForkParserException as e:
        raise TikaParseError(str(e.getStatus().name())) from None
    if not result.isSuccess():
        raise TikaParseError(str(result.getStatus().name()))
    content = result.getContent()
    return str(content) if content is not None else ""


def ocr_languages_from_env() -> str:
    """TIKA_OCR_LANGUAGES ("eng chi_sim", "eng+deu") as Tesseract's '+'-joined list."""
    #   Note: Use underscores for language types, not hyphens (chi_sim not chi-sim)
    raw = load_settings(TikaSettings).tika_ocr_languages.strip() or "eng"
    languages = "+".join(raw.replace("-", "_").replace("+", " ").split())
    if not _OCR_LANGUAGES.match(languages):
        raise ValueError(f"TIKA_OCR_LANGUAGES has an invalid language name: {raw!r}")
    return languages


def render_tika_config(config_json: str, ocr_languages: str) -> str:
    """Put the OCR languages into a Tika JSON config (a no-op for configs without OCR)."""
    return config_json.replace(_LANGUAGE_PLACEHOLDER, f'"language": "{ocr_languages}"')


def use_ocr_languages(config_json: str, ocr_languages: str) -> None:
    """OCR in languages other than English (built in) reads them from the ocr-languages volume: Tesseract's
    TESSDATA_PREFIX, set before the JVM starts, since Tika's Tesseract processes get the JVM's environment."""
    if '"tesseract-ocr-parser"' not in config_json:
        return
    others = [language for language in ocr_languages.split("+") if language != "eng"]
    if not others:
        return
    missing = [language for language in others if not (OCR_LANGUAGES_DIR / f"{language}.traineddata").is_file()]
    if missing:
        raise RuntimeError(
            f"OCR languages {', '.join(missing)} aren't in {OCR_LANGUAGES_DIR}: start Nemesis with OCR on and "
            "TIKA_OCR_LANGUAGES naming them (the start scripts then run the ocr-languages service, which copies "
            "them there)"
        )
    if jpype.isJVMStarted():
        logger.warning("The JVM started before the OCR languages were set; Tesseract may not find them")
    os.environ["TESSDATA_PREFIX"] = str(OCR_LANGUAGES_DIR)


def init_tika():
    """Initialize Tika from its JSON config (TIKA_CONFIG), with the OCR languages substituted."""
    global tika_instance
    config_path = load_settings(TikaSettings).tika_config
    ocr_languages = ocr_languages_from_env()
    logger.info("Configuring Tika", ocr_languages=ocr_languages)

    with open(config_path) as f:
        config_json = render_tika_config(f.read(), ocr_languages)
    use_ocr_languages(config_json, ocr_languages)
    init_jvm()

    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", dir=TIKA_SCRATCH_DIR, delete=False) as temp_config:
        temp_config.write(config_json)
        temp_config_path = temp_config.name

    try:
        config = java.ForkConfig()
        config.setUserConfigPath(java.Paths.get(temp_config_path))
        config.setNumClients(TIKA_WORKERS)
        config.setHandlerType(java.HandlerType.TEXT)
        config.setParseMode(java.ParseMode.CONCATENATE)
        config.setWriteLimit(TIKA_TEXT_LIMIT)
        config.setTimeoutLimits(java.TimeoutLimits(TIKA_TASK_TIMEOUT_MS, TIKA_PROGRESS_TIMEOUT_MS))
        config.getPipesConfig().setSocketTimeoutMillis(TIKA_TASK_TIMEOUT_MS + 15_000)
        for argument in (
            "-Xmx768m",
            "-XX:ActiveProcessorCount=1",
            "-XX:+ExitOnOutOfMemoryError",
            "-Djdk.xml.maxElementDepth=256",
            f"-Djava.io.tmpdir={TIKA_SCRATCH_DIR}",
        ):
            config.addJvmArg(argument)
        parser = java.ForkParser(config)
        try:
            parser.start()
        except BaseException:
            parser.close()
            raise
        tika_instance = parser
        logger.info("Tika initialized successfully", ocr_languages=ocr_languages)
    except Exception:
        logger.exception("Failed to load Tika config", ocr_languages=ocr_languages)
        raise
    finally:
        os.unlink(temp_config_path)


def close_tika() -> None:
    global tika_instance
    parser, tika_instance = tika_instance, None
    if parser is not None:
        parser.close()
