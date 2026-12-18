"""document-conversion's settings (environment variables). The service's are read once at import (a bad value stops
it, naming the variable); Tika's when Tika is configured. The lifespan logs hints for mistyped names."""

from common.settings import (
    DaprSettings,
    DbPoolSettings,
    LoggingSettings,
    PositiveInt,
    ServiceSettings,
    StorageSettings,
    TracingSettings,
    WorkflowConcurrencySettings,
    WorkflowRuntimeSettings,
    cached_settings,
)

DEFAULT_TIKA_CONFIG = "/tika-config.json"


class TikaSettings(ServiceSettings):
    tika_classpath: str = "/opt/tika/lib/*"
    tika_config: str = DEFAULT_TIKA_CONFIG
    # Tika's temporary files (a size-capped tmpfs in compose and Helm)
    tika_scratch_dir: str = "/tika-scratch"
    # Tesseract languages for OCR, "+" or space separated (e.g. "eng chi_sim"); checked by ocr_languages_from_env
    tika_ocr_languages: str = "eng"


class Settings(
    LoggingSettings,
    TracingSettings,
    DaprSettings,
    DbPoolSettings,
    StorageSettings,
    WorkflowRuntimeSettings,
    WorkflowConcurrencySettings,
    TikaSettings,
):
    # Conversions run at once (file-enrichment has its own MAX_PARALLEL_WORKFLOWS)
    max_parallel_workflows: PositiveInt = 5


def get_settings() -> Settings:
    return cached_settings(Settings)
