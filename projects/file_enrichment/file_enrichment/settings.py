"""file-enrichment's settings (environment variables): the shared sections, the enrichment modules' and DPAPI's
(they run in this service), and its own. Read once at import (a bad value stops the service, naming the variable);
the lifespan logs hints for mistyped names."""

from typing import Annotated

from common.settings import (
    DaprSettings,
    DbPoolSettings,
    ExtractionSettings,
    LoggingSettings,
    PositiveInt,
    StorageSettings,
    TracingSettings,
    WorkflowConcurrencySettings,
    WorkflowRuntimeSettings,
    cached_settings,
)
from file_enrichment_modules.settings import ModuleSettings
from nemesis_dpapi.settings import DpapiSettings
from pydantic import Field, field_validator

PositiveFloat = Annotated[float, Field(gt=0)]


class Settings(
    LoggingSettings,
    TracingSettings,
    DaprSettings,
    DbPoolSettings,
    StorageSettings,
    ExtractionSettings,
    WorkflowRuntimeSettings,
    WorkflowConcurrencySettings,
    ModuleSettings,
    DpapiSettings,
):
    # Workflows run at once (document-conversion has its own MAX_PARALLEL_WORKFLOWS)
    max_parallel_workflows: PositiveInt = 5
    nemesis_url: str = "http://localhost/"
    # Per-call limits of an enrichment module. The workflow is terminated after MAX_WORKFLOW_EXECUTION_TIME, so a
    # module must give up well before that for the rest of the workflow to finish.
    enrichment_module_timeout_seconds: PositiveFloat = 180
    enrichment_module_should_process_timeout_seconds: PositiveFloat = 30
    enrichment_module_workers: PositiveInt = 8  # module calls at once (a worker thread and event loop each)
    # Timed-out calls whose thread is still running; at this many, module calls fail and /healthz reports unhealthy
    enrichment_module_max_stuck_workers: PositiveInt = 16
    enrichment_module_db_pool_max_size: PositiveInt = 3  # connections in each worker loop's database pool
    workflow_slot_wait_seconds: PositiveFloat = 600
    # Pause before answering RETRY for an error (the files component requeues at once)
    pubsub_error_retry_delay_seconds: PositiveFloat = 5
    # Seconds between checks for changed YARA rule sets (yara_rulesets) whose compile status is not recorded yet
    yara_ruleset_check_seconds: PositiveFloat = 5
    # How long an archive import may take, from the start of its workflow (MAX_WORKFLOW_EXECUTION_TIME bounds the
    # enrichment workflows only). Waiting for an archive worker that is starting counts against it.
    archive_import_max_seconds: PositiveInt = 6 * 3600
    # Extraction batches an import workflow commits before it continues as new, which keeps its history small
    archive_import_batches_per_run: Annotated[int, Field(ge=1, le=1000)] = 20
    # How long an enrichment workflow waits for the archive worker's listing of an archive before it goes on
    archive_listing_timeout_seconds: Annotated[int, Field(ge=10, le=240)] = 120
    # The most a File Viewer extraction ("Extract / Process Container Contents") writes, all members together
    stored_archive_max_extracted_bytes: PositiveInt = 1024 * 1024 * 1024

    @field_validator("nemesis_url")
    @classmethod
    def _trailing_slash(cls, value: str) -> str:
        return value if value.endswith("/") else f"{value}/"


def get_settings() -> Settings:
    return cached_settings(Settings)
