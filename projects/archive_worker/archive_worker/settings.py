"""archive-worker's settings (environment variables), read once at import: a bad value stops the service, naming the
variable. The lifespan logs hints for mistyped names.

The worker has no database, pub/sub or secret store settings on purpose: it is assumed compromised by any file it
parses, so it gets nothing it would need to reach them.
"""

from typing import Annotated

from common.scratch import SCRATCH_ROOT
from common.settings import (
    DaprSettings,
    LoggingSettings,
    PositiveInt,
    StorageSettings,
    TracingSettings,
    WorkflowRuntimeSettings,
    cached_settings,
)
from pydantic import Field

MiB = 1024 * 1024


class Settings(LoggingSettings, TracingSettings, DaprSettings, StorageSettings, WorkflowRuntimeSettings):
    # Extraction batches this replica runs at once; more wait for a slot (the activity stays scheduled)
    archive_batch_slots: PositiveInt = 3
    # Interactive ZIP reads (MCP) this replica runs at once, apart from the batches: a read never waits for a batch
    archive_interactive_slots: PositiveInt = 1
    # How long an interactive read waits for its slot before it is refused as busy
    archive_interactive_wait_seconds: Annotated[float, Field(gt=0, le=30)] = 5.0
    # How long one interactive read may take in all (well inside the MCP request's 60 seconds)
    zip_call_seconds: Annotated[float, Field(gt=0, le=50)] = 30.0
    # The largest ZIP an interactive read opens (web-api's MCP_MAX_ZIP_BYTES today)
    zip_max_archive_bytes: Annotated[int, Field(ge=1, le=4_294_967_296)] = 200 * MiB

    # Every temporary file goes under here, per project (common.scratch); wiped at start, so a crash leaves nothing
    scratch_dir: str = str(SCRATCH_ROOT)
    # The mounted intake's claims folder: a MountedClaimSource's claim_path is relative to it (mounted read-only)
    claims_dir: str = "/mounted-containers/.claims"

    # Extracted members uploaded at once per batch, and the bytes they may hold in scratch together (a single larger
    # member is still uploaded, alone)
    member_upload_concurrency: Annotated[int, Field(ge=1, le=16)] = 4
    member_upload_window_bytes: Annotated[int, Field(ge=1)] = 1024 * MiB
    # Ranged reads of a stored archive: bytes fetched per request, and how many fetched blocks are kept
    ranged_read_block_bytes: Annotated[int, Field(ge=64 * 1024, le=64 * MiB)] = 4 * MiB
    ranged_read_cached_blocks: Annotated[int, Field(ge=1, le=64)] = 8
    # How long one member path may take to test against an import's regex filters, all patterns together
    filter_match_seconds: Annotated[float, Field(gt=0, le=10)] = 0.25


def get_settings() -> Settings:
    return cached_settings(Settings)
