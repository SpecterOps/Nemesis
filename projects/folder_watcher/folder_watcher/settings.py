"""folder-watcher's settings (environment variables), read once at import: a bad value stops the service, naming the
variable. The lifespan logs hints for mistyped names.

No database, object storage or secret store settings: the watcher reads none of them. It moves files within the
mounted folder and talks to file-enrichment through its Dapr sidecar.
"""

from typing import Annotated

from common.settings import DaprSettings, LoggingSettings, TracingSettings, cached_settings
from pydantic import Field, field_validator


class Settings(LoggingSettings, TracingSettings, DaprSettings):
    # The mounted folder containers are dropped into (read-write: files are claimed, moved and deleted here)
    mounted_container_path: str = "/mounted-containers"
    # Where claimed files wait for the archive worker: on the same filesystem as the folder (a claim is a rename), and
    # what the archive worker mounts read-only as its claims folder
    claims_path: str = "/mounted-containers/.claims"
    # true: an archive whose extraction succeeded is deleted; false: moved to completed/<project id>/
    cleanup_containers_after_processing: bool = True
    # A file is claimed once its size and modification time have not changed for this long
    settle_seconds: Annotated[float, Field(ge=1, le=3600)] = 60.0
    # How often the folder is scanned and the claimed files' imports are checked
    scan_interval_seconds: Annotated[float, Field(ge=1, le=600)] = 10.0
    # One call to file-enrichment
    coordinator_timeout_seconds: Annotated[float, Field(ge=1, le=120)] = 30.0

    @field_validator("mounted_container_path", "claims_path")
    @classmethod
    def _no_trailing_slash(cls, value: str) -> str:
        return value.rstrip("/") or "/"


def get_settings() -> Settings:
    return cached_settings(Settings)
