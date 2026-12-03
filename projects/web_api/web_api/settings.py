"""web-api's settings (environment variables). The service's are read once at import (a bad value stops it, naming
the variable); TEMP_CONTAINER_PATH and the disk-space alert settings are read per request. The lifespan logs hints
for mistyped names."""

from common.settings import (
    DaprSettings,
    DbPoolSettings,
    LoggingSettings,
    PositiveInt,
    ServiceSettings,
    StorageSettings,
    TracingSettings,
    cached_settings,
)
from pydantic import field_validator

DEFAULT_METRICS_URL = "http://seaweedfs:9324/metrics"


class DiskSpaceSettings(ServiceSettings):
    """Kept as text: storage_status parses them, and an invalid value disables the alerts (documented, tested)."""

    disk_space_alerts_enabled: str = "true"
    disk_space_alert_threshold_percent: str = "5"
    seaweedfs_metrics_url: str = DEFAULT_METRICS_URL


class UploadSettings(ServiceSettings):
    temp_container_path: str = "/tmp/containers"  # where uploaded containers are staged


class Settings(
    LoggingSettings, TracingSettings, DaprSettings, DbPoolSettings, StorageSettings, DiskSpaceSettings, UploadSettings
):
    default_expiration_days: PositiveInt = 100  # housekeeping deletes files this long after submission
    mounted_container_path: str = "/mounted-containers"  # large containers dropped here are processed
    cleanup_containers_after_processing: bool = True

    @field_validator("mounted_container_path")
    @classmethod
    def _no_trailing_slash(cls, value: str) -> str:
        return value.rstrip("/") or "/"


def get_settings() -> Settings:
    return cached_settings(Settings)
