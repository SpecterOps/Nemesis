"""housekeeping's settings (environment variables), read once at import (a bad value stops the service, naming the
variable). The lifespan logs hints for mistyped names."""

from apscheduler.triggers.cron import CronTrigger
from common.settings import (
    DaprSettings,
    DbPoolSettings,
    LlmSettings,
    LoggingSettings,
    StorageSettings,
    TracingSettings,
    cached_settings,
)
from pydantic import NonNegativeInt, PositiveInt, field_validator


class Settings(LoggingSettings, TracingSettings, DaprSettings, DbPoolSettings, StorageSettings, LlmSettings):
    # Agent runs about no file or finding are deleted this long after they ended, and decided MCP actions lose their
    # content this long after the decision (everything else lives as long as its project)
    default_expiration_days: PositiveInt = 100
    # A chat (and the agent runs of its turns) is deleted this long after its last message; 0 keeps it until the
    # project's data is deleted
    chat_retention_days: NonNegativeInt = 90
    cleanup_schedule: str = "*/5 * * * *"  # crontab: when the cleanup runs
    # The deployment runs the folder watcher (the mounted container folder): it is asked to drop a project's files too
    enable_mounted_containers: bool = False

    @field_validator("cleanup_schedule")
    @classmethod
    def _crontab(cls, value: str) -> str:
        CronTrigger.from_crontab(value)  # raises ValueError for a schedule the scheduler can't use
        return value


def get_settings() -> Settings:
    return cached_settings(Settings)
