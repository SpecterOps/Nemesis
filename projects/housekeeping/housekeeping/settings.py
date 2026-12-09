"""housekeeping's settings (environment variables), read once at import (a bad value stops the service, naming the
variable). The lifespan logs hints for mistyped names."""

from apscheduler.triggers.cron import CronTrigger
from common.settings import (
    DaprSettings,
    DbPoolSettings,
    LoggingSettings,
    PositiveInt,
    StorageSettings,
    TracingSettings,
    cached_settings,
)
from pydantic import field_validator


class Settings(LoggingSettings, TracingSettings, DaprSettings, DbPoolSettings, StorageSettings):
    # Files are deleted this long after submission; a project with no files is kept this long after its last update;
    # agent runs about no file or finding, and the content of decided MCP actions, this long after they ended
    default_expiration_days: PositiveInt = 100
    cleanup_schedule: str = "*/5 * * * *"  # crontab: when the cleanup runs

    @field_validator("cleanup_schedule")
    @classmethod
    def _crontab(cls, value: str) -> str:
        CronTrigger.from_crontab(value)  # raises ValueError for a schedule the scheduler can't use
        return value


def get_settings() -> Settings:
    return cached_settings(Settings)
