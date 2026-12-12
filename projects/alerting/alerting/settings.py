"""alerting's settings (environment variables). The service's are read once at import (a bad value stops it, naming
the variable); APPRISE_URLS and the Dapr port when used. The lifespan logs hints for mistyped names."""

from typing import Annotated

from common.project_alerts import ProjectAlertSettings
from common.settings import (
    DaprSettings,
    DbPoolSettings,
    LlmSettings,
    LoggingSettings,
    PositiveInt,
    ServiceSettings,
    TracingSettings,
    cached_settings,
)
from pydantic import Field, field_validator


class AppriseSettings(ServiceSettings):
    apprise_urls: str = ""  # comma-separated Apprise URLs, each optionally with a ?tag=


class AlertingDbSettings(ServiceSettings):
    """The database alerting logs in to as nemesis_alerting (it reads no Dapr secret)."""

    postgres_host: str = "postgres"
    postgres_port: Annotated[int, Field(gt=0, lt=65536)] = 5432
    postgres_db: str = "enrichment"
    nemesis_alerting_db_password: str = ""  # of nemesis_alerting, the role the alerting schema's functions are for


class Settings(
    LoggingSettings,
    TracingSettings,
    LlmSettings,
    DaprSettings,
    DbPoolSettings,
    AppriseSettings,
    ProjectAlertSettings,
    AlertingDbSettings,
):
    alert_settings_wait_seconds: Annotated[float, Field(gt=0)] = 120  # wait for the alert settings at startup
    max_concurrent_alerts: PositiveInt = 10
    max_alert_retries: Annotated[int, Field(ge=0)] = 5
    retry_delay_seconds: Annotated[int, Field(ge=0)] = 30
    nemesis_url: str = "http://localhost/"

    @field_validator("nemesis_url")
    @classmethod
    def _trailing_slash(cls, value: str) -> str:
        return value if value.endswith("/") else f"{value}/"


def get_settings() -> Settings:
    return cached_settings(Settings)
