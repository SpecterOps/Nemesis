"""Service settings from environment variables, with pydantic-settings: one definition per variable (name, type,
default, validation), shared by every service through the sections below.

A service combines the sections it uses with its own fields:

    class Settings(LoggingSettings, DaprSettings, WorkflowConcurrencySettings):
        max_parallel_workflows: int = Field(5, ge=1)   # each service sets its own default
        tika_config: str = "/tika-config.json"

    settings = cached_settings(Settings)               # fails fast, naming the variable, on a bad value

A field `some_value` is the environment variable SOME_VALUE (the names compose and Helm set). An empty variable counts
as unset. Variables a container gets but no service reads itself are in CONTAINER_ONLY, so the drift test
(common/settings_contract.py) and the startup hints (common/env_hints.py) know them.
"""

import logging
from functools import cache
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

from pydantic import Field, ValidationError, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PositiveInt = Annotated[int, Field(ge=1)]
_LOG_LEVELS = ("CRITICAL", "ERROR", "WARNING", "WARN", "INFO", "DEBUG", "NOTSET")


class SettingsError(ValueError):
    """A service setting has an invalid value (the message names the environment variable)."""


class ServiceSettings(BaseSettings):
    """Settings read from environment variables named like the fields (upper case), without a prefix."""

    model_config = SettingsConfigDict(
        extra="ignore",  # a container carries many variables that aren't settings
        case_sensitive=False,
        env_ignore_empty=True,
        validate_default=True,
    )


def env_name(settings_cls: type[BaseSettings], field: str) -> str:
    """The environment variable of a field (its alias when it has one)."""
    info = settings_cls.model_fields.get(field)
    alias = info.validation_alias if info is not None else None
    return (alias if isinstance(alias, str) else field).upper()


def env_names(settings_cls: type[BaseSettings]) -> set[str]:
    return {env_name(settings_cls, field) for field in settings_cls.model_fields}


def load_settings[S: BaseSettings](settings_cls: type[S], **values: Any) -> S:
    """The settings from the environment; a bad value raises SettingsError naming its variable."""
    try:
        return settings_cls(**values)
    except ValidationError as e:
        problems = []
        for error in e.errors():
            field = str(error["loc"][0]) if error["loc"] else ""
            name = env_name(settings_cls, field) if field else settings_cls.__name__
            value = f"={error['input']!r}" if "input" in error and not isinstance(error["input"], dict) else ""
            problems.append(f"{name}{value}: {error['msg']}")
        raise SettingsError("Invalid setting(s): " + "; ".join(problems)) from None


@cache
def cached_settings[S: BaseSettings](settings_cls: type[S]) -> S:
    """load_settings, once per process (for values read at startup); cached_settings.cache_clear() in tests."""
    return load_settings(settings_cls)


# --- shared sections ---


class LoggingSettings(ServiceSettings):
    log_level: str = "INFO"
    workflow_runtime_log_level: str = "WARNING"
    workflow_client_log_level: str = "WARNING"

    @field_validator("log_level", "workflow_runtime_log_level", "workflow_client_log_level")
    @classmethod
    def _level(cls, value: str) -> str:
        level = value.strip().upper()
        if level not in _LOG_LEVELS:
            raise ValueError(f"must be one of {', '.join(_LOG_LEVELS)}")
        return level

    @property
    def numeric_log_level(self) -> int:
        return logging.getLevelNamesMapping()[self.log_level]


class TracingSettings(ServiceSettings):
    nemesis_monitoring: str = ""  # "enabled" exports traces (compose and Helm set "enabled" or "disabled")
    otel_exporter_otlp_traces_endpoint: str = "http://otel-collector:4317"
    otel_exporter_otlp_traces_endpoint_insecure: bool = True
    hostname: str = "unknown-host"  # Docker: the container ID, Kubernetes: the pod name

    @field_validator("nemesis_monitoring")
    @classmethod
    def _monitoring(cls, value: str) -> str:
        value = value.strip().lower()
        if value not in ("", "enabled", "disabled"):
            raise ValueError("must be enabled or disabled")
        return value

    @property
    def monitoring_enabled(self) -> bool:
        return self.nemesis_monitoring == "enabled"


class LlmSettings(ServiceSettings):
    """Whether the LLM services (agents, LiteLLM; --llm, Helm's llm.enabled) are deployed. Off (also when unset), the
    services don't call or wait on the agents, and the web interface hides the features that need them."""

    nemesis_llm: str = ""  # "enabled" or "disabled" (compose and Helm set one)

    @field_validator("nemesis_llm")
    @classmethod
    def _llm(cls, value: str) -> str:
        value = value.strip().lower()
        if value not in ("", "enabled", "disabled"):
            raise ValueError("must be enabled or disabled")
        return value

    @property
    def llm_enabled(self) -> bool:
        return self.nemesis_llm == "enabled"


class DaprSettings(ServiceSettings):
    dapr_http_port: int = 3500
    dapr_grpc_port: int = 50001
    app_id: str | None = None


class DbPoolSettings(ServiceSettings):
    db_pool_min_size: PositiveInt = 2
    db_pool_max_size: PositiveInt = 20

    @model_validator(mode="after")
    def _sizes(self) -> "DbPoolSettings":
        if self.db_pool_min_size > self.db_pool_max_size:
            raise ValueError("DB_POOL_MIN_SIZE must not exceed DB_POOL_MAX_SIZE")
        return self


class StorageSettings(ServiceSettings):
    """The object store: the bundled SeaweedFS, or any external S3-compatible store (AWS S3, MinIO, Ceph, ...), which the
    services reach through the egress proxy's storage listener (S3_PROXY_URL, set by the start scripts)."""

    storage_backend: Literal["seaweedfs", "s3"] = "seaweedfs"
    s3_endpoint: str = "http://seaweedfs:8333"  # a URL: http:// or https:// (verified), host and optional port
    s3_region: str = "us-east-1"  # the signing region (AWS: the bucket's region)
    s3_bucket: str = "files"
    s3_proxy_url: str = ""  # http://user:password@host:port, or empty for a direct connection
    # static: the service's own keys below. iam (Kubernetes on EKS): no keys; the pod's IAM role (IRSA web identity,
    # common.aws_auth) signs the requests
    s3_auth: Literal["static", "iam"] = "static"
    # This service's own keys (the bundled store gives each service an identity with only the access it needs)
    s3_access_key: str = ""
    s3_secret_key: str = Field(default="", repr=False)

    @field_validator("s3_endpoint")
    @classmethod
    def _endpoint(cls, value: str) -> str:
        url = urlsplit(value.strip())
        if url.scheme not in ("http", "https") or not url.hostname or url.path not in ("", "/") or url.query:
            raise ValueError(
                "must be an http:// or https:// URL with a host and optional port, e.g. https://s3.amazonaws.com"
            )
        url.port  # noqa: B018 (raises ValueError for a bad port)
        return f"{url.scheme}://{url.netloc}"

    @field_validator("s3_proxy_url")
    @classmethod
    def _proxy(cls, value: str) -> str:
        value = value.strip()
        if value:
            url = urlsplit(value)
            if url.scheme != "http" or not url.hostname:
                raise ValueError("must be empty or an http:// proxy URL")
            url.port  # noqa: B018
        return value

    @field_validator("s3_auth", mode="before")
    @classmethod
    def _auth(cls, value: object) -> object:
        return value.strip().lower() if isinstance(value, str) else value

    @field_validator("s3_region", "s3_bucket")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("must not be empty")
        return value.strip()

    @property
    def s3_host(self) -> str:
        """host[:port], as minio's client takes it."""
        return urlsplit(self.s3_endpoint).netloc

    @property
    def s3_secure(self) -> bool:
        return urlsplit(self.s3_endpoint).scheme == "https"


class ExtractionSettings(ServiceSettings):
    # Files extracted from containers, or carved out of other files, are republished with nesting_level + 1; past
    # this depth no children are produced, so a self-reproducing archive cannot recurse forever.
    max_extraction_nesting_level: PositiveInt = 8


class WorkflowRuntimeSettings(ServiceSettings):
    # Worker limits of the Dapr workflow SDK (not the Dapr Configuration: Dapr turns WorkflowsFastPath off when
    # workflow concurrency limits are set there)
    workflow_max_concurrent_activities: PositiveInt = 100
    workflow_max_concurrent_orchestrations: PositiveInt = 100
    workflow_thread_pool_workers: PositiveInt = 16


class WorkflowConcurrencySettings(ServiceSettings):
    """Workflows a service runs at once, and how long one may run. MAX_PARALLEL_WORKFLOWS has no shared default:
    each service sets its own (file-enrichment and document-conversion are tuned separately)."""

    max_parallel_workflows: PositiveInt
    max_workflow_execution_time: PositiveInt = 300


# Variables compose or Helm set on a service container that no service settings read, and why
CONTAINER_ONLY: dict[str, str] = {
    **dict.fromkeys(
        ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "NO_PROXY", "no_proxy"),
        "HTTP clients' proxy (egress proxy)",
    ),
    "DAPR_API_TOKEN": "read per call by common.dapr_auth, never cached",
    "APP_API_TOKEN": "what the Dapr sidecar presents to its app; read per call by common.auth.deps",
    "DAPR_LOG_LEVEL": "the Dapr sidecar's",
    "OMP_THREAD_LIMIT": "Tesseract (OCR) threads",
    "TIKA_USE_OCR": "selects the Tika config file",
    "MAGICK_TEMPORARY_PATH": "ImageMagick's temporary files (OCR preprocessing)",
    **dict.fromkeys(
        (
            "POSTGRES_USER",
            "POSTGRES_PASSWORD",
            "POSTGRES_HOST",
            "POSTGRES_PORT",
            "POSTGRES_DB",
            "POSTGRES_PARAMETERS",
            "RABBITMQ_USER",
            "RABBITMQ_PASSWORD",
            "RABBITMQ_CONNECTION_STRING",
        ),
        "secret or connection setting read from Dapr's secret store (with POSTGRES_AUTH=rds-iam: by common.db_auth)",
    ),  # fmt: skip
    "POSTGRES_AUTH": "how the services log in to PostgreSQL, read by common.db_auth (Kubernetes with RDS only)",
    **dict.fromkeys(
        ("AWS_REGION", "AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_STS_REGIONAL_ENDPOINTS"),
        "the pod's AWS web identity (IRSA), read by common.aws_auth and botocore",
    ),
}
