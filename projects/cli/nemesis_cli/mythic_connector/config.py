"""Settings of the Mythic connector (connect-mythic).

Layered like every CLI setting (nemesis_cli/settings_base.py): command-line flags > environment variables
NEMESIS_MYTHIC__<SECTION>__<KEY> (e.g. NEMESIS_MYTHIC__DB__PATH, NEMESIS_MYTHIC__NETWORKING__CA_FILE) > the YAML file
given with -c > defaults. MythicSyncSettings validates them; the connector uses the dataclasses below (Settings).
"""

from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import ParseResult, urlparse
from uuid import UUID

from nemesis_cli.config import default_state_dir, reject_password_credential
from nemesis_cli.settings_base import load_yaml_settings
from nemesis_cli.tls_trust import resolve_ca_file
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ENV_PREFIX = "NEMESIS_MYTHIC__"
DEFAULT_PENDING_GIVE_UP_DAYS = 7
DEFAULT_MAX_PENDING_SUBSCRIPTIONS = 10


@dataclass
class UsernamePasswordCredential:
    username: str
    password: str


@dataclass
class TokenCredential:
    token: str


@dataclass
class MythicConfig:
    url: str
    credential: UsernamePasswordCredential | TokenCredential
    agent_id: str = "mythic"

    def __post_init__(self):
        if not isinstance(self.agent_id, str) or not self.agent_id.strip():
            raise ValueError("mythic.agent_id must be a nonempty string")

    @classmethod
    def from_dict(cls, data: dict) -> "MythicConfig":
        url_value = data["url"]
        if isinstance(url_value, list):
            url_value = url_value[0]

        cred_data = data["credential"]
        if cred_data.get("token") is not None:
            credential = TokenCredential(token=cred_data["token"])
        else:
            credential = UsernamePasswordCredential(username=cred_data["username"], password=cred_data["password"])

        return cls(url=url_value, credential=credential, agent_id=data.get("agent_id", "mythic"))


@dataclass
class NemesisConfig:
    url: ParseResult
    credential: TokenCredential
    max_file_size: int
    # PEM bundle of CAs to trust for Nemesis instead of the system store; None uses the system store.
    ca_file: str | None = None

    def __post_init__(self):
        self.ca_file = resolve_ca_file(self.ca_file, "nemesis.ca_file")
        # If a string was passed in, parse it
        if isinstance(self.url, str):
            self.url = urlparse(self.url)
        elif isinstance(self.url, list):
            self.url = urlparse(self.url[0])

        # Validate URL
        if not self.url.scheme or not self.url.netloc:
            raise ValueError(f"Invalid URL format - missing scheme or host: {self.url}")

    @classmethod
    def from_dict(cls, data: dict) -> "NemesisConfig":
        url_value = data["url"]
        if isinstance(url_value, list):
            url_value = url_value[0]

        return cls(
            url=url_value,
            credential=TokenCredential(token=data["credential"]["token"]),
            max_file_size=data["max_file_size"],
            ca_file=data.get("ca_file"),
        )


@dataclass
class DatabaseConfig:
    path: str

    @classmethod
    def from_dict(cls, data: dict) -> "DatabaseConfig":
        return cls(path=str(Path(str(data["path"])).expanduser()))


@dataclass
class NetworkingConfig:
    timeout_sec: int
    validate_https_certs: bool
    # PEM bundle of CAs to trust for Mythic instead of the system store; None uses the system store.
    ca_file: str | None = None

    def __post_init__(self):
        self.ca_file = resolve_ca_file(self.ca_file, "networking.ca_file")

    @classmethod
    def from_dict(cls, data: dict) -> "NetworkingConfig":
        return cls(
            timeout_sec=data["timeout_sec"],
            validate_https_certs=data["validate_https_certs"],
            ca_file=data.get("ca_file"),
        )


@dataclass
class SyncConfig:
    # Give up on a download whose chunk count has not changed for this many days (dead callback).
    pending_give_up_days: int = DEFAULT_PENDING_GIVE_UP_DAYS
    # Live-query websockets for pending files (100 files each); pending files beyond these are polled.
    max_pending_subscriptions: int = DEFAULT_MAX_PENDING_SUBSCRIPTIONS

    def __post_init__(self):
        if isinstance(self.pending_give_up_days, bool) or not isinstance(self.pending_give_up_days, int):
            raise ValueError("sync.pending_give_up_days must be an integer")
        if self.pending_give_up_days <= 0:
            raise ValueError("sync.pending_give_up_days must be positive")
        if isinstance(self.max_pending_subscriptions, bool) or not isinstance(self.max_pending_subscriptions, int):
            raise ValueError("sync.max_pending_subscriptions must be an integer")
        if self.max_pending_subscriptions <= 0:
            raise ValueError("sync.max_pending_subscriptions must be positive")

    @classmethod
    def from_dict(cls, data: dict | None) -> "SyncConfig":
        data = data or {}
        return cls(
            pending_give_up_days=data.get("pending_give_up_days", DEFAULT_PENDING_GIVE_UP_DAYS),
            max_pending_subscriptions=data.get("max_pending_subscriptions", DEFAULT_MAX_PENDING_SUBSCRIPTIONS),
        )


@dataclass
class Settings:
    # The Nemesis project, by name or id, as configured
    project: str
    mythic: MythicConfig
    nemesis: NemesisConfig
    db: DatabaseConfig
    networking: NetworkingConfig
    sync: SyncConfig = field(default_factory=SyncConfig)
    # Its id, looked up when the connector starts
    project_id: UUID | None = None

    @classmethod
    def from_settings(cls, settings: "MythicSyncSettings") -> "Settings":
        data = settings.model_dump()
        return cls(
            project=data["project"],
            mythic=MythicConfig.from_dict(data["mythic"]),
            nemesis=NemesisConfig.from_dict(data["nemesis"]),
            db=DatabaseConfig.from_dict(data["db"]),
            networking=NetworkingConfig.from_dict(data["networking"]),
            sync=SyncConfig.from_dict(data["sync"]),
        )


# --- validation: the settings file and environment, before they become the dataclasses above ---


def _not_bool(value: object) -> object:
    if isinstance(value, bool):
        raise ValueError("must be a whole number, not true/false")
    return value


# A whole number from the file or an environment variable ("9"); true/false is refused (YAML would read it as 1/0)
WholeNumber = Annotated[int, BeforeValidator(_not_bool)]


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid")


class _Credential(_Section):
    """Either username and password, or a token alone."""

    username: str | None = None
    password: str | None = None
    token: str | None = None

    @model_validator(mode="after")
    def _one_kind(self) -> "_Credential":
        if self.token is not None:
            if self.username is not None or self.password is not None:
                raise ValueError("a credential is either a token or a username and password, not both")
        elif self.username is None or self.password is None:
            raise ValueError("a credential needs a username and password (or a token)")
        return self


class _NemesisCredential(_Section):
    """A Nemesis API token (nem_...)."""

    token: Annotated[str, Field(min_length=1, pattern=r"^\S+$")]


class _Mythic(_Section):
    url: str | list[str]
    credential: _Credential
    agent_id: Annotated[str, Field(min_length=1, pattern=r"\S")] = "mythic"


class _Nemesis(_Section):
    url: str | list[str]
    credential: Annotated[_NemesisCredential, BeforeValidator(reject_password_credential)]
    max_file_size: WholeNumber = 1_000_000_000
    ca_file: str | None = None


class _Database(_Section):
    # Per-user state directory, the same default as the Cobalt Strike and Outflank connectors
    path: str = Field(default_factory=lambda: str(default_state_dir()))


class _Networking(_Section):
    timeout_sec: WholeNumber = 30
    validate_https_certs: bool = True
    ca_file: str | None = None


class _Sync(_Section):
    pending_give_up_days: Annotated[WholeNumber, Field(gt=0)] = DEFAULT_PENDING_GIVE_UP_DAYS
    max_pending_subscriptions: Annotated[WholeNumber, Field(gt=0)] = DEFAULT_MAX_PENDING_SUBSCRIPTIONS


class MythicSyncSettings(BaseSettings):
    model_config = SettingsConfigDict(extra="forbid")

    project: Annotated[str, Field(min_length=1, pattern=r"\S")] = "ASSESS-TEST"
    mythic: _Mythic
    nemesis: _Nemesis
    db: _Database = Field(default_factory=_Database)
    networking: _Networking = Field(default_factory=_Networking)
    sync: _Sync = Field(default_factory=_Sync)


@lru_cache
def get_settings(config_file: str, **flags: Any) -> Settings:
    """The connector's settings: the YAML file, under the NEMESIS_MYTHIC__* variables (and `flags` above both)."""
    if not Path(config_file).is_file():
        raise FileNotFoundError(f"Config file not found: {config_file}")
    return Settings.from_settings(load_yaml_settings(MythicSyncSettings, config_file, ENV_PREFIX, **flags))
