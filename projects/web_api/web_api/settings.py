"""web-api's settings (environment variables). The service's are read once at import (a bad value stops it, naming
the variable); TEMP_CONTAINER_PATH and the disk-space alert settings are read per request. The lifespan logs hints
for mistyped names."""

import json
from typing import Annotated, Literal

from common.change_signal import ChangeSignalSettings
from common.project_alerts import ProjectAlertSettings
from common.settings import (
    DaprSettings,
    DbPoolSettings,
    LlmSettings,
    LoggingSettings,
    PositiveInt,
    ServiceSettings,
    StorageSettings,
    TracingSettings,
    cached_settings,
)
from pydantic import Field, field_validator, model_validator

DEFAULT_METRICS_URL = "http://seaweedfs:9324/metrics"


class DiskSpaceSettings(ServiceSettings):
    """Kept as text: storage_status parses them, and an invalid value disables the alerts (documented, tested)."""

    disk_space_alerts_enabled: str = "true"
    disk_space_alert_threshold_percent: str = "5"
    seaweedfs_metrics_url: str = DEFAULT_METRICS_URL


class UploadSettings(ServiceSettings):
    temp_container_path: str = "/tmp/containers"  # where uploaded containers are staged


class AuthSettings(ServiceSettings):
    """Signing in. With an identity provider configured, password sign-in can be turned off."""

    nemesis_user: str = "nemesis"  # the bootstrap admin, rewritten from these two at every start
    nemesis_password: str = ""
    # Development environment only (`start dev --seed`): also write an account per role, its name as its password
    # (admin:admin, ..., lead:lead), and example projects that show what each role sees (web_api.auth.devseed)
    nemesis_dev_accounts: bool = False
    nemesis_local_login: bool = True  # false: refuse password sign-in (single sign-on only)
    nemesis_session_ttl_hours: PositiveInt = 8  # a sign-in lasts this long; there is no renewal
    nemesis_api_db_password: str = ""  # of nemesis_api, the database role a request's queries run as
    nemesis_url: str = "https://localhost:7443/"  # where browsers reach Nemesis: single sign-on returns there
    # Development only: the identity provider and connectors' servers may be at http:// URLs. Otherwise a plaintext
    # hop would hand anyone on the network path client secrets, users' tokens and the provider's signing keys.
    nemesis_allow_http_auth: bool = False

    # Single sign-on with an OpenID Connect identity provider. Off while OIDC_ISSUER_URL is empty.
    oidc_issuer_url: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: str = ""  # empty: a public client, which proves itself with PKCE alone
    oidc_display_name: str = "single sign-on"  # the sign-in page says "Sign in with <this>"
    oidc_scopes: str = "openid profile email"
    oidc_groups_claim: str = "groups"  # the ID token claim listing the user's groups
    # JSON object, group -> role name. Set: a user's role is taken from their groups at every sign-in (the first
    # entry that matches, so list the most privileged first; no match, no role). Empty: roles are assigned in Nemesis.
    oidc_group_role_map: str = ""
    oidc_required_group: str = ""  # set: only members of this group may sign in
    oidc_auto_provision: bool = True  # false: only users who already signed in once may sign in
    # The system role of a user created at their first sign-in; unused while OIDC_GROUP_ROLE_MAP is set
    oidc_default_role: str = ""
    # The proxy web-api reaches the identity provider through (the egress proxy's sso role). Empty: directly, for a
    # provider on a network web-api is attached to.
    oidc_proxy_url: str = ""
    # Accept access tokens the identity provider issued for this API (audience OIDC_API_AUDIENCE) as a way to call
    # the API: for other systems that act for a user and hold the provider's tokens, not Nemesis's. The token says
    # who is calling; their role and projects are the Nemesis user's, and OIDC_REQUIRED_GROUP and OIDC_GROUP_ROLE_MAP
    # apply to its groups as at sign-in. Off: only tokens Nemesis issued are accepted.
    oidc_accept_access_tokens: bool = False
    oidc_api_audience: str = "nemesis-api"

    @field_validator("nemesis_url")
    @classmethod
    def _one_trailing_slash(cls, value: str) -> str:
        return value.rstrip("/") + "/"

    @field_validator("oidc_group_role_map")
    @classmethod
    def _group_role_map(cls, value: str) -> str:
        if not value.strip():
            return ""
        try:
            parsed = json.loads(value)
        except ValueError as e:
            raise ValueError("must be a JSON object of group names to role names") from e
        if not isinstance(parsed, dict) or not all(isinstance(v, str) and v for v in parsed.values()):
            raise ValueError("must be a JSON object of group names to role names")
        return value

    @model_validator(mode="after")
    def _sso_is_complete(self) -> "AuthSettings":
        if self.oidc_issuer_url.strip() and not self.oidc_client_id.strip():
            raise ValueError("OIDC_CLIENT_ID is required when OIDC_ISSUER_URL is set")
        if self.oidc_issuer_url.strip().lower().startswith("http://") and not self.nemesis_allow_http_auth:
            raise ValueError(
                "OIDC_ISSUER_URL must be https:// (NEMESIS_ALLOW_HTTP_AUTH=true allows http:// for development)"
            )
        if self.oidc_accept_access_tokens:
            if not self.oidc_issuer_url.strip():
                raise ValueError("OIDC_ACCEPT_ACCESS_TOKENS needs an identity provider: set OIDC_ISSUER_URL")
            audience = self.oidc_api_audience.strip()
            # An ID token's audience is the client ID: with the same value here, every ID token would be accepted
            # as an API credential
            if not audience or audience == self.oidc_client_id.strip():
                raise ValueError("OIDC_API_AUDIENCE must be set and must differ from OIDC_CLIENT_ID")
        return self

    @property
    def sso_enabled(self) -> bool:
        return bool(self.oidc_issuer_url.strip())

    @property
    def group_roles(self) -> dict[str, str]:
        """OIDC_GROUP_ROLE_MAP, in the order written."""
        return json.loads(self.oidc_group_role_map) if self.oidc_group_role_map else {}


class ConnectorSettings(ServiceSettings):
    """Connections to other systems that users make from their account, for the agents to use as them."""

    # Encrypts the credentials users store for connectors (and nothing else). Any long random string; changing it
    # makes the stored credentials unreadable, so users connect again.
    nemesis_secrets_key: str = ""
    # The proxy web-api reaches connectors through (the egress proxy's connectors role, whose allow-list names the
    # hosts connectors may be on). Empty: directly.
    connectors_proxy_url: str = ""


class McpSettings(ServiceSettings):
    """The MCP server (/api/mcp; docs/mcp.md)."""

    # Write tools exist only while this is on (the switch is read once, when the server is built).
    mcp_enable_write_tools: bool = False
    # What happens to an outside client's write: `default` per tool (web_api/mcp/policy.py: additive tools run at
    # once, the rest wait for approval), `approve` every write waits, `auto` every write runs at once.
    mcp_external_write_policy: Literal["default", "approve", "auto"] = "default"
    # How long a write waits for approval before it expires, and how many may wait per caller at once
    mcp_action_ttl_hours: Annotated[int, Field(ge=1, le=8760)] = 72
    mcp_max_pending_actions: Annotated[int, Field(ge=1, le=10_000)] = 200
    # Text a write tool takes inline (add_transform's text, create_finding's summary): the most characters
    mcp_inline_text_chars: Annotated[int, Field(ge=100, le=1_000_000)] = 16_000
    # add_transform with upload=true: the most bytes one upload may hold, and how long its single-use URL lasts
    mcp_max_transform_bytes: Annotated[int, Field(ge=1, le=1_073_741_824)] = 104_857_600
    mcp_upload_ttl_seconds: Annotated[int, Field(ge=60, le=86_400)] = 900
    # read_file on a zip (its member listing, a member's content): the largest zip it opens; larger ones are refused
    # (download them from the web interface). A zip's own bytes are read whatever its size.
    mcp_max_zip_bytes: Annotated[int, Field(ge=1, le=4_294_967_296)] = 209_715_200
    # The most characters one tool result holds (long text is cut with a marker that says how to read the rest)
    # (never under 1000: a smaller value counts as 1000)
    mcp_output_char_budget: int = 20_000

    @field_validator("mcp_output_char_budget")
    @classmethod
    def _budget_minimum(cls, value: int) -> int:
        return max(value, 1_000)


class Settings(
    ProjectAlertSettings,
    LoggingSettings,
    TracingSettings,
    LlmSettings,
    DaprSettings,
    DbPoolSettings,
    ChangeSignalSettings,
    StorageSettings,
    DiskSpaceSettings,
    UploadSettings,
    AuthSettings,
    ConnectorSettings,
    McpSettings,
):
    # A new project keeps its data this long after its end date, unless it is created with its own value: no longer
    # than its retained data is kept (365 days)
    default_raw_retention_days: int = Field(90, ge=1, le=365)
    mounted_container_path: str = "/mounted-containers"  # large containers dropped here are processed
    cleanup_containers_after_processing: bool = True

    @field_validator("mounted_container_path")
    @classmethod
    def _no_trailing_slash(cls, value: str) -> str:
        return value.rstrip("/") or "/"


def get_settings() -> Settings:
    return cached_settings(Settings)
