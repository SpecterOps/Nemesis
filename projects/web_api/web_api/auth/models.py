"""Request and response bodies of the authentication and account-management routes."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from common.models2.api import ensure_utc_datetime
from common.project_alerts import DestinationInput
from pydantic import BaseModel, ConfigDict, Field, field_validator
from web_api.auth.passwords import MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH

Username = Annotated[str, Field(min_length=1, max_length=255, pattern=r"^\S(.*\S)?$")]
NewPassword = Annotated[str, Field(min_length=MIN_PASSWORD_LENGTH, max_length=MAX_PASSWORD_LENGTH)]
Name = Annotated[str, Field(min_length=1, max_length=64, pattern=r"^\S(.*\S)?$")]
# A project's name is part of URLs (/projects/{name}/members): no slash, no surrounding whitespace
ProjectName = Annotated[str, Field(min_length=1, max_length=255, pattern=r"^[^\s/]([^/]*[^\s/])?$")]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginRequest(_Strict):
    username: str = Field(min_length=1, max_length=255)
    password: str = Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)


class SessionResponse(BaseModel):
    token: str
    expires_at: datetime


class AuthConfigResponse(BaseModel):
    """What the login page offers."""

    local_login: bool
    sso: bool
    sso_name: str = Field(description='The identity provider\'s name, for "Sign in with ..."')


class UserResponse(BaseModel):
    id: UUID
    username: str
    kind: Literal["user", "service"]
    display_name: str
    email: str | None
    role: str | None
    disabled: bool
    has_password: bool
    sso: bool
    locked: bool
    last_login_at: datetime | None
    created_at: datetime
    permissions: list[str]


class MeResponse(UserResponse):
    active_project: str | None = Field(
        description="The project the web interface last worked in, while the user can still reach it (null: none chosen)"
    )


class SetActiveProjectRequest(_Strict):
    project: ProjectName | None = Field(description="A project you can reach, or null to forget the choice")


class ChangePasswordRequest(_Strict):
    current_password: str = Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)
    new_password: NewPassword


class CreateUserRequest(_Strict):
    username: Username
    kind: Literal["user", "service"] = "user"
    display_name: str = Field("", max_length=255)
    email: str | None = Field(None, max_length=320)
    role: str | None = None
    password: NewPassword | None = None


class UpdateUserRequest(_Strict):
    """Only the fields sent are changed. `role: null` removes the role (the account keeps no permissions)."""

    display_name: str | None = Field(None, max_length=255)
    email: str | None = Field(None, max_length=320)
    role: str | None = None
    disabled: bool | None = None
    password: NewPassword | None = None


class RoleResponse(BaseModel):
    id: UUID
    name: str
    description: str
    builtin: bool
    permissions: list[str]
    users: int


class CreateRoleRequest(_Strict):
    name: Name
    description: str = Field("", max_length=1000)
    permissions: list[str] = Field(default_factory=list)


class UpdateRoleRequest(_Strict):
    description: str | None = Field(None, max_length=1000)
    permissions: list[str] | None = None


class PermissionResponse(BaseModel):
    name: str
    requires: list[str]  # permissions a role must also hold to hold this one


class TokenResponse(BaseModel):
    id: UUID
    name: str
    projects: list[str] | None
    created_at: datetime
    expires_at: datetime | None
    revoked_at: datetime | None
    last_used_at: datetime | None


class CreatedTokenResponse(TokenResponse):
    token: str  # shown once: only its hash is stored


class CreateTokenRequest(_Strict):
    name: str = Field(min_length=1, max_length=255, pattern=r"^\S(.*\S)?$")
    projects: list[str] | None = Field(None, description="Limit the token to these projects (default: no extra limit)")
    expires_at: datetime | None = Field(None, description="ISO 8601 with a timezone (default: never)")

    @field_validator("expires_at", mode="before")
    @classmethod
    def _aware(cls, value: object) -> object:
        return ensure_utc_datetime(value) if value is not None else None

    @field_validator("projects")
    @classmethod
    def _projects(cls, value: list[str] | None) -> list[str] | None:
        if value is not None and not value:
            raise ValueError("list at least one project, or leave it out for no extra limit")
        return sorted(set(value)) if value is not None else None


class ProjectResponse(BaseModel):
    name: str
    description: str
    archived: bool
    created_at: datetime
    members: int
    alert_destination_configured: bool = False


class CreateProjectRequest(_Strict):
    name: ProjectName
    description: str = Field("", max_length=2000)
    alert_destination: DestinationInput | None = None


class UpdateProjectRequest(_Strict):
    description: str | None = Field(None, max_length=2000)
    archived: bool | None = Field(None, description="An archived project stays readable but takes no new data")
    alert_destination: DestinationInput | None = None


class PersonResponse(BaseModel):
    """Someone a project can be assigned to."""

    id: UUID
    username: str
    display_name: str
    kind: Literal["user", "service"]
    role: str | None
    disabled: bool
    all_projects: bool = Field(description="Their role reaches every project without being assigned")


class MemberResponse(PersonResponse):
    added_at: datetime


# --- command-line sign-ins (web_api.auth.cli) ---------------------------------------------------------------------


class CliAuthorizeRequest(_Strict):
    code_challenge: str = Field(description="BASE64URL(SHA256(code_verifier)), unpadded (PKCE, S256)")
    code_challenge_method: Literal["S256"] = "S256"
    redirect_uri: str | None = Field(
        None,
        description="http://127.0.0.1:PORT/callback, where the CLI listens; null to show the code for pasting instead",
    )
    name: str = Field(
        min_length=1, max_length=255, pattern=r"^\S(.*\S)?$", description="What is signing in, e.g. the machine"
    )


class CliChallengeStatus(BaseModel):
    allowed: bool = Field(description="Whether this challenge was allowed already: it can't be again")


class CliAuthorizeResponse(BaseModel):
    code: str = Field(description="One-time; exchanged at POST /auth/cli/token within minutes")


class CliTokenRequest(_Strict):
    grant_type: Literal["authorization_code", "refresh_token"]
    code: str | None = Field(None, max_length=256)
    code_verifier: str | None = Field(None, max_length=128)
    redirect_uri: str | None = Field(None, max_length=2048, description="As given when the code was made")
    refresh_token: str | None = Field(None, max_length=256)


class CliTokenResponse(BaseModel):
    access_token: str
    token_type: Literal["Bearer"] = "Bearer"
    expires_in: int = Field(description="Seconds the access token works for")
    refresh_token: str = Field(description="Works once: exchange it for the next pair before refresh_expires_at")
    refresh_expires_at: datetime
    login_id: UUID = Field(description="This sign-in, for DELETE /auth/cli/logins/{login_id}")
    username: str


class CliLoginResponse(BaseModel):
    id: UUID
    name: str
    created_at: datetime
    refreshed_at: datetime
    last_used_at: datetime | None
    expires_at: datetime = Field(description="When it ends unless the CLI refreshes it before")
