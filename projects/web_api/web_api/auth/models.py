"""Request and response bodies of the authentication and account-management routes."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from common.models2.api import UTCDatetime, ensure_utc_datetime
from common.project_alerts import DestinationInput
from pydantic import BaseModel, ConfigDict, Field, field_validator
from web_api.auth.passwords import MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH

Username = Annotated[str, Field(min_length=1, max_length=255, pattern=r"^\S(.*\S)?$")]
NewPassword = Annotated[str, Field(min_length=MIN_PASSWORD_LENGTH, max_length=MAX_PASSWORD_LENGTH)]
Name = Annotated[str, Field(min_length=1, max_length=64, pattern=r"^\S(.*\S)?$")]
# A project's name is a label people read and type (container drop folders are named by it): no slash, no surrounding
# whitespace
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
    roles: list[str] = Field(
        description="The system roles the account holds now, through its own grants and its groups' (sorted names)"
    )
    disabled: bool
    has_password: bool
    sso: bool
    sso_pending: bool = Field(
        False, description="Waiting for the person's first single sign-on (it has no other way in)"
    )
    password_must_change: bool = Field(
        False,
        description="Holds a password an administrator generated: until its user chooses their own, only GET /auth/me, "
        "PUT /auth/password and POST /auth/logout answer (403 password_change_required otherwise)",
    )
    locked: bool
    last_login_at: datetime | None
    created_at: datetime
    permissions: list[str] = Field(description="The system permissions those roles give now")


ProjectPhase = Literal["active", "retention", "expunging_raw", "raw_expunged", "expunging_retained", "expunged"]


class AccountProjectResponse(BaseModel):
    """A project an account reaches now."""

    id: UUID
    name: str
    permissions: list[str] = Field(description="The project and tool permissions the account holds there now")


class MyProjectResponse(BaseModel):
    """A project the caller has access to now, with what they may do there."""

    id: UUID
    name: str
    phase: ProjectPhase
    ends_at: datetime = Field(description="When work on the project ends")
    raw_expunge_at: datetime = Field(description="When the project's data is deleted")
    access_ends_at: datetime = Field(
        description="When the caller's access ends unless a grant changes: the latest end of their grants in force"
    )
    permissions: list[str] = Field(description="The project and tool permissions the caller holds there now")
    assistants_missing: list[str] = Field(
        description="Read permissions the AI assistants use that the caller lacks there: their answers leave that "
        "data out"
    )


class MeResponse(UserResponse):
    active_project_id: UUID | None = Field(
        description="The id of the project the web interface last worked in, while the user can still reach it (null: "
        "none chosen)"
    )
    projects: list[MyProjectResponse] = Field(
        description="Every project the caller has access to now (within an API token's project limit)"
    )


class SetActiveProjectRequest(_Strict):
    project_id: UUID | None = Field(description="The id of a project you can reach, or null to forget the choice")


class ChangePasswordRequest(_Strict):
    current_password: str = Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)
    new_password: NewPassword


class CreateUserRequest(_Strict):
    username: Username
    kind: Literal["user", "service"] = "user"
    display_name: str = Field("", max_length=255)
    email: str | None = Field(None, max_length=320)
    role: str | None = Field(
        None,
        description="A system role to give the account at once (a grant from now on, with no end; you must hold all "
        "of its permissions). Others are given under /system-access",
    )
    sso: bool = Field(
        False,
        description="For someone who will use single sign-on: no password; their first sign-in with this email "
        "address, verified by the provider, takes the account",
    )


class AccountResponse(UserResponse):
    """An account, with what you may do with it."""

    manageable: bool = Field(
        description="Whether you may change, disable, delete it or reset its password: you hold every system "
        "permission its system-role grants give or will give (its own and its groups', scheduled ones too)"
    )
    agent_account: bool = Field(description="The service account an agent acts as: it takes no API token")
    token_creatable: bool = Field(
        description="Whether you may create an API token for it: a service account no agent acts as, whose system "
        "permissions and project access are within yours"
    )


class CreatedUserResponse(AccountResponse):
    password: str | None = Field(
        description="A person's local account: the password generated for it, shown this once for the administrator "
        "to hand over (its user chooses their own at their first sign-in). null for single sign-on and service "
        "accounts"
    )


class GeneratedPasswordResponse(BaseModel):
    password: str = Field(
        description="The new password, shown this once for the administrator to hand over; its user chooses their "
        "own at their next sign-in"
    )


class UpdateUserRequest(_Strict):
    """Only the fields sent are changed. System roles are given and revoked under /system-access."""

    display_name: str | None = Field(None, max_length=255)
    email: str | None = Field(None, max_length=320)
    disabled: bool | None = None
    sso: Literal[True] | None = Field(
        None,
        description="Make a person's local account one that waits for their first single sign-on with its email "
        "address: its password, sessions and tokens are removed",
    )


RoleKind = Literal["system", "project"]


class RoleResponse(BaseModel):
    id: UUID
    name: str
    kind: RoleKind = Field(
        description="system: Nemesis-wide permissions; project: permissions in a project. Both are held through grants"
    )
    description: str
    builtin: bool = Field(description="One of the roles every deployment starts with")
    editable: bool = Field(description="Whether its permissions can be changed (not the system role Admin)")
    permissions: list[str]
    grants: int = Field(description="Grants not revoked that give it")
    retention_access_default: bool = Field(
        description="Grants of it keep access during the project's retention unless the granter says otherwise "
        "(the grant dialog's initial value; each grant stores its own)"
    )


class CreateRoleRequest(_Strict):
    name: Name
    kind: RoleKind
    description: str = Field("", max_length=1000)
    permissions: list[str] = Field(default_factory=list)


class UpdateRoleRequest(_Strict):
    description: str | None = Field(None, max_length=1000)
    permissions: list[str] | None = None


class PermissionResponse(BaseModel):
    name: str
    group: Literal["system", "project", "tool"]
    tool: str | None = Field(description="The tool it is an action of (tool permissions)")
    workspace: str | None = Field(description="The workspace of that tool")
    read: bool = Field(description="A tool action that only reads")
    description: str = Field(description="What the permission allows, in a sentence")


class TokenResponse(BaseModel):
    id: UUID
    name: str
    project_ids: list[UUID] | None = Field(description="The projects the token is limited to (null: no extra limit)")
    project_names: list[str] | None = Field(description="Their names, in the same order (for display)")
    created_at: datetime
    expires_at: datetime | None
    revoked_at: datetime | None
    last_used_at: datetime | None


class CreatedTokenResponse(TokenResponse):
    token: str  # shown once: only its hash is stored


class CreateTokenRequest(_Strict):
    name: str = Field(min_length=1, max_length=255, pattern=r"^\S(.*\S)?$")
    project_ids: list[UUID] | None = Field(
        None, description="Limit the token to these projects, by id (default: no extra limit)"
    )
    expires_at: datetime | None = Field(None, description="ISO 8601 with a timezone (default: never)")

    @field_validator("expires_at", mode="before")
    @classmethod
    def _aware(cls, value: object) -> object:
        return ensure_utc_datetime(value) if value is not None else None

    @field_validator("project_ids")
    @classmethod
    def _projects(cls, value: list[UUID] | None) -> list[UUID] | None:
        if value is not None and not value:
            raise ValueError("list at least one project, or leave it out for no extra limit")
        return sorted(set(value)) if value is not None else None


class ProjectResponse(BaseModel):
    id: UUID = Field(description="Identifies the project in every API")
    name: str = Field(description="A label, unique case-insensitively, that can be changed")
    description: str
    starts_at: datetime
    ends_at: datetime = Field(description="When work on the project ends: it takes no new data after this")
    raw_retention_days: int = Field(description="Days after ends_at that the project's data is kept")
    retained_retention_days: int = Field(
        description="Days after ends_at that anonymized and metadata-only data is kept: always 365"
    )
    raw_expunge_at: datetime = Field(description="When the project's data is deleted")
    retained_expunge_at: datetime = Field(description="When what was retained after that is deleted too")
    phase: ProjectPhase = Field(
        description="active until ends_at, then retention until the data is deleted, then where the deletion stands"
    )
    created_at: datetime
    members: int = Field(description="Grants in this project that are not revoked (global access grants not counted)")
    permissions: list[str] = Field(description="The project and tool permissions the caller holds there now")
    access_ends_at: datetime | None = Field(description="When the caller's access ends (null: they have none now)")
    alert_destination_configured: bool = Field(
        description="Whether the project's finding alerts go to its own destination instead of the deployment's"
    )


# No longer than the retained data is kept (projects.RETAINED_RETENTION_DAYS)
_RetentionDays = Annotated[int, Field(ge=0, le=365)]


class CreateProjectRequest(_Strict):
    name: ProjectName
    description: str = Field("", max_length=2000)
    starts_at: UTCDatetime | None = Field(
        None,
        description="ISO 8601 with a timezone, before ends_at. A date kept on record: access follows grants. Omitted: now",
    )
    ends_at: UTCDatetime = Field(description="ISO 8601 with a timezone. Must be in the future.")
    raw_retention_days: _RetentionDays | None = Field(None, description="Omitted: DEFAULT_RAW_RETENTION_DAYS")
    lead: UUID | None = Field(
        None, description="An account to make the project's first Lead (a grant of the role Lead, until the end)"
    )
    tools: dict[str, bool] | None = Field(
        None,
        description="Tools switched on or off in the project (GET /workspaces lists them). Tools left out take their "
        "default: on, unless the tool sends data outside Nemesis.",
    )
    alert_destination: DestinationInput | None = Field(
        None,
        description="Where the project's finding alerts go instead of the deployment's channels (GET "
        "/projects/alert-destination-options lists the providers). Write-only: never shown again",
    )


class UpdateProjectRequest(_Strict):
    name: ProjectName | None = Field(None, description="A new name (409 when another project has it)")
    description: str | None = Field(None, max_length=2000)
    starts_at: UTCDatetime | None = Field(
        None,
        description="ISO 8601 with a timezone, before the (new) ends_at. A date kept on record: access follows grants",
    )
    ends_at: UTCDatetime | None = Field(None, description="ISO 8601 with a timezone, after the (new) starts_at")
    raw_retention_days: _RetentionDays | None = None
    confirm_name: str | None = Field(
        None, description="The project's current name, required when the new dates would delete its data now"
    )


class ExpungeProjectRequest(_Strict):
    confirm_name: str = Field(description="The project's name")


class PersonResponse(BaseModel):
    """Someone a grant can be given to."""

    id: UUID
    username: str
    display_name: str
    kind: Literal["user", "service"]
    roles: list[str] = Field(description="The system roles they hold now (sorted names)")
    disabled: bool


class GroupSummary(BaseModel):
    """A group a grant can be given to."""

    id: UUID
    name: str
    description: str
    oidc_group: str | None


# --- grants (web_api.auth.grants) -----------------------------------------------------------------------------


class GrantSubject(BaseModel):
    kind: Literal["user", "group"]
    id: UUID
    name: str = Field(description="The account's username or the group's name")
    display_name: str


class GrantRole(BaseModel):
    id: UUID
    name: str


GrantStatus = Literal["current", "scheduled", "ended", "revoked"]


class GrantResponse(BaseModel):
    id: UUID
    kind: RoleKind = Field(
        description="project: a project role, in a project or every project; system: a system role, Nemesis-wide"
    )
    project_id: UUID | None = Field(description="null: a global access grant, in every project, or a system role")
    project_name: str | None = Field(
        description="The project's name now (null: a global access grant or a system role)"
    )
    is_global: bool = Field(description="A global access grant: a project role in every project")
    subject: GrantSubject
    role: GrantRole
    starts_at: datetime
    ends_at: datetime | None = Field(description="null: until the project ends (a system role: no end)")
    retention_access: bool = Field(
        description="Also holds during the project's retention, until its data is deleted (never for a system role)"
    )
    status: GrantStatus = Field(
        description="By the grant's own dates: scheduled before starts_at, ended after ends_at. A current grant "
        "still gives nothing in a project that has ended (unless retention_access) or whose data is gone."
    )
    created_at: datetime
    changed_at: datetime
    changed_by: str | None = Field(description="Username of who made the grant or its last change")
    revoked_at: datetime | None


class CreateGrantRequest(_Strict):
    user_id: UUID | None = Field(None, description="The account to give the grant to (or group_id)")
    group_id: UUID | None = Field(None, description="The group to give the grant to (or user_id)")
    role_id: UUID = Field(description="A project role (a system role under /system-access)")
    starts_at: UTCDatetime | None = Field(None, description="Omitted: now")
    ends_at: UTCDatetime | None = Field(None, description="Omitted: until the project ends (a system role: no end)")
    retention_access: bool = Field(False, description="Project roles only: 422 for a system role")


class UpdateGrantRequest(_Strict):
    """Only the fields sent change. `ends_at: null` makes the grant last until the project ends (a system role's: with
    no end)."""

    role_id: UUID | None = None
    starts_at: UTCDatetime | None = None
    ends_at: UTCDatetime | None = None
    retention_access: bool | None = None


class GrantEventResponse(BaseModel):
    id: int
    grant_id: UUID
    kind: RoleKind = Field(description="The kind of the grant's role")
    project_id: UUID | None = Field(description="null: a global access grant or a system role")
    project_name: str | None = Field(
        description="The project's name when it happened (null: a global access grant or a system role)"
    )
    event: Literal["granted", "changed", "revoked", "removed"]
    at: datetime
    actor: str | None = Field(
        description="Username of who did it, as it was then (null: removed with an account, or given by Nemesis "
        "itself at a first single sign-on)"
    )
    subject_kind: Literal["user", "group"]
    subject_id: UUID
    subject_name: str
    role_id: UUID
    role_name: str
    starts_at: datetime
    ends_at: datetime | None
    retention_access: bool


# --- tools and workspaces ---------------------------------------------------------------------------------------


class ToolResponse(BaseModel):
    name: str
    title: str
    description: str
    workspace: str
    sends_data_out: bool = Field(description="Sends project data outside Nemesis")
    default_in_project: bool = Field(description="Whether it starts switched on in a new project")
    enabled: bool = Field(description="Switched on for the deployment")
    permissions: list[str]
    read_permissions: list[str]


class WorkspaceResponse(BaseModel):
    name: str
    title: str
    tools: list[ToolResponse]


class ProjectToolResponse(BaseModel):
    name: str
    title: str
    workspace: str
    enabled: bool = Field(description="Switched on in this project")
    enabled_globally: bool = Field(description="Switched on for the deployment: usable only when both are on")
    sends_data_out: bool


class DeploymentAlertDestinationResponse(BaseModel):
    purpose: Literal["alerts", "feedback"] = Field(
        description="alerts: finding alerts of projects without a destination of their own; feedback: file feedback"
    )
    provider: str | None = Field(description="The provider of the destination; null when none is set")
    provider_label: str | None = Field(description="The provider's name, for display")


class ExpungeProblemResponse(BaseModel):
    project_id: UUID
    project_name: str
    stage: Literal["raw", "retained"] = Field(description="The data due to be deleted: raw, then retained")
    due_at: datetime = Field(description="When it was due")
    attempts: int = Field(description="Runs that failed so far")
    last_error_class: str | None = Field(description="The kind of the last failure (no message is kept)")
    overdue: bool = Field(description="More than a day past due")
    failing: bool = Field(description="Failed often enough to need a look")


class SetToolRequest(_Strict):
    enabled: bool


# --- groups (web_api.auth.groups) ----------------------------------------------------------------------------


class GroupResponse(GroupSummary):
    members: int
    created_at: datetime
    permissions: list[str] = Field(
        description="The system permissions its system-role grants give or will give (not revoked or ended)"
    )
    manageable: bool = Field(
        description="Whether you may change its members and the identity provider group it follows, and delete it: "
        "you hold every one of those permissions"
    )


class CreateGroupRequest(_Strict):
    name: Annotated[str, Field(min_length=1, max_length=255, pattern=r"^\S(.*\S)?$")]
    description: str = Field("", max_length=1000)
    oidc_group: str | None = Field(
        None,
        min_length=1,
        max_length=255,
        description="The identity provider's group whose members this group follows at each single sign-on",
    )


class UpdateGroupRequest(_Strict):
    """Only the fields sent change; `oidc_group: null` stops following the identity provider."""

    name: Annotated[str, Field(min_length=1, max_length=255, pattern=r"^\S(.*\S)?$")] | None = None
    description: str | None = Field(None, max_length=1000)
    oidc_group: str | None = Field(None, min_length=1, max_length=255)


class GroupMemberResponse(PersonResponse):
    email: str | None = Field(description="Their email address, when the account has one")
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
