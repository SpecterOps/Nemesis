"""Routes for projects, grants (project roles and system roles), groups and tool switches.

Routes under /projects/{project_id} check the caller's permissions in that project (require_in_project), whatever
project the request names as active: a project the caller has no access to answers "not found", whether or not it
exists. Holders of projects:ViewAll may look at any project, its data excepted (projects.check_unreached): they get
403 if they would change one, 409 once its data is being deleted or is gone.
The handlers are synchronous (FastAPI runs them in worker threads): each is a few blocking database calls.
"""

from collections.abc import Callable
from typing import Annotated
from uuid import UUID

from common.alert_filters import AlertFilters
from common.auth.deps import require, require_any, require_in_project
from common.auth.permissions import Permission
from common.auth.principal import Principal
from common.auth.roles import PROJECT, SYSTEM
from common.project_alerts import (
    DestinationInput,
    Policy,
    build_destination,
    get_deployment_alert_policy,
    get_project_alert_policy,
)
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from web_api.auth import deployment_alerts, grants, groups, projects
from web_api.auth.deps import CurrentPrincipal
from web_api.auth.models import (
    CreateGrantRequest,
    CreateGroupRequest,
    CreateProjectRequest,
    DeploymentAlertDestinationResponse,
    ExpungeProblemResponse,
    ExpungeProjectRequest,
    GrantEventResponse,
    GrantResponse,
    GroupMemberResponse,
    GroupResponse,
    GroupSummary,
    PersonResponse,
    ProjectResponse,
    ProjectToolResponse,
    SetToolRequest,
    UpdateGrantRequest,
    UpdateGroupRequest,
    UpdateProjectRequest,
    WorkspaceResponse,
)
from web_api.db import get_db_pool
from web_api.settings import get_settings

router = APIRouter()

_ANY_USER = [Depends(require())]
_GROUPS = [Depends(require(Permission.GROUPS_MANAGE))]
_GLOBAL = [Depends(require(Permission.PROJECTS_MANAGE_GLOBAL_ACCESS))]
# Giving system roles is what assigning one to an account was: managing accounts
_SYSTEM_ACCESS = [Depends(require(Permission.USERS_MANAGE))]


def _unreached(*, write: bool) -> Callable[[Principal, UUID], Principal]:
    """For require_in_project: a caller with no access to the project may still look at it when they see every
    project (projects.check_unreached)."""

    def check(principal: Principal, project_id: UUID) -> Principal:
        with get_db_pool().connection() as conn, conn.cursor() as cur:
            projects.check_unreached(cur, principal, project_id, write=write)
        return principal

    return check


_VIEW = [Depends(require_in_project(Permission.PROJECT_VIEW, unreached=_unreached(write=False)))]
_MEMBERS = [Depends(require_in_project(Permission.PROJECT_MANAGE_MEMBERS, unreached=_unreached(write=True)))]
_TOOLS = [Depends(require_in_project(Permission.PROJECT_MANAGE_TOOLS, unreached=_unreached(write=True)))]
_DELETE_DATA = [Depends(require_in_project(Permission.PROJECT_DELETE_DATA, unreached=_unreached(write=True)))]
# Who picks the subjects of grants: a project's people managers, those who give global access grants, those who
# create projects (and name each one's first Lead), those who give system roles (users:Manage) and those who choose
# groups' members (groups:Manage)
_PICKS_SUBJECTS = [
    Depends(
        require_any(
            Permission.PROJECT_MANAGE_MEMBERS,
            Permission.PROJECTS_MANAGE_GLOBAL_ACCESS,
            Permission.PROJECTS_CREATE,
            Permission.USERS_MANAGE,
            Permission.GROUPS_MANAGE,
        )
    )
]

HistoryLimit = Annotated[int, Query(ge=1, le=1000, description="At most this many entries, newest first")]
HistoryBefore = Annotated[int | None, Query(description="Entries older than this id (the last one of a page)")]
IncludeRevoked = Annotated[bool, Query(description="Revoked grants too")]
IncludeClosed = Annotated[
    bool, Query(description="Also projects whose data is being deleted or is gone (projects:ViewAll)")
]
ProjectNameFilter = Annotated[
    str | None, Query(description="Only the project of this name (case-insensitive): resolves a name to its id")
]


# --- projects ------------------------------------------------------------------------------------------------


@router.get(
    "/projects",
    tags=["projects"],
    summary="List the projects you have access to, or every project",
    description="Each with the project and tool permissions you hold there now and when your access ends. Holders of "
    "projects:ViewAll get every project still holding its data, those they have no access to with no permissions "
    "(their details read-only), and with `include_closed` also the projects whose data is being deleted or is gone, "
    "which nobody has access to any more: their dates, grants and access history stay on record. `name` narrows "
    "the list to the project of that name (case-insensitive, at most one), to find a project's id from its name.",
    response_model=list[ProjectResponse],
    dependencies=_ANY_USER,
)
def list_projects(
    principal: CurrentPrincipal, include_closed: IncludeClosed = False, name: ProjectNameFilter = None
) -> list[dict]:
    with get_db_pool().connection() as conn:
        return projects.list_projects(conn, principal, include_closed=include_closed, name=name)


@router.get(
    "/projects/alert-destination-options",
    tags=["projects"],
    summary="The alert providers a project's finding alerts may go to",
    description="The providers the deployment allows (PROJECT_ALERT_PROVIDERS), each with its configuration "
    "methods, their fields and, for a self-hosted provider, its approved servers (PROJECT_ALERT_SERVERS). For those "
    "who create projects or switch a project's tools.",
    dependencies=[Depends(require_any(Permission.PROJECTS_CREATE, Permission.PROJECT_MANAGE_TOOLS))],
)
def alert_destination_options() -> list[dict]:
    return get_project_alert_policy().catalog()


def _apprise_url(destination: DestinationInput, policy: Policy | None = None) -> str:
    """The Apprise URL for DESTINATION, built only from the template of a provider POLICY (default: the projects')
    allows; 422 otherwise."""
    try:
        return build_destination(destination, policy or get_project_alert_policy())
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e)) from None


_DEPLOYMENT_ALERTS = [Depends(require(Permission.SETTINGS_MANAGE))]


@router.get(
    "/system/alert-destination-options",
    tags=["system"],
    summary="The alert providers the deployment's alerts may go to",
    description="Every provider, each with its configuration methods, their fields and, for a self-hosted provider, "
    "its approved servers (PROJECT_ALERT_SERVERS; one without any is left out). Needs settings:Manage.",
    dependencies=_DEPLOYMENT_ALERTS,
)
def deployment_alert_destination_options() -> list[dict]:
    return get_deployment_alert_policy().catalog()


@router.get(
    "/system/alert-destinations",
    tags=["system"],
    summary="Where the deployment's alerts go",
    description="For finding alerts (`alerts`: those of projects without a destination of their own) and file "
    "feedback (`feedback`: without one it goes with the alerts), the provider of the destination, or null when none is "
    "set (no alert of that kind is sent). Destinations are write-only: only the provider is shown. Needs "
    "settings:Manage or system:Read.",
    response_model=list[DeploymentAlertDestinationResponse],
    dependencies=[Depends(require_any(Permission.SETTINGS_MANAGE, Permission.SYSTEM_READ))],
)
def list_deployment_alert_destinations() -> list[dict]:
    with get_db_pool().connection() as conn:
        return deployment_alerts.list_destinations(conn)


@router.put(
    "/system/alert-destinations/{purpose}",
    tags=["system"],
    summary="Send the deployment's alerts to a destination",
    description="`alerts` or `feedback`. Any provider may be used; allow the host it calls in the alerting egress "
    "allowlist. The destination is write-only: it is never shown again, only its provider. Needs settings:Manage.",
    response_model=list[DeploymentAlertDestinationResponse],
    dependencies=_DEPLOYMENT_ALERTS,
)
def set_deployment_alert_destination(
    purpose: deployment_alerts.Purpose, body: DestinationInput, principal: CurrentPrincipal
) -> list[dict]:
    url = _apprise_url(body, get_deployment_alert_policy())
    with get_db_pool().connection() as conn:
        return deployment_alerts.set_destination(conn, principal, purpose, body.provider, url)


@router.delete(
    "/system/alert-destinations/{purpose}",
    tags=["system"],
    summary="Remove a destination of the deployment's alerts",
    description="Without an `alerts` destination no finding alert of a project without its own is sent; without a "
    "`feedback` one, feedback goes with the alerts. Needs settings:Manage.",
    response_model=list[DeploymentAlertDestinationResponse],
    dependencies=_DEPLOYMENT_ALERTS,
)
def clear_deployment_alert_destination(purpose: deployment_alerts.Purpose, principal: CurrentPrincipal) -> list[dict]:
    with get_db_pool().connection() as conn:
        return deployment_alerts.set_destination(conn, principal, purpose, None, None)


@router.get(
    "/system/project-expunges",
    tags=["projects"],
    summary="Expunges that need attention",
    description="Projects whose data is more than a day past its deletion date, or whose deletion has failed many "
    "times in a row: the data is still stored. Each names the stage (raw or retained data), when it was due, how "
    "many runs failed and the kind of the last failure. Empty when all is well. Needs system:Read.",
    response_model=list[ExpungeProblemResponse],
    dependencies=[Depends(require(Permission.SYSTEM_READ))],
)
def list_expunge_problems() -> list[dict]:
    with get_db_pool().connection() as conn:
        return projects.expunge_problems(conn)


@router.post(
    "/projects",
    tags=["projects"],
    summary="Create a project",
    description="Data can only be submitted to a project that exists. A project is worked on until its end date, "
    "kept for its retention, and then its data is deleted. The response carries the project's `id`, which every "
    "other API takes; the name is a label that can change (unique, case-insensitively: 409). Creating a project "
    "gives no access to it: `lead` makes someone its first Lead, and global access grants reach it at once.",
    response_model=ProjectResponse,
    status_code=201,
    dependencies=[Depends(require(Permission.PROJECTS_CREATE))],
)
def create_project(body: CreateProjectRequest, principal: CurrentPrincipal) -> dict:
    url = None if body.alert_destination is None else _apprise_url(body.alert_destination)
    settings = get_settings()
    raw = settings.default_raw_retention_days if body.raw_retention_days is None else body.raw_retention_days
    with get_db_pool().connection() as conn:
        return projects.create_project(
            conn,
            principal,
            body.name,
            body.description,
            body.ends_at,
            raw,
            body.lead,
            body.tools,
            body.starts_at,
            url,
        )


@router.get(
    "/projects/{project_id}",
    tags=["projects"],
    summary="A project",
    response_model=ProjectResponse,
    dependencies=_ANY_USER,
)
def get_project(project_id: UUID, principal: CurrentPrincipal) -> dict:
    with get_db_pool().connection() as conn, conn.cursor() as cur:
        return projects.get_project(cur, principal, project_id)


@router.patch(
    "/projects/{project_id}",
    tags=["projects"],
    summary="Rename or describe a project, move its start and end dates and its retention",
    description="Needs project:ManageDates in the project (`name` renames it: 409 when another project has that "
    "name), and project:DeleteData as well for dates that bring the data's deletion forward. Everything the project holds follows its dates, and so do grants without an end date of "
    "their own: there is nothing to update on the data. The start date is only on record. Dates that are already "
    "past delete the data at the next cleanup, which takes confirm_name. 409 once the data is being deleted.",
    response_model=ProjectResponse,
    dependencies=_ANY_USER,
)
def update_project(project_id: UUID, body: UpdateProjectRequest, principal: CurrentPrincipal) -> dict:
    with get_db_pool().connection() as conn:
        return projects.update_project(
            conn,
            principal,
            project_id,
            body.description,
            body.ends_at,
            body.raw_retention_days,
            body.confirm_name,
            starts_at=body.starts_at,
            name=body.name,
        )


@router.post(
    "/projects/{project_id}/expunge",
    tags=["projects"],
    summary="Delete a project's data now",
    description="Hands the project to the housekeeping service, which deletes its data at its next run "
    "(CLEANUP_SCHEDULE), whatever the project's dates say. This can't be undone. The project itself stays, "
    "with its dates, grants and their history. Needs project:DeleteData.",
    response_model=ProjectResponse,
    dependencies=_DELETE_DATA,
)
def expunge_project(project_id: UUID, body: ExpungeProjectRequest, principal: CurrentPrincipal) -> dict:
    with get_db_pool().connection() as conn:
        return projects.expunge_project(conn, principal, project_id, body.confirm_name)


# --- a project's tools ---------------------------------------------------------------------------------------


@router.get(
    "/projects/{project_id}/tools",
    tags=["projects"],
    summary="The tools switched on in a project",
    response_model=list[ProjectToolResponse],
    dependencies=_VIEW,
)
def list_project_tools(project_id: UUID) -> list[dict]:
    with get_db_pool().connection() as conn:
        return projects.list_project_tools(conn, project_id)


@router.put(
    "/projects/{project_id}/tools/{tool}",
    tags=["projects"],
    summary="Switch a tool on or off in a project",
    description="Off, the tool's data is hidden from everyone in the project at once, through every API (it is "
    "kept, and processing goes on); on again, it is back.",
    response_model=list[ProjectToolResponse],
    dependencies=_TOOLS,
)
def set_project_tool(project_id: UUID, tool: str, body: SetToolRequest, principal: CurrentPrincipal) -> list[dict]:
    with get_db_pool().connection() as conn:
        return projects.set_project_tool(conn, principal, project_id, tool, body.enabled)


@router.put(
    "/projects/{project_id}/alert-destination",
    tags=["projects"],
    summary="Send a project's finding alerts to its own destination",
    description="Instead of the deployment's alert destination, while alert notifications are on in the project. The "
    "destination is write-only: it is never shown again, only whether one is set. Needs project:ManageTools.",
    response_model=ProjectResponse,
    dependencies=_TOOLS,
)
def set_alert_destination(project_id: UUID, body: DestinationInput, principal: CurrentPrincipal) -> dict:
    url = _apprise_url(body)
    with get_db_pool().connection() as conn:
        return projects.set_alert_destination(conn, principal, project_id, url)


@router.delete(
    "/projects/{project_id}/alert-destination",
    tags=["projects"],
    summary="Send a project's finding alerts to the deployment's destination again",
    response_model=ProjectResponse,
    dependencies=_TOOLS,
)
def clear_alert_destination(project_id: UUID, principal: CurrentPrincipal) -> dict:
    with get_db_pool().connection() as conn:
        return projects.set_alert_destination(conn, principal, project_id, None)


@router.get(
    "/projects/{project_id}/alert-filters",
    tags=["projects"],
    summary="Which of a project's findings are alerted on",
    description="Its minimum severity, categories and file paths to alert on or not, and (with LLM triage) the triage "
    "values that alert; the defaults until they are saved. Whether alerts go out at all is the project's Alert "
    "notifications switch.",
    response_model=AlertFilters,
    dependencies=_VIEW,
)
def get_alert_filters(project_id: UUID, principal: CurrentPrincipal) -> AlertFilters:
    with get_db_pool().connection() as conn:
        return projects.get_alert_filters(conn, principal, project_id)


@router.put(
    "/projects/{project_id}/alert-filters",
    tags=["projects"],
    summary="Choose which of a project's findings are alerted on",
    description="Replaces all of them (422 for a regular expression that doesn't compile). Needs project:ManageTools.",
    response_model=AlertFilters,
    dependencies=_TOOLS,
)
def set_alert_filters(project_id: UUID, body: AlertFilters, principal: CurrentPrincipal) -> AlertFilters:
    with get_db_pool().connection() as conn:
        return projects.set_alert_filters(conn, principal, project_id, body)


# --- a project's grants --------------------------------------------------------------------------------------


@router.get(
    "/projects/{project_id}/grants",
    tags=["projects"],
    summary="Who has access to a project",
    description="The project's grants, then the global access grants, which reach every project.",
    response_model=list[GrantResponse],
    dependencies=_VIEW,
)
def list_project_grants(project_id: UUID, include_revoked: IncludeRevoked = False) -> list[dict]:
    with get_db_pool().connection() as conn:
        return grants.list_grants(conn, project_id, include_revoked)


@router.post(
    "/projects/{project_id}/grants",
    tags=["projects"],
    summary="Give an account or a group a project role in a project",
    description="Any project role can be given, including ones you don't hold. Your own access (or a group's you "
    "belong to) only changes if you already hold a tool permission in the project. 409 once the project's data is "
    "being deleted (only holders of projects:ManageGlobalAccess still see such a project).",
    response_model=GrantResponse,
    status_code=201,
    dependencies=_MEMBERS,
)
def create_project_grant(project_id: UUID, body: CreateGrantRequest, principal: CurrentPrincipal) -> dict:
    with get_db_pool().connection() as conn:
        return grants.create_grant(
            conn,
            principal,
            project_id,
            user_id=body.user_id,
            group_id=body.group_id,
            role_id=body.role_id,
            starts_at=body.starts_at,
            ends_at=body.ends_at,
            retention_access=body.retention_access,
        )


@router.patch(
    "/projects/{project_id}/grants/{grant_id}",
    tags=["projects"],
    summary="Change a grant",
    response_model=GrantResponse,
    dependencies=_MEMBERS,
)
def update_project_grant(
    project_id: UUID, grant_id: UUID, body: UpdateGrantRequest, principal: CurrentPrincipal
) -> dict:
    with get_db_pool().connection() as conn:
        return grants.update_grant(conn, principal, project_id, grant_id, _grant_changes(body))


@router.delete(
    "/projects/{project_id}/grants/{grant_id}",
    tags=["projects"],
    summary="Revoke a grant",
    description="Takes effect on the holder's next request, including queries and subscriptions that are already "
    "open. The grant stays in the history.",
    status_code=204,
    dependencies=_MEMBERS,
)
def revoke_project_grant(project_id: UUID, grant_id: UUID, principal: CurrentPrincipal) -> Response:
    with get_db_pool().connection() as conn:
        grants.revoke_grant(conn, principal, project_id, grant_id)
    return Response(status_code=204)


@router.get(
    "/projects/{project_id}/history",
    tags=["projects"],
    summary="A project's access history",
    description="Every grant given, changed, revoked or removed in the project, newest first, with the names as "
    "they were then. Kept after the project's data is deleted.",
    response_model=list[GrantEventResponse],
    dependencies=_VIEW,
)
def project_history(project_id: UUID, limit: HistoryLimit = 200, before: HistoryBefore = None) -> list[dict]:
    with get_db_pool().connection() as conn:
        return grants.history(conn, project_id, limit, before)


def _grant_changes(body: UpdateGrantRequest) -> dict:
    # Only what was sent; null is meaningful for ends_at (until the project ends) and ignored for the rest
    return {
        field: getattr(body, field)
        for field in body.model_fields_set
        if field == "ends_at" or getattr(body, field) is not None
    }


# --- global access grants -----------------------------------------------------------------------------------------


@router.get(
    "/global-project-access",
    tags=["projects"],
    summary="List global access grants",
    description="Grants in every project, including projects created later.",
    response_model=list[GrantResponse],
    dependencies=_GLOBAL,
)
def list_global_grants(include_revoked: IncludeRevoked = False) -> list[dict]:
    with get_db_pool().connection() as conn:
        return grants.list_unscoped_grants(conn, PROJECT, include_revoked)


@router.post(
    "/global-project-access",
    tags=["projects"],
    summary="Give a global access grant",
    response_model=GrantResponse,
    status_code=201,
    dependencies=_GLOBAL,
)
def create_global_grant(body: CreateGrantRequest, principal: CurrentPrincipal) -> dict:
    with get_db_pool().connection() as conn:
        return grants.create_grant(
            conn,
            principal,
            None,
            user_id=body.user_id,
            group_id=body.group_id,
            role_id=body.role_id,
            starts_at=body.starts_at,
            ends_at=body.ends_at,
            retention_access=body.retention_access,
        )


@router.patch(
    "/global-project-access/{grant_id}",
    tags=["projects"],
    summary="Change a global access grant",
    response_model=GrantResponse,
    dependencies=_GLOBAL,
)
def update_global_grant(grant_id: UUID, body: UpdateGrantRequest, principal: CurrentPrincipal) -> dict:
    with get_db_pool().connection() as conn:
        return grants.update_grant(conn, principal, None, grant_id, _grant_changes(body))


@router.delete(
    "/global-project-access/{grant_id}",
    tags=["projects"],
    summary="Revoke a global access grant",
    status_code=204,
    dependencies=_GLOBAL,
)
def revoke_global_grant(grant_id: UUID, principal: CurrentPrincipal) -> Response:
    with get_db_pool().connection() as conn:
        grants.revoke_grant(conn, principal, None, grant_id)
    return Response(status_code=204)


@router.get(
    "/global-project-access/history",
    tags=["projects"],
    summary="The global access grants' history",
    response_model=list[GrantEventResponse],
    dependencies=_GLOBAL,
)
def global_history(limit: HistoryLimit = 200, before: HistoryBefore = None) -> list[dict]:
    with get_db_pool().connection() as conn:
        return grants.history(conn, None, limit, before)


# --- system-role grants ------------------------------------------------------------------------------------------

_SYSTEM_RULES = (
    "You must hold every permission of the role: to give it, and to change or revoke a grant of it (its current role "
    "and the new one), or 403. A grant to your own account can't be given, changed or revoked by you (409); one to a "
    "group you belong to can."
)


@router.get(
    "/system-access",
    tags=["auth"],
    summary="List system-role grants",
    description="Who holds which system role: accounts and groups (whose members all hold it), each grant with its "
    "dates. An account's system permissions are those of all its grants in force, its own and its groups'.",
    response_model=list[GrantResponse],
    dependencies=_SYSTEM_ACCESS,
)
def list_system_grants(include_revoked: IncludeRevoked = False) -> list[dict]:
    with get_db_pool().connection() as conn:
        return grants.list_unscoped_grants(conn, SYSTEM, include_revoked)


@router.post(
    "/system-access",
    tags=["auth"],
    summary="Give an account or a group a system role",
    description="From `starts_at` (omitted: now) until `ends_at` (omitted: no end). 422 for a project role or "
    "`retention_access`. " + _SYSTEM_RULES,
    response_model=GrantResponse,
    status_code=201,
    dependencies=_SYSTEM_ACCESS,
)
def create_system_grant(body: CreateGrantRequest, principal: CurrentPrincipal) -> dict:
    with get_db_pool().connection() as conn:
        return grants.create_grant(
            conn,
            principal,
            None,
            user_id=body.user_id,
            group_id=body.group_id,
            role_id=body.role_id,
            starts_at=body.starts_at,
            ends_at=body.ends_at,
            retention_access=body.retention_access,
            kind=SYSTEM,
        )


@router.patch(
    "/system-access/{grant_id}",
    tags=["auth"],
    summary="Change a system-role grant",
    description="Its role or dates (`ends_at: null`: no end). A revoked grant doesn't change (409). " + _SYSTEM_RULES,
    response_model=GrantResponse,
    dependencies=_SYSTEM_ACCESS,
)
def update_system_grant(grant_id: UUID, body: UpdateGrantRequest, principal: CurrentPrincipal) -> dict:
    with get_db_pool().connection() as conn:
        return grants.update_grant(conn, principal, None, grant_id, _grant_changes(body), kind=SYSTEM)


@router.delete(
    "/system-access/{grant_id}",
    tags=["auth"],
    summary="Revoke a system-role grant",
    description="Takes effect on the holder's next request. The grant stays in the history. " + _SYSTEM_RULES,
    status_code=204,
    dependencies=_SYSTEM_ACCESS,
)
def revoke_system_grant(grant_id: UUID, principal: CurrentPrincipal) -> Response:
    with get_db_pool().connection() as conn:
        grants.revoke_grant(conn, principal, None, grant_id, kind=SYSTEM)
    return Response(status_code=204)


@router.get(
    "/system-access/history",
    tags=["auth"],
    summary="The system-role grants' history",
    description="Every system-role grant given, changed, revoked or removed, newest first, with the names as they "
    "were then.",
    response_model=list[GrantEventResponse],
    dependencies=_SYSTEM_ACCESS,
)
def system_history(limit: HistoryLimit = 200, before: HistoryBefore = None) -> list[dict]:
    with get_db_pool().connection() as conn:
        return grants.history(conn, None, limit, before, kind=SYSTEM)


@router.get(
    "/roles/{role_id}/grants",
    tags=["auth"],
    summary="Who holds a role, and where",
    description="The grants that give the role (revoked ones left out), each with its holder. A project role's with "
    "their project (null: a global access grant), only those the caller may see: in the projects whose grants they "
    "may list (project:View there, or every project with projects:ViewAll), and the global access grants. A system "
    "role's only to holders of users:Manage (an empty list otherwise). 404 for an unknown role.",
    response_model=list[GrantResponse],
    dependencies=_ANY_USER,
)
def list_role_grants(role_id: UUID, principal: CurrentPrincipal) -> list[dict]:
    with get_db_pool().connection() as conn:
        return grants.list_role_grants(conn, principal, role_id)


# --- who grants can be given to ------------------------------------------------------------------------------


@router.get(
    "/people",
    tags=["projects"],
    summary="List the accounts grants can be given to",
    description="Names and system roles only, for those who give grants (a project's people, global access grants, a new "
    "project's Lead) without managing accounts.",
    response_model=list[PersonResponse],
    dependencies=_PICKS_SUBJECTS,
)
def list_people() -> list[dict]:
    with get_db_pool().connection() as conn:
        return projects.list_people(conn)


@router.get(
    "/people/groups",
    tags=["projects"],
    summary="List the groups grants can be given to",
    response_model=list[GroupSummary],
    dependencies=_PICKS_SUBJECTS,
)
def list_people_groups() -> list[dict]:
    with get_db_pool().connection() as conn:
        return groups.list_groups(conn)


# --- groups --------------------------------------------------------------------------------------------------


def _group_for(principal: Principal, group: dict) -> dict:
    """GROUP with `manageable`: whether PRINCIPAL may change its members, the identity provider group it follows, or
    delete it (they hold every permission its system-role grants give or will give, as groups._within_callers
    checks)."""
    return {**group, "manageable": set(group["permissions"]) <= principal.permissions}


@router.get("/groups", tags=["groups"], summary="List groups", response_model=list[GroupResponse], dependencies=_GROUPS)
def list_groups(principal: CurrentPrincipal) -> list[dict]:
    with get_db_pool().connection() as conn:
        return [_group_for(principal, group) for group in groups.list_groups(conn)]


@router.post(
    "/groups",
    tags=["groups"],
    summary="Create a group",
    description="With `oidc_group`, its members follow that identity provider group at each single sign-on.",
    response_model=GroupResponse,
    status_code=201,
    dependencies=_GROUPS,
)
def create_group(body: CreateGroupRequest, principal: CurrentPrincipal) -> dict:
    with get_db_pool().connection() as conn:
        return _group_for(principal, groups.create_group(conn, body.name, body.description, body.oidc_group))


@router.patch(
    "/groups/{group_id}",
    tags=["groups"],
    summary="Change a group",
    description="Changing `oidc_group` changes who is in it: 403 when its system-role grants give permissions you "
    "don't hold.",
    response_model=GroupResponse,
    dependencies=_GROUPS,
)
def update_group(group_id: UUID, body: UpdateGroupRequest, principal: CurrentPrincipal) -> dict:
    changes = {
        field: getattr(body, field)
        for field in body.model_fields_set
        if field == "oidc_group" or getattr(body, field) is not None
    }
    with get_db_pool().connection() as conn:
        return _group_for(principal, groups.update_group(conn, principal, group_id, changes))


@router.delete(
    "/groups/{group_id}",
    tags=["groups"],
    summary="Delete a group",
    description="Its grants go with it (their history stays). 403 when its system-role grants give permissions you "
    "don't hold.",
    status_code=204,
    dependencies=_GROUPS,
)
def delete_group(group_id: UUID, principal: CurrentPrincipal) -> Response:
    with get_db_pool().connection() as conn:
        groups.delete_group(conn, principal, group_id)
    return Response(status_code=204)


@router.get(
    "/groups/{group_id}/members",
    tags=["groups"],
    summary="List a group's members",
    response_model=list[GroupMemberResponse],
    dependencies=_GROUPS,
)
def list_group_members(group_id: UUID) -> list[dict]:
    with get_db_pool().connection() as conn:
        return groups.list_members(conn, group_id)


@router.put(
    "/groups/{group_id}/members/{user_id}",
    tags=["groups"],
    summary="Add an account to a group",
    description="409 for a group that follows the identity provider; 403 when the group's system-role grants give "
    "permissions you don't hold.",
    status_code=204,
    dependencies=_GROUPS,
)
def add_group_member(group_id: UUID, user_id: UUID, principal: CurrentPrincipal) -> Response:
    with get_db_pool().connection() as conn:
        groups.add_member(conn, principal, group_id, user_id)
    return Response(status_code=204)


@router.delete(
    "/groups/{group_id}/members/{user_id}",
    tags=["groups"],
    summary="Remove an account from a group",
    description="Takes effect on their next request. 409 for a group that follows the identity provider; 403 when the "
    "group's system-role grants give permissions you don't hold.",
    status_code=204,
    dependencies=_GROUPS,
)
def remove_group_member(group_id: UUID, user_id: UUID, principal: CurrentPrincipal) -> Response:
    with get_db_pool().connection() as conn:
        groups.remove_member(conn, principal, group_id, user_id)
    return Response(status_code=204)


# --- workspaces and tools ------------------------------------------------------------------------------------


@router.get(
    "/workspaces",
    tags=["projects"],
    summary="The workspaces and their tools",
    description="Each tool with its permissions and whether it is switched on for the deployment.",
    response_model=list[WorkspaceResponse],
    dependencies=_ANY_USER,
)
def list_workspaces() -> list[dict]:
    with get_db_pool().connection() as conn:
        return projects.list_tools(conn)


@router.put(
    "/tools/{tool}",
    tags=["projects"],
    summary="Switch a tool on or off for the deployment",
    description="Off, the tool's data is hidden from every user in every project (it is kept, and processing goes on).",
    response_model=list[WorkspaceResponse],
    dependencies=[Depends(require(Permission.TOOLS_MANAGE_GLOBAL))],
)
def set_tool(tool: str, body: SetToolRequest, principal: CurrentPrincipal) -> list[dict]:
    with get_db_pool().connection() as conn:
        return projects.set_tool(conn, principal, tool, body.enabled)
