"""Routes for projects, grants, groups and tool switches.

Routes under /projects/{name} check the caller's permissions in that project (require_in_project), whatever
project the request names as active: a project the caller has no access to answers "not found", whether or not it
exists. The handlers are synchronous (FastAPI runs them in worker threads): each is a few blocking database calls.
"""

from typing import Annotated
from uuid import UUID

from common.auth.deps import require, require_any, require_in_project
from common.auth.permissions import Permission
from fastapi import APIRouter, Depends, Query, Response
from web_api.auth import grants, groups, projects
from web_api.auth.deps import CurrentPrincipal
from web_api.auth.models import (
    CreateGrantRequest,
    CreateGroupRequest,
    CreateProjectRequest,
    ExpungeProblemResponse,
    ExpungeProjectRequest,
    GrantEventResponse,
    GrantResponse,
    GroupMemberResponse,
    GroupResponse,
    GroupSummary,
    PersonResponse,
    ProjectName,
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
_STANDING = [Depends(require(Permission.GRANTS_MANAGE_STANDING))]
_VIEW = [Depends(require_in_project(Permission.PROJECT_VIEW))]
_MEMBERS = [Depends(require_in_project(Permission.PROJECT_MANAGE_MEMBERS))]
_TOOLS = [Depends(require_in_project(Permission.PROJECT_MANAGE_TOOLS))]
_LIFECYCLE = [Depends(require_in_project(Permission.PROJECT_MANAGE_LIFECYCLE))]
# Who picks the subjects of grants: a project's people managers, those who give standing grants, and those who
# create projects (and name each one's first Lead)
_PICKS_SUBJECTS = [
    Depends(
        require_any(
            Permission.PROJECT_MANAGE_MEMBERS,
            Permission.GRANTS_MANAGE_STANDING,
            Permission.PROJECTS_CREATE,
        )
    )
]

HistoryLimit = Annotated[int, Query(ge=1, le=1000, description="At most this many entries, newest first")]
HistoryBefore = Annotated[int | None, Query(description="Entries older than this id (the last one of a page)")]
IncludeRevoked = Annotated[bool, Query(description="Revoked grants too")]


# --- projects ------------------------------------------------------------------------------------------------


@router.get(
    "/projects",
    tags=["projects"],
    summary="List the projects you have access to",
    description="Each with the project and tool permissions you hold there now and when your access ends.",
    response_model=list[ProjectResponse],
    dependencies=_ANY_USER,
)
def list_projects(principal: CurrentPrincipal) -> list[dict]:
    with get_db_pool().connection() as conn:
        return projects.list_projects(conn, principal)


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
    "kept for its retention, and then its data is deleted. Creating a project gives no access to it: `lead` makes "
    "someone its first Lead, and standing grants reach it at once.",
    response_model=ProjectResponse,
    status_code=201,
    dependencies=[Depends(require(Permission.PROJECTS_CREATE))],
)
def create_project(body: CreateProjectRequest, principal: CurrentPrincipal) -> dict:
    settings = get_settings()
    raw = settings.default_raw_retention_days if body.raw_retention_days is None else body.raw_retention_days
    retained = (
        max(settings.default_retained_retention_days, raw)
        if body.retained_retention_days is None
        else body.retained_retention_days
    )
    with get_db_pool().connection() as conn:
        return projects.create_project(
            conn, principal, body.name, body.description, body.ends_at, raw, retained, body.lead, body.tools
        )


@router.get(
    "/projects/{name}",
    tags=["projects"],
    summary="A project",
    response_model=ProjectResponse,
    dependencies=_ANY_USER,
)
def get_project(name: ProjectName, principal: CurrentPrincipal) -> dict:
    with get_db_pool().connection() as conn, conn.cursor() as cur:
        return projects.get_project(cur, principal, name)


@router.patch(
    "/projects/{name}",
    tags=["projects"],
    summary="Describe a project, move its end date and retention",
    description="Needs project:ManageLifecycle in the project. Everything the project holds follows its dates, and so do grants without an end date of "
    "their own: there is nothing to update on the data. Dates that are already past delete the data at the next "
    "cleanup, which takes confirm_name. 409 once the data is being deleted.",
    response_model=ProjectResponse,
    dependencies=_ANY_USER,
)
def update_project(name: ProjectName, body: UpdateProjectRequest, principal: CurrentPrincipal) -> dict:
    with get_db_pool().connection() as conn:
        return projects.update_project(
            conn,
            principal,
            name,
            body.description,
            body.ends_at,
            body.raw_retention_days,
            body.retained_retention_days,
            body.confirm_name,
        )


@router.post(
    "/projects/{name}/expunge",
    tags=["projects"],
    summary="Delete a project's data now",
    description="Hands the project to the housekeeping service, which deletes its data at its next run "
    "(CLEANUP_SCHEDULE), whatever the project's dates say. This can't be undone. The project itself stays, "
    "with its dates, grants and their history.",
    response_model=ProjectResponse,
    dependencies=_LIFECYCLE,
)
def expunge_project(name: ProjectName, body: ExpungeProjectRequest, principal: CurrentPrincipal) -> dict:
    with get_db_pool().connection() as conn:
        return projects.expunge_project(conn, principal, name, body.confirm_name)


# --- a project's tools ---------------------------------------------------------------------------------------


@router.get(
    "/projects/{name}/tools",
    tags=["projects"],
    summary="The tools switched on in a project",
    response_model=list[ProjectToolResponse],
    dependencies=_VIEW,
)
def list_project_tools(name: ProjectName) -> list[dict]:
    with get_db_pool().connection() as conn:
        return projects.list_project_tools(conn, name)


@router.put(
    "/projects/{name}/tools/{tool}",
    tags=["projects"],
    summary="Switch a tool on or off in a project",
    description="Off, the tool's data is hidden from everyone in the project at once, through every API (it is "
    "kept, and processing goes on); on again, it is back.",
    response_model=list[ProjectToolResponse],
    dependencies=_TOOLS,
)
def set_project_tool(name: ProjectName, tool: str, body: SetToolRequest, principal: CurrentPrincipal) -> list[dict]:
    with get_db_pool().connection() as conn:
        return projects.set_project_tool(conn, principal, name, tool, body.enabled)


# --- a project's grants --------------------------------------------------------------------------------------


@router.get(
    "/projects/{name}/grants",
    tags=["projects"],
    summary="Who has access to a project",
    description="The project's grants, then the standing grants, which reach every project.",
    response_model=list[GrantResponse],
    dependencies=_VIEW,
)
def list_project_grants(name: ProjectName, include_revoked: IncludeRevoked = False) -> list[dict]:
    with get_db_pool().connection() as conn:
        return grants.list_grants(conn, name, include_revoked)


@router.post(
    "/projects/{name}/grants",
    tags=["projects"],
    summary="Give an account or a group a project role in a project",
    description="Any project role can be given, including ones you don't hold. Your own access (or a group's you "
    "belong to) only changes if you already hold a tool permission in the project. 409 once the project's data is "
    "being deleted.",
    response_model=GrantResponse,
    status_code=201,
    dependencies=_MEMBERS,
)
def create_project_grant(name: ProjectName, body: CreateGrantRequest, principal: CurrentPrincipal) -> dict:
    with get_db_pool().connection() as conn:
        return grants.create_grant(
            conn,
            principal,
            name,
            user_id=body.user_id,
            group_id=body.group_id,
            role_id=body.role_id,
            starts_at=body.starts_at,
            ends_at=body.ends_at,
            retention_access=body.retention_access,
        )


@router.patch(
    "/projects/{name}/grants/{grant_id}",
    tags=["projects"],
    summary="Change a grant",
    response_model=GrantResponse,
    dependencies=_MEMBERS,
)
def update_project_grant(
    name: ProjectName, grant_id: UUID, body: UpdateGrantRequest, principal: CurrentPrincipal
) -> dict:
    with get_db_pool().connection() as conn:
        return grants.update_grant(conn, principal, name, grant_id, _grant_changes(body))


@router.delete(
    "/projects/{name}/grants/{grant_id}",
    tags=["projects"],
    summary="Revoke a grant",
    description="Takes effect on the holder's next request, including queries and subscriptions that are already "
    "open. The grant stays in the history.",
    status_code=204,
    dependencies=_MEMBERS,
)
def revoke_project_grant(name: ProjectName, grant_id: UUID, principal: CurrentPrincipal) -> Response:
    with get_db_pool().connection() as conn:
        grants.revoke_grant(conn, principal, name, grant_id)
    return Response(status_code=204)


@router.get(
    "/projects/{name}/history",
    tags=["projects"],
    summary="A project's access history",
    description="Every grant given, changed, revoked or removed in the project, newest first, with the names as "
    "they were then. Kept after the project's data is deleted.",
    response_model=list[GrantEventResponse],
    dependencies=_VIEW,
)
def project_history(name: ProjectName, limit: HistoryLimit = 200, before: HistoryBefore = None) -> list[dict]:
    with get_db_pool().connection() as conn:
        return grants.history(conn, name, limit, before)


def _grant_changes(body: UpdateGrantRequest) -> dict:
    # Only what was sent; null is meaningful for ends_at (until the project ends) and ignored for the rest
    return {
        field: getattr(body, field)
        for field in body.model_fields_set
        if field == "ends_at" or getattr(body, field) is not None
    }


# --- standing grants -----------------------------------------------------------------------------------------


@router.get(
    "/standing-grants",
    tags=["projects"],
    summary="List standing grants",
    description="Grants in every project, including projects created later.",
    response_model=list[GrantResponse],
    dependencies=_STANDING,
)
def list_standing_grants(include_revoked: IncludeRevoked = False) -> list[dict]:
    with get_db_pool().connection() as conn:
        return grants.list_standing_grants(conn, include_revoked)


@router.post(
    "/standing-grants",
    tags=["projects"],
    summary="Give a standing grant",
    response_model=GrantResponse,
    status_code=201,
    dependencies=_STANDING,
)
def create_standing_grant(body: CreateGrantRequest, principal: CurrentPrincipal) -> dict:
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
    "/standing-grants/{grant_id}",
    tags=["projects"],
    summary="Change a standing grant",
    response_model=GrantResponse,
    dependencies=_STANDING,
)
def update_standing_grant(grant_id: UUID, body: UpdateGrantRequest, principal: CurrentPrincipal) -> dict:
    with get_db_pool().connection() as conn:
        return grants.update_grant(conn, principal, None, grant_id, _grant_changes(body))


@router.delete(
    "/standing-grants/{grant_id}",
    tags=["projects"],
    summary="Revoke a standing grant",
    status_code=204,
    dependencies=_STANDING,
)
def revoke_standing_grant(grant_id: UUID, principal: CurrentPrincipal) -> Response:
    with get_db_pool().connection() as conn:
        grants.revoke_grant(conn, principal, None, grant_id)
    return Response(status_code=204)


@router.get(
    "/standing-grants/history",
    tags=["projects"],
    summary="The standing grants' history",
    response_model=list[GrantEventResponse],
    dependencies=_STANDING,
)
def standing_history(limit: HistoryLimit = 200, before: HistoryBefore = None) -> list[dict]:
    with get_db_pool().connection() as conn:
        return grants.history(conn, None, limit, before)


# --- who grants can be given to ------------------------------------------------------------------------------


@router.get(
    "/people",
    tags=["projects"],
    summary="List the accounts grants can be given to",
    description="Names and system roles only, for those who give grants (a project's people, standing grants, a new "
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


@router.get("/groups", tags=["groups"], summary="List groups", response_model=list[GroupResponse], dependencies=_GROUPS)
def list_groups() -> list[dict]:
    with get_db_pool().connection() as conn:
        return groups.list_groups(conn)


@router.post(
    "/groups",
    tags=["groups"],
    summary="Create a group",
    description="With `oidc_group`, its members follow that identity provider group at each single sign-on.",
    response_model=GroupResponse,
    status_code=201,
    dependencies=_GROUPS,
)
def create_group(body: CreateGroupRequest) -> dict:
    with get_db_pool().connection() as conn:
        return groups.create_group(conn, body.name, body.description, body.oidc_group)


@router.patch(
    "/groups/{group_id}", tags=["groups"], summary="Change a group", response_model=GroupResponse, dependencies=_GROUPS
)
def update_group(group_id: UUID, body: UpdateGroupRequest) -> dict:
    changes = {
        field: getattr(body, field)
        for field in body.model_fields_set
        if field == "oidc_group" or getattr(body, field) is not None
    }
    with get_db_pool().connection() as conn:
        return groups.update_group(conn, group_id, changes)


@router.delete(
    "/groups/{group_id}",
    tags=["groups"],
    summary="Delete a group",
    description="Its grants go with it (their history stays).",
    status_code=204,
    dependencies=_GROUPS,
)
def delete_group(group_id: UUID) -> Response:
    with get_db_pool().connection() as conn:
        groups.delete_group(conn, group_id)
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
    description="409 for a group that follows the identity provider.",
    status_code=204,
    dependencies=_GROUPS,
)
def add_group_member(group_id: UUID, user_id: UUID) -> Response:
    with get_db_pool().connection() as conn:
        groups.add_member(conn, group_id, user_id)
    return Response(status_code=204)


@router.delete(
    "/groups/{group_id}/members/{user_id}",
    tags=["groups"],
    summary="Remove an account from a group",
    description="Takes effect on their next request. 409 for a group that follows the identity provider.",
    status_code=204,
    dependencies=_GROUPS,
)
def remove_group_member(group_id: UUID, user_id: UUID) -> Response:
    with get_db_pool().connection() as conn:
        groups.remove_member(conn, group_id, user_id)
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
