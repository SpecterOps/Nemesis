"""Who a request acts as."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from common.auth.permissions import REQUIRES_ALL_PROJECTS, SYSTEM_PERMISSIONS, Permission
from common.auth.tokens import TokenKind


@dataclass(frozen=True)
class Principal:
    """A user (or service account), with their permissions as of this request.

    Read from the database on every request, so a role change, a revoked grant, a project that ended or a disabled
    account applies at once.

    - `permissions`: the system permissions of the account's system role.
    - `project_permissions`: per project, the project and tool permissions the account's grants give there now
      (auth.project_access: grants in force, tools switched on), already within the credential's project limit.
    - `token_projects` narrows an API token to some of its owner's projects (None: no extra limit).
    - `active_project` is the project the caller chose to work in for this request (the web interface's active
      project): it narrows what the request reads and writes further, without being a limit of the credential.
    """

    user_id: UUID
    username: str
    kind: str  # "user" or "service"
    role: str | None
    permissions: frozenset[str]
    credential: TokenKind
    credential_id: str  # the token's hash (session, delegated, external) or id (API token); never the token
    token_projects: tuple[str, ...] | None = None
    expires_at: datetime | None = None  # when the credential stops working by itself (None: it doesn't)
    active_project: str | None = None
    project_permissions: Mapping[str, frozenset[str]] = field(default_factory=dict, hash=False)

    def has(self, permission: Permission) -> bool:
        """A system permission: the account's role holds it. A project or tool permission: held in the active
        project, or (no active project) in at least one of the caller's projects: reads then span every project
        where it is held, each row filtered by its own project."""
        if permission in SYSTEM_PERMISSIONS:
            if permission in REQUIRES_ALL_PROJECTS and self.token_projects is not None:
                # It reaches every project: a token limited to some must not use it
                return False
            return permission.value in self.permissions
        return bool(self.projects_with(permission))

    def has_in(self, project: str, permission: Permission) -> bool:
        """Whether the caller holds a project or tool PERMISSION in PROJECT, within this request's project limit."""
        if permission in SYSTEM_PERMISSIONS:
            return self.has(permission)
        return project in self.projects_with(permission)

    def projects_with(self, permission: Permission) -> tuple[str, ...]:
        """The projects this request may reach where the caller holds PERMISSION."""
        return tuple(
            sorted(
                project
                for project, held in self.project_permissions.items()
                if permission.value in held and self.may_reach(project)
            )
        )

    def reaches(self, project: str) -> bool:
        """Whether the caller holds any permission in PROJECT that this request may use."""
        return bool(self.project_permissions.get(project)) and self.may_reach(project)

    def may_reach(self, project: str) -> bool:
        limit = self.project_limit
        return limit is None or project in limit

    @property
    def project_limit(self) -> tuple[str, ...] | None:
        """The projects this request may reach at most (None: all of the user's): the token's limit, narrowed to
        the active project when one is chosen."""
        if self.active_project is None:
            return self.token_projects
        if self.token_projects is None:
            return (self.active_project,)
        return tuple(p for p in self.token_projects if p == self.active_project)


@dataclass(frozen=True)
class ExternalIdentity:
    """Who an identity provider's access token says is calling, once the token has been verified.

    When the provider decides roles (OIDC_GROUP_ROLE_MAP), `role_from_provider` is set and `role` is the role the
    token's groups give (None: none of the mapped groups, so no role), applied as a sign-in would.
    """

    issuer: str
    subject: str
    token_sha256: str
    expires_at: datetime
    role_from_provider: bool = False
    role: str | None = None
