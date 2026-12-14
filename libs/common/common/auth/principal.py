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

    Read from the database on every request, so a revoked grant, a changed role, a project that ended or a disabled
    account applies at once.

    - `roles`: the names of the system roles the account holds now (its own system-role grants in force and its
      groups'), sorted.
    - `permissions`: the system permissions those roles give together.
    - `project_permissions`: per project, the project and tool permissions the account's grants give there now
      (auth.project_access: grants in force, tools switched on), already within the credential's project limit.
    - `token_project_ids` narrows an API token to some of its owner's projects (None: no extra limit).
    - `active_project_id` is the project the caller chose to work in for this request (the web interface's active
      project): it narrows what the request reads and writes further, without being a limit of the credential.
    - `agent_run_id`: the agent run a delegated token names (web-api's MCP route accepts such a token only while the
      run is running).
    """

    user_id: UUID
    username: str
    kind: str  # "user" or "service"
    roles: tuple[str, ...]
    permissions: frozenset[str]
    credential: TokenKind
    credential_id: str  # the token's hash (session, delegated, external) or id (API token); never the token
    token_project_ids: tuple[UUID, ...] | None = None
    expires_at: datetime | None = None  # when the credential stops working by itself (None: it doesn't)
    active_project_id: UUID | None = None
    project_permissions: Mapping[UUID, frozenset[str]] = field(default_factory=dict, hash=False)
    # The account holds a password an administrator generated: until its user chooses their own, only the routes
    # that let them do so are open (common.auth.deps)
    password_must_change: bool = False
    # The agent run a delegated token was minted for (auth.delegated_tokens.agent_run_id), None for every other
    # credential. Only says which run the token names: the service that accepts it checks the run itself
    agent_run_id: UUID | None = None

    def has(self, permission: Permission) -> bool:
        """A system permission: one of the account's system roles holds it. A project or tool permission: held in the active
        project, or (no active project) in at least one of the caller's projects: reads then span every project
        where it is held, each row filtered by its own project."""
        if permission in SYSTEM_PERMISSIONS:
            if permission in REQUIRES_ALL_PROJECTS and self.token_project_ids is not None:
                # It reaches every project: a token limited to some must not use it
                return False
            return permission.value in self.permissions
        return bool(self.projects_with(permission))

    def has_in(self, project_id: UUID, permission: Permission) -> bool:
        """Whether the caller holds a project or tool PERMISSION in project PROJECT_ID, within this request's
        project limit."""
        if permission in SYSTEM_PERMISSIONS:
            return self.has(permission)
        return project_id in self.projects_with(permission)

    def projects_with(self, permission: Permission) -> tuple[UUID, ...]:
        """The ids of the projects this request may reach where the caller holds PERMISSION."""
        return tuple(
            sorted(
                project_id
                for project_id, held in self.project_permissions.items()
                if permission.value in held and self.may_reach(project_id)
            )
        )

    def reaches(self, project_id: UUID) -> bool:
        """Whether the caller holds any permission in project PROJECT_ID that this request may use."""
        return bool(self.project_permissions.get(project_id)) and self.may_reach(project_id)

    def may_reach(self, project_id: UUID) -> bool:
        limit = self.project_limit
        return limit is None or project_id in limit

    @property
    def project_limit(self) -> tuple[UUID, ...] | None:
        """The ids of the projects this request may reach at most (None: all of the user's): the token's limit,
        narrowed to the active project when one is chosen."""
        if self.active_project_id is None:
            return self.token_project_ids
        if self.token_project_ids is None:
            return (self.active_project_id,)
        return tuple(p for p in self.token_project_ids if p == self.active_project_id)


@dataclass(frozen=True)
class ExternalIdentity:
    """Who an identity provider's access token says is calling, once the token has been verified.

    `groups` are the groups the token lists (OIDC_GROUPS_CLAIM), None when the token doesn't carry the claim: the
    user's membership of the groups that follow the provider's is brought in line with them as a sign-in would, and
    left as the last sign-in set it without them.
    """

    issuer: str
    subject: str
    token_sha256: str
    expires_at: datetime
    groups: tuple[str, ...] | None = None
