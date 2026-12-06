"""Who a request acts as."""

from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from common.auth.permissions import REQUIRES_ALL_PROJECTS, Permission
from common.auth.tokens import TokenKind


@dataclass(frozen=True)
class Principal:
    """A user (or service account), with the permissions of their role as of this request.

    Read from the database on every request, so a role change, a removed membership or a disabled account applies at
    once. `token_projects` narrows an API token to some of its owner's projects (None: no extra limit).
    `active_project` is the project the caller chose to work in for this request (the web interface's active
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

    def has(self, permission: Permission) -> bool:
        if permission in REQUIRES_ALL_PROJECTS and self.token_projects is not None:
            # It reaches every project: a token limited to some must not use it
            return False
        return permission.value in self.permissions

    @property
    def project_limit(self) -> tuple[str, ...] | None:
        """The projects this request may reach at most (None: all of the user's): the token's limit, narrowed to
        the active project when one is chosen."""
        if self.active_project is None:
            return self.token_projects
        if self.token_projects is None:
            return (self.active_project,)
        return tuple(p for p in self.token_projects if p == self.active_project)

    @property
    def all_projects(self) -> bool:
        """Sees every project (still limited by `token_projects` when the token names some)."""
        return self.has(Permission.PROJECTS_ACCESS_ALL)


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
