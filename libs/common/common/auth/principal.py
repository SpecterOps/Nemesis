"""Who a request acts as."""

from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from common.auth.permissions import Permission
from common.auth.tokens import TokenKind


@dataclass(frozen=True)
class Principal:
    """A user (or service account), with the permissions of their role as of this request.

    Read from the database on every request, so a role change, a removed membership or a disabled account applies at
    once. `token_projects` narrows an API token to some of its owner's projects (None: no extra limit).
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

    def has(self, permission: Permission) -> bool:
        return permission.value in self.permissions

    @property
    def all_projects(self) -> bool:
        """Sees every project (still limited by `token_projects` when the token names some)."""
        return self.has(Permission.PROJECTS_ACCESS_ALL)


@dataclass(frozen=True)
class ExternalIdentity:
    """Who an identity provider's access token says is calling, once the token has been verified."""

    issuer: str
    subject: str
    token_sha256: str
    expires_at: datetime
