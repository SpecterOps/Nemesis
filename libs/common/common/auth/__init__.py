"""Authentication and authorization shared by the services that act for a user.

- permissions: the permission names and the built-in roles (the source of truth; role rows are validated against it)
- tokens: generating and hashing bearer tokens (only hashes are stored)
- principal: who a request acts as
- store: the database lookups (bearer token -> principal)
- deps: the FastAPI dependencies (every route is authenticated unless marked public, and declares a permission)
"""

from common.auth.permissions import BUILTIN_ROLES, Permission
from common.auth.principal import Principal

__all__ = ["BUILTIN_ROLES", "Permission", "Principal"]
