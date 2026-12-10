"""Authentication and authorization shared by the services that act for a user.

- permissions: the permission catalogue (system, project and tool permissions; role rows are validated against it)
- roles: the roles a new deployment starts with
- tokens: generating and hashing bearer tokens (only hashes are stored)
- principal: who a request acts as
- store: the database lookups (bearer token -> principal)
- deps: the FastAPI dependencies (every route is authenticated unless marked public, and declares a permission)
"""

from common.auth.permissions import Permission
from common.auth.principal import Principal

__all__ = ["Permission", "Principal"]
