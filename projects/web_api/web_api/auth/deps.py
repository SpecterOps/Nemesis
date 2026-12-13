"""The app's authenticator (see common.auth.deps) and what handlers use to learn who is calling."""

from typing import Annotated

from common.auth.deps import Authenticator, current_principal
from common.auth.principal import Principal
from fastapi import Depends
from web_api.auth.provider import external_identity
from web_api.db import get_db_pool

# Resolved against the database on every request: revoked grants, removals and disabled accounts apply at once
authenticator = Authenticator(lambda: get_db_pool().connection(), external=external_identity)

CurrentPrincipal = Annotated[Principal, Depends(current_principal)]
