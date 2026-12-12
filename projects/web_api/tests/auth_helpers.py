"""Signing in for tests: requests made as a chosen principal, without a database.

Import it after conftest's patches are in place (conftest does; test modules are collected after conftest).
"""

from contextlib import contextmanager
from uuid import UUID

from common.auth.permissions import SYSTEM_PERMISSIONS, Permission
from common.auth.principal import Principal
from common.auth.tokens import TokenKind
from common.projects import EXAMPLE_PROJECT_ID
from fastapi import Request

# The project id route tests put in /projects/{project_id} paths (test_auth_coverage fills every path parameter so)
PLACEHOLDER_PROJECT = UUID("00000000-0000-0000-0000-000000000000")
# The MCP tests' file project
ALPHA_PROJECT_ID = UUID("00000000-0000-0000-0000-0000000a1fa0")
# The projects a test principal holds its permissions in, unless it names others
DEFAULT_PROJECTS = (EXAMPLE_PROJECT_ID, PLACEHOLDER_PROJECT, ALPHA_PROJECT_ID)


def make_principal(*permissions: Permission, projects=DEFAULT_PROJECTS, **overrides) -> Principal:
    """A signed-in user holding PERMISSIONS (through a session, unless overridden): the system ones through their
    roles, the project and tool ones through grants in each of PROJECTS."""
    held = frozenset(p.value for p in permissions)
    system = frozenset(p.value for p in SYSTEM_PERMISSIONS) & held
    values = {
        "user_id": UUID("00000000-0000-0000-0000-0000000000aa"),
        "username": "tester",
        "kind": "user",
        "roles": ("Test",),
        "permissions": system,
        "credential": TokenKind.SESSION,
        "credential_id": "a" * 64,
        "project_permissions": {project: held - system for project in projects if held - system},
    }
    return Principal(**{**values, **overrides})


ADMIN = make_principal(*Permission, roles=("Admin",))


@contextmanager
def signed_in_as(principal: Principal | None):
    """Requests are made as PRINCIPAL (None: the real authenticator runs, so a request without a token is refused)."""
    from web_api.auth.deps import authenticator
    from web_api.main import app

    if principal is None:
        app.dependency_overrides.pop(authenticator, None)
        yield
        return

    def fake_authenticator(request: Request) -> None:
        request.state.principal = principal

    app.dependency_overrides[authenticator] = fake_authenticator
    try:
        yield
    finally:
        app.dependency_overrides.pop(authenticator, None)
