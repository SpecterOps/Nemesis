"""Signing in for tests: requests made as a chosen principal, without a database.

Import it after conftest's patches are in place (conftest does; test modules are collected after conftest).
"""

from contextlib import contextmanager
from uuid import UUID

from common.auth.permissions import Permission
from common.auth.principal import Principal
from common.auth.tokens import TokenKind
from fastapi import Request


def make_principal(*permissions: Permission, **overrides) -> Principal:
    """A signed-in user holding PERMISSIONS (through a session, unless overridden)."""
    values = {
        "user_id": UUID("00000000-0000-0000-0000-0000000000aa"),
        "username": "tester",
        "kind": "user",
        "role": "Test",
        "permissions": frozenset(p.value for p in permissions),
        "credential": TokenKind.SESSION,
        "credential_id": "a" * 64,
    }
    return Principal(**{**values, **overrides})


ADMIN = make_principal(*Permission, role="Admin")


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
