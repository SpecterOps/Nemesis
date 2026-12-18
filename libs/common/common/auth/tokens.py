"""Bearer tokens: random, shown once, stored only as a SHA-256 hash.

The tokens are 256 random bits, so a plain hash is enough (nothing to brute-force) and a lookup by hash finds the row.
The prefix says which kind a token is, so a lookup reads one table.
"""

import hashlib
import secrets
from enum import StrEnum


class TokenKind(StrEnum):
    SESSION = "nms"  # a browser login
    API = "nem"  # a long-lived token a user creates for scripts and connectors
    DELEGATED = "nmd"  # short-lived, minted by a service to act for a user at another service
    CLI = "nmc"  # short-lived access token of a command-line sign-in (`nemesis login`), renewed with its refresh token
    # The refresh token of a command-line sign-in: only ever sent to POST /auth/cli/token, never accepted as a bearer
    CLI_REFRESH = "nmr"
    # Not a Nemesis token: an access token the identity provider issued (a JWT). Never a prefix: token_kind() does
    # not return it.
    EXTERNAL = "external"


# The audience of the delegated tokens web-api mints for the agents service
AGENTS_AUDIENCE = "agents"
# The audience of the delegated tokens the agents service mints for an agent run, to call web-api's MCP server (only
# its MCP route accepts them; the REST API takes no delegated token)
WEB_API_AUDIENCE = "web-api"


def new_token(kind: TokenKind) -> str:
    return f"{kind.value}_{secrets.token_urlsafe(32)}"


def token_kind(token: str) -> TokenKind | None:
    prefix, sep, rest = token.partition("_")
    if not sep or not rest:
        return None
    try:
        kind = TokenKind(prefix)
    except ValueError:
        return None
    return None if kind is TokenKind.EXTERNAL else kind


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
