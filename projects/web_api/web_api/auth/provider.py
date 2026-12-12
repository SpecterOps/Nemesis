"""The configured identity provider, and the access tokens it issues for this API."""

import hashlib
from datetime import UTC, datetime
from functools import cache

import httpx
from common.auth.oidc import HTTP_TIMEOUT_SECONDS, OidcError, OidcProvider
from common.auth.principal import ExternalIdentity
from common.logger import get_logger
from web_api.auth.sso import groups_of
from web_api.settings import get_settings

logger = get_logger(__name__)

# A JWT is far smaller; anything longer is not worth parsing
MAX_ACCESS_TOKEN_LENGTH = 8192


@cache
def _provider(issuer_url: str, client_id: str, client_secret: str, proxy_url: str) -> OidcProvider:
    def http_client() -> httpx.Client:
        # Only this client uses the proxy, and nothing from the environment: web-api's other calls stay inside
        return httpx.Client(timeout=HTTP_TIMEOUT_SECONDS, proxy=proxy_url or None, trust_env=False)

    return OidcProvider(issuer_url, client_id, client_secret, http_client=http_client)


def configured_provider() -> OidcProvider | None:
    """The identity provider from the OIDC_* settings; None when single sign-on is off."""
    settings = get_settings()
    if not settings.sso_enabled:
        return None
    return _provider(
        settings.oidc_issuer_url.strip(),
        settings.oidc_client_id.strip(),
        settings.oidc_client_secret,
        settings.oidc_proxy_url.strip(),
    )


def external_identity(token: str) -> ExternalIdentity | None:
    """Whose access token TOKEN is, when the identity provider issued it for this API (OIDC_ACCEPT_ACCESS_TOKENS,
    OIDC_API_AUDIENCE); None for anything else. The authenticator's hook for tokens that aren't Nemesis's own.

    The provider's group rules apply as at sign-in: without OIDC_REQUIRED_GROUP in the token's groups the token is
    refused (a token without the groups claim has no groups), and a token that carries the claim brings the user's
    membership of the groups that follow the provider's in line with it (common.auth.store.resolve_identity). Many
    providers leave the groups out of access tokens: the memberships the last sign-in set then stand."""
    settings = get_settings()
    if not settings.oidc_accept_access_tokens or len(token) > MAX_ACCESS_TOKEN_LENGTH or token.count(".") != 2:
        return None
    provider = configured_provider()
    if provider is None:
        return None
    try:
        claims = provider.verify_access_token(token, settings.oidc_api_audience.strip())
    except OidcError as e:
        # The reason is for the operator; the caller only learns that the token was not accepted
        logger.warning("An identity provider access token was not accepted", reason=type(e).__name__)
        return None
    groups = groups_of(claims, settings.oidc_groups_claim)
    if settings.oidc_required_group and settings.oidc_required_group not in groups:
        logger.warning("An identity provider access token was not accepted", reason="not in the required group")
        return None
    return ExternalIdentity(
        issuer=provider.issuer,
        subject=claims["sub"],
        token_sha256=hashlib.sha256(token.encode()).hexdigest(),
        expires_at=datetime.fromtimestamp(int(claims["exp"]), UTC),
        groups=tuple(groups) if settings.oidc_groups_claim in claims else None,
    )
