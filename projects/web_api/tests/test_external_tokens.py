"""Access tokens from the identity provider as API credentials (OIDC_ACCEPT_ACCESS_TOKENS)."""

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from common.auth.oidc import OidcError
from common.auth.tokens import token_hash
from web_api.auth import deps, provider

ISSUER = "https://idp.example.test/realms/dev"
JWT = "aaa.bbb.ccc"


def settings(**overrides):
    values = {
        "sso_enabled": True,
        "oidc_issuer_url": ISSUER,
        "oidc_client_id": "nemesis",
        "oidc_client_secret": "",
        "oidc_proxy_url": "",
        "oidc_accept_access_tokens": True,
        "oidc_api_audience": "nemesis-api",
        "oidc_groups_claim": "groups",
        "oidc_required_group": "",
    }
    return SimpleNamespace(**{**values, **overrides})


@pytest.fixture
def idp(monkeypatch):
    """The configured provider, verifying whatever it is given as subject-1's token."""
    idp = MagicMock(issuer=ISSUER)
    idp.verify_access_token.return_value = {"sub": "subject-1", "exp": 1_900_000_000, "aud": "nemesis-api"}
    monkeypatch.setattr(provider, "get_settings", lambda: settings())
    monkeypatch.setattr(provider, "configured_provider", lambda: idp)
    return idp


def test_the_apps_authenticator_uses_the_external_verifier():
    assert deps.authenticator._external is provider.external_identity
    assert deps.authenticator._audience is None  # web-api accepts no delegated tokens


def test_a_verified_access_token_names_its_subject(idp):
    identity = provider.external_identity(JWT)

    idp.verify_access_token.assert_called_once_with(JWT, "nemesis-api")
    assert (identity.issuer, identity.subject) == (ISSUER, "subject-1")
    assert identity.token_sha256 == token_hash(JWT) and JWT not in repr(identity)
    assert identity.expires_at == datetime.fromtimestamp(1_900_000_000, UTC)


def test_a_token_without_the_groups_claim_lists_no_groups(idp):
    """Providers leave the claim out for a user in no group: one removed from their last group leaves ours too."""
    assert provider.external_identity(JWT).groups == ()


def use(monkeypatch, **overrides):
    monkeypatch.setattr(provider, "get_settings", lambda: settings(**overrides))


@pytest.mark.parametrize("groups", [None, [], ["others"], "others"], ids=["no-claim", "empty", "others", "a-string"])
def test_a_token_outside_the_required_group_is_refused(idp, monkeypatch, groups):
    claims = {"sub": "subject-1", "exp": 1_900_000_000}
    if groups is not None:
        claims["groups"] = groups
    idp.verify_access_token.return_value = claims
    use(monkeypatch, oidc_required_group="nemesis-users")
    log = MagicMock()
    monkeypatch.setattr(provider, "logger", log)

    assert provider.external_identity(JWT) is None
    assert "required group" in log.warning.call_args.kwargs["reason"]


def test_a_token_in_the_required_group_is_accepted_through_the_configured_claim(idp, monkeypatch):
    idp.verify_access_token.return_value = {"sub": "subject-1", "exp": 1_900_000_000, "roles": ["nemesis-users"]}
    use(monkeypatch, oidc_required_group="nemesis-users", oidc_groups_claim="roles")
    assert provider.external_identity(JWT).subject == "subject-1"


@pytest.mark.parametrize(
    ("listed", "groups"),
    [
        (["nemesis-admins", "red-team"], ("nemesis-admins", "red-team")),
        ([], ()),  # the claim, empty: in none of the provider's groups
        ("nemesis-admins", ("nemesis-admins",)),
    ],
)
def test_a_token_with_the_groups_claim_carries_its_groups(idp, groups, listed):
    idp.verify_access_token.return_value = {"sub": "subject-1", "exp": 1_900_000_000, "groups": listed}
    assert provider.external_identity(JWT).groups == groups


def test_the_groups_are_read_from_the_configured_claim(idp, monkeypatch):
    idp.verify_access_token.return_value = {"sub": "subject-1", "exp": 1_900_000_000, "groups": ["a"], "roles": ["b"]}
    use(monkeypatch, oidc_groups_claim="roles")
    assert provider.external_identity(JWT).groups == ("b",)


def test_a_token_the_provider_would_not_vouch_for_is_refused_and_the_reason_logged(idp, monkeypatch):
    idp.verify_access_token.side_effect = OidcError("The token's claims are not acceptable: aud")
    log = MagicMock()
    monkeypatch.setattr(provider, "logger", log)

    assert provider.external_identity(JWT) is None
    # The kind of failure only: the provider's messages can quote URLs and claim values
    assert log.warning.call_args.kwargs["reason"] == "OidcError"
    assert JWT not in str(log.warning.call_args)


def test_nothing_is_accepted_while_the_setting_is_off(idp, monkeypatch):
    monkeypatch.setattr(provider, "get_settings", lambda: settings(oidc_accept_access_tokens=False))
    assert provider.external_identity(JWT) is None
    idp.verify_access_token.assert_not_called()


def test_nothing_is_accepted_without_a_provider(idp, monkeypatch):
    monkeypatch.setattr(provider, "configured_provider", lambda: None)
    assert provider.external_identity(JWT) is None


@pytest.mark.parametrize("token", ["", "garbage", "a.b", "a.b.c.d", "a." * 5000 + "b"])
def test_what_cannot_be_a_jwt_never_reaches_the_provider(idp, token):
    assert provider.external_identity(token) is None
    idp.verify_access_token.assert_not_called()


def test_configured_provider_is_none_when_single_sign_on_is_off(monkeypatch):
    monkeypatch.setattr(provider, "get_settings", lambda: settings(sso_enabled=False))
    assert provider.configured_provider() is None


def test_configured_provider_is_built_once_per_configuration(monkeypatch):
    monkeypatch.setattr(provider, "get_settings", lambda: settings())
    first = provider.configured_provider()
    assert first is provider.configured_provider()
    assert (first.issuer, first.client_id) == (ISSUER, "nemesis")
