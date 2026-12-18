"""common.auth.oidc against a provider faked at the HTTP layer: discovery, the code exchange, ID token validation."""

import base64
import hashlib
import json
import time
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from common.auth.oidc import KEY_REFRESH_INTERVAL_SECONDS, OidcError, OidcProvider, new_pkce
from cryptography.hazmat.primitives.asymmetric import rsa

ISSUER = "https://idp.example.test/realms/dev"
CLIENT = "nemesis"
REDIRECT = "https://nemesis.example.test/api/auth/oidc/callback"
NOW = int(time.time())  # tokens are checked against the real clock; the provider's own clock paces key fetches


class Key:
    """A signing key pair and its ID."""

    def __init__(self, kid: str):
        self.kid, self.private = kid, rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def public_jwk(self) -> dict:
        document = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.private.public_key()))
        return {**document, "kid": self.kid, "use": "sig", "alg": "RS256"}


KEY = Key("key-1")
OTHER_KEY = Key("key-1")  # same id, not the provider's
ROTATED_KEY = Key("key-2")


class FakeIdp:
    """Answers the provider's three URLs, records what it was asked, and can be told to misbehave."""

    def __init__(self):
        self.metadata = {
            "issuer": ISSUER,
            "authorization_endpoint": f"{ISSUER}/auth",
            "token_endpoint": f"{ISSUER}/token",
            "jwks_uri": f"{ISSUER}/certs",
            "code_challenge_methods_supported": ["plain", "S256"],
        }
        self.keys = [KEY]
        self.token_response = httpx.Response(200, json={"id_token": "the-id-token", "access_token": "x"})
        self.requests: list[httpx.Request] = []
        self.now = float(NOW)

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if path.endswith("/.well-known/openid-configuration"):
            return httpx.Response(200, json=self.metadata)
        if path.endswith("/certs"):
            return httpx.Response(200, json={"keys": [k.public_jwk() for k in self.keys]})
        if path.endswith("/token"):
            return self.token_response
        return httpx.Response(404)

    def provider(self, secret: str = "") -> OidcProvider:
        return OidcProvider(
            ISSUER,
            CLIENT,
            secret,
            http_client=lambda: httpx.Client(transport=httpx.MockTransport(self.handler)),
            clock=lambda: self.now,
        )

    def fetched(self, suffix: str) -> int:
        return sum(1 for r in self.requests if r.url.path.endswith(suffix))


@pytest.fixture
def idp():
    return FakeIdp()


def id_token(key=KEY, alg="RS256", **overrides) -> str:
    claims = {
        "iss": ISSUER,
        "aud": CLIENT,
        "sub": "subject-1",
        "exp": NOW + 300,
        "iat": NOW,
        "nonce": "the-nonce",
        "preferred_username": "alice",
    }
    claims.update(overrides)
    claims = {name: value for name, value in claims.items() if value is not None}
    if isinstance(key, Key):
        return jwt.encode(claims, key.private, algorithm=alg, headers={"kid": key.kid})
    return jwt.encode(claims, key, algorithm=alg, headers={"kid": "key-1"})  # a shared secret


def unsigned_token(**claims) -> str:
    def part(value: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()

    body = {"iss": ISSUER, "aud": CLIENT, "sub": "s", "exp": NOW + 300, "iat": NOW, "nonce": "the-nonce", **claims}
    return f"{part({'alg': 'none'})}.{part(body)}."


# --- configuration and discovery -----------------------------------------------------------------------------


@pytest.mark.parametrize("issuer", ["", "idp.example.test", "ftp://idp.example.test", "https://idp.example.test/?x=1"])
def test_a_malformed_issuer_url_is_refused(issuer):
    with pytest.raises(OidcError):
        OidcProvider(issuer, CLIENT)


def test_a_client_id_is_required():
    with pytest.raises(OidcError):
        OidcProvider(ISSUER, "")


def test_discovery_is_fetched_once_from_the_well_known_path(idp):
    provider = idp.provider()
    assert provider.metadata().token_endpoint == f"{ISSUER}/token"
    provider.metadata()
    assert idp.fetched("/.well-known/openid-configuration") == 1
    assert str(idp.requests[0].url) == f"{ISSUER}/.well-known/openid-configuration"


def test_a_trailing_slash_on_the_issuer_does_not_matter(idp):
    idp.metadata["issuer"] = ISSUER + "/"
    assert idp.provider().metadata().issuer == ISSUER


def test_metadata_about_another_issuer_is_refused(idp):
    idp.metadata["issuer"] = "https://evil.example.test"
    with pytest.raises(OidcError, match="another issuer"):
        idp.provider().metadata()


@pytest.mark.parametrize("endpoint", ["authorization_endpoint", "token_endpoint", "jwks_uri"])
def test_a_missing_or_plain_http_endpoint_is_refused_for_an_https_issuer(idp, endpoint):
    idp.metadata[endpoint] = f"http://idp.example.test/{endpoint}"
    with pytest.raises(OidcError, match="not HTTPS"):
        idp.provider().metadata()
    del idp.metadata[endpoint]
    with pytest.raises(OidcError, match=endpoint):
        idp.provider().metadata()


def test_a_plain_http_development_issuer_may_have_http_endpoints():
    issuer = "http://idp.nemesis.test:8180/realms/dev"
    document = {
        "issuer": issuer,
        "authorization_endpoint": f"{issuer}/auth",
        "token_endpoint": f"{issuer}/token",
        "jwks_uri": f"{issuer}/certs",
    }
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json=document))
    provider = OidcProvider(issuer, CLIENT, http_client=lambda: httpx.Client(transport=transport))
    assert provider.metadata().authorization_endpoint == f"{issuer}/auth"


def test_a_provider_without_s256_is_refused(idp):
    idp.metadata["code_challenge_methods_supported"] = ["plain"]
    with pytest.raises(OidcError, match="S256"):
        idp.provider().metadata()


def test_an_unreachable_provider_is_an_error_and_is_tried_again_later(idp):
    calls = {"n": 0}

    def flaky(request):
        calls["n"] += 1
        if calls["n"] == 1:
            raise httpx.ConnectError("refused")
        return idp.handler(request)

    provider = OidcProvider(ISSUER, CLIENT, http_client=lambda: httpx.Client(transport=httpx.MockTransport(flaky)))
    with pytest.raises(OidcError, match="Could not read"):
        provider.metadata()
    assert provider.metadata().issuer == ISSUER  # nothing was cached from the failure


# --- the code flow -------------------------------------------------------------------------------------------


def test_pkce_challenge_is_the_s256_of_the_verifier():
    pkce = new_pkce()
    assert 43 <= len(pkce.verifier) <= 128
    digest = hashlib.sha256(pkce.verifier.encode()).digest()
    assert pkce.challenge == base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    assert new_pkce().verifier != pkce.verifier


def test_authorization_url_carries_state_nonce_and_the_challenge(idp):
    url = idp.provider().authorization_url(REDIRECT, "the-state", "the-nonce", "the-challenge")
    parts = urlsplit(url)
    assert f"{parts.scheme}://{parts.netloc}{parts.path}" == f"{ISSUER}/auth"
    assert {name: values[0] for name, values in parse_qs(parts.query).items()} == {
        "response_type": "code",
        "client_id": CLIENT,
        "redirect_uri": REDIRECT,
        "scope": "openid profile email",
        "state": "the-state",
        "nonce": "the-nonce",
        "code_challenge": "the-challenge",
        "code_challenge_method": "S256",
    }


def test_a_public_client_redeems_the_code_with_its_verifier_and_no_secret(idp):
    assert idp.provider().exchange_code("the-code", REDIRECT, "the-verifier") == "the-id-token"
    request = idp.requests[-1]
    assert request.method == "POST" and "Authorization" not in request.headers
    assert {k: v[0] for k, v in parse_qs(request.content.decode()).items()} == {
        "grant_type": "authorization_code",
        "code": "the-code",
        "redirect_uri": REDIRECT,
        "code_verifier": "the-verifier",
        "client_id": CLIENT,
    }


def test_a_confidential_client_authenticates_with_its_secret(idp):
    idp.provider(secret="s3cret").exchange_code("the-code", REDIRECT, "the-verifier")
    request = idp.requests[-1]
    assert request.headers["Authorization"] == "Basic " + base64.b64encode(b"nemesis:s3cret").decode()
    assert "client_id" not in parse_qs(request.content.decode())
    assert "s3cret" not in request.content.decode()


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(400, json={"error": "invalid_grant"}),
        httpx.Response(200, json={"access_token": "only"}),
        httpx.Response(200, text="<html>not json</html>"),
        httpx.Response(200, json=["not", "an", "object"]),
        httpx.Response(500),
    ],
)
def test_a_refused_or_malformed_token_answer_is_an_error(idp, response):
    idp.token_response = response
    with pytest.raises(OidcError):
        idp.provider().exchange_code("the-code", REDIRECT, "the-verifier")


# --- ID tokens -----------------------------------------------------------------------------------------------


def test_a_valid_id_token_yields_its_claims(idp):
    claims = idp.provider().verify_id_token(id_token(groups=["a", "b"]), "the-nonce")
    assert claims["sub"] == "subject-1" and claims["preferred_username"] == "alice" and claims["groups"] == ["a", "b"]


@pytest.mark.parametrize(
    "overrides",
    [
        {"iss": "https://evil.example.test"},
        {"iss": None},
        {"aud": "another-client"},
        {"aud": None},
        {"aud": [CLIENT, "another"]},  # several audiences and no azp naming this client
        {"aud": [CLIENT, "another"], "azp": "another"},
        {"azp": "another"},
        {"exp": NOW - 3600},
        {"exp": None},
        {"iat": None},
        {"sub": None},
        {"sub": ""},
        {"nonce": "another-sign-in"},
        {"nonce": None},
    ],
    ids=lambda o: ",".join(f"{k}={v}" for k, v in o.items()),
)
def test_an_id_token_with_unacceptable_claims_is_refused(idp, overrides):
    with pytest.raises(OidcError):
        idp.provider().verify_id_token(id_token(**overrides), "the-nonce")


def test_several_audiences_are_fine_when_this_client_is_the_authorized_party(idp):
    token = id_token(aud=[CLIENT, "nemesis-api"], azp=CLIENT)
    assert idp.provider().verify_id_token(token, "the-nonce")["sub"] == "subject-1"


def test_a_little_clock_skew_is_tolerated(idp):
    # Measured from now, not from NOW (taken at import): late in a long run NOW - 30 is more than the leeway ago
    assert idp.provider().verify_id_token(id_token(exp=int(time.time()) - 30), "the-nonce")


def test_a_token_signed_by_someone_else_is_refused(idp):
    with pytest.raises(OidcError, match="signature"):
        idp.provider().verify_id_token(id_token(key=OTHER_KEY), "the-nonce")


def test_an_unsigned_token_is_refused(idp):
    with pytest.raises(OidcError):
        idp.provider().verify_id_token(unsigned_token(), "the-nonce")


def test_a_token_keyed_with_the_client_secret_is_refused(idp):
    """HS256 "signed" with the secret (or with the provider's public key as the secret) proves nothing."""
    token = id_token(key="s3cret-s3cret-s3cret-s3cret-s3cret!", alg="HS256")
    with pytest.raises(OidcError):
        idp.provider(secret="s3cret-s3cret-s3cret-s3cret-s3cret!").verify_id_token(token, "the-nonce")


@pytest.mark.parametrize("token", ["", "not-a-jwt", "a.b.c", "a.b"])
def test_garbage_is_refused(idp, token):
    with pytest.raises(OidcError):
        idp.provider().verify_id_token(token, "the-nonce")


def test_keys_are_fetched_once_and_again_when_the_provider_rotates_them(idp):
    provider = idp.provider()
    provider.verify_id_token(id_token(), "the-nonce")
    provider.verify_id_token(id_token(), "the-nonce")
    assert idp.fetched("/certs") == 1

    idp.keys = [ROTATED_KEY]
    rotated = id_token(key=ROTATED_KEY)
    # Within a minute of the last fetch the keys are not asked for again: a flood of bad tokens can't make this
    # service hammer the provider
    with pytest.raises(OidcError):
        provider.verify_id_token(rotated, "the-nonce")
    assert idp.fetched("/certs") == 1

    idp.now += KEY_REFRESH_INTERVAL_SECONDS
    assert provider.verify_id_token(id_token(key=ROTATED_KEY), "the-nonce")
    assert idp.fetched("/certs") == 2


# --- access tokens for the API ---------------------------------------------------------------------------------

API = "nemesis-api"


def access_token(**overrides) -> str:
    """What a provider issues for the API: no nonce, the API as audience, the calling client as authorized party."""
    claims = {"aud": API, "nonce": None, "azp": "another-client", "scope": "openid"}
    claims.update(overrides)
    return id_token(**claims)


def test_an_access_token_for_the_api_yields_its_claims(idp):
    claims = idp.provider().verify_access_token(access_token(), API)
    assert claims["sub"] == "subject-1" and claims["aud"] == API


def test_the_api_may_be_one_of_several_audiences(idp):
    assert idp.provider().verify_access_token(access_token(aud=["account", API]), API)["sub"] == "subject-1"


@pytest.mark.parametrize(
    "overrides",
    [
        {"aud": CLIENT},  # an ID token, or a token for the sign-in client
        {"aud": "another-api"},
        {"aud": ["account", "another-api"]},
        {"aud": None},
        {"iss": "https://evil.example.test/realms/dev"},
        {"exp": NOW - 3600},
        {"exp": None},
        {"sub": None},
        {"sub": ""},
        {"at_hash": "abc"},  # an ID token that was given the API's audience
        {"c_hash": "abc"},
        {"typ": "ID"},
    ],
)
def test_an_access_token_with_unacceptable_claims_is_refused(idp, overrides):
    with pytest.raises(OidcError):
        idp.provider().verify_access_token(access_token(**overrides), API)


def test_an_id_token_is_not_an_access_token(idp):
    with pytest.raises(OidcError):
        idp.provider().verify_access_token(id_token(), API)


@pytest.mark.parametrize("audience", ["", CLIENT])
def test_the_api_audience_must_be_set_and_differ_from_the_client_id(idp, audience):
    # Otherwise every ID token (audience: the client ID) would pass as an API credential
    with pytest.raises(OidcError, match="differ from the client ID"):
        idp.provider().verify_access_token(access_token(aud=audience or None), audience)
    assert idp.requests == []  # refused before anything is fetched


def test_an_access_token_signed_by_someone_else_or_not_at_all_is_refused(idp):
    provider = idp.provider()
    with pytest.raises(OidcError):
        provider.verify_access_token(access_token(key=OTHER_KEY), API)
    with pytest.raises(OidcError):
        provider.verify_access_token(unsigned_token(iss=ISSUER, aud=API, sub="subject-1", exp=NOW + 300, iat=NOW), API)
    with pytest.raises(OidcError):
        provider.verify_access_token("not.a.jwt", API)
