"""An OpenID Connect relying party: the authorization code flow with PKCE, and the validation of the tokens it yields.

    provider = OidcProvider(issuer_url, client_id, client_secret)
    url = provider.authorization_url(redirect_uri, state, nonce, pkce.challenge)   # send the browser here
    id_token = provider.exchange_code(code, redirect_uri, pkce.verifier)            # at the callback
    claims = provider.verify_id_token(id_token, nonce)                              # who signed in

Written against the specifications (OpenID Connect Core and Discovery, RFC 7636, RFC 8414). The provider's metadata
and signing keys are fetched on first use and cached; keys are fetched again when a token names one that isn't
known (providers rotate them), at most once a minute.
"""

import base64
import hashlib
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode, urlsplit

import httpx
import jwt

# Signatures made with the provider's private key only. Never "none", and never the HS* family: those are keyed
# with the client secret, which a public client doesn't have and which would let anyone who knows it mint tokens.
SIGNING_ALGORITHMS = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA")
CLOCK_SKEW_SECONDS = 60
KEY_REFRESH_INTERVAL_SECONDS = 60
HTTP_TIMEOUT_SECONDS = 10.0


class OidcError(Exception):
    """The provider could not be used, or a token it issued was not acceptable. The message is for the log."""


@dataclass(frozen=True)
class Pkce:
    verifier: str
    challenge: str


def new_pkce() -> Pkce:
    """A code verifier and its S256 challenge (RFC 7636)."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return Pkce(verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii"))


@dataclass(frozen=True)
class ProviderMetadata:
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str


def _require_url(metadata: dict[str, Any], name: str, *, allow_http: bool) -> str:
    value = metadata.get(name)
    parts = urlsplit(value) if isinstance(value, str) else None
    if parts is None or not parts.netloc or parts.scheme not in ("https", "http"):
        raise OidcError(f"The provider's metadata has no usable {name}")
    if parts.scheme == "http" and not allow_http:
        raise OidcError(f"The provider's {name} is not HTTPS")
    return str(value)


class OidcProvider:
    """One identity provider and this application's registration with it."""

    def __init__(
        self,
        issuer_url: str,
        client_id: str,
        client_secret: str = "",
        *,
        http_client: Callable[[], httpx.Client] | None = None,
        clock: Callable[[], float] = time.time,  # paces the re-fetching of signing keys
    ):
        self.issuer = issuer_url.rstrip("/")
        parts = urlsplit(self.issuer)
        if parts.scheme not in ("https", "http") or not parts.netloc or parts.query or parts.fragment:
            raise OidcError("The issuer URL must be an http(s) URL without a query or fragment")
        if not client_id:
            raise OidcError("A client ID is required")
        # A plain-HTTP issuer (a development provider) may have plain-HTTP endpoints; an HTTPS one may not
        self._allow_http = parts.scheme == "http"
        self.client_id = client_id
        self._client_secret = client_secret
        self._http_client = http_client or (lambda: httpx.Client(timeout=HTTP_TIMEOUT_SECONDS))
        self._clock = clock
        self._lock = threading.Lock()
        self._metadata: ProviderMetadata | None = None
        self._keys: jwt.PyJWKSet | None = None
        self._keys_fetched_at = 0.0

    # --- the provider's documents ----------------------------------------------------------------------------

    def _get_json(self, url: str) -> dict[str, Any]:
        try:
            with self._http_client() as client:
                response = client.get(url, headers={"Accept": "application/json"})
                response.raise_for_status()
                document = response.json()
        except (httpx.HTTPError, ValueError) as e:
            raise OidcError(f"Could not read {url}: {e}") from e
        if not isinstance(document, dict):
            raise OidcError(f"{url} did not return a JSON object")
        return document

    def metadata(self) -> ProviderMetadata:
        """The provider's endpoints (OpenID Connect Discovery), fetched once."""
        with self._lock:
            if self._metadata is None:
                document = self._get_json(f"{self.issuer}/.well-known/openid-configuration")
                # The document must be about the issuer that was asked: otherwise another issuer's keys would be
                # trusted to sign for this one
                if str(document.get("issuer", "")).rstrip("/") != self.issuer:
                    raise OidcError(f"The provider's metadata names another issuer: {document.get('issuer')!r}")
                methods = document.get("code_challenge_methods_supported")
                if methods is not None and "S256" not in methods:
                    raise OidcError("The provider does not support PKCE with S256")
                self._metadata = ProviderMetadata(
                    issuer=self.issuer,
                    authorization_endpoint=_require_url(
                        document, "authorization_endpoint", allow_http=self._allow_http
                    ),
                    token_endpoint=_require_url(document, "token_endpoint", allow_http=self._allow_http),
                    jwks_uri=_require_url(document, "jwks_uri", allow_http=self._allow_http),
                )
            return self._metadata

    def _key_set(self, *, refresh: bool = False) -> jwt.PyJWKSet:
        jwks_uri = self.metadata().jwks_uri
        with self._lock:
            stale = self._clock() - self._keys_fetched_at >= KEY_REFRESH_INTERVAL_SECONDS
            if self._keys is None or (refresh and stale):
                document = self._get_json(jwks_uri)
                try:
                    self._keys = jwt.PyJWKSet.from_dict(document)
                except (jwt.PyJWTError, KeyError, TypeError, ValueError) as e:
                    raise OidcError(f"The provider's signing keys could not be read: {e}") from e
                self._keys_fetched_at = self._clock()
            return self._keys

    # --- the authorization code flow -------------------------------------------------------------------------

    def authorization_url(
        self, redirect_uri: str, state: str, nonce: str, code_challenge: str, scopes: str = "openid profile email"
    ) -> str:
        """Where to send the browser to sign in."""
        query = urlencode(
            {
                "response_type": "code",
                "client_id": self.client_id,
                "redirect_uri": redirect_uri,
                "scope": scopes,
                "state": state,
                "nonce": nonce,
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
            }
        )
        endpoint = self.metadata().authorization_endpoint
        return f"{endpoint}{'&' if '?' in endpoint else '?'}{query}"

    def exchange_code(self, code: str, redirect_uri: str, code_verifier: str) -> str:
        """Redeem the authorization code at the token endpoint; returns the ID token (not yet verified)."""
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": code_verifier,
        }
        auth = None
        if self._client_secret:
            auth = httpx.BasicAuth(self.client_id, self._client_secret)
        else:
            form["client_id"] = self.client_id  # a public client names itself; PKCE is what binds the code to it
        try:
            with self._http_client() as client:
                response = client.post(
                    self.metadata().token_endpoint,
                    data=form,
                    auth=auth if auth is not None else httpx.USE_CLIENT_DEFAULT,
                    headers={"Accept": "application/json"},
                )
        except httpx.HTTPError as e:
            raise OidcError(f"The token request failed: {e}") from e
        try:
            body = response.json()
        except ValueError:
            body = None
        if response.status_code != 200 or not isinstance(body, dict):
            reason = body.get("error") if isinstance(body, dict) else None
            raise OidcError(f"The provider refused the code (HTTP {response.status_code}, error: {reason})")
        id_token = body.get("id_token")
        if not isinstance(id_token, str) or not id_token:
            raise OidcError("The provider's answer has no ID token")
        return id_token

    # --- tokens ----------------------------------------------------------------------------------------------

    def _signing_key(self, token: str) -> Any:
        """The provider's key that TOKEN says it was signed with."""
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as e:
            raise OidcError("The token is not a signed JWT") from e
        # Checked here as well as by the library: no key is even looked up for "none" or an HS* token
        if header.get("alg") not in SIGNING_ALGORITHMS:
            raise OidcError("The token is not signed with one of the provider's keys")
        key_id = header.get("kid")
        for attempt in (False, True):
            keys = self._key_set(refresh=attempt).keys
            if key_id is None and len(keys) == 1:
                return keys[0].key  # a provider with one key need not name it
            for key in keys:
                if key_id is not None and key.key_id == key_id:
                    return key.key
            # Possibly signed with a key published after ours were fetched: look once more, then give up
        raise OidcError("The token's signature could not be verified: no such key")

    def _decode(self, token: str, audience: str) -> dict[str, Any]:
        """The claims of a token one of the provider's keys signed for AUDIENCE: issued by this provider, not
        expired, with a subject."""
        key = self._signing_key(token)
        try:
            claims = jwt.decode(
                token,
                key,
                algorithms=list(SIGNING_ALGORITHMS),
                issuer=self.issuer,
                audience=audience,
                leeway=CLOCK_SKEW_SECONDS,
                options={"require": ["iss", "aud", "exp", "iat", "sub"]},
            )
        except jwt.InvalidSignatureError as e:
            raise OidcError("The token's signature could not be verified") from e
        except jwt.PyJWTError as e:
            raise OidcError(f"The token is not acceptable: {type(e).__name__}: {e}") from e
        if not isinstance(claims.get("sub"), str) or not claims["sub"]:
            raise OidcError("The token has no subject")
        return claims

    def verify_id_token(self, id_token: str, nonce: str) -> dict[str, Any]:
        """The claims of an ID token issued to this client for the sign-in that used NONCE (OIDC Core 3.1.3.7)."""
        claims = self._decode(id_token, self.client_id)
        audiences = claims["aud"] if isinstance(claims["aud"], list) else [claims["aud"]]
        # Issued for several parties: it must say that this client is the one it was issued to
        if (len(audiences) > 1 or "azp" in claims) and claims.get("azp") != self.client_id:
            raise OidcError("The ID token was issued to another client")
        token_nonce = claims.get("nonce")
        if not isinstance(token_nonce, str) or not secrets.compare_digest(token_nonce, nonce):
            raise OidcError("The ID token does not belong to this sign-in (nonce mismatch)")
        return claims

    def verify_access_token(self, access_token: str, audience: str) -> dict[str, Any]:
        """The claims of an access token this provider issued for the API named AUDIENCE.

        The audience is what tells such a token from the others the provider signs: an ID token names the client
        that signed the user in, and a token for another API names that API. AUDIENCE must therefore never be this
        client's ID.
        """
        if not audience or audience == self.client_id:
            raise OidcError("The API audience must be set, and must differ from the client ID")
        claims = self._decode(access_token, audience)
        # A provider can be set up to put the API's audience into ID tokens too. Those say what they are: the hash
        # claims only ID tokens carry (OIDC Core 3.1.3.6), or a `typ` claim of "ID".
        if "at_hash" in claims or "c_hash" in claims or str(claims.get("typ", "")).upper() == "ID":
            raise OidcError("An ID token is not an access token")
        return claims
