"""Sign a development user in to the running realm without a browser, and print one of the tokens it gets.

    uv run --with requests python dev_token.py dev-operator              # the access token (audience nemesis-api)
    uv run --with requests python dev_token.py dev-operator --id-token   # the ID token (audience nemesis)

The same authorization code flow with PKCE a browser goes through, with the login form filled in by this script.
For the realm's throwaway users only (README.md).
"""

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
from html import unescape
from urllib.parse import parse_qs, urlencode, urlsplit

import requests

ISSUER = "http://idp.nemesis.test:8180/realms/nemesis-dev"
# Where to reach the realm: the issuer, or (without the hosts entry) DEV_IDP_TEST_URL=http://127.0.0.1:8180/realms/nemesis-dev
BASE = os.getenv("DEV_IDP_TEST_URL", ISSUER)
CLIENT_ID = "nemesis"
CALLBACK = "https://localhost:7443/api/auth/oidc/callback"
DEV_PASSWORD = "nemesis-dev-only"  # the realm's throwaway users (README.md)
TIMEOUT = 5


def local(url: str) -> str:
    """URL at the address in use (Keycloak answers with its public host name, which may not resolve here)."""
    return url.replace(ISSUER, BASE, 1)


def authorize(redirect_uri: str, challenge: str = "A" * 43) -> requests.Response:
    """The realm's answer to an authorization request: its login page, or a refusal."""
    query = urlencode(
        {
            "client_id": CLIENT_ID,
            "response_type": "code",
            "scope": "openid",
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    )
    return requests.get(f"{BASE}/protocol/openid-connect/auth?{query}", allow_redirects=False, timeout=TIMEOUT)


def sign_in(username: str, password: str = DEV_PASSWORD) -> dict:
    """The token endpoint's answer for USERNAME: access_token, id_token, expires_in, ..."""
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    page = authorize(CALLBACK, challenge)
    page.raise_for_status()
    action = unescape(re.search(r'<form[^>]*action="([^"]+)"', page.text).group(1))
    # The cookies by hand: at a loopback address Keycloak marks them Secure, which a cookie jar won't send over HTTP
    cookies = "; ".join(f"{cookie.name}={cookie.value}" for cookie in page.cookies)
    answer = requests.post(
        local(action),
        data={"username": username, "password": password},
        headers={"Host": urlsplit(ISSUER).netloc, "Cookie": cookies},
        allow_redirects=False,
        timeout=TIMEOUT,
    )
    if answer.status_code != 302:
        raise RuntimeError(f"The realm did not sign {username} in (HTTP {answer.status_code})")
    code = parse_qs(urlsplit(answer.headers["Location"]).query)["code"][0]
    tokens = requests.post(
        f"{BASE}/protocol/openid-connect/token",
        data={
            "grant_type": "authorization_code",
            "client_id": CLIENT_ID,
            "code": code,
            "redirect_uri": CALLBACK,
            "code_verifier": verifier,
        },
        timeout=TIMEOUT,
    )
    tokens.raise_for_status()
    return tokens.json()


def claims_of(token: str) -> dict:
    """The claims in TOKEN, read without checking its signature: for looking, never for deciding."""
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def main() -> None:
    parser = argparse.ArgumentParser(description="Print a token of a development user.")
    parser.add_argument("username", help="dev-operator, dev-manager, dev-admin or dev-outsider")
    kind = parser.add_mutually_exclusive_group()
    kind.add_argument("--id-token", action="store_true", help="print the ID token instead of the access token")
    kind.add_argument("--claims", action="store_true", help="print the claims of both tokens instead of a token")
    args = parser.parse_args()
    tokens = sign_in(args.username)
    if args.claims:
        both = {name: claims_of(tokens[name]) for name in ("access_token", "id_token")}
        print(json.dumps(both, indent=2))
    else:
        print(tokens["id_token" if args.id_token else "access_token"])


if __name__ == "__main__":
    main()
