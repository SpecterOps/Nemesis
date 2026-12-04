"""Check the running development realm: discovery, the client's callback, and the groups claim of a dev user."""

import base64
import hashlib
import json
import os
import re
import unittest
from html import unescape
from urllib.parse import parse_qs, urlencode, urlsplit

import requests

CALLBACK = "https://localhost:7443/api/auth/oidc/callback"
DEV_PASSWORD = "nemesis-dev-only"  # the realm's throwaway users (README.md)


class DevelopmentRealmTest(unittest.TestCase):
    issuer = "http://idp.nemesis.test:8180/realms/nemesis-dev"
    base = os.getenv("DEV_IDP_TEST_URL", issuer)

    def local(self, url):
        """URL at the address under test (Keycloak answers with its public host name, which may not resolve here)."""
        return url.replace(self.issuer, self.base, 1)

    def test_discovery(self):
        response = requests.get(f"{self.base}/.well-known/openid-configuration", timeout=5)
        response.raise_for_status()
        metadata = response.json()
        self.assertEqual(metadata["issuer"], self.issuer)
        self.assertIn("S256", metadata["code_challenge_methods_supported"])

    def authorize(self, redirect_uri, challenge="A" * 43):
        query = urlencode(
            {
                "client_id": "nemesis",
                "response_type": "code",
                "scope": "openid",
                "redirect_uri": redirect_uri,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        return requests.get(f"{self.base}/protocol/openid-connect/auth?{query}", allow_redirects=False, timeout=5)

    def id_token_claims(self, username):
        """Sign USERNAME in through the login form and return the claims of the ID token (not verified here)."""
        verifier = "v" * 64
        digest = hashlib.sha256(verifier.encode()).digest()
        challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
        page = self.authorize(CALLBACK, challenge=challenge)
        action = unescape(re.search(r'<form[^>]*action="([^"]+)"', page.text).group(1))
        # The cookies by hand: at a loopback address Keycloak marks them Secure, which a cookie jar won't send over HTTP
        cookies = "; ".join(f"{cookie.name}={cookie.value}" for cookie in page.cookies)
        answer = requests.post(
            self.local(action),
            data={"username": username, "password": DEV_PASSWORD},
            headers={"Host": urlsplit(self.issuer).netloc, "Cookie": cookies},
            allow_redirects=False,
            timeout=5,
        )
        self.assertEqual(answer.status_code, 302, answer.text[:300])
        code = parse_qs(urlsplit(answer.headers["Location"]).query)["code"][0]
        tokens = requests.post(
            f"{self.base}/protocol/openid-connect/token",
            data={
                "grant_type": "authorization_code",
                "client_id": "nemesis",
                "code": code,
                "redirect_uri": CALLBACK,
                "code_verifier": verifier,
            },
            timeout=5,
        )
        tokens.raise_for_status()
        payload = tokens.json()["id_token"].split(".")[1]
        return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))

    def test_id_token_lists_the_users_groups(self):
        for username, groups in (
            ("dev-operator", ["nemesis-operators"]),
            ("dev-manager", ["nemesis-managers"]),
            ("dev-admin", ["nemesis-admins"]),
            ("dev-outsider", []),
        ):
            claims = self.id_token_claims(username)
            # Names, not paths ("/nemesis-admins"); Keycloak leaves the claim out for a user in no group
            self.assertEqual(claims.get("groups", []), groups, username)
            self.assertEqual(claims["iss"], self.issuer)
            self.assertEqual(claims["aud"], "nemesis")

    def test_registered_callback_reaches_login(self):
        response = self.authorize(CALLBACK)
        self.assertEqual(response.status_code, 200)
        self.assertIn('name="username"', response.text)

    def test_unregistered_callback_is_rejected(self):
        response = self.authorize("https://example.org/auth/callback")
        self.assertEqual(response.status_code, 400)
        self.assertNotIn("Location", response.headers)


if __name__ == "__main__":
    unittest.main()
