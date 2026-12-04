"""Check the running development realm: discovery, the client's callback, and what its tokens say."""

import unittest

import requests
from dev_token import BASE, CALLBACK, ISSUER, authorize, claims_of, sign_in


class DevelopmentRealmTest(unittest.TestCase):
    def test_discovery(self):
        response = requests.get(f"{BASE}/.well-known/openid-configuration", timeout=5)
        response.raise_for_status()
        metadata = response.json()
        self.assertEqual(metadata["issuer"], ISSUER)
        self.assertIn("S256", metadata["code_challenge_methods_supported"])

    def test_id_token_lists_the_users_groups(self):
        for username, groups in (
            ("dev-operator", ["nemesis-operators"]),
            ("dev-manager", ["nemesis-managers"]),
            ("dev-admin", ["nemesis-admins"]),
            ("dev-outsider", []),
        ):
            claims = claims_of(sign_in(username)["id_token"])
            # Names, not paths ("/nemesis-admins"); Keycloak leaves the claim out for a user in no group
            self.assertEqual(claims.get("groups", []), groups, username)
            self.assertEqual(claims["iss"], ISSUER)
            self.assertEqual(claims["aud"], "nemesis")

    def test_access_token_is_for_the_nemesis_api_and_the_id_token_is_not(self):
        """What lets Nemesis tell them apart (OIDC_API_AUDIENCE=nemesis-api)."""
        tokens = sign_in("dev-operator")
        access, identity = claims_of(tokens["access_token"]), claims_of(tokens["id_token"])
        audiences = access["aud"] if isinstance(access["aud"], list) else [access["aud"]]
        self.assertIn("nemesis-api", audiences)
        self.assertNotIn("nemesis", audiences)
        self.assertEqual(identity["aud"], "nemesis")
        self.assertEqual(access["sub"], identity["sub"])  # the same user, whichever token names them

    def test_registered_callback_reaches_login(self):
        response = authorize(CALLBACK)
        self.assertEqual(response.status_code, 200)
        self.assertIn('name="username"', response.text)

    def test_unregistered_callback_is_rejected(self):
        response = authorize("https://example.org/auth/callback")
        self.assertEqual(response.status_code, 400)
        self.assertNotIn("Location", response.headers)


if __name__ == "__main__":
    unittest.main()
