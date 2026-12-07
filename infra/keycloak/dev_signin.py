"""Create the Nemesis accounts of the development users by signing them in through single sign-on, without a browser.

    uv run --no-project --with requests python dev_signin.py [USERNAME ...] [--password PASSWORD]

Nemesis creates an account at a user's first single sign-on, so after the database is reset each development user
has none. This drives the same redirects a browser does (Nemesis' sign-in start, Keycloak's login form, Nemesis'
callback), then asks Nemesis who the user is with an access token from `dev_token.py`. Without a username it does
all four. For the realm's throwaway users and the self-signed development Nemesis only (README.md).
"""

import argparse
import sys
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import requests
import urllib3
from dev_token import DEV_PASSWORD, ISSUER, local, sign_in

NEMESIS = "https://localhost:7443"
START_URL = f"{NEMESIS}/api/auth/oidc/login"
USERS = ("dev-operator", "dev-manager", "dev-admin", "dev-outsider")
TIMEOUT = 15
MAX_HOPS = 10

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)  # the self-signed Nemesis certificate only


class SignInError(Exception):
    """A step of the sign-in failed; the message says which, and with what HTTP status."""


class _LoginForm(HTMLParser):
    """The action URL of the first form on Keycloak's login page."""

    def __init__(self) -> None:
        super().__init__()
        self.action: str | None = None

    def handle_starttag(self, tag: str, attrs: list) -> None:
        if tag == "form" and self.action is None:
            self.action = dict(attrs).get("action")  # html.parser has unescaped &amp; already


def _login_action(html: str) -> str:
    parser = _LoginForm()
    parser.feed(html)
    if not parser.action:
        raise SignInError("login form: no form on Keycloak's page (wrong realm, or the user is already signed in?)")
    return parser.action


class Flow:
    """One user's walk through the authorization code flow, redirects followed by hand."""

    def __init__(self) -> None:
        self.nemesis = requests.Session()
        self.nemesis.verify = False  # the self-signed certificate of the development Nemesis
        self.keycloak_cookies: dict[str, str] = {}

    def request(self, method: str, url: str, step: str, **kwargs) -> requests.Response:
        try:
            if url.startswith(ISSUER):
                # Keycloak: at its public host name, which may not resolve here, so go to where dev_token.py goes
                # and send the public name as Host. Cookies by hand: a jar would drop Secure ones over plain HTTP.
                headers = {"Host": urlsplit(ISSUER).netloc}
                if self.keycloak_cookies:
                    headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.keycloak_cookies.items())
                response = requests.request(
                    method, local(url), headers=headers, allow_redirects=False, timeout=TIMEOUT, **kwargs
                )
                self.keycloak_cookies.update({c.name: c.value for c in response.cookies})
                return response
            return self.nemesis.request(method, url, allow_redirects=False, timeout=TIMEOUT, **kwargs)
        except requests.RequestException as e:
            raise SignInError(f"{step}: {type(e).__name__} requesting {urlsplit(url).netloc}") from e

    def sign_in(self, username: str, password: str) -> None:
        """Walk the flow until Nemesis sends the browser to its sign-in page; raise SignInError where it breaks."""
        url, method, data, step = START_URL, "GET", None, "start sign-in"
        for _ in range(MAX_HOPS):
            response = self.request(method, url, step, data=data)
            location = response.headers.get("Location")
            if response.status_code == 200 and urlsplit(url).path.endswith("/openid-connect/auth"):
                url = urljoin(url, _login_action(response.text))
                method, data, step = "POST", {"username": username, "password": password}, "submit login form"
                continue
            if response.status_code not in (301, 302, 303, 307) or not location:
                raise SignInError(f"{step}: HTTP {response.status_code}")
            url, method, data = urljoin(url, location), "GET", None
            if urlsplit(url).path.startswith("/api/auth/oidc/callback"):
                step = "Nemesis callback"
            elif url.startswith(ISSUER):
                step = "Keycloak authorization"
            elif urlsplit(url).path.rstrip("/") == "/login":
                fragment = urlsplit(url).fragment
                if fragment.startswith("sso="):
                    return  # signed in: the account exists; the one-time code in the fragment is left unused
                reason = fragment.removeprefix("sso_error=") if fragment.startswith("sso_error=") else "no outcome"
                raise SignInError(f"Nemesis callback: sent back to the sign-in page with sso_error={reason}")
            else:
                step = f"redirect to {urlsplit(url).path}"
        raise SignInError(f"{step}: more than {MAX_HOPS} redirects")


def check_account(username: str, password: str) -> str:
    """Ask Nemesis who the user is, with a token from the provider; the description for the output line."""
    try:
        token = sign_in(username, password)["access_token"]
    except (requests.RequestException, RuntimeError, KeyError) as e:
        raise SignInError(f"access token: {e}") from e
    try:
        me = requests.get(
            f"{NEMESIS}/api/auth/me", headers={"Authorization": f"Bearer {token}"}, verify=False, timeout=TIMEOUT
        )
    except requests.RequestException as e:
        raise SignInError(f"/api/auth/me: {type(e).__name__}") from e
    if me.status_code != 200:
        raise SignInError(f"/api/auth/me: HTTP {me.status_code}")
    body = me.json()
    role, permissions = body.get("role"), body.get("permissions") or []
    if role is None:
        return "signed in, no role (expected for a user outside every group), 0 permissions"
    return f"role {role}, {len(permissions)} permissions"


def main() -> int:
    parser = argparse.ArgumentParser(description="Sign development users in to Nemesis through Keycloak.")
    parser.add_argument("usernames", nargs="*", help=f"default: {', '.join(USERS)}")
    parser.add_argument("--password", default=DEV_PASSWORD, help="the users' password (default: the realm's)")
    args = parser.parse_args()
    failed = 0
    for username in args.usernames or USERS:
        try:
            Flow().sign_in(username, args.password)
            print(f"{username}: ok, {check_account(username, args.password)}")
        except SignInError as e:
            failed += 1
            print(f"{username}: FAILED at {e}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
