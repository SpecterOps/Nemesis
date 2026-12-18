"""A small client for Nemesis's REST API: sign in with a username and password, then call as that user.

The session token lives only in the client's Authorization header; nothing here prints or logs it, and an error
carries the status and the server's `detail`, never a header. TLS verification is off only for localhost (the
development stack's self-signed certificate); any other host is verified.
"""

from typing import Any
from urllib.parse import urlsplit

import httpx

DEFAULT_BASE_URL = "https://localhost:7443/api"
PROJECT_HEADER = "X-Nemesis-Project"
HASURA_PATH = "/hasura/v1/graphql"
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class ApiError(RuntimeError):
    """A request Nemesis refused (or could not answer)."""

    def __init__(self, status: int, method: str, path: str, detail: str):
        self.status = status
        super().__init__(f"{method} {path} -> {status}: {detail}")


def verify_tls(base_url: str) -> bool:
    """False only for a localhost URL."""
    return (urlsplit(base_url).hostname or "") not in _LOCAL_HOSTS


def _detail(response: httpx.Response) -> str:
    try:
        body = response.json()
    except ValueError:
        return response.text[:300]
    detail = body.get("detail", body) if isinstance(body, dict) else body
    return str(detail)[:500]


class NemesisClient:
    def __init__(self, base_url: str = DEFAULT_BASE_URL, *, timeout: float = 60.0, transport: Any = None):
        self.base_url = base_url.rstrip("/")
        self._http = httpx.Client(
            base_url=self.base_url, verify=verify_tls(self.base_url), timeout=timeout, transport=transport
        )
        self.username: str | None = None

    def close(self) -> None:
        self._http.close()

    def login(self, username: str, password: str) -> "NemesisClient":
        response = self._http.post("/auth/login", json={"username": username, "password": password})
        if response.status_code != 200:
            raise ApiError(response.status_code, "POST", "/auth/login", _detail(response))
        self._http.headers["Authorization"] = f"Bearer {response.json()['token']}"
        self.username = username
        return self

    def request(self, method: str, path: str, *, project: str | None = None, **kwargs: Any) -> Any:
        headers = dict(kwargs.pop("headers", {}))
        if project:
            headers[PROJECT_HEADER] = project
        response = self._http.request(method, path, headers=headers, **kwargs)
        if response.status_code >= 400:
            raise ApiError(response.status_code, method, path, _detail(response))
        if response.status_code == 204 or not response.content:
            return None
        return response.json()

    def get(self, path: str, **kwargs: Any) -> Any:
        return self.request("GET", path, **kwargs)

    def post(self, path: str, **kwargs: Any) -> Any:
        return self.request("POST", path, **kwargs)

    def put(self, path: str, **kwargs: Any) -> Any:
        return self.request("PUT", path, **kwargs)

    def delete(self, path: str, **kwargs: Any) -> Any:
        return self.request("DELETE", path, **kwargs)

    def graphql(self, query: str, variables: dict[str, Any] | None = None, *, project: str) -> dict[str, Any]:
        """Run a GraphQL query as the signed-in user in PROJECT (Hasura applies the user's row filters)."""
        parts = urlsplit(self.base_url)  # Hasura is served beside the API, not under it
        url = f"{parts.scheme}://{parts.netloc}{HASURA_PATH}"
        body = self.post(url, project=project, json={"query": query, "variables": variables or {}})
        if body.get("errors"):
            raise ApiError(200, "POST", HASURA_PATH, str(body["errors"])[:500])
        return body["data"]
