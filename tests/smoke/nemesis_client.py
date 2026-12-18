"""Small synchronous client for the parts of Nemesis the smoke suite uses.

Two ways to reach a stack:
- through Traefik (default): NEMESIS_SMOKE_URL=https://host:7443, the REST API under /api and Hasura under
  /hasura/v1/graphql;
- directly on the internal Docker network (NEMESIS_SMOKE_MODE=direct): NEMESIS_SMOKE_URL is the web-api root
  (e.g. http://web-api:8000) and NEMESIS_SMOKE_HASURA_URL the Hasura endpoint (default http://hasura:8080/v1/graphql).

Either way every request carries a Nemesis API token (NEMESIS_API_TOKEN), as a bearer token: the REST API and Hasura
both resolve the caller from it. The suite creates its own project, uploads, runs enrichments and adds a YARA rule, so
the token's owner needs the Admin role (or a role with those permissions), and the token must not be limited to
projects (such a token can neither create a project nor use GraphQL).
"""

import json
import os
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

TERMINAL_WORKFLOW_STATES = {"COMPLETED", "FAILED", "TIMEOUT"}


@dataclass
class SmokeConfig:
    api_url: str
    hasura_url: str
    token: str
    verify_tls: bool
    workflow_timeout: float

    @classmethod
    def from_env(cls) -> "SmokeConfig | None":
        base = os.getenv("NEMESIS_SMOKE_URL", "").rstrip("/")
        if not base:
            return None
        mode = os.getenv("NEMESIS_SMOKE_MODE", "traefik").lower()
        if mode == "direct":
            api_url = base
            hasura_url = os.getenv("NEMESIS_SMOKE_HASURA_URL", "http://hasura:8080/v1/graphql")
        elif mode == "traefik":
            api_url = f"{base}/api"
            hasura_url = os.getenv("NEMESIS_SMOKE_HASURA_URL", f"{base}/hasura/v1/graphql")
        else:
            raise ValueError(f"NEMESIS_SMOKE_MODE must be 'traefik' or 'direct', not {mode!r}")
        token = os.getenv("NEMESIS_API_TOKEN", "")
        if not token:
            raise ValueError("NEMESIS_API_TOKEN must hold a Nemesis API token (see tests/smoke/README.md)")
        verify = os.getenv("NEMESIS_SMOKE_VERIFY_TLS", "1").lower() not in ("0", "false", "no")
        timeout = float(os.getenv("NEMESIS_SMOKE_TIMEOUT", "180"))
        return cls(api_url, hasura_url, token, verify, timeout)


class SmokeError(AssertionError):
    pass


def wait_for(check: Callable[[], Any], timeout: float, what: str, interval: float = 1.0) -> Any:
    """Call `check` until it returns something truthy and return that, or fail after `timeout` seconds."""
    deadline = time.monotonic() + timeout
    last = None
    while True:
        last = check()
        if last:
            return last
        if time.monotonic() >= deadline:
            raise SmokeError(f"timed out after {timeout:.0f}s waiting for {what} (last value: {last!r})")
        time.sleep(interval)


class NemesisClient:
    def __init__(self, config: SmokeConfig):
        self.config = config
        self.http = httpx.Client(
            headers={"Authorization": f"Bearer {config.token}"}, verify=config.verify_tls, timeout=60.0
        )

    def close(self) -> None:
        self.http.close()

    # REST API ---------------------------------------------------------------------------------------------------------

    def _api(self, method: str, path: str, **kwargs) -> httpx.Response:
        response = self.http.request(method, f"{self.config.api_url}{path}", **kwargs)
        if response.status_code >= 400:
            raise SmokeError(f"{method} {path} returned {response.status_code}: {response.text[:500]}")
        return response

    def health(self) -> dict:
        return self._api("GET", "/system/health").json()

    def create_project(self, name: str) -> str:
        """Data can only be submitted to a project that exists. Returns the new project's id."""
        ends_at = (datetime.now(UTC) + timedelta(days=1)).isoformat()
        response = self._api(
            "POST", "/projects", json={"name": name, "description": "End-to-end smoke test run", "ends_at": ends_at}
        )
        return response.json()["id"]

    def expunge_project(self, project_id: str, name: str) -> None:
        """A project that holds data can't be deleted; its data is deleted by housekeeping's next run. The request
        names the project by id and confirms it by name."""
        self._api("POST", f"/projects/{project_id}/expunge", json={"confirm_name": name})

    def upload(self, data: bytes, filename: str, project_id: str, path: str | None = None) -> str:
        metadata = {
            "agent_id": "smoke-test",
            "source": "host://smoke-test",
            "project_id": project_id,
            "path": path or f"C:/smoke/{filename}",
        }
        response = self._api(
            "POST",
            "/files",
            files={"file": (filename, data, "application/octet-stream")},
            data={"metadata": json.dumps(metadata)},
        )
        return response.json()["object_id"]

    def run_enrichment(self, module: str, object_id: str) -> dict:
        """Run a module on demand, as the UI does for manual enrichments like container_contents."""
        return self._api("POST", f"/enrichments/{module}", json={"object_id": object_id}, timeout=120.0).json()

    # Hasura -----------------------------------------------------------------------------------------------------------

    def graphql(self, query: str, variables: dict | None = None) -> dict:
        response = self.http.post(self.config.hasura_url, json={"query": query, "variables": variables or {}})
        if response.status_code >= 400:
            raise SmokeError(f"Hasura returned {response.status_code}: {response.text[:500]}")
        body = response.json()
        if body.get("errors"):
            raise SmokeError(f"Hasura error: {body['errors']}")
        return body["data"]

    def workflow(self, object_id: str) -> dict | None:
        data = self.graphql(
            """query($id: uuid!) {
                 workflows(where: {object_id: {_eq: $id}}, order_by: {start_time: desc}, limit: 1) {
                   wf_id status runtime_seconds enrichments_success enrichments_failure
                 }
               }""",
            {"id": object_id},
        )
        return data["workflows"][0] if data["workflows"] else None

    def file_enriched(self, object_id: str) -> dict | None:
        data = self.graphql(
            """query($id: uuid!) {
                 files_enriched_by_pk(object_id: $id) {
                   object_id path file_name magic_type mime_type is_plaintext is_container nesting_level
                   originating_object_id
                 }
               }""",
            {"id": object_id},
        )
        return data["files_enriched_by_pk"]

    def enrichments(self, object_id: str, module: str) -> list[dict]:
        data = self.graphql(
            """query($id: uuid!, $module: String!) {
                 enrichments(where: {object_id: {_eq: $id}, module_name: {_eq: $module}}, order_by: {created_at: asc}) {
                   result_data
                 }
               }""",
            {"id": object_id, "module": module},
        )
        return [row["result_data"] for row in data["enrichments"]]

    def findings(self, object_id: str) -> list[dict]:
        data = self.graphql(
            """query($id: uuid!) {
                 findings(where: {object_id: {_eq: $id}}, order_by: {finding_id: asc}) {
                   finding_name category origin_name raw_data
                 }
               }""",
            {"id": object_id},
        )
        return data["findings"]

    def children(self, object_id: str) -> list[dict]:
        """Files extracted from (or derived as originating from) `object_id`."""
        data = self.graphql(
            """query($id: uuid!) {
                 files_enriched(where: {originating_object_id: {_eq: $id}}, order_by: {path: asc}) {
                   object_id path file_name nesting_level is_container
                 }
               }""",
            {"id": object_id},
        )
        return data["files_enriched"]

    def add_yara_rule(self, project_id: str, name: str, content: str) -> None:
        """Add a rule to the project's YARA rules."""
        self.graphql(
            """mutation($project: uuid!, $name: String!, $content: String!) {
                 insert_yara_rules_one(object: {project_id: $project, name: $name, content: $content,
                                                source: "smoke-test", enabled: true}) { name }
               }""",
            {"project": project_id, "name": name, "content": content},
        )

    def yara_rule_compile_error(self, project_id: str, name: str) -> str | None:
        """The error file enrichment recorded for the project's rule when it last compiled the project's rules (None:
        it compiles)."""
        data = self.graphql(
            """query($project: uuid!, $name: String!) {
                 yara_rules_by_pk(project_id: $project, name: $name) { compile_error }
               }""",
            {"project": project_id, "name": name},
        )
        rule = data["yara_rules_by_pk"]
        if rule is None:
            raise SmokeError(f"no yara rule named {name}")
        return rule["compile_error"]

    def disable_yara_rule(self, project_id: str, name: str) -> None:
        # The UI's Hasura role can insert and update rules but not delete them, so the rule is disabled instead.
        self.graphql(
            """mutation($project: uuid!, $name: String!) {
                 update_yara_rules_by_pk(pk_columns: {project_id: $project, name: $name}, _set: {enabled: false}) {
                   name
                 }
               }""",
            {"project": project_id, "name": name},
        )

    # Waiting ----------------------------------------------------------------------------------------------------------

    def wait_for_workflow(self, object_id: str, timeout: float | None = None) -> dict:
        """Wait until the file's enrichment workflow reached a terminal state and return the workflow row."""

        def done():
            wf = self.workflow(object_id)
            return wf if wf and wf["status"] in TERMINAL_WORKFLOW_STATES else None

        return wait_for(done, timeout or self.config.workflow_timeout, f"the workflow of {object_id} to finish")

    def wait_for_completed(self, object_id: str, timeout: float | None = None) -> dict:
        wf = self.wait_for_workflow(object_id, timeout)
        if wf["status"] != "COMPLETED":
            raise SmokeError(f"workflow for {object_id} ended {wf['status']}: failures={wf['enrichments_failure']}")
        return wf

    def wait_for_findings(
        self, object_id: str, predicate: Callable[[dict], bool], what: str, timeout: float = 60.0
    ) -> list[dict]:
        return wait_for(
            lambda: [f for f in self.findings(object_id) if predicate(f)], timeout, f"{what} on {object_id}", 2.0
        )
