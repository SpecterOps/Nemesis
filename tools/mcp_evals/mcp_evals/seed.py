"""Seeding: a dedicated project with the assistants tool on, the synthetic files uploaded, and a manifest.

Who does what: the project is created by an account with `projects:Create` (`pm` in a `start dev --seed` stack,
or `admin`), naming the working account (`lead`) as its first Lead; everything else (the tool switch, the uploads, the
GraphQL reads that wait for enrichment) is done by the working account, which holds every permission in the project.
"""

import json
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from mcp_evals.client import NemesisClient
from mcp_evals.seeddata import Dataset, build_dataset

PROJECT_NAME = "mcp-evals"
MANIFEST_NAME = "manifest.json"
ASSISTANTS_TOOL = "assistants"
MANIFEST_VERSION = 1


class SeedError(RuntimeError):
    pass


def manifest_path(out_dir: Path) -> Path:
    return out_dir / MANIFEST_NAME


def load_manifest(out_dir: Path) -> dict[str, Any]:
    path = manifest_path(out_dir)
    if not path.exists():
        raise SeedError(f"No manifest at {path}: run `seed` first")
    return json.loads(path.read_text())


def ensure_project(worker: NemesisClient, creator: NemesisClient, name: str = PROJECT_NAME) -> dict[str, Any]:
    """The project NAME (created by CREATOR, with WORKER as its first Lead, when it does not exist), with the
    assistants tool switched on."""
    found = [p for p in worker.get("/projects", params={"name": name}) if p["name"].lower() == name.lower()]
    if found:
        project = found[0]
    else:
        lead_id = worker.get("/auth/me")["id"]
        ends_at = (datetime.now(UTC) + timedelta(days=30)).isoformat()
        project = creator.post(
            "/projects",
            json={
                "name": name,
                "description": "Tool-design evals for the MCP tools (tools/mcp_evals). Synthetic data only.",
                "ends_at": ends_at,
                "lead": lead_id,
                "tools": {ASSISTANTS_TOOL: True},
            },
        )
    worker.put(f"/projects/{project['id']}/tools/{ASSISTANTS_TOOL}", json={"enabled": True})
    return project


def upload(worker: NemesisClient, project_id: str, dataset: Dataset) -> dict[str, str]:
    """Upload every file of DATASET; the object id of each by key."""
    ids: dict[str, str] = {}
    for f in dataset.files:
        metadata = {
            "agent_id": "mcp-evals",
            "source": dataset.source,
            "project_id": project_id,
            "path": f.path,
            "timestamp": datetime.now(UTC).isoformat(),
        }
        answer = worker.post(
            "/files",
            project=project_id,
            files={"file": (f.name, f.data, "application/octet-stream")},
            data={"metadata": json.dumps(metadata)},
        )
        ids[f.key] = answer["object_id"]
    return ids


FILES_QUERY = "query($s: String!) { files_enriched(where: {source: {_eq: $s}}) { object_id path extension } }"
FINDINGS_QUERY = (
    "query($ids: [uuid!]!) { findings(where: {object_id: {_in: $ids}}) "
    "{ finding_id finding_name severity object_id triage_value category file_path } }"
)


def read_state(worker: NemesisClient, project_id: str, source: str, ids: list[str]) -> tuple[list[dict], list[dict]]:
    files = worker.graphql(FILES_QUERY, {"s": source}, project=project_id)["files_enriched"]
    findings = worker.graphql(FINDINGS_QUERY, {"ids": ids}, project=project_id)["findings"]
    return files, findings


def missing_findings(dataset: Dataset, ids: dict[str, str], findings: list[dict]) -> list[str]:
    """The seeded files whose expected finding has not appeared yet, by key."""
    have = {(f["object_id"], f["finding_name"]) for f in findings}
    return [f.key for f in dataset.files if f.finding and (ids[f.key], f.finding) not in have]


def wait_for_enrichment(
    worker: NemesisClient,
    project_id: str,
    dataset: Dataset,
    ids: dict[str, str],
    *,
    timeout: float = 600.0,
    settle: float = 15.0,
    poll: float = 5.0,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> list[dict]:
    """Poll until every file is listed and every expected finding exists, then once more after SETTLE seconds (a
    module may add findings late). The findings, or SeedError on timeout naming what is missing."""
    deadline = clock() + timeout
    object_ids = list(ids.values())
    while True:
        files, findings = read_state(worker, project_id, dataset.source, object_ids)
        missing = missing_findings(dataset, ids, findings)
        if len(files) >= len(dataset.files) and not missing:
            sleep(settle)
            _, again = read_state(worker, project_id, dataset.source, object_ids)
            if len(again) == len(findings):
                return again
            findings = again
        if clock() >= deadline:
            names = ", ".join(missing) or "none (still processing)"
            raise SeedError(
                f"Enrichment did not finish in {timeout:.0f}s: {len(files)}/{len(dataset.files)} files "
                f"listed, findings missing for: {names}"
            )
        sleep(poll)


def build_manifest(
    dataset: Dataset, project: dict[str, Any], ids: dict[str, str], findings: list[dict], base_url: str
) -> dict[str, Any]:
    """The manifest: where everything is, and the answer key. Counts of findings come from what Nemesis made."""
    facts = dict(dataset.facts)
    facts["findings_total"] = len(findings)
    facts["files_with_findings"] = len({f["object_id"] for f in findings})
    facts["git_findings"] = sum(f["finding_name"] == "git_credentials_detected" for f in findings)
    return {
        "version": MANIFEST_VERSION,
        "created_at": datetime.now(UTC).isoformat(),
        "base_url": base_url,
        "seed": dataset.seed,
        "project": {"id": project["id"], "name": project["name"]},
        "source": dataset.source,
        "files": {
            f.key: {"object_id": ids.get(f.key, ""), "path": f.path, "name": f.name, "size": len(f.data)}
            for f in dataset.files
        },
        "facts": facts,
        "live": {"findings": findings},
    }


def design_manifest(dataset: Dataset | None = None) -> dict[str, Any]:
    """A manifest as designed, with no live data (placeholder ids): what the tests and `--dry-run` resolve against."""
    dataset = dataset or build_dataset("designseed")
    ids = {f.key: f"00000000-0000-0000-0000-{i:012d}" for i, f in enumerate(dataset.files)}
    project = {"id": "00000000-0000-0000-0000-00000000ffff", "name": PROJECT_NAME}
    return build_manifest(dataset, project, ids, [], "design")


def seed(
    worker: NemesisClient,
    creator: NemesisClient,
    out_dir: Path,
    *,
    force: bool = False,
    seed_value: str | None = None,
    timeout: float = 600.0,
    log: Callable[[str], None] = print,
) -> dict[str, Any]:
    path = manifest_path(out_dir)
    if path.exists() and not force:
        log(f"Manifest exists at {path}: nothing to do (use --force to seed again)")
        return json.loads(path.read_text())
    dataset = build_dataset(seed_value)
    project = ensure_project(worker, creator)
    log(f"Project {project['name']} ({project['id']}), assistants tool on; uploading {len(dataset.files)} files")
    ids = upload(worker, project["id"], dataset)
    log("Waiting for enrichment")
    findings = wait_for_enrichment(worker, project["id"], dataset, ids, timeout=timeout)
    manifest = build_manifest(dataset, project, ids, findings, worker.base_url)
    expected = dataset.facts["findings_total"]
    if manifest["facts"]["findings_total"] != expected:
        log(
            f"Note: {manifest['facts']['findings_total']} findings, {expected} designed; answer keys use the live count"
        )
    out_dir.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(manifest, indent=2))
    log(f"Wrote {path}")
    return manifest
