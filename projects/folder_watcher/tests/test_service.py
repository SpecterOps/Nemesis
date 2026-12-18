"""The service around the watcher: the calls to file-enrichment through Dapr, the health route, the expunge route
and the start-up checks."""

import functools
from pathlib import Path
from uuid import UUID

import httpx
import pytest
from fastapi.testclient import TestClient
from folder_watcher import coordinator, main
from folder_watcher.settings import Settings

PROJECT = UUID("11111111-1111-1111-1111-111111111111")
IMPORT = UUID("22222222-2222-2222-2222-222222222222")
STATUS = {"import_id": str(IMPORT), "project_id": str(PROJECT), "kind": "mounted", "status": "extracting"}


@pytest.fixture
def sidecar(monkeypatch):
    """file-enrichment behind the sidecar: answers[(method, path)] = (status, body); calls records each request."""
    state = {"answers": {}, "calls": [], "error": None}

    def handler(request: httpx.Request) -> httpx.Response:
        state["calls"].append(request)
        if state["error"]:
            raise state["error"]
        key = (request.method, request.url.path.split("/method/", 1)[1])
        status, body = state["answers"].get(key, (404, {"detail": "Not Found"}))
        return httpx.Response(status, json=body)

    monkeypatch.setattr(
        coordinator.httpx, "AsyncClient", functools.partial(httpx.AsyncClient, transport=httpx.MockTransport(handler))
    )
    monkeypatch.setenv("DAPR_API_TOKEN", "tok")
    return state


@pytest.mark.asyncio
async def test_an_import_is_submitted_to_file_enrichment_through_the_sidecar(sidecar):
    sidecar["answers"][("POST", "imports")] = (200, STATUS)
    status = await coordinator.submit_import({"import_id": str(IMPORT)})
    assert status.status == "extracting" and not status.extraction_ended
    (request,) = sidecar["calls"]
    assert str(request.url).startswith("http://localhost:3500/v1.0/invoke/file-enrichment/method/imports")
    assert request.headers["dapr-api-token"] == "tok"


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [400, 404, 409, 422])
async def test_a_refusal_is_final(sidecar, status):
    sidecar["answers"][("POST", "imports")] = (status, {"detail": "No such project"})
    with pytest.raises(coordinator.Refused) as refused:
        await coordinator.submit_import({})
    assert refused.value.status == status and refused.value.detail == "No such project"
    assert refused.value.project_id is None


@pytest.mark.asyncio
async def test_a_closed_project_refusal_names_the_project(sidecar):
    body = {"detail": "The project takes no new data", "project_id": str(PROJECT)}
    sidecar["answers"][("POST", "imports")] = (409, body)
    with pytest.raises(coordinator.Refused) as refused:
        await coordinator.submit_import({})
    assert refused.value.project_id == PROJECT


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "body"),
    [(409, {"detail": "x", "project_id": "not a uuid"}), (404, {"detail": "x", "project_id": str(PROJECT)}), (409, [])],
)
async def test_a_refusal_names_a_project_only_as_a_409_with_a_valid_id(sidecar, status, body):
    sidecar["answers"][("POST", "imports")] = (status, body)
    with pytest.raises(coordinator.Refused) as refused:
        await coordinator.submit_import({})
    assert refused.value.project_id is None


@pytest.mark.asyncio
async def test_anything_else_is_tried_again_later(sidecar):
    sidecar["answers"][("POST", "imports")] = (503, {"detail": "try again"})
    with pytest.raises(coordinator.Unavailable):
        await coordinator.submit_import({})
    sidecar["error"] = httpx.ConnectError("no sidecar")
    with pytest.raises(coordinator.Unavailable):
        await coordinator.get_import(IMPORT)


@pytest.mark.asyncio
async def test_an_unknown_import_is_told_apart_from_a_missing_route(sidecar):
    sidecar["answers"][("GET", f"imports/{IMPORT}")] = (404, {"detail": "No such import"})
    assert await coordinator.get_import(IMPORT) is None
    sidecar["answers"][("GET", f"imports/{IMPORT}")] = (404, {"detail": "Not Found"})
    with pytest.raises(coordinator.Unavailable):
        await coordinator.get_import(IMPORT)


@pytest.mark.asyncio
async def test_project_state_comes_from_file_enrichment(sidecar):
    sidecar["answers"][("GET", f"imports/project-state/{PROJECT}")] = (200, {"state": "deleting"})
    assert await coordinator.project_state(PROJECT) == "deleting"


def test_an_import_ended_and_succeeded():
    ended = coordinator.ImportStatus.model_validate(STATUS | {"status": "extracted", "outcome": "empty"})
    assert ended.extraction_ended and ended.succeeded
    failed = coordinator.ImportStatus.model_validate(STATUS | {"status": "failed", "outcome": "partial"})
    assert failed.extraction_ended and not failed.succeeded


# --- the app ---


def settings_for(tmp_path: Path, **overrides) -> Settings:
    intake = tmp_path / "mounted"
    intake.mkdir(exist_ok=True)
    values = {"mounted_container_path": str(intake), "claims_path": str(intake / ".claims"), "scan_interval_seconds": 1}
    return Settings(**(values | overrides))


def test_the_claims_folder_must_be_on_the_folders_filesystem(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "same_filesystem", lambda a, b: False)
    with pytest.raises(RuntimeError, match="same filesystem"):
        main.build_watcher(settings_for(tmp_path))


def test_health_follows_the_watcher_and_expunge_needs_the_sidecar(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "get_settings", lambda: settings_for(tmp_path))
    monkeypatch.setenv("APP_API_TOKEN", "app-token")
    with TestClient(main.app) as client:
        assert client.get("/healthz").json()["status"] == "healthy"
        refused = client.post("/internal/projects/expunge", json={"project_id": str(PROJECT)})
        assert refused.status_code in (401, 403)
    assert TestClient(main.app).get("/healthz").status_code == 503  # not started


def test_expunge_removes_a_closed_projects_files(tmp_path, monkeypatch):
    settings = settings_for(tmp_path)
    monkeypatch.setattr(main, "get_settings", lambda: settings)
    monkeypatch.setenv("APP_API_TOKEN", "app-token")

    async def closed(project_id):
        return "deleting"

    monkeypatch.setattr(coordinator, "project_state", closed)
    kept = Path(settings.mounted_container_path) / "completed" / str(PROJECT)
    kept.mkdir(parents=True)
    (kept / "a.zip").write_bytes(b"x")
    with TestClient(main.app) as client:
        response = client.post(
            "/internal/projects/expunge", json={"project_id": str(PROJECT)}, headers={"dapr-api-token": "app-token"}
        )
    assert response.status_code == 200, response.text
    assert response.json()["scratch"] is False and not kept.exists()
