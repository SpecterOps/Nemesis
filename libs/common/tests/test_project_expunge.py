"""The route each service serves for housekeeping's expunge: drop the project's workflows and scratch files."""

from uuid import UUID

import pytest
from common.project_expunge import EXPUNGE_ROUTE, expunge_router
from common.scratch import project_scratch_dir, project_scratch_exists, remove_project_scratch
from fastapi import FastAPI
from fastapi.testclient import TestClient

PID = UUID("33333333-3333-3333-3333-333333333333")
SIDECAR = {"dapr-api-token": "sidecar-secret"}


@pytest.fixture(autouse=True)
def app_token(monkeypatch):
    monkeypatch.setenv("APP_API_TOKEN", "sidecar-secret")


def make_client(tmp_path, state, cancelled=None, other=None):
    calls: list[str] = []

    async def project_state(project):
        return state

    async def cancel(project):
        calls.append(project)
        return cancelled or 0

    app = FastAPI()
    app.include_router(expunge_router(project_state, cancel, other, scratch_root=tmp_path))
    return TestClient(app, headers=SIDECAR), calls


@pytest.mark.parametrize("token", [None, "wrong"], ids=["no token", "wrong token"])
def test_anyone_but_the_sidecar_is_refused(tmp_path, token):
    client, calls = make_client(tmp_path, (PID, "expunging_raw"))
    project_scratch_dir(PID, tmp_path)
    headers = {"dapr-api-token": token} if token else {}
    client.headers.pop("dapr-api-token")
    response = client.post(EXPUNGE_ROUTE, json={"project": "alpha", "project_id": str(PID)}, headers=headers)
    assert response.status_code == 401
    assert calls == [] and project_scratch_exists(PID, tmp_path)


@pytest.mark.parametrize("configured", ["", None], ids=["empty", "unset"])
def test_without_an_app_token_nobody_is_admitted(tmp_path, monkeypatch, configured):
    if configured is None:
        monkeypatch.delenv("APP_API_TOKEN")
    else:
        monkeypatch.setenv("APP_API_TOKEN", configured)
    client, calls = make_client(tmp_path, (PID, "expunging_raw"))
    client.headers["dapr-api-token"] = ""
    response = client.post(EXPUNGE_ROUTE, json={"project": "alpha", "project_id": str(PID)})
    assert response.status_code == 401
    assert calls == []


def test_an_active_project_is_refused(tmp_path):
    client, calls = make_client(tmp_path, (PID, "active"))
    project_scratch_dir(PID, tmp_path)
    response = client.post(EXPUNGE_ROUTE, json={"project": "alpha", "project_id": str(PID)})
    assert response.status_code == 409
    assert calls == [] and project_scratch_exists(PID, tmp_path)


@pytest.mark.parametrize("state", [None, (UUID(int=1), "expunging_raw")], ids=["unknown", "another id"])
def test_an_unknown_project_is_refused(tmp_path, state):
    client, calls = make_client(tmp_path, state)
    assert client.post(EXPUNGE_ROUTE, json={"project": "alpha", "project_id": str(PID)}).status_code == 404
    assert calls == []


def test_a_claimed_project_loses_its_workflows_and_scratch_files(tmp_path):
    client, calls = make_client(tmp_path, (PID, "expunging_raw"))
    (project_scratch_dir(PID, tmp_path) / "download").write_bytes(b"x")
    other = project_scratch_dir(UUID(int=2), tmp_path)
    response = client.post(EXPUNGE_ROUTE, json={"project": "alpha", "project_id": str(PID)})
    assert response.status_code == 200
    assert response.json() == {"workflows": 0, "scratch": False}
    assert calls == ["alpha"]
    assert not project_scratch_exists(PID, tmp_path) and other.exists()


def test_what_is_left_is_reported(tmp_path):
    async def keeps_something(project, project_id):
        return True

    client, _ = make_client(tmp_path, (PID, "expunging_raw"), cancelled=2, other=keeps_something)
    response = client.post(EXPUNGE_ROUTE, json={"project": "alpha", "project_id": str(PID)})
    assert response.json() == {"workflows": 2, "scratch": True}


def test_scratch_helpers(tmp_path):
    path = project_scratch_dir(PID, tmp_path)
    assert path == tmp_path / str(PID) and (path.stat().st_mode & 0o777) == 0o700
    (path / "nested").mkdir()
    (path / "nested" / "f").write_bytes(b"x")
    assert remove_project_scratch(PID, tmp_path) is True
    assert remove_project_scratch(PID, tmp_path) is True  # nothing to remove is fine
