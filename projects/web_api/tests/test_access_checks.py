"""A caller only reaches files, containers and projects they can access.

The routes ask the database as the caller (web_api.main.user_db), whose connection returns only the rows of the
caller's projects: here the fake pool answers what that connection would. tests/test_rls_integration.py checks the
database side.
"""

import json
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
import web_api.main as main
from auth_helpers import make_principal, signed_in_as
from common.auth.permissions import BUILTIN_ROLES, OPERATOR
from fake_db import FakePool
from web_api import db

OID = "00000000-0000-0000-0000-0000000000ab"
OPERATOR_USER = make_principal(*next(r.permissions for r in BUILTIN_ROLES if r.name == OPERATOR), role=OPERATOR)
METADATA = {"agent_id": "a", "project": "beta", "path": "/tmp/x.txt", "source": "host://h"}


@pytest.fixture
def as_operator(test_client):
    with signed_in_as(OPERATOR_USER):
        yield test_client


def answers(monkeypatch, *results):
    """The caller's view of the database answers each query with the next of RESULTS."""
    pool = FakePool(list(results))
    monkeypatch.setattr(main, "user_db", lambda: pool)
    return pool


NOT_VISIBLE, VISIBLE = [(False,)], [(True,)]
NO_SUCH_PROJECT, OPEN_PROJECT, ARCHIVED_PROJECT = [], [(False,)], [(True,)]


# --- downloads -----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("url", [f"/files/{OID}", f"/files/{OID}/image", f"/files/{OID}?raw=true&length=10"])
def test_a_file_outside_the_callers_projects_is_not_found_and_storage_is_never_asked(
    as_operator, mock_storage, monkeypatch, url
):
    pool = answers(monkeypatch, NOT_VISIBLE)

    response = as_operator.get(url)

    assert response.status_code == 404
    assert response.json() == {"detail": f"File {OID} not found"}  # the same answer as for an ID that doesn't exist
    assert mock_storage.method_calls == []
    sql, params = pool.executed[0]
    assert params == {"id": UUID(OID)}
    # A submitted file, its enriched record, or something derived from one
    for table in ("files_enriched", "files", "transforms WHERE transform_object_id"):
        assert table in sql


def test_a_visible_file_is_served(as_operator, mock_storage, monkeypatch):
    answers(monkeypatch, VISIBLE)
    response = as_operator.get(f"/files/{OID}")
    assert response.status_code == 200 and response.content == b"streaming-data"


# --- submissions ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize("route", ["/files", "/containers"])
@pytest.mark.parametrize(
    ("project_row", "status", "message"),
    [(NO_SUCH_PROJECT, 403, "does not exist or you are not assigned"), (ARCHIVED_PROJECT, 409, "archived")],
)
def test_a_submission_to_a_project_the_caller_cannot_write_is_refused_before_anything_is_stored(
    as_operator, mock_storage, monkeypatch, route, project_row, status, message
):
    pool = answers(monkeypatch, project_row)
    process = AsyncMock()
    monkeypatch.setattr(main.container_processor, "process_container_from_path", process)

    response = as_operator.post(route, files={"file": ("x.zip", b"data")}, data={"metadata": json.dumps(METADATA)})

    assert response.status_code == status
    assert message in response.json()["detail"]
    assert pool.executed == [("SELECT archived FROM projects WHERE name = %s", ("beta",))]
    assert mock_storage.method_calls == []
    process.assert_not_called()


def test_dpapi_key_material_cannot_be_submitted_to_another_project(as_operator, monkeypatch):
    answers(monkeypatch, NO_SUCH_PROJECT)
    forward = AsyncMock()
    monkeypatch.setattr(main, "_dapr_request", forward)
    monkeypatch.setattr(main, "_agents_request", forward)

    response = as_operator.post(
        "/dpapi/credentials",
        json={"type": "password", "value": "Winter2025!", "user_sid": "S-1-5-21-1-2-3-1001", "project": "beta"},
    )

    assert response.status_code == 403
    forward.assert_not_called()


# --- work on a file ------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "/enrichments/yara",
        "/agents/text_summarizer",
        "/agents/llm_credential_analysis",
        "/agents/dotnet_analysis",
        "/agents/translate",
    ],
)
def test_work_cannot_be_started_on_a_file_outside_the_callers_projects(as_operator, mock_storage, monkeypatch, url):
    answers(monkeypatch, NOT_VISIBLE)
    forward = AsyncMock()
    monkeypatch.setattr(main, "_dapr_request", forward)
    monkeypatch.setattr(main, "_agents_request", forward)

    response = as_operator.post(url, json={"object_id": OID})

    assert response.status_code == 404
    forward.assert_not_called()
    assert mock_storage.method_calls == []


@pytest.mark.parametrize("body", [{}, {"object_id": None}, {"object_id": "not-a-uuid"}, {"object_id": 7}])
def test_agent_routes_need_a_file_id(as_operator, monkeypatch, body):
    pool = answers(monkeypatch)
    forward = AsyncMock()
    monkeypatch.setattr(main, "_dapr_request", forward)
    monkeypatch.setattr(main, "_agents_request", forward)

    assert as_operator.post("/agents/text_summarizer", json=body).status_code == 422
    assert pool.executed == []
    forward.assert_not_called()


def test_container_status_of_another_project_is_not_found(as_operator, monkeypatch):
    pool = answers(monkeypatch, NOT_VISIBLE)
    status = AsyncMock()
    monkeypatch.setattr(main.container_processor, "get_container_status", status)

    response = as_operator.get(f"/containers/{OID}/status")

    assert response.status_code == 404
    assert "container_processing" in pool.executed[0][0]
    status.assert_not_called()


# --- the caller's database ------------------------------------------------------------------------------------


def test_user_db_refuses_to_exist_without_a_caller():
    """Outside a signed-in request (a background task, a public route) there is no caller's view to hand out."""
    with pytest.raises(LookupError, match="signed-in request"):
        db.user_db()


def test_user_db_needs_the_scoped_roles_password(monkeypatch):
    monkeypatch.setattr(db, "_scoped_pool", None)
    monkeypatch.setattr(db, "caller", lambda: OPERATOR_USER)
    monkeypatch.setattr(db, "get_settings", lambda: type("S", (), {"nemesis_api_db_password": ""})())
    with pytest.raises(RuntimeError, match="NEMESIS_API_DB_PASSWORD"):
        db.user_db()


def test_the_callers_identity_reaches_the_worker_thread_of_its_own_request_only(test_client, monkeypatch):
    """Handlers query from worker threads: each must see its own request's caller."""
    seen = []

    class Recording:
        def connection(self):
            seen.append(db.caller().username)
            return FakePool([NOT_VISIBLE]).connection()

    monkeypatch.setattr(main, "user_db", lambda: Recording())
    for name in ("alice", "bob"):
        with signed_in_as(make_principal(*OPERATOR_USER_PERMISSIONS, username=name)):
            assert test_client.get(f"/files/{OID}").status_code == 404
    assert seen == ["alice", "bob"]


OPERATOR_USER_PERMISSIONS = next(r.permissions for r in BUILTIN_ROLES if r.name == OPERATOR)
