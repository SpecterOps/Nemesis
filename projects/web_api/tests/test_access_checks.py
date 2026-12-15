"""A caller only reaches files, containers and projects they can access.

The routes ask the database as the caller (web_api.main.user_db), whose connection returns only the rows of the
caller's projects: here the fake pool answers what that connection would. tests/test_rls_integration.py checks the
database side.
"""

import json
from dataclasses import replace
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
import web_api.main as main
from auth_helpers import make_principal, signed_in_as
from common.auth import roles
from common.projects import EXAMPLE_PROJECT_ID
from fake_db import FakePool
from web_api import db

OID = "00000000-0000-0000-0000-0000000000ab"
DEFAULT = EXAMPLE_PROJECT_ID
ALPHA = UUID("00000000-0000-0000-0000-0000000000a1")
BETA = UUID("00000000-0000-0000-0000-0000000000b2")
GAMMA = UUID("00000000-0000-0000-0000-0000000000c3")
# An Operator in two projects (system role Member): the default one and beta
OPERATOR_USER_PERMISSIONS = next(
    r.permissions for r in roles.SEEDED_ROLES if r.name == roles.OPERATOR and r.kind == roles.PROJECT
)
OPERATOR_USER = make_principal(*OPERATOR_USER_PERMISSIONS, roles=(roles.OPERATOR,), projects=(DEFAULT, BETA))
METADATA = {"agent_id": "a", "project_id": str(BETA), "path": "/tmp/x.txt", "source": "host://h"}


@pytest.fixture
def as_operator(test_client):
    with signed_in_as(OPERATOR_USER):
        yield test_client


def answers(monkeypatch, *results):
    """The caller's view of the database answers each query with the next of RESULTS."""
    pool = FakePool(list(results))
    monkeypatch.setattr(main, "user_db", lambda: pool)
    return pool


# A file lookup answers the file's project, or nothing when the caller can't see it
NOT_VISIBLE, VISIBLE = [], [(DEFAULT,)]
NO_SUCH_PROJECT, OPEN_PROJECT, ENDED_PROJECT = [], [("beta", "active")], [("beta", "retention")]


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
    [(NO_SUCH_PROJECT, 403, "does not exist or you have no access"), (ENDED_PROJECT, 409, "has ended")],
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
    assert pool.executed == [("SELECT name, phase FROM project_lifecycle WHERE id = %s", (BETA,))]
    assert mock_storage.method_calls == []
    process.assert_not_called()


def test_dpapi_key_material_cannot_be_submitted_to_another_project(as_operator, monkeypatch):
    answers(monkeypatch, NO_SUCH_PROJECT)
    forward = AsyncMock()
    monkeypatch.setattr(main, "_dapr_request", forward)
    monkeypatch.setattr(main, "_agents_request", forward)

    response = as_operator.post(
        "/dpapi/credentials",
        json={"type": "password", "value": "Winter2025!", "user_sid": "S-1-5-21-1-2-3-1001", "project_id": str(BETA)},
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


@pytest.mark.parametrize("route", ["/files", "/containers"])
def test_a_submission_to_a_project_the_caller_has_no_grant_in_is_refused_without_asking_the_database(
    as_operator, mock_storage, monkeypatch, route
):
    pool = answers(monkeypatch)
    metadata = {**METADATA, "project_id": str(GAMMA)}
    response = as_operator.post(route, files={"file": ("x.zip", b"data")}, data={"metadata": json.dumps(metadata)})
    assert response.status_code == 403 and "does not exist or you have no access" in response.json()["detail"]
    assert pool.executed == [] and mock_storage.method_calls == []


def test_a_submission_needs_files_upload_in_that_project(test_client, mock_storage, monkeypatch):
    """Uploading somewhere (default) doesn't make the caller an uploader in beta, where they only view files."""
    held = {DEFAULT: frozenset({"files:Upload"}), BETA: frozenset({"files:List", "files:View"})}
    answers(monkeypatch, OPEN_PROJECT)
    with signed_in_as(make_principal(project_permissions=held)):
        response = test_client.post(
            "/files", files={"file": ("x.zip", b"data")}, data={"metadata": json.dumps(METADATA)}
        )
    assert response.status_code == 403 and "files:Upload" in response.json()["detail"]
    assert mock_storage.method_calls == []


def test_reading_a_files_content_needs_files_view_in_its_project(test_client, mock_storage, monkeypatch):
    """The caller lists the file (files:List in its project) but reads content only where they hold files:View: a
    Files Viewer elsewhere doesn't make them one here."""
    answers(monkeypatch, [(BETA,)])
    held = {DEFAULT: frozenset({"files:List", "files:View"}), BETA: frozenset({"files:List"})}
    with signed_in_as(make_principal(project_permissions=held)):
        response = test_client.get(f"/files/{OID}")
    assert response.status_code == 403 and "files:View" in response.json()["detail"]
    assert mock_storage.method_calls == []


def test_a_viewer_reads_content_without_files_download(test_client, mock_storage, monkeypatch):
    """The file viewer's reads (whole, a range, raw text): files:View is enough, served for showing, not saving."""
    answers(monkeypatch, [(BETA,)], [(BETA,)], [(BETA,)])
    viewer = make_principal(project_permissions={BETA: frozenset({"files:List", "files:View"})})
    with signed_in_as(viewer):
        whole = test_client.get(f"/files/{OID}")
        ranged = test_client.get(f"/files/{OID}?length=100")
        raw = test_client.get(f"/files/{OID}?raw=true")
    assert whole.status_code == ranged.status_code == raw.status_code == 200
    assert whole.headers["content-disposition"] == "inline"
    assert whole.headers["x-content-type-options"] == "nosniff"
    assert raw.headers["content-type"].startswith("text/plain")


@pytest.mark.parametrize("query", ["download=true"])
def test_saving_a_file_needs_files_download_in_its_project(test_client, mock_storage, monkeypatch, query):
    """Saving the raw file out of Nemesis (an attachment) needs files:Download there too: holding it in another
    project doesn't count."""
    answers(monkeypatch, [(BETA,)], [(BETA,)])
    held = {DEFAULT: frozenset({"files:View", "files:Download"}), BETA: frozenset({"files:List", "files:View"})}
    with signed_in_as(make_principal(project_permissions=held)):
        response = test_client.get(f"/files/{OID}?{query}")
    assert response.status_code == 403 and "files:Download" in response.json()["detail"]
    assert mock_storage.method_calls == []
    held[BETA] = frozenset({"files:View", "files:Download"})
    with signed_in_as(make_principal(project_permissions=held)):
        response = test_client.get(f"/files/{OID}?{query}")
    assert response.status_code == 200
    assert response.headers["content-disposition"] == f'attachment; filename="{OID}"'


def test_a_file_name_never_travels_in_the_url(test_client, mock_storage, monkeypatch):
    """No name= any more (URLs reach access logs): an old client's name is ignored, and is no download by itself."""
    answers(monkeypatch, [(DEFAULT,)], [(DEFAULT,)])
    with signed_in_as(make_principal(project_permissions={DEFAULT: frozenset({"files:View"})})):
        response = test_client.get(f"/files/{OID}?name=report.docx")
    assert response.status_code == 200 and response.headers["content-disposition"] == "inline"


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


def test_with_rds_iam_both_pools_log_in_with_tokens_and_no_password(monkeypatch):
    """POSTGRES_AUTH=rds-iam: the owner and nemesis_api pools are passwordless; each new connection gets a token for
    its own user (common.db_auth), and NEMESIS_API_DB_PASSWORD isn't needed."""
    import common.db as common_db
    import common.db_auth as db_auth
    from common.settings import cached_settings

    cached_settings.cache_clear()
    common_db.get_postgres_connection_str.cache_clear()
    db_auth.clear_token_cache()
    for name, value in {
        "POSTGRES_AUTH": "rds-iam",
        "POSTGRES_HOST": "rds.example",
        "POSTGRES_DB": "enrichment",
        "POSTGRES_USER": "nemesis",
        "POSTGRES_PARAMETERS": "sslmode=verify-full",
    }.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(db_auth, "new_rds_auth_token", lambda host, port, user: f"token-for-{user}")
    pools = []
    monkeypatch.setattr(db, "ConnectionPool", lambda conninfo, **kw: pools.append((conninfo, kw)) or object())
    monkeypatch.setattr(db, "_db_pool", None)
    monkeypatch.setattr(db, "_scoped_pool", None)
    monkeypatch.setattr(db, "caller", lambda: OPERATOR_USER)
    monkeypatch.setattr(db, "get_settings", lambda: pytest.fail("no password is read"))
    try:
        db.get_db_pool()
        db.user_db()
        (owner, owner_kw), (scoped, scoped_kw) = pools
        assert owner == "postgresql://nemesis@rds.example:5432/enrichment?sslmode=verify-full"
        assert scoped == "postgresql://nemesis_api@rds.example:5432/enrichment?sslmode=verify-full"
        assert owner_kw["kwargs"]() == {"password": "token-for-nemesis"}
        assert scoped_kw["kwargs"]() == {"password": "token-for-nemesis_api"}
    finally:
        cached_settings.cache_clear()
        common_db.get_postgres_connection_str.cache_clear()
        db_auth.clear_token_cache()


@pytest.mark.parametrize("pool", ["_db_pool", "_scoped_pool"])
def test_requests_that_arrive_together_share_one_pool(monkeypatch, pool):
    """The first requests come in at once on worker threads: they get one pool, not one each (the extra ones would
    be dropped with their connections and worker threads still open)."""
    import threading
    import time

    made = []

    def slow_pool(conninfo, **kw):
        time.sleep(0.05)  # long enough for every thread to be past the first check
        made.append(object())
        return made[-1]

    monkeypatch.setattr(db, "ConnectionPool", slow_pool)
    monkeypatch.setattr(db, "get_postgres_connection_str", lambda: "postgresql://nemesis_web@db:5432/enrichment")
    monkeypatch.setattr(db, "get_settings", lambda: type("S", (), {"nemesis_api_db_password": "pw"})())
    monkeypatch.setattr(db, pool, None)
    get = db.get_db_pool if pool == "_db_pool" else db._get_scoped_pool
    start = threading.Barrier(8)
    got = []

    def request():
        start.wait()
        got.append(get())

    threads = [threading.Thread(target=request) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(made) == 1
    assert got == made * 8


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


# --- data sent to the LLM ------------------------------------------------------------------------------------


@pytest.fixture
def synthesis(monkeypatch):
    """Report synthesis with the LLM services on: the report and the agents service are recorded, not called."""
    import web_api.reporting_routes as reporting_routes

    monkeypatch.setattr(main, "llm_enabled", lambda: True)
    report = AsyncMock()
    report.model_dump = lambda **_kwargs: {}
    monkeypatch.setattr(reporting_routes, "get_source_report_data", lambda *_args: report)
    monkeypatch.setattr(reporting_routes, "get_system_report_data", lambda *_args: report)
    monkeypatch.setattr(main, "user_db", lambda: "pool")
    agents = AsyncMock()
    monkeypatch.setattr(main, "_agents_request", agents)
    return agents


REPORTER = make_principal(
    project_permissions={
        ALPHA: frozenset({"reports:View", "reports:Generate"}),
        BETA: frozenset({"reports:View", "reports:Generate", "files:List"}),
    }
)
SYNTHESIS = ["/reports/source/synthesize?source=host://a", "/reports/system/synthesize"]


@pytest.mark.parametrize("url", SYNTHESIS)
def test_report_synthesis_is_refused_while_the_assistants_are_off_in_a_project_it_reads(
    test_client, synthesis, monkeypatch, url
):
    """reports:Generate is a reports permission: it counts with the AI assistants off. The synthesis sends the report
    to the LLM, so it needs the assistants on (deployment and project) in every project the report reads."""
    asked = []

    def off_in(projects):
        asked.append(projects)
        return [BETA]

    monkeypatch.setattr(main, "_assistants_off_in", off_in)
    with signed_in_as(REPORTER):
        response = test_client.post(url)
    assert response.status_code == 409 and response.json()["detail"] == main.ASSISTANTS_OFF
    assert asked == [[ALPHA, BETA]]
    synthesis.assert_not_called()


@pytest.mark.parametrize("url", SYNTHESIS)
def test_report_synthesis_runs_where_the_assistants_are_on(test_client, synthesis, monkeypatch, url):
    asked = []
    monkeypatch.setattr(main, "_assistants_off_in", lambda projects: asked.append(projects) or [])
    synthesis.return_value = AsyncMock(status_code=200, json=lambda: {"success": True})
    with signed_in_as(replace(REPORTER, active_project_id=ALPHA)):
        response = test_client.post(url)
    assert response.status_code == 200
    # Only the active project is read, so only it is asked about
    assert asked == [[ALPHA]]
    synthesis.assert_awaited_once()


def test_system_synthesis_for_one_project_asks_about_that_project_only(test_client, synthesis, monkeypatch):
    asked = []
    monkeypatch.setattr(main, "_assistants_off_in", lambda projects: asked.append(projects) or [])
    synthesis.return_value = AsyncMock(status_code=200, json=lambda: {"success": True})
    with signed_in_as(REPORTER):
        assert test_client.post(f"/reports/system/synthesize?project_id={BETA}").status_code == 200
    assert asked == [[BETA]]


def test_the_assistants_switch_is_read_for_the_deployment_and_each_project():
    from common.auth.access import tool_off_in

    pool = FakePool([[(BETA,)]])
    with pool.connection() as conn:
        assert tool_off_in(conn, "assistants", [ALPHA, BETA]) == [BETA]
        assert tool_off_in(conn, "assistants", []) == []  # nothing to ask
    ((sql, params),) = pool.executed
    assert "auth.tool_settings" in sql and "auth.project_tools" in sql and "FALSE" in sql  # a missing row is off
    assert params == {"project_ids": [ALPHA, BETA], "tool": "assistants"}
